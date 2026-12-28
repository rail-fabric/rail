// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

import { createHash, createHmac, createPublicKey, randomBytes, timingSafeEqual, verify as cryptoVerify } from 'node:crypto';
import net from 'node:net';
import { mldsa65Verify, MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES } from './mldsa65.js';

export class SdkError extends Error {
  constructor(code, detail = '', reasonCode = undefined) {
    super(detail ? `${code}: ${detail}` : code);
    this.name = 'SdkError';
    this.code = code;
    this.detail = detail;
    if (reasonCode !== undefined) this.reasonCode = reasonCode;
  }

  toJSON() {
    const out = { code: this.code, detail: this.detail };
    if (this.reasonCode !== undefined) out.reasonCode = this.reasonCode;
    return out;
  }
}

function err(code, detail) {
  return new SdkError(code, detail);
}

function asBytes(value, name) {
  if (value instanceof Uint8Array) return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  throw err('INVALID_ARGUMENT', `${name} must be a Uint8Array`);
}

function fixedBytes(value, len, name) {
  const b = asBytes(value, name);
  if (b.length !== len) throw err('INVALID_ARGUMENT', `${name} must be ${len} bytes`);
  return b;
}

function asU64(value, name) {
  let big;
  if (typeof value === 'bigint') {
    big = value;
  } else if (Number.isSafeInteger(value)) {
    big = BigInt(value);
  } else {
    throw err('INVALID_ARGUMENT', `${name} must be a safe integer or bigint`);
  }
  if (big < 0n || big > 0xffffffffffffffffn) {
    throw err('INVALID_ARGUMENT', `${name} out of uint64 range`);
  }
  return big;
}

function asI64(value, name) {
  let big;
  if (typeof value === 'bigint') {
    big = value;
  } else if (Number.isSafeInteger(value)) {
    big = BigInt(value);
  } else {
    throw err('INVALID_ARGUMENT', `${name} must be a safe integer or bigint`);
  }
  if (big < -(1n << 63n) || big > (1n << 63n) - 1n) {
    throw err('INVALID_ARGUMENT', `${name} out of int64 range`);
  }
  return big;
}

function asSmallInt(value, min, max, name) {
  if (!Number.isInteger(value) || value < min || value > max) {
    throw err('INVALID_ARGUMENT', `${name} out of range`);
  }
  return value;
}

function sha256(data) {
  return createHash('sha256').update(data).digest();
}

function hashNode(left, right) {
  return createHash('sha256').update(Buffer.from([0x01])).update(left).update(right).digest();
}

// ---------------------------------------------------------------------------
// SPEC-003 durable receipt WAL frame codec.
// ---------------------------------------------------------------------------

const WAL_MAGIC = Buffer.from('RAILWAL1', 'ascii');
const WAL_VERSION = 1;
const WAL_KIND_RECEIPT = 1;
const WAL_HEADER_SIZE = 64;
const WAL_TRAILER_SIZE = 32;
const WAL_MAX_PAYLOAD = 4096;
const WAL_MAX_FRAME = WAL_HEADER_SIZE + WAL_MAX_PAYLOAD + WAL_TRAILER_SIZE;
const WAL_DOMAIN = Buffer.from('RAIL-WAL-FRAME-V1', 'ascii');

function walFrameHash(header, payload) {
  return createHash('sha256').update(WAL_DOMAIN).update(header).update(payload).digest();
}

export function encodeWalFrame(sequence, prevHash, payload) {
  const seq = asU64(sequence, 'sequence');
  if (seq < 1n) throw err('INVALID_ARGUMENT', 'sequence out of range');
  const prev = fixedBytes(prevHash, 32, 'prevHash');
  const body = asBytes(payload, 'payload');
  if (body.length < 1 || body.length > WAL_MAX_PAYLOAD) {
    throw err('INVALID_ARGUMENT', 'payload length out of bounds');
  }
  const frameLen = WAL_HEADER_SIZE + body.length + WAL_TRAILER_SIZE;
  const header = Buffer.alloc(WAL_HEADER_SIZE);
  WAL_MAGIC.copy(header, 0);
  header[8] = WAL_VERSION;
  header[9] = WAL_KIND_RECEIPT;
  header.writeUInt16LE(0, 10);
  header.writeUInt32LE(frameLen, 12);
  header.writeBigUInt64LE(seq, 16);
  prev.copy(header, 24);
  header.writeUInt32LE(body.length, 56);
  header.writeUInt32LE(0, 60);
  const trailer = walFrameHash(header, body);
  return Buffer.concat([header, body, trailer]);
}

export function decodeWalFrame(frame, expectedSequence, expectedPrev) {
  const seq = asU64(expectedSequence, 'expectedSequence');
  if (seq < 1n) throw err('INVALID_ARGUMENT', 'expectedSequence out of range');
  const prev = fixedBytes(expectedPrev, 32, 'expectedPrev');
  const bytes = asBytes(frame, 'frame');
  if (bytes.length < WAL_HEADER_SIZE) throw err('WAL_TORN_TAIL');
  const header = bytes.subarray(0, WAL_HEADER_SIZE);
  if (!header.subarray(0, 8).equals(WAL_MAGIC)) throw err('WAL_CORRUPT', 'magic');
  if (header[8] !== WAL_VERSION) throw err('WAL_CORRUPT', 'version');
  if (header[9] !== WAL_KIND_RECEIPT) throw err('WAL_CORRUPT', 'kind');
  const frameLen = header.readUInt32LE(12);
  if (frameLen > bytes.length) throw err('WAL_TORN_TAIL');
  if (frameLen !== bytes.length) throw err('WAL_CORRUPT', 'frame length');
  if (frameLen > WAL_MAX_FRAME || frameLen < WAL_HEADER_SIZE + 1 + WAL_TRAILER_SIZE) {
    throw err('WAL_CORRUPT', 'frame length bounds');
  }
  if (header.readUInt16LE(10) !== 0) throw err('WAL_CORRUPT', 'flags');
  if (header.readUInt32LE(60) !== 0) throw err('WAL_CORRUPT', 'reserved');
  if (header.readBigUInt64LE(16) !== seq) throw err('WAL_CORRUPT', 'sequence');
  if (!header.subarray(24, 56).equals(prev)) throw err('WAL_CORRUPT', 'previous hash');
  const payloadLen = header.readUInt32LE(56);
  if (payloadLen < 1 || payloadLen > WAL_MAX_PAYLOAD) {
    throw err('WAL_CORRUPT', 'payload length bounds');
  }
  if (WAL_HEADER_SIZE + payloadLen + WAL_TRAILER_SIZE !== frameLen) {
    throw err('WAL_CORRUPT', 'payload length mismatch');
  }
  const payload = bytes.subarray(WAL_HEADER_SIZE, WAL_HEADER_SIZE + payloadLen);
  const trailer = bytes.subarray(WAL_HEADER_SIZE + payloadLen);
  const want = walFrameHash(header, payload);
  if (trailer.length !== WAL_TRAILER_SIZE || !timingSafeEqual(trailer, want)) {
    throw err('WAL_CORRUPT', 'frame hash');
  }
  return {
    sequence: seq,
    prevHash: Buffer.from(prev),
    payload: Buffer.from(payload),
    frameHash: Buffer.from(want),
  };
}

// ---------------------------------------------------------------------------
// Strict RFC 8949 core deterministic CBOR subset.
// ---------------------------------------------------------------------------

function writeHead(out, major, val) {
  const v = typeof val === 'bigint' ? val : BigInt(val);
  const m = major << 5;
  if (v < 0n) throw err('INVALID_ARGUMENT', 'cbor head negative');
  if (v < 24n) {
    out.push(Buffer.from([m | Number(v)]));
  } else if (v <= 0xffn) {
    out.push(Buffer.from([m | 24, Number(v)]));
  } else if (v <= 0xffffn) {
    const b = Buffer.alloc(3);
    b[0] = m | 25;
    b.writeUInt16BE(Number(v), 1);
    out.push(b);
  } else if (v <= 0xffffffffn) {
    const b = Buffer.alloc(5);
    b[0] = m | 26;
    b.writeUInt32BE(Number(v), 1);
    out.push(b);
  } else if (v <= 0xffffffffffffffffn) {
    const b = Buffer.alloc(9);
    b[0] = m | 27;
    b.writeBigUInt64BE(v, 1);
    out.push(b);
  } else {
    throw err('INVALID_ARGUMENT', 'cbor head out of range');
  }
}

function writeUint(out, v) {
  writeHead(out, 0, v);
}

function writeInt(out, v) {
  const big = typeof v === 'bigint' ? v : BigInt(v);
  if (big >= 0n) {
    writeHead(out, 0, big);
  } else {
    writeHead(out, 1, -1n - big);
  }
}

function writeBstr(out, data) {
  writeHead(out, 2, BigInt(data.length));
  out.push(Buffer.from(data));
}

function writeTstr(out, s) {
  const b = Buffer.from(s, 'utf8');
  writeHead(out, 3, BigInt(b.length));
  out.push(b);
}

function writeArrayHeader(out, n) {
  writeHead(out, 4, n);
}

function writeMapHeader(out, n) {
  writeHead(out, 5, n);
}

function writeTag(out, tag) {
  writeHead(out, 6, tag);
}

function writeNull(out) {
  out.push(Buffer.from([0xf6]));
}

function malformed(detail) {
  return err('MALFORMED', detail);
}

class Decoder {
  constructor(b) {
    this.b = b;
    this.off = 0;
  }

  remaining() {
    return this.b.length - this.off;
  }

  readHead() {
    if (this.off >= this.b.length) throw malformed('cbor truncated');
    const ib = this.b[this.off];
    this.off += 1;
    const major = ib >> 5;
    const ai = ib & 0x1f;
    let val;
    if (ai <= 23) {
      val = BigInt(ai);
    } else if (ai === 24) {
      if (this.remaining() < 1) throw malformed('cbor truncated uint8');
      const v = this.b[this.off];
      this.off += 1;
      if (v < 24) throw malformed('cbor non-preferred integer');
      val = BigInt(v);
    } else if (ai === 25) {
      if (this.remaining() < 2) throw malformed('cbor truncated uint16');
      const v = this.b.readUInt16BE(this.off);
      this.off += 2;
      if (v <= 0xff) throw malformed('cbor non-preferred integer');
      val = BigInt(v);
    } else if (ai === 26) {
      if (this.remaining() < 4) throw malformed('cbor truncated uint32');
      const v = this.b.readUInt32BE(this.off);
      this.off += 4;
      if (v <= 0xffff) throw malformed('cbor non-preferred integer');
      val = BigInt(v);
    } else if (ai === 27) {
      if (this.remaining() < 8) throw malformed('cbor truncated uint64');
      const v = this.b.readBigUInt64BE(this.off);
      this.off += 8;
      if (v <= 0xffffffffn) throw malformed('cbor non-preferred integer');
      val = v;
    } else {
      throw malformed('cbor indefinite or reserved additional info');
    }
    if (major === 7 && val !== 22n) throw malformed('cbor simple or float item forbidden');
    return { major, val };
  }

  uint() {
    const { major, val } = this.readHead();
    if (major !== 0) throw malformed('cbor expected uint');
    return val;
  }

  int() {
    const { major, val } = this.readHead();
    if (major === 0) {
      if (val > (1n << 63n) - 1n) throw malformed('cbor int overflow');
      return val;
    }
    if (major === 1) {
      if (val > (1n << 63n) - 1n) throw malformed('cbor negint overflow');
      return -1n - val;
    }
    throw malformed('cbor expected int');
  }

  bstr(maxLen) {
    const { major, val } = this.readHead();
    if (major !== 2) throw malformed('cbor expected bstr');
    if (val > BigInt(maxLen) || val > BigInt(this.remaining())) {
      throw malformed('cbor bstr length invalid');
    }
    const n = Number(val);
    const out = this.b.subarray(this.off, this.off + n);
    this.off += n;
    return Buffer.from(out);
  }

  text(maxLen) {
    const { major, val } = this.readHead();
    if (major !== 3) throw malformed('cbor expected tstr');
    if (val > BigInt(maxLen) || val > BigInt(this.remaining())) {
      throw malformed('cbor tstr length invalid');
    }
    const n = Number(val);
    const raw = this.b.subarray(this.off, this.off + n);
    this.off += n;
    return raw.toString('utf8');
  }

  arrayLen(max) {
    const { major, val } = this.readHead();
    if (major !== 4) throw malformed('cbor expected array');
    if (val > BigInt(max) || val > BigInt(this.remaining())) {
      throw malformed('cbor array length invalid');
    }
    return Number(val);
  }

  mapLen(max) {
    const { major, val } = this.readHead();
    if (major !== 5) throw malformed('cbor expected map');
    if (val > BigInt(max) || val > BigInt(Math.floor(this.remaining() / 2))) {
      throw malformed('cbor map length invalid');
    }
    return Number(val);
  }

  tag(expected) {
    const { major, val } = this.readHead();
    if (major !== 6 || val !== BigInt(expected)) throw malformed('cbor tag mismatch');
  }

  null() {
    const { major, val } = this.readHead();
    if (major !== 7 || val !== 22n) throw malformed('cbor expected null');
  }

  finish() {
    if (this.off !== this.b.length) throw malformed('cbor trailing bytes');
  }
}

// ---------------------------------------------------------------------------
// ActionEnvelope (SPEC-002 §3.1 / SPEC-005 §3.5).
// ---------------------------------------------------------------------------

const ENVELOPE_MAGIC = Buffer.from('RAILACT1', 'ascii');
const ENVELOPE_HEADER_SIZE = 144;
const MAX_ENVELOPE_SIZE = 4096;
const MAX_PAYLOAD_SIZE = 3952;
const OPCODE_AUTHORIZE_MUTATION = 1;
const OPCODE_AUTHORIZE_READ = 2;
const OPCODE_ESCROW_RELEASE = 3;
const REQUEST_FLAG_ESCROW_REQUIRED = 0x0001;
const ACTION_PREFIX = Buffer.from('RAIL-ACTION-V1', 'ascii');

export function actionDigest(envelope) {
  const env = asBytes(envelope, 'envelope');
  return createHash('sha256').update(ACTION_PREFIX).update(env).digest();
}

export function buildEnvelope(
  opcode,
  flags,
  policyEpoch,
  fencingToken,
  sequence,
  amountMinor,
  workloadId,
  resourceId,
  idempotencyKey,
  payload,
) {
  const op = asSmallInt(opcode, 1, 3, 'opcode');
  const fl = asSmallInt(flags, 0, 0xffff, 'flags');
  if ((fl & ~REQUEST_FLAG_ESCROW_REQUIRED) !== 0) throw err('MALFORMED', 'unknown flag');
  const pe = asU64(policyEpoch, 'policyEpoch');
  const ft = asU64(fencingToken, 'fencingToken');
  const seq = asU64(sequence, 'sequence');
  const amt = asI64(amountMinor, 'amountMinor');
  const wid = fixedBytes(workloadId, 16, 'workloadId');
  const rid = asU64(resourceId, 'resourceId');
  const idem = fixedBytes(idempotencyKey, 16, 'idempotencyKey');
  const body = asBytes(payload, 'payload');
  if (ft !== 0n && op !== OPCODE_ESCROW_RELEASE) {
    throw err('MALFORMED', 'fencing token must be zero');
  }
  if ((op === OPCODE_AUTHORIZE_MUTATION || op === OPCODE_ESCROW_RELEASE) && amt < 0n) {
    throw err('MALFORMED', 'negative amount');
  }
  if (body.length > MAX_PAYLOAD_SIZE) throw err('MALFORMED', 'payload too large');
  const total = ENVELOPE_HEADER_SIZE + body.length;
  if (total > MAX_ENVELOPE_SIZE) throw err('MALFORMED', 'envelope too large');
  const out = Buffer.alloc(total);
  ENVELOPE_MAGIC.copy(out, 0);
  out[8] = 1;
  out[9] = 1;
  out.writeUInt32LE(total, 12);
  out[16] = 1;
  out[17] = op;
  out.writeUInt16LE(fl, 18);
  out.writeUInt32LE(body.length, 20);
  out.writeBigUInt64LE(pe, 24);
  out.writeBigUInt64LE(ft, 32);
  out.writeBigUInt64LE(seq, 40);
  out.writeBigInt64LE(amt, 48);
  wid.copy(out, 56);
  out.writeBigUInt64LE(rid, 72);
  idem.copy(out, 80);
  sha256(body).copy(out, 96);
  body.copy(out, 144);
  return out;
}

export function parseEnvelope(bytes) {
  const b = asBytes(bytes, 'envelope');
  if (b.length > MAX_ENVELOPE_SIZE) throw err('ENVELOPE_TOO_LARGE', 'envelope too large');
  if (b.length < 16) throw err('MALFORMED', 'short envelope');
  if (!b.subarray(0, 8).equals(ENVELOPE_MAGIC)) throw err('MALFORMED', 'magic');
  if (b[8] !== 1) throw err('UNKNOWN_VERSION', 'version');
  if (b[9] !== 1) throw err('UNKNOWN_KIND', 'kind');
  if (b.readUInt16LE(10) !== 0) throw err('UNKNOWN_FLAG', 'header flags');
  const totalLen = b.readUInt32LE(12);
  if (totalLen > MAX_ENVELOPE_SIZE) throw err('ENVELOPE_TOO_LARGE', 'total length');
  if (totalLen !== b.length) throw err('MALFORMED', 'total length mismatch');
  if (b.length < ENVELOPE_HEADER_SIZE) throw err('MALFORMED', 'short header');
  if (b[16] !== 1) throw err('UNKNOWN_VERSION', 'body version');
  const opcode = b[17];
  if (opcode < 1 || opcode > 3) throw err('UNKNOWN_OPCODE', 'opcode');
  const flags = b.readUInt16LE(18);
  if ((flags & ~REQUEST_FLAG_ESCROW_REQUIRED) !== 0) throw err('UNKNOWN_FLAG', 'request flags');
  const payloadLen = b.readUInt32LE(20);
  if (payloadLen > MAX_PAYLOAD_SIZE) throw err('PAYLOAD_TOO_LARGE', 'payload length');
  if (payloadLen !== b.length - ENVELOPE_HEADER_SIZE) throw err('MALFORMED', 'payload length mismatch');
  for (let i = 128; i < 144; i++) {
    if (b[i] !== 0) throw err('RESERVED_NONZERO', 'reserved bytes');
  }
  const fencingToken = b.readBigUInt64LE(32);
  if (fencingToken !== 0n && opcode !== OPCODE_ESCROW_RELEASE) {
    throw err('MALFORMED', 'fencing token must be zero');
  }
  const amountMinor = b.readBigInt64LE(48);
  if ((opcode === OPCODE_AUTHORIZE_MUTATION || opcode === OPCODE_ESCROW_RELEASE) && amountMinor < 0n) {
    throw err('AMOUNT_INVALID', 'negative amount');
  }
  const payload = Buffer.from(b.subarray(ENVELOPE_HEADER_SIZE));
  const digest = sha256(payload);
  if (!digest.equals(b.subarray(96, 128))) throw err('REQUEST_DIGEST_MISMATCH', 'payload digest');
  return {
    opcode,
    flags,
    payloadLen,
    policyEpoch: b.readBigUInt64LE(24),
    fencingToken,
    sequence: b.readBigUInt64LE(40),
    amountMinor,
    workloadId: Buffer.from(b.subarray(56, 72)),
    resourceId: b.readBigUInt64LE(72),
    idempotencyKey: Buffer.from(b.subarray(80, 96)),
    requestDigest: Buffer.from(digest),
    payload,
    totalLen,
  };
}

// ---------------------------------------------------------------------------
// Receipt entry, Merkle proofs, COSE receipts, checkpoints (SPEC-002/003).
// ---------------------------------------------------------------------------

const RECEIPT_ENTRY_MAX_BYTES = 256;
const RECEIPT_HARD_CAP_BYTES = 65536;
const MAX_PROOF_HASHES = 64;
const MAX_CHECKPOINT_BODY_SIZE = 512;
const COSE_ALG_EDDSA = -8n;
const COSE_ALG_ED25519 = -19n;
const COSE_ALG_MLDSA65 = -49n;
const HYBRID_RECEIPT_TAG = 399n;
const COSE_HEADER_ALG = 1n;
const COSE_HEADER_VDS = 395n;
const COSE_HEADER_VDP = 396n;
const VDS_RFC9162_SHA256 = 1n;
const VDP_INCLUSION = -1n;
const VDP_CONSISTENCY = -2n;
const COSE_TAG_SIGN1 = 18;
const I64_MAX = (1n << 63n) - 1n;

function receiptErr(detail) {
  return err('RECEIPT_MALFORMED', detail);
}

function fixedField(buf, len, name) {
  if (buf.length !== len) throw receiptErr(name);
  return buf;
}

export function encodeReceiptEntry(e) {
  if (e === null || typeof e !== 'object') throw err('INVALID_ARGUMENT', 'entry must be an object');
  const seq = asU64(e.sequence, 'sequence');
  if (seq === 0n || seq > I64_MAX) throw err('MALFORMED', 'receipt sequence out of range');
  const outcome = asSmallInt(e.outcomeCode, 0, 5, 'outcomeCode');
  const prev = fixedBytes(e.prevEntryHash, 32, 'prevEntryHash');
  const action = fixedBytes(e.actionDigest, 32, 'actionDigest');
  const decision = fixedBytes(e.decisionDigest, 32, 'decisionDigest');
  const policy = fixedBytes(e.policyHash, 32, 'policyHash');
  const fencing = asU64(e.fencingToken, 'fencingToken');
  const idem = fixedBytes(e.idempotencyKey, 16, 'idempotencyKey');
  const authority = asU64(e.authorityEpoch, 'authorityEpoch');
  const out = [];
  writeArrayHeader(out, 10);
  writeUint(out, 1);
  writeBstr(out, prev);
  writeUint(out, seq);
  writeBstr(out, action);
  writeBstr(out, decision);
  writeBstr(out, policy);
  writeUint(out, fencing);
  writeBstr(out, idem);
  writeUint(out, authority);
  writeUint(out, outcome);
  const raw = Buffer.concat(out);
  if (raw.length > RECEIPT_ENTRY_MAX_BYTES) throw err('RECEIPT_TOO_LARGE', 'entry exceeds 256 bytes');
  return raw;
}

export function decodeReceiptEntry(bytes) {
  const b = asBytes(bytes, 'entry');
  if (b.length === 0 || b.length > RECEIPT_ENTRY_MAX_BYTES) throw receiptErr('receipt entry length');
  const d = new Decoder(b);
  let n;
  try {
    n = d.arrayLen(10);
  } catch {
    throw receiptErr('receipt entry array');
  }
  if (n !== 10) throw receiptErr('receipt entry array length');
  let ver;
  try {
    ver = d.uint();
  } catch {
    throw receiptErr('receipt entry version');
  }
  if (ver !== 1n) throw receiptErr('receipt entry version');
  const take = (fn, detail) => {
    try {
      return fn();
    } catch {
      throw receiptErr(detail);
    }
  };
  const prev = fixedField(take(() => d.bstr(32), 'prev hash'), 32, 'prev hash');
  const sequence = take(() => d.uint(), 'sequence');
  if (sequence === 0n || sequence > I64_MAX) throw receiptErr('sequence range');
  const action = fixedField(take(() => d.bstr(32), 'action digest'), 32, 'action digest');
  const decision = fixedField(take(() => d.bstr(32), 'decision digest'), 32, 'decision digest');
  const policy = fixedField(take(() => d.bstr(32), 'policy hash'), 32, 'policy hash');
  const fencing = take(() => d.uint(), 'fencing token');
  const idem = fixedField(take(() => d.bstr(16), 'idempotency key'), 16, 'idempotency key');
  const authority = take(() => d.uint(), 'authority epoch');
  const outcome = take(() => d.uint(), 'outcome');
  if (outcome > 5n) throw receiptErr('outcome range');
  try {
    d.finish();
  } catch {
    throw receiptErr('trailing bytes');
  }
  return {
    prevEntryHash: prev,
    sequence,
    actionDigest: action,
    decisionDigest: decision,
    policyHash: policy,
    fencingToken: fencing,
    idempotencyKey: idem,
    authorityEpoch: authority,
    outcomeCode: Number(outcome),
  };
}

export function leafHash(entry) {
  const b = asBytes(entry, 'entry');
  return createHash('sha256').update(Buffer.from([0x00])).update(b).digest();
}

function ceilLog2(n) {
  if (n <= 1n) return 0;
  return (n - 1n).toString(2).length;
}

function asU64Big(value, name) {
  return asU64(value, name);
}

function asPath(path, name) {
  if (!Array.isArray(path)) throw err('INVALID_ARGUMENT', `${name} must be an array`);
  return path.map((p, i) => fixedBytes(p, 32, `${name}[${i}]`));
}

export function computeInclusionRoot(leaf, leafIndex, treeSize, path) {
  const lh = fixedBytes(leaf, 32, 'leafHash');
  const idx = asU64Big(leafIndex, 'leafIndex');
  const size = asU64Big(treeSize, 'treeSize');
  const hashes = asPath(path, 'path');
  const proofErr = (d) => err('RECEIPT_PROOF_INVALID', d);
  if (size === 0n || idx >= size) throw proofErr('inclusion index out of range');
  if (hashes.length > MAX_PROOF_HASHES || hashes.length > ceilLog2(size) + 1) {
    throw proofErr('inclusion path length invalid');
  }
  let fn = idx;
  let sn = size - 1n;
  let r = lh;
  for (const p of hashes) {
    if (sn === 0n) throw proofErr('inclusion path extra hashes');
    if ((fn & 1n) === 1n || fn === sn) {
      r = hashNode(p, r);
      if ((fn & 1n) === 0n) {
        while ((fn & 1n) === 0n && fn !== 0n) {
          fn >>= 1n;
          sn >>= 1n;
        }
      }
    } else {
      r = hashNode(r, p);
    }
    fn >>= 1n;
    sn >>= 1n;
  }
  if (sn !== 0n) throw proofErr('inclusion path incomplete');
  return r;
}

export function verifyInclusion(leaf, leafIndex, treeSize, path, root) {
  const want = fixedBytes(root, 32, 'root');
  const got = computeInclusionRoot(leaf, leafIndex, treeSize, path);
  if (!got.equals(want)) throw err('RECEIPT_ROOT_MISMATCH', 'inclusion root mismatch');
}

export function verifyConsistency(oldSize, newSize, oldRoot, newRoot, path) {
  const oldN = asU64Big(oldSize, 'oldSize');
  const newN = asU64Big(newSize, 'newSize');
  const oldR = fixedBytes(oldRoot, 32, 'oldRoot');
  const newR = fixedBytes(newRoot, 32, 'newRoot');
  const hashes = asPath(path, 'path');
  const proofErr = (d) => err('RECEIPT_PROOF_INVALID', d);
  if (oldN === 0n || newN <= oldN) throw proofErr('consistency sizes invalid');
  if (hashes.length === 0) throw proofErr('consistency path empty');
  if (hashes.length > MAX_PROOF_HASHES || hashes.length > ceilLog2(newN) + 1) {
    throw proofErr('consistency path length invalid');
  }
  const buf = [];
  if ((oldN & (oldN - 1n)) === 0n) buf.push(oldR);
  for (const h of hashes) buf.push(h);
  if (buf.length === 0) throw proofErr('consistency path empty');
  let fn = oldN - 1n;
  let sn = newN - 1n;
  while ((fn & 1n) === 1n) {
    fn >>= 1n;
    sn >>= 1n;
  }
  let fr = buf[0];
  let sr = buf[0];
  for (let i = 1; i < buf.length; i++) {
    if (sn === 0n) throw proofErr('consistency path extra hashes');
    const c = buf[i];
    if ((fn & 1n) === 1n || fn === sn) {
      fr = hashNode(c, fr);
      sr = hashNode(c, sr);
      if ((fn & 1n) === 0n) {
        while ((fn & 1n) === 0n && fn !== 0n) {
          fn >>= 1n;
          sn >>= 1n;
        }
      }
    } else {
      sr = hashNode(sr, c);
    }
    fn >>= 1n;
    sn >>= 1n;
  }
  if (!fr.equals(oldR) || !sr.equals(newR) || sn !== 0n) {
    throw proofErr('consistency proof mismatch');
  }
}

function normalizePolicy(policy) {
  if (policy === undefined || policy === null) {
    return { allowAlg8: true, allowAlg19: true, allowAlg49: true, requireHybrid: false };
  }
  if (typeof policy !== 'object') throw err('INVALID_ARGUMENT', 'policy must be an object');
  return {
    allowAlg8: policy.allowAlg8 !== false,
    allowAlg19: policy.allowAlg19 !== false,
    allowAlg49: policy.allowAlg49 !== false,
    requireHybrid: policy.requireHybrid === true,
  };
}

function policyAllows(policy, alg) {
  if (alg === COSE_ALG_EDDSA) return policy.allowAlg8;
  if (alg === COSE_ALG_ED25519) return policy.allowAlg19;
  if (alg === COSE_ALG_MLDSA65) return policy.allowAlg49;
  return false;
}

export function defaultSuitePolicy() {
  return { allowAlg8: true, allowAlg19: true, allowAlg49: true, requireHybrid: false };
}

function receiptTag(b) {
  try {
    const d = new Decoder(b);
    const h = d.readHead();
    return h.major === 6 ? h.val : null;
  } catch {
    return null;
  }
}

function normalizeKeySet(publicKey) {
  if (publicKey instanceof Uint8Array) {
    return { ed25519: fixedBytes(publicKey, 32, 'publicKey'), mldsa65: null };
  }
  if (publicKey !== null && typeof publicKey === 'object') {
    if (!(publicKey.ed25519 instanceof Uint8Array)) {
      throw err('INVALID_ARGUMENT', 'keySet.ed25519 must be a Uint8Array');
    }
    const ed = fixedBytes(publicKey.ed25519, 32, 'keySet.ed25519');
    let ml = null;
    if (publicKey.mldsa65 !== undefined && publicKey.mldsa65 !== null) {
      ml = fixedBytes(publicKey.mldsa65, MLDSA65_PUBLIC_KEY_BYTES, 'keySet.mldsa65');
    }
    const out = { ed25519: ed, mldsa65: ml };
    if (Array.isArray(publicKey.previousKeys)) out.previousKeys = publicKey.previousKeys;
    if (publicKey.revokedKeyIds instanceof Set) out.revokedKeyIds = publicKey.revokedKeyIds;
    return out;
  }
  throw err('INVALID_ARGUMENT', 'publicKey must be a Uint8Array or key set object');
}

function decodeHybridReceipt(raw) {
  if (raw.length > RECEIPT_HARD_CAP_BYTES) {
    throw err('RECEIPT_TOO_LARGE', 'hybrid receipt exceeds hard cap');
  }
  const d = new Decoder(raw);
  try {
    d.tag(HYBRID_RECEIPT_TAG);
  } catch {
    throw receiptErr('hybrid receipt tag');
  }
  let n;
  try {
    n = d.arrayLen(2);
  } catch {
    throw receiptErr('hybrid receipt array');
  }
  if (n !== 2) throw receiptErr('hybrid receipt array length');
  let ed;
  let ml;
  try {
    ed = d.bstr(RECEIPT_HARD_CAP_BYTES);
  } catch {
    throw receiptErr('hybrid ed receipt');
  }
  try {
    ml = d.bstr(RECEIPT_HARD_CAP_BYTES);
  } catch {
    throw receiptErr('hybrid mldsa receipt');
  }
  try {
    d.finish();
  } catch {
    throw receiptErr('hybrid receipt trailing bytes');
  }
  return { ed, ml };
}

function sameInclusionProof(a, b) {
  if (a.treeSize !== b.treeSize || a.leafIndex !== b.leafIndex) return false;
  if (a.path.length !== b.path.length) return false;
  for (let i = 0; i < a.path.length; i++) {
    if (!a.path[i].equals(b.path[i])) return false;
  }
  return true;
}

function sameConsistencyProof(a, b) {
  if (a.oldSize !== b.oldSize || a.newSize !== b.newSize) return false;
  if (a.path.length !== b.path.length) return false;
  for (let i = 0; i < a.path.length; i++) {
    if (!a.path[i].equals(b.path[i])) return false;
  }
  return true;
}

function verifyHybridInclusionParts(edRaw, mlRaw, entry, keys, pol, cache) {
  if (keys.mldsa65 === null) {
    throw err('ALGORITHM_UNSUPPORTED', 'hybrid receipt requires ML-DSA-65 public key');
  }
  const edPr = decodeReceipt(edRaw, pol);
  const mlPr = decodeReceipt(mlRaw, pol, { allowMLDSA: true });
  if (edPr.alg !== COSE_ALG_EDDSA && edPr.alg !== COSE_ALG_ED25519) {
    throw err('ALGORITHM_UNSUPPORTED', 'hybrid algorithm mismatch');
  }
  if (mlPr.alg !== COSE_ALG_MLDSA65) {
    throw err('ALGORITHM_UNSUPPORTED', 'hybrid algorithm mismatch');
  }
  if (edPr.inclusion === null || edPr.consistency !== null) {
    throw receiptErr('expected inclusion receipts');
  }
  if (mlPr.inclusion === null || mlPr.consistency !== null) {
    throw receiptErr('expected inclusion receipts');
  }
  if (!sameInclusionProof(edPr.inclusion, mlPr.inclusion)) {
    throw receiptErr('hybrid proof mismatch');
  }
  const inc = edPr.inclusion;
  const leaf = leafHash(entry);
  const root = cache === null
    ? computeInclusionRoot(leaf, inc.leafIndex, inc.treeSize, inc.path)
    : computeInclusionRootMemo(leaf, inc.leafIndex, inc.treeSize, inc.path, cache);
  const edSS = sigStructure(edPr.protected, root);
  if (!ed25519Verify(keys.ed25519, edSS, edPr.signature)) {
    throw err('RECEIPT_SIGNATURE_INVALID', 'inclusion receipt signature invalid');
  }
  const mlSS = sigStructure(mlPr.protected, root);
  if (!mldsa65Verify(keys.mldsa65, mlSS, mlPr.signature)) {
    throw err('RECEIPT_SIGNATURE_INVALID', 'hybrid mldsa signature invalid');
  }
  return root;
}

function verifyHybridInclusionReceipt(receipt, entry, keys, pol, cache = null) {
  if (keys.mldsa65 === null) {
    throw err('ALGORITHM_UNSUPPORTED', 'hybrid receipt requires ML-DSA-65 public key');
  }
  const { ed, ml } = decodeHybridReceipt(receipt);
  return verifyHybridInclusionParts(ed, ml, entry, keys, pol, cache);
}

function verifyHybridConsistencyReceipt(receipt, oldR, newR, keys, pol) {
  if (keys.mldsa65 === null) {
    throw err('ALGORITHM_UNSUPPORTED', 'hybrid receipt requires ML-DSA-65 public key');
  }
  const { ed, ml } = decodeHybridReceipt(receipt);
  const edPr = decodeReceipt(ed, pol);
  const mlPr = decodeReceipt(ml, pol, { allowMLDSA: true });
  if (edPr.alg !== COSE_ALG_EDDSA && edPr.alg !== COSE_ALG_ED25519) {
    throw err('ALGORITHM_UNSUPPORTED', 'hybrid algorithm mismatch');
  }
  if (mlPr.alg !== COSE_ALG_MLDSA65) {
    throw err('ALGORITHM_UNSUPPORTED', 'hybrid algorithm mismatch');
  }
  if (edPr.consistency === null || edPr.inclusion !== null) {
    throw receiptErr('expected consistency receipts');
  }
  if (mlPr.consistency === null || mlPr.inclusion !== null) {
    throw receiptErr('expected consistency receipts');
  }
  if (!sameConsistencyProof(edPr.consistency, mlPr.consistency)) {
    throw receiptErr('hybrid proof mismatch');
  }
  const edSS = sigStructure(edPr.protected, newR);
  if (!ed25519Verify(keys.ed25519, edSS, edPr.signature)) {
    throw err('RECEIPT_SIGNATURE_INVALID', 'hybrid ed signature invalid');
  }
  const mlSS = sigStructure(mlPr.protected, newR);
  if (!mldsa65Verify(keys.mldsa65, mlSS, mlPr.signature)) {
    throw err('RECEIPT_SIGNATURE_INVALID', 'hybrid mldsa signature invalid');
  }
  const con = edPr.consistency;
  verifyConsistency(con.oldSize, con.newSize, oldR, newR, con.path);
}

function sigStructure(protectedBytes, payload) {
  const out = [];
  writeArrayHeader(out, 4);
  writeTstr(out, 'Signature1');
  writeBstr(out, protectedBytes);
  writeBstr(out, Buffer.alloc(0));
  writeBstr(out, payload);
  return Buffer.concat(out);
}

function parsePath(d, minLen) {
  let pl;
  try {
    pl = d.arrayLen(MAX_PROOF_HASHES);
  } catch {
    throw receiptErr('proof path array');
  }
  if (pl < minLen) throw receiptErr('proof path empty');
  const path = [];
  for (let i = 0; i < pl; i++) {
    let h;
    try {
      h = d.bstr(32);
    } catch {
      throw receiptErr('proof hash');
    }
    path.push(fixedField(h, 32, 'proof hash'));
  }
  return path;
}

function decodeReceipt(b, rawPolicy, opts = {}) {
  const policy = normalizePolicy(rawPolicy);
  if (b.length > RECEIPT_HARD_CAP_BYTES) throw err('RECEIPT_TOO_LARGE', 'receipt exceeds hard cap');
  const d = new Decoder(b);
  try {
    d.tag(COSE_TAG_SIGN1);
  } catch {
    throw receiptErr('receipt tag');
  }
  let n;
  try {
    n = d.arrayLen(4);
  } catch {
    throw receiptErr('receipt array');
  }
  if (n !== 4) throw receiptErr('receipt array length');
  let prot;
  try {
    prot = d.bstr(256);
  } catch {
    throw receiptErr('receipt protected');
  }
  const pd = new Decoder(prot);
  let mn;
  try {
    mn = pd.mapLen(2);
  } catch {
    throw receiptErr('protected map length');
  }
  if (mn !== 2) throw receiptErr('protected map length');
  const take = (fn, detail) => {
    try {
      return fn();
    } catch {
      throw receiptErr(detail);
    }
  };
  const k1 = take(() => pd.int(), 'protected alg key');
  if (k1 !== COSE_HEADER_ALG) throw receiptErr('protected alg key');
  const alg = take(() => pd.int(), 'protected alg value');
  const k2 = take(() => pd.int(), 'protected vds key');
  if (k2 !== COSE_HEADER_VDS) throw receiptErr('protected vds key');
  const vds = take(() => pd.int(), 'protected vds value');
  try {
    pd.finish();
  } catch {
    throw receiptErr('protected trailing bytes');
  }
  if (!policyAllows(policy, alg)) throw err('ALGORITHM_UNSUPPORTED', 'receipt alg not allowed');
  if (alg === COSE_ALG_MLDSA65 && opts.allowMLDSA !== true) {
    throw err('ALGORITHM_UNSUPPORTED', 'single ML-DSA receipt requires hybrid verifier');
  }
  if (vds !== VDS_RFC9162_SHA256) throw receiptErr('receipt vds');
  let un;
  try {
    un = d.mapLen(1);
  } catch {
    throw receiptErr('unprotected map length');
  }
  if (un !== 1) throw receiptErr('unprotected map length');
  const uk = take(() => d.int(), 'unprotected key');
  if (uk !== COSE_HEADER_VDP) throw receiptErr('unprotected key');
  let pm;
  try {
    pm = d.mapLen(1);
  } catch {
    throw receiptErr('vdp map length');
  }
  if (pm !== 1) throw receiptErr('vdp map length');
  const pt = take(() => d.int(), 'vdp proof type');
  if (pt !== VDP_INCLUSION && pt !== VDP_CONSISTENCY) throw receiptErr('vdp proof type');
  let an;
  try {
    an = d.arrayLen(1);
  } catch {
    throw receiptErr('vdp proof array');
  }
  if (an !== 1) throw receiptErr('vdp proof array');
  const content = take(() => d.bstr(4096), 'vdp proof content');
  try {
    d.null();
  } catch {
    throw receiptErr('receipt payload not detached null');
  }
  const sigLen = alg === COSE_ALG_MLDSA65 ? MLDSA65_SIGNATURE_BYTES : 64;
  const sig = fixedField(take(() => d.bstr(sigLen), 'receipt signature'), sigLen, 'receipt signature');
  try {
    d.finish();
  } catch {
    throw receiptErr('receipt trailing bytes');
  }
  const parsed = { alg, protected: prot, signature: sig, inclusion: null, consistency: null };
  const cd = new Decoder(content);
  let cn;
  try {
    cn = cd.arrayLen(3);
  } catch {
    throw receiptErr('proof content array');
  }
  if (cn !== 3) throw receiptErr('proof content array length');
  if (pt === VDP_INCLUSION) {
    const treeSize = take(() => cd.uint(), 'inclusion tree size');
    if (treeSize === 0n || treeSize > I64_MAX) throw receiptErr('inclusion tree size');
    const leafIndex = take(() => cd.uint(), 'inclusion leaf index');
    if (leafIndex >= treeSize) throw receiptErr('inclusion leaf index');
    const path = parsePath(cd, 0);
    try {
      cd.finish();
    } catch {
      throw receiptErr('inclusion trailing bytes');
    }
    parsed.inclusion = { treeSize, leafIndex, path };
  } else {
    const oldSize = take(() => cd.uint(), 'consistency old size');
    if (oldSize === 0n || oldSize > I64_MAX) throw receiptErr('consistency old size');
    const newSize = take(() => cd.uint(), 'consistency new size');
    if (newSize <= oldSize || newSize > I64_MAX) throw receiptErr('consistency new size');
    const path = parsePath(cd, 1);
    try {
      cd.finish();
    } catch {
      throw receiptErr('consistency trailing bytes');
    }
    parsed.consistency = { oldSize, newSize, path };
  }
  return parsed;
}

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const ED25519_L = (1n << 252n) + 27742317777372353535851937790883648493n;

function scalarLessThanL(sig) {
  let s = 0n;
  for (let i = 63; i >= 32; i--) s = (s << 8n) | BigInt(sig[i]);
  return s < ED25519_L;
}

function ed25519Verify(publicKey, message, signature) {
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== 32) return false;
  if (!(signature instanceof Uint8Array) || signature.length !== 64) return false;
  const sig = Buffer.from(signature);
  if (!scalarLessThanL(sig)) return false;
  let key;
  try {
    key = createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(publicKey)]),
      format: 'der',
      type: 'spki',
    });
  } catch {
    return false;
  }
  try {
    return cryptoVerify(null, Buffer.from(message), key, sig);
  } catch {
    return false;
  }
}

export function verifyInclusionReceipt(receiptBytes, entryCbor, publicKey, policy) {
  const receipt = asBytes(receiptBytes, 'receipt');
  const entry = asBytes(entryCbor, 'entry');
  const keys = normalizeKeySet(publicKey);
  const pol = normalizePolicy(policy);
  if (receiptTag(receipt) === HYBRID_RECEIPT_TAG) {
    return verifyHybridInclusionReceipt(receipt, entry, keys, pol);
  }
  if (pol.requireHybrid) throw err('HYBRID_REQUIRED', 'hybrid receipt required');
  const pr = decodeReceipt(receipt, pol);
  if (pr.inclusion === null || pr.consistency !== null) throw receiptErr('expected inclusion receipt');
  const inc = pr.inclusion;
  const leaf = leafHash(entry);
  const root = computeInclusionRoot(leaf, inc.leafIndex, inc.treeSize, inc.path);
  const ss = sigStructure(pr.protected, root);
  if (!ed25519Verify(keys.ed25519, ss, pr.signature)) {
    throw err('RECEIPT_SIGNATURE_INVALID', 'inclusion receipt signature invalid');
  }
  return root;
}

export function verifyConsistencyReceipt(receiptBytes, oldRoot, newRoot, publicKey, policy) {
  const receipt = asBytes(receiptBytes, 'receipt');
  const oldR = fixedBytes(oldRoot, 32, 'oldRoot');
  const newR = fixedBytes(newRoot, 32, 'newRoot');
  const keys = normalizeKeySet(publicKey);
  const pol = normalizePolicy(policy);
  if (receiptTag(receipt) === HYBRID_RECEIPT_TAG) {
    verifyHybridConsistencyReceipt(receipt, oldR, newR, keys, pol);
    return;
  }
  if (pol.requireHybrid) throw err('HYBRID_REQUIRED', 'hybrid receipt required');
  const pr = decodeReceipt(receipt, pol);
  if (pr.consistency === null || pr.inclusion !== null) throw receiptErr('expected consistency receipt');
  const con = pr.consistency;
  const ss = sigStructure(pr.protected, newR);
  if (!ed25519Verify(keys.ed25519, ss, pr.signature)) {
    throw err('RECEIPT_SIGNATURE_INVALID', 'consistency receipt signature invalid');
  }
  verifyConsistency(con.oldSize, con.newSize, oldR, newR, con.path);
}

function hashNodeMemo(left, right, cache) {
  const key = left.toString('hex') + right.toString('hex');
  const hit = cache.get(key);
  if (hit !== undefined) return hit;
  const h = hashNode(left, right);
  cache.set(key, h);
  return h;
}

function computeInclusionRootMemo(lh, idx, size, hashes, cache) {
  const proofErr = (d) => err('RECEIPT_PROOF_INVALID', d);
  if (size === 0n || idx >= size) throw proofErr('inclusion index out of range');
  if (hashes.length > MAX_PROOF_HASHES || hashes.length > ceilLog2(size) + 1) {
    throw proofErr('inclusion path length invalid');
  }
  let fn = idx;
  let sn = size - 1n;
  let r = lh;
  for (const p of hashes) {
    if (sn === 0n) throw proofErr('inclusion path extra hashes');
    if ((fn & 1n) === 1n || fn === sn) {
      r = hashNodeMemo(p, r, cache);
      if ((fn & 1n) === 0n) {
        while ((fn & 1n) === 0n && fn !== 0n) {
          fn >>= 1n;
          sn >>= 1n;
        }
      }
    } else {
      r = hashNodeMemo(r, p, cache);
    }
    fn >>= 1n;
    sn >>= 1n;
  }
  if (sn !== 0n) throw proofErr('inclusion path incomplete');
  return r;
}

// Verifies many inclusion receipts against one log key set with a memoized
// internal-node cache shared across the batch (SPEC-007 §3.4). Hybrid
// (Ed25519 + ML-DSA-65) receipts verify end-to-end in Node.js.
export function verifyInclusionBatch(entries, receipts, publicKey, policy) {
  if (!Array.isArray(entries) || !Array.isArray(receipts)) {
    throw err('INVALID_ARGUMENT', 'batch inputs must be arrays');
  }
  if (entries.length !== receipts.length) {
    throw err('INVALID_ARGUMENT', 'batch length mismatch');
  }
  const keys = normalizeKeySet(publicKey);
  const pol = normalizePolicy(policy);
  const cache = new Map();
  const roots = [];
  for (let i = 0; i < entries.length; i++) {
    const entry = asBytes(entries[i], 'entry');
    const receipt = asBytes(receipts[i], 'receipt');
    if (receiptTag(receipt) === HYBRID_RECEIPT_TAG) {
      roots.push(verifyHybridInclusionReceipt(receipt, entry, keys, pol, cache));
      continue;
    }
    if (pol.requireHybrid) throw err('HYBRID_REQUIRED', 'hybrid receipt required');
    const pr = decodeReceipt(receipt, pol);
    if (pr.inclusion === null || pr.consistency !== null) {
      throw receiptErr('expected inclusion receipt');
    }
    const inc = pr.inclusion;
    const leaf = leafHash(entry);
    const root = computeInclusionRootMemo(leaf, inc.leafIndex, inc.treeSize, inc.path, cache);
    const ss = sigStructure(pr.protected, root);
    if (!ed25519Verify(keys.ed25519, ss, pr.signature)) {
      throw err('RECEIPT_SIGNATURE_INVALID', 'inclusion receipt signature invalid');
    }
    roots.push(root);
  }
  return roots;
}

export function decodeCheckpointBody(bytes) {
  const b = asBytes(bytes, 'checkpoint body');
  if (b.length === 0 || b.length > MAX_CHECKPOINT_BODY_SIZE) {
    throw err('CHECKPOINT_INVALID', 'checkpoint body length');
  }
  const d = new Decoder(b);
  const take = (fn, detail) => {
    try {
      return fn();
    } catch {
      throw err('CHECKPOINT_INVALID', detail);
    }
  };
  let n;
  try {
    n = d.arrayLen(6);
  } catch {
    throw err('CHECKPOINT_INVALID', 'checkpoint body array');
  }
  if (n !== 5 && n !== 6) throw err('CHECKPOINT_INVALID', 'checkpoint body array length');
  const ver = take(() => d.uint(), 'checkpoint version');
  if (n === 5 && ver !== 1n) throw err('CHECKPOINT_INVALID', 'checkpoint version');
  if (n === 6 && ver !== 2n) throw err('CHECKPOINT_INVALID', 'checkpoint version');
  const treeSize = take(() => d.uint(), 'checkpoint tree size');
  if (treeSize === 0n || treeSize > I64_MAX) throw err('CHECKPOINT_INVALID', 'checkpoint tree size');
  const root = take(() => d.bstr(32), 'checkpoint root');
  if (root.length !== 32) throw err('CHECKPOINT_INVALID', 'checkpoint root length');
  const logTimestamp = take(() => d.uint(), 'checkpoint timestamp');
  const prev = take(() => d.bstr(32), 'checkpoint prev hash');
  if (prev.length !== 32) throw err('CHECKPOINT_INVALID', 'checkpoint prev hash length');
  let epoch = 1n;
  if (n === 6) {
    epoch = take(() => d.uint(), 'checkpoint epoch');
    if (epoch < 2n || epoch > I64_MAX) throw err('CHECKPOINT_INVALID', 'checkpoint epoch');
  }
  try {
    d.finish();
  } catch {
    throw err('CHECKPOINT_INVALID', 'checkpoint trailing bytes');
  }
  return {
    treeSize,
    rootHash: root,
    logTimestamp,
    prevCheckpointHash: prev,
    epoch,
  };
}

function verifyCheckpointCose(sigBytes, expectedBody, publicKey, policy) {
  const cp = (d) => err('CHECKPOINT_INVALID', d);
  const d = new Decoder(sigBytes);
  const take = (fn, detail) => {
    try {
      return fn();
    } catch {
      throw cp(detail);
    }
  };
  try {
    d.tag(COSE_TAG_SIGN1);
  } catch {
    throw cp('checkpoint cose tag');
  }
  let n;
  try {
    n = d.arrayLen(4);
  } catch {
    throw cp('checkpoint cose array');
  }
  if (n !== 4) throw cp('checkpoint cose array length');
  const prot = take(() => d.bstr(64), 'checkpoint cose protected');
  const pd = new Decoder(prot);
  let mn;
  try {
    mn = pd.mapLen(1);
  } catch {
    throw cp('checkpoint protected map');
  }
  if (mn !== 1) throw cp('checkpoint protected map length');
  const k = take(() => pd.int(), 'checkpoint protected key');
  if (k !== COSE_HEADER_ALG) throw cp('checkpoint protected key');
  const alg = take(() => pd.int(), 'checkpoint protected alg');
  try {
    pd.finish();
  } catch {
    throw cp('checkpoint protected trailing');
  }
  if (!policyAllows(policy, alg)) throw err('ALGORITHM_UNSUPPORTED', 'checkpoint alg not allowed');
  let un;
  try {
    un = d.mapLen(0);
  } catch {
    throw cp('checkpoint unprotected');
  }
  if (un !== 0) throw cp('checkpoint unprotected not empty');
  const payload = take(() => d.bstr(MAX_CHECKPOINT_BODY_SIZE), 'checkpoint payload');
  if (!payload.equals(expectedBody)) throw cp('checkpoint payload mismatch');
  const sig = take(() => d.bstr(64), 'checkpoint signature');
  if (sig.length !== 64) throw cp('checkpoint signature length');
  try {
    d.finish();
  } catch {
    throw cp('checkpoint cose trailing');
  }
  const ss = sigStructure(prot, expectedBody);
  if (!ed25519Verify(publicKey, ss, sig)) throw cp('checkpoint signature invalid');
}

export function verifyCheckpointBundle(bundleRaw, bodyRaw, logPublic, witnesses, policy) {
  const cp = (d) => err('CHECKPOINT_INVALID', d);
  const bundle = asBytes(bundleRaw, 'bundle');
  const body = asBytes(bodyRaw, 'checkpoint body');
  const logPub = fixedBytes(logPublic, 32, 'logPublic');
  if (!Array.isArray(witnesses)) throw err('INVALID_ARGUMENT', 'witnesses must be an array');
  const witnessKeys = witnesses.map((w, i) => fixedBytes(w, 32, `witnesses[${i}]`));
  const pol = normalizePolicy(policy);
  decodeCheckpointBody(body);
  if (witnessKeys.length === 0 || witnessKeys.length > 3) {
    throw cp('witness registry must hold 1..3 keys');
  }
  if (bundle.length > RECEIPT_HARD_CAP_BYTES) throw err('RECEIPT_TOO_LARGE', 'checkpoint bundle too large');
  const d = new Decoder(bundle);
  const take = (fn, detail) => {
    try {
      return fn();
    } catch {
      throw cp(detail);
    }
  };
  let n;
  try {
    n = d.arrayLen(2);
  } catch {
    throw cp('checkpoint bundle array');
  }
  if (n !== 2) throw cp('checkpoint bundle array length');
  const logSig = take(() => d.bstr(4096), 'checkpoint log signature');
  if (logSig.length === 0) throw cp('checkpoint log signature');
  let wn;
  try {
    wn = d.arrayLen(16);
  } catch {
    throw cp('checkpoint witness array');
  }
  if (wn === 0) throw cp('checkpoint witness array length');
  const witnessSigs = [];
  for (let i = 0; i < wn; i++) {
    const ws = take(() => d.bstr(4096), 'checkpoint witness signature');
    if (ws.length === 0) throw cp('checkpoint witness signature');
    witnessSigs.push(ws);
  }
  try {
    d.finish();
  } catch {
    throw cp('checkpoint bundle trailing bytes');
  }
  try {
    verifyCheckpointCose(logSig, body, logPub, pol);
  } catch (e) {
    if (e instanceof SdkError && e.code === 'ALGORITHM_UNSUPPORTED') throw e;
    throw cp('log signature invalid');
  }
  const used = new Array(witnessKeys.length).fill(false);
  let valid = 0;
  for (const ws of witnessSigs) {
    let matched = -1;
    for (let ki = 0; ki < witnessKeys.length; ki++) {
      try {
        verifyCheckpointCose(ws, body, witnessKeys[ki], pol);
        matched = ki;
        break;
      } catch {
        matched = -1;
      }
    }
    if (matched < 0) {
      try {
        verifyCheckpointCose(ws, body, witnessKeys[0], pol);
      } catch (e) {
        if (e instanceof SdkError && e.code === 'ALGORITHM_UNSUPPORTED') throw e;
      }
      throw cp('unknown or invalid witness signature');
    }
    if (used[matched]) throw cp('duplicate witness key');
    used[matched] = true;
    valid += 1;
  }
  if (valid < 2) throw err('CHECKPOINT_NO_QUORUM', 'fewer than two distinct witnesses');
}

export function verifyCheckpointSet(checkpoints, logPublic, witnesses, policy) {
  if (!Array.isArray(checkpoints) || checkpoints.length === 0) throw err('CHECKPOINT_INVALID', 'checkpoint set');
  const seen = new Map();
  const decodedList = [];
  for (const item of checkpoints) {
    const body = Array.isArray(item) ? item[0] : item && item.body;
    const bundle = Array.isArray(item) ? item[1] : item && item.bundle;
    if (!body || !bundle) throw err('CHECKPOINT_INVALID', 'checkpoint set entry');
    verifyCheckpointBundle(bundle, body, logPublic, witnesses, policy);
    const bodyBuf = asBytes(body, 'checkpoint body');
    const dec = decodeCheckpointBody(bodyBuf);
    const key = `${dec.treeSize}:${dec.epoch}`;
    if (seen.has(key)) {
      const prev = seen.get(key);
      if (!prev.rootHash.equals(dec.rootHash) || !prev.prevCheckpointHash.equals(dec.prevCheckpointHash)) {
        throw err('WITNESS_EQUIVOCATION', 'conflicting checkpoints at same tree size and epoch');
      }
    } else {
      seen.set(key, dec);
    }
    decodedList.push(dec);
  }
  return decodedList;
}

// ---------------------------------------------------------------------------
// RAILCIP1 custodian frames and Unix-socket client (SPEC-003 §3.5 / SPEC-005).
// ---------------------------------------------------------------------------

const CIP_MAGIC = Buffer.from('RAILCIP1', 'ascii');
const CIP_VERSION = 1;
const CIP_KIND_REQUEST = 1;
const CIP_KIND_RESPONSE = 2;
const CIP_HEADER_SIZE = 64;
const CIP_MAX_BYTES = 65536;
const CIP_MAX_PAYLOAD = CIP_MAX_BYTES - CIP_HEADER_SIZE;
const CIP_OP_CHALLENGE = 1;
const CIP_OP_ISSUE_LEASE = 2;
const CIP_OP_JIT_CALL = 3;
const CIP_OP_ROTATE_SECRET = 4;
const CIP_OP_HEALTH = 5;
const CIP_STATUS_OK = 0;
const CIP_STATUS_DENIED = 1;
const SECRET_LEASE_SIZE = 192;
const EGRESS_REQUEST_HEADER_SIZE = 128;
const EGRESS_RESPONSE_HEADER_SIZE = 32;

function cipErr(detail) {
  return err('MALFORMED', detail);
}

function isZero16(buf) {
  for (let i = 0; i < 16; i++) if (buf[i] !== 0) return false;
  return true;
}

function validateCustodianFrame(f) {
  if (f.kind !== CIP_KIND_REQUEST && f.kind !== CIP_KIND_RESPONSE) {
    throw cipErr('custodian frame kind');
  }
  if (f.op < CIP_OP_CHALLENGE || f.op > CIP_OP_HEALTH) throw cipErr('custodian frame op');
  if (f.payload.length > CIP_MAX_PAYLOAD) throw cipErr('custodian frame payload length');
  if (f.kind === CIP_KIND_REQUEST) {
    if (f.reason !== 0 || f.status !== 0) throw cipErr('custodian request reason or status');
  } else {
    if (f.status !== CIP_STATUS_OK && f.status !== CIP_STATUS_DENIED) {
      throw cipErr('custodian response status');
    }
    if (f.status === CIP_STATUS_OK && f.reason !== 0) throw cipErr('custodian response ok reason');
    if (f.status === CIP_STATUS_DENIED && (f.reason === 0 || f.payload.length !== 0)) {
      throw cipErr('custodian denied response');
    }
  }
  if (f.op !== CIP_OP_HEALTH && isZero16(f.workloadId)) throw cipErr('custodian workload id');
  if (f.kind === CIP_KIND_REQUEST) {
    switch (f.op) {
      case CIP_OP_CHALLENGE:
      case CIP_OP_HEALTH:
        if (f.payload.length !== 0) throw cipErr('custodian empty payload op');
        break;
      case CIP_OP_ISSUE_LEASE:
        if (f.payload.length !== 252) throw cipErr('custodian issue lease payload length');
        break;
      case CIP_OP_JIT_CALL:
        if (f.payload.length < SECRET_LEASE_SIZE + EGRESS_REQUEST_HEADER_SIZE) {
          throw cipErr('custodian jit call payload length');
        }
        break;
      case CIP_OP_ROTATE_SECRET:
        if (f.payload.length < 23) throw cipErr('custodian rotate payload length');
        break;
      default:
        break;
    }
  } else if (f.status === CIP_STATUS_OK) {
    switch (f.op) {
      case CIP_OP_CHALLENGE:
        if (f.payload.length !== 24) throw cipErr('custodian challenge response length');
        break;
      case CIP_OP_ISSUE_LEASE:
        if (f.payload.length !== SECRET_LEASE_SIZE) throw cipErr('custodian lease response length');
        break;
      case CIP_OP_JIT_CALL:
        if (f.payload.length < EGRESS_RESPONSE_HEADER_SIZE) throw cipErr('custodian jit response length');
        break;
      case CIP_OP_ROTATE_SECRET:
        if (f.payload.length !== 0) throw cipErr('custodian rotate response length');
        break;
      case CIP_OP_HEALTH:
        if (f.payload.length !== 8) throw cipErr('custodian health response length');
        break;
      default:
        break;
    }
  }
}

export function encodeCustodianFrame(frame) {
  if (frame === null || typeof frame !== 'object') throw err('INVALID_ARGUMENT', 'frame must be an object');
  const kind = asSmallInt(frame.kind, 0, 255, 'kind');
  const op = asSmallInt(frame.op, 0, 255, 'op');
  const requestId = asU64(frame.requestId === undefined ? 0n : frame.requestId, 'requestId');
  const reason = asSmallInt(frame.reason === undefined ? 0 : frame.reason, 0, 0xffff, 'reason');
  const status = asSmallInt(frame.status === undefined ? 0 : frame.status, 0, 0xffff, 'status');
  let workloadId;
  if (frame.workloadId === undefined || frame.workloadId === null) {
    workloadId = Buffer.alloc(16);
  } else {
    workloadId = fixedBytes(frame.workloadId, 16, 'workloadId');
  }
  let payload;
  if (frame.payload === undefined || frame.payload === null) {
    payload = Buffer.alloc(0);
  } else {
    payload = asBytes(frame.payload, 'payload');
  }
  const f = { kind, op, requestId, reason, status, workloadId, payload };
  validateCustodianFrame(f);
  const total = CIP_HEADER_SIZE + payload.length;
  const out = Buffer.alloc(total);
  CIP_MAGIC.copy(out, 0);
  out[8] = CIP_VERSION;
  out[9] = kind;
  out[10] = op;
  out[11] = 0;
  out.writeUInt32LE(total, 12);
  out.writeBigUInt64LE(requestId, 16);
  out.writeUInt16LE(reason, 24);
  out.writeUInt16LE(status, 26);
  out.writeUInt32LE(payload.length, 28);
  workloadId.copy(out, 32);
  payload.copy(out, CIP_HEADER_SIZE);
  return out;
}

export function decodeCustodianFrame(bytes) {
  const b = asBytes(bytes, 'frame');
  if (b.length < CIP_HEADER_SIZE || b.length > CIP_MAX_BYTES) throw cipErr('custodian frame length');
  if (!b.subarray(0, 8).equals(CIP_MAGIC) || b[8] !== CIP_VERSION) {
    throw cipErr('custodian frame magic or version');
  }
  if (b[11] !== 0) throw cipErr('custodian frame flags');
  for (let i = 48; i < 64; i++) {
    if (b[i] !== 0) throw cipErr('custodian frame reserved');
  }
  if (b.readUInt32LE(12) !== b.length) throw cipErr('custodian frame total length');
  const payloadLen = b.readUInt32LE(28);
  if (payloadLen !== b.length - CIP_HEADER_SIZE) throw cipErr('custodian frame payload length');
  const f = {
    kind: b[9],
    op: b[10],
    requestId: b.readBigUInt64LE(16),
    reason: b.readUInt16LE(24),
    status: b.readUInt16LE(26),
    workloadId: Buffer.from(b.subarray(32, 48)),
    payload: Buffer.from(b.subarray(CIP_HEADER_SIZE)),
  };
  validateCustodianFrame(f);
  return f;
}

export class CustodianClient {
  constructor(socketPath, options = {}) {
    if (typeof socketPath !== 'string' || socketPath.length === 0) {
      throw err('INVALID_ARGUMENT', 'socketPath must be a non-empty string');
    }
    const timeoutMs = options.timeoutMs === undefined ? 2000 : options.timeoutMs;
    if (!Number.isInteger(timeoutMs) || timeoutMs < 1) {
      throw err('INVALID_ARGUMENT', 'timeoutMs must be a positive integer');
    }
    this.socketPath = socketPath;
    this.timeoutMs = timeoutMs;
    this.closed = false;
    this.busy = false;
  }

  close() {
    this.closed = true;
  }

  async health(requestId = 0n) {
    const reqId = asU64(requestId, 'requestId');
    const frame = await this.call(CIP_OP_HEALTH, reqId, new Uint8Array(16), new Uint8Array(0));
    if (frame.status !== CIP_STATUS_OK || frame.payload.length !== 8) {
      throw err('IPC_RESPONSE_INVALID', 'health response not OK');
    }
    return frame;
  }

  async call(op, requestId, workloadId, payload = new Uint8Array(0)) {
    if (this.closed) throw err('IPC_CLOSED', 'client closed');
    if (this.busy) throw err('IPC_BUSY', 'overlapping call on one client connection');
    this.busy = true;
    try {
      const reqId = asU64(requestId, 'requestId');
      const requestBytes = encodeCustodianFrame({
        kind: CIP_KIND_REQUEST,
        op,
        requestId: reqId,
        reason: 0,
        status: 0,
        workloadId,
        payload,
      });
      const responseBytes = await this.#roundTrip(requestBytes);
      const resp = decodeCustodianFrame(responseBytes);
      if (resp.kind !== CIP_KIND_RESPONSE) throw err('IPC_RESPONSE_INVALID', 'response kind');
      if (resp.op !== op) throw err('IPC_RESPONSE_INVALID', 'response op');
      if (resp.requestId !== reqId) throw err('IPC_RESPONSE_INVALID', 'response request id');
      return resp;
    } finally {
      this.busy = false;
    }
  }

  #roundTrip(frameBytes) {
    return new Promise((resolve, reject) => {
      const socket = net.createConnection({ path: this.socketPath });
      let settled = false;
      let buf = Buffer.alloc(0);
      let expected = -1;
      let timer = null;
      const finish = (error, value) => {
        if (settled) return;
        settled = true;
        if (timer !== null) clearTimeout(timer);
        socket.destroy();
        if (error) reject(error);
        else resolve(value);
      };
      timer = setTimeout(() => {
        finish(err('IPC_TIMEOUT', 'custodian call timed out'));
      }, this.timeoutMs);
      socket.on('connect', () => {
        const prefix = Buffer.alloc(4);
        prefix.writeUInt32BE(frameBytes.length, 0);
        socket.write(Buffer.concat([prefix, frameBytes]));
      });
      socket.on('data', (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        if (expected < 0 && buf.length >= 4) {
          expected = buf.readUInt32BE(0);
          if (expected < 1 || expected > CIP_MAX_BYTES) {
            finish(err('IPC_FRAME_INVALID', 'frame length prefix out of range'));
            return;
          }
        }
        if (expected >= 0 && buf.length >= 4 + expected) {
          if (buf.length !== 4 + expected) {
            finish(err('IPC_FRAME_INVALID', 'trailing bytes after frame'));
            return;
          }
          finish(null, Buffer.from(buf.subarray(4, 4 + expected)));
        }
      });
      socket.on('error', () => {
        finish(err('IPC_IO', 'custodian socket error'));
      });
      socket.on('close', () => {
        if (!settled) finish(err('IPC_CLOSED', 'connection closed before response'));
      });
    });
  }
}

export {
  CIP_KIND_REQUEST,
  CIP_KIND_RESPONSE,
  CIP_OP_CHALLENGE,
  CIP_OP_ISSUE_LEASE,
  CIP_OP_JIT_CALL,
  CIP_OP_ROTATE_SECRET,
  CIP_OP_HEALTH,
  CIP_STATUS_OK,
  CIP_STATUS_DENIED,
};

// ---------------------------------------------------------------------------
// SPEC-006 §3.6 ergonomic helpers: reason names, canonical JSON, egress
// codecs, and the createRail / wrapTool facade.
// ---------------------------------------------------------------------------

// Reason names mirror core/reason.go (codes 0..156). Sparse codes resolve to
// UNKNOWN_REASON, matching core.ReasonName.
const REASON_NAME_TABLE = [
  [0, 'OK'], [1, 'ESCROW_REQUIRED'],
  [100, 'MALFORMED'], [101, 'UNKNOWN_VERSION'], [102, 'UNKNOWN_KIND'],
  [103, 'UNKNOWN_OPCODE'], [104, 'UNKNOWN_FLAG'], [105, 'RESERVED_NONZERO'],
  [106, 'PAYLOAD_TOO_LARGE'], [107, 'ENVELOPE_TOO_LARGE'], [108, 'REQUEST_DIGEST_MISMATCH'],
  [109, 'STALE_EPOCH'], [110, 'AUTHORITY_EPOCH_MISMATCH'], [111, 'LEASE_EXPIRED'],
  [112, 'SEQUENCE_REPLAY'], [113, 'RESOURCE_NOT_ALLOWED'], [114, 'AMOUNT_INVALID'],
  [115, 'SPEND_LIMIT_EXCEEDED'], [116, 'RATE_LIMIT_EXCEEDED'], [117, 'POLICY_UNAVAILABLE'],
  [118, 'POLICY_HASH_MISMATCH'], [119, 'FENCING_REGRESSION'], [120, 'IDEMPOTENCY_CONFLICT'],
  [121, 'ESCROW_EXPIRED'], [122, 'ESCROW_INVALID'], [123, 'ALGORITHM_UNSUPPORTED'],
  [124, 'RECEIPT_MALFORMED'], [125, 'RECEIPT_SIGNATURE_INVALID'], [126, 'RECEIPT_ROOT_MISMATCH'],
  [127, 'RECEIPT_PROOF_INVALID'], [128, 'CHECKPOINT_INVALID'], [129, 'CHECKPOINT_NO_QUORUM'],
  [130, 'LOG_FORK'], [131, 'QUEUE_FULL'], [132, 'RESOURCE_EXHAUSTED'],
  [133, 'UNSUPPORTED_SUBSTRATE'], [134, 'CUSTODIAN_DENIED'], [135, 'SECRET_NOT_FOUND'],
  [136, 'SECRET_LEASE_EXPIRED'], [137, 'SECRET_LEASE_INVALID'], [138, 'SECRET_LEASE_REPLAYED'],
  [139, 'ATTESTATION_INVALID'], [140, 'ATTESTATION_EXPIRED'], [141, 'ATTESTATION_REPLAYED'],
  [142, 'SECRET_ROTATION_OVERDUE'], [143, 'EGRESS_REDIRECT_BLOCKED'], [144, 'EGRESS_HOST_DENIED'],
  [145, 'EGRESS_REQUEST_INVALID'], [146, 'EGRESS_FAILED'], [147, 'WAL_CORRUPT'],
  [148, 'WAL_TORN_TAIL'], [149, 'WAL_IO_ERROR'], [150, 'WITNESS_TIMEOUT'],
  [151, 'SELFTEST_FAILED'], [152, 'SECRET_LEAK_DETECTED'],
  [153, 'INDETERMINATE_HALT'], [154, 'ATTESTATION_REQUIRED'],
  [155, 'CAPABILITY_DENIED'], [156, 'HYBRID_REQUIRED'],
];

export const REASON_NAMES = Object.freeze(
  (() => {
    const table = new Array(153).fill('UNKNOWN_REASON');
    for (const [code, name] of REASON_NAME_TABLE) table[code] = name;
    return table;
  })(),
);

export function reasonName(code) {
  if (!Number.isInteger(code) || code < 0 || code > 0xffff) {
    throw err('INVALID_ARGUMENT', 'reason code must be an integer in 0..65535');
  }
  if (code < REASON_NAMES.length) return REASON_NAMES[code];
  return 'UNKNOWN_REASON';
}

// Identifier (not a secret) of the credential registered by `rail exec`:
// SHA-256("rail-exec-secret-v1")[:16].
export const RAIL_EXEC_SECRET_ID = Buffer.from(
  sha256(Buffer.from('rail-exec-secret-v1', 'ascii')).subarray(0, 16),
);

// Deterministic JSON: sorted object keys (UTF-16 code unit order), no
// whitespace, integers only, depth bound 16.
export function canonicalJson(value) {
  const seen = new Set();
  function encode(v, depth) {
    if (v === null) return 'null';
    const t = typeof v;
    if (t === 'boolean') return v ? 'true' : 'false';
    if (t === 'number') {
      if (!Number.isFinite(v)) throw err('INVALID_ARGUMENT', 'non-finite number');
      if (!Number.isInteger(v)) throw err('INVALID_ARGUMENT', 'non-integer number');
      if (!Number.isSafeInteger(v)) throw err('INVALID_ARGUMENT', 'number out of safe integer range');
      return String(v);
    }
    if (t === 'bigint') {
      if (v < BigInt(Number.MIN_SAFE_INTEGER) || v > BigInt(Number.MAX_SAFE_INTEGER)) {
        throw err('INVALID_ARGUMENT', 'bigint out of safe integer range');
      }
      return v.toString();
    }
    if (t === 'string') return JSON.stringify(v);
    if (t === 'undefined' || t === 'function' || t === 'symbol') {
      throw err('INVALID_ARGUMENT', 'unsupported value type');
    }
    if (t !== 'object') throw err('INVALID_ARGUMENT', 'unsupported value type');
    if (depth > 16) throw err('INVALID_ARGUMENT', 'nesting depth exceeds 16');
    if (seen.has(v)) throw err('INVALID_ARGUMENT', 'circular reference');
    seen.add(v);
    try {
      if (Array.isArray(v)) {
        const parts = new Array(v.length);
        for (let i = 0; i < v.length; i++) parts[i] = encode(v[i], depth + 1);
        return '[' + parts.join(',') + ']';
      }
      const proto = Object.getPrototypeOf(v);
      if (proto !== Object.prototype && proto !== null) {
        throw err('INVALID_ARGUMENT', 'unsupported object type');
      }
      if (Object.getOwnPropertySymbols(v).length > 0) {
        throw err('INVALID_ARGUMENT', 'symbol keys are not supported');
      }
      const keys = Object.keys(v).sort();
      const parts = new Array(keys.length);
      for (let i = 0; i < keys.length; i++) {
        parts[i] = JSON.stringify(keys[i]) + ':' + encode(v[keys[i]], depth + 1);
      }
      return '{' + parts.join(',') + '}';
    } finally {
      seen.delete(v);
    }
  }
  return encode(value, 1);
}

const EGRESS_REQUEST_MAGIC = Buffer.from('RAILJIT1', 'ascii');
const EGRESS_REQUEST_VERSION = 1;
const EGRESS_REQUEST_MAX_BYTES = 65536;
const EGRESS_RESPONSE_MAGIC = Buffer.from('RAILRSP1', 'ascii');
const EGRESS_RESPONSE_VERSION = 1;
const EGRESS_RESPONSE_MAX_BYTES = 65536;
const EGRESS_MAX_HOST_LEN = 253;
const EGRESS_MAX_PATH_LEN = 2048;
const EGRESS_MAX_HEADERS = 64;
const EGRESS_MAX_HEADER_NAME_LEN = 64;
const EGRESS_MAX_HEADER_VALUE_LEN = 1024;
const EGRESS_MAX_BODY_LEN = 65536;
const EGRESS_METHOD_NAMES = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
const EGRESS_FORBIDDEN_REQUEST_HEADERS = new Set([
  'host', 'authorization', 'proxy-authorization', 'cookie', 'set-cookie',
  'content-length', 'transfer-encoding', 'connection', 'keep-alive', 'te',
  'trailer', 'upgrade', 'proxy-connection',
]);
const EGRESS_FORBIDDEN_RESPONSE_HEADERS = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te',
  'trailer', 'transfer-encoding', 'upgrade', 'www-authenticate', 'set-cookie',
  'proxy-connection', 'content-length',
]);

function egressReqErr(detail) {
  return err('EGRESS_REQUEST_INVALID', detail);
}

function isZero32(buf) {
  for (let i = 0; i < 32; i++) if (buf[i] !== 0) return false;
  return true;
}

function normalizeEgressMethod(method) {
  if (typeof method === 'string') {
    const idx = EGRESS_METHOD_NAMES.indexOf(method);
    if (idx >= 0) return idx + 1;
  }
  if (Number.isInteger(method) && method >= 1 && method <= 5) return method;
  throw err('INVALID_ARGUMENT', 'method must be GET, POST, PUT, PATCH, DELETE, or 1..5');
}

function validateEgressHost(host) {
  if (typeof host !== 'string' || host.length === 0 || host.length > EGRESS_MAX_HOST_LEN) {
    throw egressReqErr('host length');
  }
  if (host.includes(':') || host.includes('[') || host.includes(']')) {
    throw err('EGRESS_HOST_DENIED', 'host ip literal');
  }
  for (let i = 0; i < host.length; i++) {
    const c = host.charCodeAt(i);
    const ok = (c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39) || c === 0x2e || c === 0x2d;
    if (!ok) throw egressReqErr('host character');
  }
  if (host[0] === '.' || host[host.length - 1] === '.' || host.includes('..')) {
    throw egressReqErr('host labels');
  }
  const labels = host.split('.');
  for (const label of labels) {
    if (label.length === 0 || label.length > 63) throw egressReqErr('host label length');
    if (label[0] === '-' || label[label.length - 1] === '-') throw egressReqErr('host label hyphen');
  }
  if (
    host === 'localhost' || host.endsWith('.localhost') ||
    host === 'metadata.google.internal' || host.endsWith('.metadata.google.internal')
  ) {
    throw err('EGRESS_HOST_DENIED', 'host metadata or localhost');
  }
  const last = labels[labels.length - 1];
  let allDigits = true;
  for (let i = 0; i < last.length; i++) {
    if (last.charCodeAt(i) < 0x30 || last.charCodeAt(i) > 0x39) {
      allDigits = false;
      break;
    }
  }
  if (allDigits) throw err('EGRESS_HOST_DENIED', 'host numeric literal');
}

function validateEgressPath(path) {
  if (typeof path !== 'string' || path.length < 1 || path.length > EGRESS_MAX_PATH_LEN || path[0] !== '/') {
    throw egressReqErr('path');
  }
  for (let i = 0; i < path.length; i++) {
    const c = path.charCodeAt(i);
    if (c < 0x21 || c > 0x7e || c === 0x23 || c === 0x5c || c === 0x25) throw egressReqErr('path');
  }
  for (const seg of path.split('/')) {
    if (seg === '..') throw egressReqErr('path');
  }
}

function validEgressHeaderName(name) {
  if (typeof name !== 'string' || name.length < 1 || name.length > EGRESS_MAX_HEADER_NAME_LEN) return false;
  for (let i = 0; i < name.length; i++) {
    const c = name.charCodeAt(i);
    const ok = (c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39) || c === 0x2d;
    if (!ok) return false;
  }
  return true;
}

function validEgressHeaderValue(value) {
  if (typeof value !== 'string' || value.length > EGRESS_MAX_HEADER_VALUE_LEN) return false;
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c < 0x20 || c > 0x7e) return false;
  }
  return true;
}

function normalizeEgressHeaders(input, forbidden, allowDuplicates) {
  if (input === undefined || input === null) return [];
  let list;
  if (Array.isArray(input)) {
    list = input.map((h, i) => {
      if (h === null || typeof h !== 'object' || typeof h.name !== 'string' || typeof h.value !== 'string') {
        throw err('INVALID_ARGUMENT', `headers[${i}] must be {name, value} strings`);
      }
      return { name: h.name, value: h.value };
    });
  } else if (typeof input === 'object') {
    const proto = Object.getPrototypeOf(input);
    if (proto !== Object.prototype && proto !== null) {
      throw err('INVALID_ARGUMENT', 'headers must be an array or plain object');
    }
    list = Object.entries(input).map(([name, value]) => {
      if (typeof value !== 'string') throw err('INVALID_ARGUMENT', 'header values must be strings');
      return { name, value };
    });
  } else {
    throw err('INVALID_ARGUMENT', 'headers must be an array or plain object');
  }
  if (list.length > EGRESS_MAX_HEADERS) throw egressReqErr('header count');
  const seen = new Set();
  const out = [];
  for (const h of list) {
    if (!validEgressHeaderName(h.name)) throw egressReqErr('header name');
    if (forbidden.has(h.name)) throw egressReqErr('forbidden header');
    if (!allowDuplicates) {
      if (seen.has(h.name)) throw egressReqErr('duplicate header');
      seen.add(h.name);
    }
    if (!validEgressHeaderValue(h.value)) throw egressReqErr('header value');
    out.push({ name: h.name, value: h.value });
  }
  return out;
}

function egressBodyBytes(body, name) {
  if (body === undefined || body === null) return Buffer.alloc(0);
  if (typeof body === 'string') return Buffer.from(body, 'utf8');
  return Buffer.from(asBytes(body, name));
}

function egressFixedHexOrBytes(value, len, name) {
  if (typeof value === 'string') {
    if (!new RegExp(`^[0-9a-fA-F]{${len * 2}}$`).test(value)) {
      throw err('INVALID_ARGUMENT', `${name} must be ${len} bytes or ${len * 2} hex characters`);
    }
    return Buffer.from(value, 'hex');
  }
  return Buffer.from(fixedBytes(value, len, name));
}

export function encodeEgressRequest(req) {
  if (req === null || typeof req !== 'object') throw err('INVALID_ARGUMENT', 'request must be an object');
  const method = normalizeEgressMethod(req.method);
  const scheme = req.scheme === undefined ? 1 : req.scheme;
  if (scheme !== 1) throw egressReqErr('scheme');
  const port = req.port === undefined ? 443 : req.port;
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw egressReqErr('port');
  const workloadId = egressFixedHexOrBytes(req.workloadId, 16, 'workloadId');
  const secretId = egressFixedHexOrBytes(req.secretId, 16, 'secretId');
  const idempotencyKey = egressFixedHexOrBytes(req.idempotencyKey, 16, 'idempotencyKey');
  const requestDigest = egressFixedHexOrBytes(req.requestDigest, 32, 'requestDigest');
  if (isZero16(workloadId) || isZero16(secretId) || isZero16(idempotencyKey) || isZero32(requestDigest)) {
    throw egressReqErr('request identifiers');
  }
  validateEgressHost(req.host);
  validateEgressPath(req.path);
  const headers = normalizeEgressHeaders(req.headers, EGRESS_FORBIDDEN_REQUEST_HEADERS, false);
  const body = egressBodyBytes(req.body, 'body');
  if (body.length > EGRESS_MAX_BODY_LEN) throw egressReqErr('body length');
  let total = EGRESS_REQUEST_HEADER_SIZE + req.host.length + req.path.length + body.length;
  for (const h of headers) total += 4 + h.name.length + h.value.length;
  if (total > EGRESS_REQUEST_MAX_BYTES) throw egressReqErr('request too large');
  const out = Buffer.alloc(total);
  EGRESS_REQUEST_MAGIC.copy(out, 0);
  out[8] = EGRESS_REQUEST_VERSION;
  out[9] = 1;
  out.writeUInt16LE(0, 10);
  out.writeUInt32LE(total, 12);
  out[16] = method;
  out[17] = 1;
  out.writeUInt16LE(req.host.length, 18);
  out.writeUInt16LE(port, 20);
  out.writeUInt16LE(req.path.length, 22);
  out.writeUInt16LE(headers.length, 24);
  out.writeUInt16LE(0, 26);
  out.writeUInt32LE(body.length, 28);
  workloadId.copy(out, 32);
  secretId.copy(out, 48);
  idempotencyKey.copy(out, 64);
  requestDigest.copy(out, 80);
  let off = EGRESS_REQUEST_HEADER_SIZE;
  out.write(req.host, off, 'latin1');
  off += req.host.length;
  out.write(req.path, off, 'latin1');
  off += req.path.length;
  for (const h of headers) {
    out.writeUInt16LE(h.name.length, off);
    out.writeUInt16LE(h.value.length, off + 2);
    off += 4;
    out.write(h.name, off, 'latin1');
    off += h.name.length;
    out.write(h.value, off, 'latin1');
    off += h.value.length;
  }
  body.copy(out, off);
  return out;
}

export function decodeEgressRequest(bytes) {
  const b = asBytes(bytes, 'request');
  if (b.length < EGRESS_REQUEST_HEADER_SIZE || b.length > EGRESS_REQUEST_MAX_BYTES) {
    throw egressReqErr('request length');
  }
  if (!b.subarray(0, 8).equals(EGRESS_REQUEST_MAGIC) || b[8] !== EGRESS_REQUEST_VERSION || b[9] !== 1) {
    throw egressReqErr('request magic or version');
  }
  if (b.readUInt16LE(10) !== 0 || b.readUInt16LE(26) !== 0) throw egressReqErr('request flags or reserved');
  if (b.readUInt32LE(12) !== b.length) throw egressReqErr('request total length');
  for (let i = 112; i < 128; i++) if (b[i] !== 0) throw egressReqErr('request reserved1');
  const methodCode = b[16];
  const scheme = b[17];
  const hostLen = b.readUInt16LE(18);
  const port = b.readUInt16LE(20);
  const pathLen = b.readUInt16LE(22);
  const headerCount = b.readUInt16LE(24);
  const bodyLen = b.readUInt32LE(28);
  const workloadId = Buffer.from(b.subarray(32, 48));
  const secretId = Buffer.from(b.subarray(48, 64));
  const idempotencyKey = Buffer.from(b.subarray(64, 80));
  const requestDigest = Buffer.from(b.subarray(80, 112));
  if (hostLen < 1 || hostLen > EGRESS_MAX_HOST_LEN || pathLen < 1 || pathLen > EGRESS_MAX_PATH_LEN ||
      headerCount > EGRESS_MAX_HEADERS || bodyLen > EGRESS_MAX_BODY_LEN) {
    throw egressReqErr('request field bounds');
  }
  let off = EGRESS_REQUEST_HEADER_SIZE;
  if (off + hostLen + pathLen > b.length) throw egressReqErr('request host or path truncated');
  const host = b.subarray(off, off + hostLen).toString('latin1');
  off += hostLen;
  const pathStr = b.subarray(off, off + pathLen).toString('latin1');
  off += pathLen;
  const headers = [];
  for (let i = 0; i < headerCount; i++) {
    if (off + 4 > b.length) throw egressReqErr('request header truncated');
    const nameLen = b.readUInt16LE(off);
    const valLen = b.readUInt16LE(off + 2);
    off += 4;
    if (nameLen < 1 || nameLen > EGRESS_MAX_HEADER_NAME_LEN || valLen > EGRESS_MAX_HEADER_VALUE_LEN ||
        off + nameLen + valLen > b.length) {
      throw egressReqErr('request header bounds');
    }
    const name = b.subarray(off, off + nameLen).toString('latin1');
    off += nameLen;
    const value = b.subarray(off, off + valLen).toString('latin1');
    off += valLen;
    headers.push({ name, value });
  }
  if (off + bodyLen !== b.length) throw egressReqErr('request body length');
  const body = Buffer.from(b.subarray(off, off + bodyLen));
  if (methodCode < 1 || methodCode > 5) throw egressReqErr('method');
  if (scheme !== 1) throw egressReqErr('scheme');
  if (port === 0) throw egressReqErr('port');
  if (isZero16(workloadId) || isZero16(secretId) || isZero16(idempotencyKey) || isZero32(requestDigest)) {
    throw egressReqErr('request identifiers');
  }
  validateEgressHost(host);
  validateEgressPath(pathStr);
  const normalized = normalizeEgressHeaders(headers, EGRESS_FORBIDDEN_REQUEST_HEADERS, false);
  return {
    method: EGRESS_METHOD_NAMES[methodCode - 1],
    methodCode,
    scheme,
    host,
    port,
    path: pathStr,
    headers: normalized,
    body,
    workloadId,
    secretId,
    idempotencyKey,
    requestDigest,
  };
}

export function encodeEgressResponse(resp) {
  if (resp === null || typeof resp !== 'object') throw err('INVALID_ARGUMENT', 'response must be an object');
  const status = resp.status;
  if (!Number.isInteger(status) || status < 100 || status > 599) throw egressReqErr('response status');
  if (status >= 300 && status <= 399) throw err('EGRESS_REDIRECT_BLOCKED', 'redirect response');
  const headers = normalizeEgressHeaders(resp.headers, EGRESS_FORBIDDEN_RESPONSE_HEADERS, true);
  const body = egressBodyBytes(resp.body, 'body');
  if (body.length > EGRESS_MAX_BODY_LEN) throw egressReqErr('response body length');
  let total = EGRESS_RESPONSE_HEADER_SIZE + body.length;
  for (const h of headers) total += 4 + h.name.length + h.value.length;
  if (total > EGRESS_RESPONSE_MAX_BYTES) throw egressReqErr('response too large');
  const out = Buffer.alloc(total);
  EGRESS_RESPONSE_MAGIC.copy(out, 0);
  out[8] = EGRESS_RESPONSE_VERSION;
  out[9] = 1;
  out.writeUInt16LE(0, 10);
  out.writeUInt32LE(total, 12);
  out.writeUInt16LE(status, 16);
  out.writeUInt16LE(headers.length, 18);
  out.writeUInt32LE(body.length, 20);
  out.writeBigUInt64LE(0n, 24);
  let off = EGRESS_RESPONSE_HEADER_SIZE;
  for (const h of headers) {
    out.writeUInt16LE(h.name.length, off);
    out.writeUInt16LE(h.value.length, off + 2);
    off += 4;
    out.write(h.name, off, 'latin1');
    off += h.name.length;
    out.write(h.value, off, 'latin1');
    off += h.value.length;
  }
  body.copy(out, off);
  return out;
}

export function decodeEgressResponse(bytes) {
  const b = asBytes(bytes, 'response');
  if (b.length < EGRESS_RESPONSE_HEADER_SIZE || b.length > EGRESS_RESPONSE_MAX_BYTES) {
    throw egressReqErr('response length');
  }
  if (!b.subarray(0, 8).equals(EGRESS_RESPONSE_MAGIC) || b[8] !== EGRESS_RESPONSE_VERSION || b[9] !== 1) {
    throw egressReqErr('response magic or version');
  }
  if (b.readUInt16LE(10) !== 0 || b.readBigUInt64LE(24) !== 0n) throw egressReqErr('response flags or reserved');
  if (b.readUInt32LE(12) !== b.length) throw egressReqErr('response total length');
  const status = b.readUInt16LE(16);
  const headerCount = b.readUInt16LE(18);
  const bodyLen = b.readUInt32LE(20);
  if (headerCount > EGRESS_MAX_HEADERS || bodyLen > EGRESS_MAX_BODY_LEN) throw egressReqErr('response field bounds');
  let off = EGRESS_RESPONSE_HEADER_SIZE;
  const headers = [];
  for (let i = 0; i < headerCount; i++) {
    if (off + 4 > b.length) throw egressReqErr('response header truncated');
    const nameLen = b.readUInt16LE(off);
    const valLen = b.readUInt16LE(off + 2);
    off += 4;
    if (nameLen < 1 || nameLen > EGRESS_MAX_HEADER_NAME_LEN || valLen > EGRESS_MAX_HEADER_VALUE_LEN ||
        off + nameLen + valLen > b.length) {
      throw egressReqErr('response header bounds');
    }
    const name = b.subarray(off, off + nameLen).toString('latin1');
    off += nameLen;
    const value = b.subarray(off, off + valLen).toString('latin1');
    off += valLen;
    headers.push({ name, value });
  }
  if (off + bodyLen !== b.length) throw egressReqErr('response body length');
  const body = Buffer.from(b.subarray(off, off + bodyLen));
  if (status < 100 || status > 599) throw egressReqErr('response status');
  if (status >= 300 && status <= 399) throw err('EGRESS_REDIRECT_BLOCKED', 'redirect response');
  const normalized = normalizeEgressHeaders(headers, EGRESS_FORBIDDEN_RESPONSE_HEADERS, true);
  return { status, headers: normalized, body };
}

function toWorkloadId(value, name) {
  const buf = egressFixedHexOrBytes(value, 16, name);
  if (isZero16(buf)) throw err('INVALID_ARGUMENT', `${name} must be non-zero`);
  return buf;
}

async function buildToolCall(name, args, options, workloadId, sequenceValue) {
  if (typeof name !== 'string' || name.length === 0 || name.length > 256) {
    throw err('INVALID_ARGUMENT', 'tool name must be a non-empty string');
  }
  if (options === null || typeof options !== 'object') throw err('INVALID_ARGUMENT', 'options must be an object');
  const payloadStr = '{"tool":' + JSON.stringify(name) + ',"arguments":' + canonicalJson(args) + '}';
  const payload = Buffer.from(payloadStr, 'utf8');
  if (payload.length > MAX_PAYLOAD_SIZE) throw err('INVALID_ARGUMENT', 'tool payload too large');
  const resourceId = options.resourceId;
  if (resourceId === undefined || resourceId === null) throw err('INVALID_ARGUMENT', 'resourceId is required');
  const opcode = options.opcode === undefined ? 1 : options.opcode;
  const flags = options.flags === undefined ? 0 : options.flags;
  const policyEpoch = options.policyEpoch === undefined ? 1 : options.policyEpoch;
  const fencingToken = options.fencingToken === undefined ? 0 : options.fencingToken;
  const amountMinor = options.amountMinor === undefined ? 0 : options.amountMinor;
  const sequence = options.sequence === undefined ? sequenceValue : options.sequence;
  let idempotencyKey;
  if (options.idempotencyKey === undefined) {
    const provisional = buildEnvelope(
      opcode, flags, policyEpoch, fencingToken, sequence, amountMinor,
      workloadId, resourceId, Buffer.alloc(16), payload,
    );
    idempotencyKey = Buffer.from(actionDigest(provisional).subarray(0, 16));
    if (isZero16(idempotencyKey)) idempotencyKey[0] = 1;
  } else {
    idempotencyKey = egressFixedHexOrBytes(options.idempotencyKey, 16, 'idempotencyKey');
    if (isZero16(idempotencyKey)) throw err('INVALID_ARGUMENT', 'idempotencyKey must be non-zero');
  }
  const envelope = buildEnvelope(
    opcode, flags, policyEpoch, fencingToken, sequence, amountMinor,
    workloadId, resourceId, idempotencyKey, payload,
  );
  const digest = actionDigest(envelope);
  if (typeof options.handler === 'function') {
    const result = await options.handler(args);
    return { result, envelope, actionDigest: digest };
  }
  return { envelope, actionDigest: digest };
}

export function createRail(options = {}) {
  if (options === null || typeof options !== 'object') throw err('INVALID_ARGUMENT', 'options must be an object');
  const socketPath = options.socketPath;
  if (typeof socketPath !== 'string' || socketPath.length === 0) {
    throw err('INVALID_ARGUMENT', 'socketPath must be a non-empty string');
  }
  const workloadId = toWorkloadId(options.workloadId, 'workloadId');
  const client = new CustodianClient(socketPath, options.timeoutMs === undefined ? {} : { timeoutMs: options.timeoutMs });
  let nextRequestId = 1n;
  let nextSequence = 1n;

  function deniedError(frame, requestId) {
    const e = new SdkError(reasonName(frame.reason), 'custodian denied request', frame.reason);
    if (requestId !== undefined) e.requestId = requestId;
    return e;
  }

  async function call(op, requestId, payload = new Uint8Array(0)) {
    const reqId = asU64(requestId === undefined ? 0n : requestId, 'requestId');
    const frame = await client.call(op, reqId, workloadId, payload);
    if (frame.status === CIP_STATUS_DENIED) throw deniedError(frame);
    return frame;
  }

  async function health(requestId = 0n) {
    const reqId = asU64(requestId, 'requestId');
    const frame = await client.call(CIP_OP_HEALTH, reqId, new Uint8Array(16), new Uint8Array(0));
    if (frame.status === CIP_STATUS_DENIED) throw deniedError(frame, reqId);
    if (frame.payload.length !== 8) throw err('IPC_RESPONSE_INVALID', 'health response length');
    return {
      version: frame.payload[0],
      memoryLocked: frame.payload[1] === 1,
      secrets: frame.payload.readUInt16LE(2),
      leases: frame.payload.readUInt16LE(4),
    };
  }

  async function fetchFn(url, init = {}) {
    if (typeof url !== 'string') throw err('INVALID_ARGUMENT', 'url must be a string');
    if (init === null || typeof init !== 'object') throw err('INVALID_ARGUMENT', 'init must be an object');
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      throw err('INVALID_ARGUMENT', 'url is not a valid URL');
    }
    if (parsed.protocol !== 'https:') throw egressReqErr('url scheme must be https');
    if (parsed.username !== '' || parsed.password !== '') {
      throw egressReqErr('url credentials are not allowed');
    }
    const method = normalizeEgressMethod(init.method === undefined ? 'GET' : init.method);
    const host = parsed.hostname.toLowerCase();
    const port = parsed.port === '' ? 443 : Number(parsed.port);
    const pathStr = (parsed.pathname === '' ? '/' : parsed.pathname) + (parsed.search || '');
    const body = egressBodyBytes(init.body, 'body');
    const leaseToken = init.leaseToken;
    if (!(leaseToken instanceof Uint8Array) || leaseToken.length !== SECRET_LEASE_SIZE) {
      throw err('INVALID_ARGUMENT', 'leaseToken must be a 192-byte Uint8Array');
    }
    const secretId = init.secretId === undefined
      ? Buffer.from(RAIL_EXEC_SECRET_ID)
      : egressFixedHexOrBytes(init.secretId, 16, 'secretId');
    let idempotencyKey;
    if (init.idempotencyKey === undefined) {
      idempotencyKey = randomBytes(16);
      if (isZero16(idempotencyKey)) idempotencyKey[0] = 1;
    } else {
      idempotencyKey = egressFixedHexOrBytes(init.idempotencyKey, 16, 'idempotencyKey');
      if (isZero16(idempotencyKey)) throw err('INVALID_ARGUMENT', 'idempotencyKey must be non-zero');
    }
    const requestDigest = init.requestDigest === undefined
      ? sha256(body)
      : egressFixedHexOrBytes(init.requestDigest, 32, 'requestDigest');
    const egressBytes = encodeEgressRequest({
      method,
      scheme: 1,
      host,
      port,
      path: pathStr,
      headers: init.headers,
      body,
      workloadId,
      secretId,
      idempotencyKey,
      requestDigest,
    });
    if (SECRET_LEASE_SIZE + egressBytes.length > CIP_MAX_PAYLOAD) {
      throw egressReqErr('jit call payload too large');
    }
    const payload = Buffer.concat([Buffer.from(leaseToken), egressBytes]);
    const reqId = init.requestId === undefined ? nextRequestId++ : asU64(init.requestId, 'requestId');
    const frame = await client.call(CIP_OP_JIT_CALL, reqId, workloadId, payload);
    if (frame.status === CIP_STATUS_DENIED) throw deniedError(frame, reqId);
    const resp = decodeEgressResponse(frame.payload);
    return { status: resp.status, headers: resp.headers, body: new Uint8Array(resp.body) };
  }

  async function callTool(name, args, toolOptions = {}) {
    const seq = toolOptions !== null && typeof toolOptions === 'object' && toolOptions.sequence === undefined
      ? nextSequence++
      : undefined;
    return buildToolCall(name, args, toolOptions, workloadId, seq);
  }

  function close() {
    client.close();
  }

  return { health, call, fetch: fetchFn, callTool, close };
}

export function wrapTool(name, handler, options = {}) {
  if (typeof handler !== 'function') throw err('INVALID_ARGUMENT', 'handler must be a function');
  if (options === null || typeof options !== 'object') throw err('INVALID_ARGUMENT', 'options must be an object');
  if (options.workloadId === undefined) throw err('INVALID_ARGUMENT', 'workloadId is required');
  const workloadId = toWorkloadId(options.workloadId, 'workloadId');
  let nextSequence = 1n;
  return async function wrappedTool(args) {
    const seq = options.sequence === undefined ? nextSequence++ : undefined;
    const opts = { ...options, handler };
    if (seq !== undefined) opts.sequence = seq;
    return buildToolCall(name, args, opts, workloadId, seq);
  };
}

export { MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES, mldsa65Verify };

// ---------------------------------------------------------------------------
// SPEC-009 request-bound clearing handshake and trust bundles.
// ---------------------------------------------------------------------------

const CLEARING_RECEIPT_MAX_BYTES = 16384;
const CLEARING_STATEMENT_MAX_BYTES = 1024;
const CLEARING_HEADER_DOMAIN = Buffer.from('RAIL-REQHDR-V1', 'ascii');
const CLEARING_REQUEST_DOMAIN = Buffer.from('RAIL-REQBIND-V1', 'ascii');
const CLEARING_RECEIPT_DOMAIN = Buffer.from('RAIL-CLEARING-ID-V1', 'ascii');
const TRUST_BUNDLE_DOMAIN = 'RAIL-TRUST-BUNDLE-V1';
const CLEARING_EXCLUDED_HEADERS = new Set([
  'host', 'content-length', 'connection', 'keep-alive', 'proxy-authenticate',
  'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'transfer-encoding',
  'upgrade', 'cookie', 'set-cookie', 'www-authenticate', 'content-digest', 'x-rail-approval',
]);

function clearingHeaderPairs(headers) {
  const pairs = [];
  if (headers === null || headers === undefined) return pairs;
  if (Array.isArray(headers)) {
    for (const item of headers) {
      if (Array.isArray(item) && item.length === 2) pairs.push([String(item[0]), String(item[1])]);
      else if (item && typeof item === 'object' && 'name' in item) pairs.push([String(item.name), String(item.value)]);
      else throw err('INVALID_ARGUMENT', 'header entries must be [name, value] or {name, value}');
    }
    return pairs;
  }
  if (typeof headers.forEach === 'function' && typeof headers.get === 'function') {
    headers.forEach((value, name) => pairs.push([String(name), String(value)]));
    return pairs;
  }
  if (typeof headers === 'object') {
    for (const [name, value] of Object.entries(headers)) {
      if (Array.isArray(value)) for (const v of value) pairs.push([name, String(v)]);
      else if (value !== undefined && value !== null) pairs.push([name, String(value)]);
    }
    return pairs;
  }
  throw err('INVALID_ARGUMENT', 'headers must be an object, Headers, or pairs');
}

export function canonicalClearingHeadersDigest(headers, credentialHeader = 'authorization') {
  const cred = String(credentialHeader || 'authorization').trim().toLowerCase();
  const filtered = [];
  for (const [rawName, rawValue] of clearingHeaderPairs(headers)) {
    const name = String(rawName).trim().toLowerCase();
    if (!name) continue;
    if (name === cred || name.startsWith('rail-') || CLEARING_EXCLUDED_HEADERS.has(name)) continue;
    // Linear-time trim of leading/trailing SP and HTAB (CodeQL js/polynomial-redos):
    // no alternation and no backtracking.
    const rawText = String(rawValue);
    let vStart = 0;
    let vEnd = rawText.length;
    while (vStart < vEnd && (rawText.charCodeAt(vStart) === 0x20 || rawText.charCodeAt(vStart) === 0x09)) vStart++;
    while (vEnd > vStart && (rawText.charCodeAt(vEnd - 1) === 0x20 || rawText.charCodeAt(vEnd - 1) === 0x09)) vEnd--;
    const value = rawText.slice(vStart, vEnd);
    if (!name || name.length > 64 || value.length > 1024) throw err('INVALID_ARGUMENT', 'clearing header bounds');
    if (!/^[!#$%&'*+\-.^_`|~0-9a-z]+$/.test(name)) throw err('INVALID_ARGUMENT', 'clearing header name');
    for (let i = 0; i < value.length; i++) {
      const c = value.charCodeAt(i);
      if (c < 0x20 || c > 0x7e) throw err('INVALID_ARGUMENT', 'clearing header value');
    }
    filtered.push([name, value]);
  }
  if (filtered.length > 128) throw err('INVALID_ARGUMENT', 'clearing header count');
  filtered.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
  const h = createHash('sha256').update(CLEARING_HEADER_DOMAIN);
  const len = Buffer.alloc(4);
  for (const [name, value] of filtered) {
    len.writeUInt16LE(name.length, 0);
    len.writeUInt16LE(value.length, 2);
    h.update(len);
    h.update(name, 'ascii');
    h.update(value, 'ascii');
  }
  return h.digest();
}

export function clearingMethodCode(method) {
  if (typeof method === 'number') {
    if (!Number.isInteger(method) || method < 1 || method > 5) throw err('INVALID_ARGUMENT', 'method code');
    return method;
  }
  const m = String(method).toUpperCase();
  const codes = { GET: 1, POST: 2, PUT: 3, PATCH: 4, DELETE: 5 };
  if (!(m in codes)) throw err('INVALID_ARGUMENT', 'method');
  return codes[m];
}

export function canonicalRequestBindingDigest(method, scheme, host, port, path, headersDigest, contentDigest, bodyLen) {
  const mc = clearingMethodCode(method);
  if (scheme !== 1) throw err('INVALID_ARGUMENT', 'scheme');
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw err('INVALID_ARGUMENT', 'port');
  const hostBuf = Buffer.from(String(host), 'utf8');
  const pathBuf = Buffer.from(String(path), 'utf8');
  if (hostBuf.length < 1 || hostBuf.length > 253 || pathBuf.length < 1 || pathBuf.length > 2048) {
    throw err('INVALID_ARGUMENT', 'host or path length');
  }
  const hd = fixedBytes(headersDigest, 32, 'headersDigest');
  const cd = fixedBytes(contentDigest, 32, 'contentDigest');
  const bl = asU64(bodyLen, 'bodyLen');
  const buf = Buffer.alloc(96 + hostBuf.length + pathBuf.length);
  Buffer.from('RAILREQ1', 'ascii').copy(buf, 0);
  buf[8] = 1;
  buf[9] = 0;
  buf[10] = mc;
  buf[11] = scheme;
  buf.writeUInt16LE(port, 12);
  buf.writeUInt16LE(hostBuf.length, 16);
  buf.writeUInt16LE(pathBuf.length, 18);
  buf.writeBigUInt64LE(bl, 20);
  hd.copy(buf, 32);
  cd.copy(buf, 64);
  hostBuf.copy(buf, 96);
  pathBuf.copy(buf, 96 + hostBuf.length);
  return createHash('sha256').update(CLEARING_REQUEST_DOMAIN).update(buf).digest();
}

export function requestBindingDigest({ method, scheme = 1, host, port = 443, path = '/', headers = [], body = Buffer.alloc(0), credentialHeader = 'authorization' }) {
  const bodyBuf = typeof body === 'string' ? Buffer.from(body, 'utf8') : asBytes(body, 'body');
  if (bodyBuf.length > 16 * 1024 * 1024) throw err('INVALID_ARGUMENT', 'body too large');
  const hd = canonicalClearingHeadersDigest(headers, credentialHeader);
  const cd = sha256(bodyBuf);
  return canonicalRequestBindingDigest(method, scheme, host, port, path, hd, cd, BigInt(bodyBuf.length));
}

export function formatContentDigest(digest) {
  return `sha-256=:${fixedBytes(digest, 32, 'digest').toString('base64')}:`;
}

export function parseContentDigest(value) {
  const v = String(value ?? '').trim();
  if (!/^sha-256=:/i.test(v) || !v.endsWith(':')) throw err('CONTENT_DIGEST_INVALID', 'content-digest format');
  const b64 = v.slice(9, -1);
  if (b64.length > 64 || !/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) throw err('CONTENT_DIGEST_INVALID', 'content-digest value');
  const raw = Buffer.from(b64, 'base64');
  if (raw.length !== 32) throw err('CONTENT_DIGEST_INVALID', 'content-digest length');
  return raw;
}

function decodeClearingCOSE(raw) {
  if (raw.length === 0 || raw.length > CLEARING_RECEIPT_MAX_BYTES) throw err('RECEIPT_TOO_LARGE', 'clearing receipt length');
  const d = new Decoder(raw);
  try {
    d.tag(COSE_TAG_SIGN1);
    if (d.arrayLen(4) !== 4) throw receiptErr('clearing receipt array');
    const prot = d.bstr(64);
    const pd = new Decoder(prot);
    if (pd.mapLen(2) !== 1) throw receiptErr('clearing protected map');
    if (pd.int() !== COSE_HEADER_ALG) throw receiptErr('clearing protected alg key');
    const alg = pd.int();
    pd.finish();
    if (d.mapLen(1) !== 0) throw receiptErr('clearing unprotected map');
    const payload = d.bstr(CLEARING_STATEMENT_MAX_BYTES);
    const sig = d.bstr(4096);
    d.finish();
    return { alg, protected: prot, payload, signature: sig };
  } catch (e) {
    if (e instanceof SdkError) throw e;
    throw receiptErr('clearing receipt malformed');
  }
}

export function decodeClearingStatement(bytes) {
  const b = asBytes(bytes, 'statement');
  if (b.length === 0 || b.length > CLEARING_STATEMENT_MAX_BYTES) throw receiptErr('clearing statement length');
  const d = new Decoder(b);
  try {
    const arrLen = d.arrayLen(27);
    if (arrLen !== 26 && arrLen !== 27) throw receiptErr('clearing statement array');
    const version = d.uint();
    if (version !== 2n) throw err('UNKNOWN_VERSION', 'clearing statement version');
    const resourceId = d.uint();
    const method = d.uint();
    const scheme = d.uint();
    const host = d.text(253);
    const port = d.uint();
    const path = d.text(2048);
    const headersDigest = d.bstr(32);
    const contentDigest = d.bstr(32);
    const bodyLen = d.uint();
    const actionDigest = d.bstr(32);
    const policyHash = d.bstr(32);
    const workloadId = d.bstr(16);
    const idempotencyKey = d.bstr(16);
    const fencingToken = d.uint();
    const policyEpoch = d.uint();
    const authorityEpoch = d.uint();
    const attestationLevel = d.uint();
    const attestationMeasurement = d.bstr(32);
    const attestationResultDigest = d.bstr(32);
    const credentialHeader = d.text(64);
    const escrowApprovalDigest = d.bstr(32);
    const requestDigest = d.bstr(32);
    const requestBindingDigest = d.bstr(32);
    const issuedAtMs = d.uint();
    const expMs = d.uint();
    const extension = {};
    if (arrLen === 27) {
      const mn = d.mapLen(8);
      if (mn < 1) throw receiptErr('clearing statement extension count');
      let prevKey = '';
      for (let i = 0; i < mn; i++) {
        const k = d.text(64);
        if (!VALID_EXT_KEYS.has(k) || (i > 0 && k <= prevKey)) throw receiptErr('clearing statement extension key');
        const v = d.text(128);
        if (!validExtensionValue(k, v)) throw receiptErr('clearing statement extension value');
        extension[k] = v;
        prevKey = k;
      }
    }
    d.finish();
    if (resourceId === 0n || method < 1n || method > 5n || scheme !== 1n || port === 0n || port > 65535n) {
      throw receiptErr('clearing statement request fields');
    }
    if (bodyLen > BigInt(16 * 1024 * 1024) || attestationLevel > 1n) throw receiptErr('clearing statement bounds');
    if (fencingToken === 0n || policyEpoch === 0n || authorityEpoch === 0n) throw receiptErr('clearing statement epochs');
    if (issuedAtMs === 0n || expMs < issuedAtMs || expMs - issuedAtMs > 86400000n) throw receiptErr('clearing statement lifetime');
    if (headersDigest.length !== 32 || contentDigest.length !== 32 || actionDigest.length !== 32 ||
        policyHash.length !== 32 || workloadId.length !== 16 || idempotencyKey.length !== 16 ||
        attestationMeasurement.length !== 32 || attestationResultDigest.length !== 32 ||
        escrowApprovalDigest.length !== 32 || requestDigest.length !== 32 || requestBindingDigest.length !== 32) {
      throw receiptErr('clearing statement field lengths');
    }
    return {
      version: 2, resourceId, method: Number(method), scheme: Number(scheme), host, port: Number(port), path,
      headersDigest, contentDigest, bodyLen, actionDigest, policyHash, workloadId, idempotencyKey,
      fencingToken, policyEpoch, authorityEpoch, attestationLevel: Number(attestationLevel),
      attestationMeasurement, attestationResultDigest, credentialHeader, escrowApprovalDigest,
      requestDigest, requestBindingDigest, issuedAtMs, expMs,
      extension,
      extDecision: extension.decision || null,
      extEscrowResolution: extension.escrow_resolution || null,
      extParentLeaseId: extension.parent_lease_id || null,
      extDelegationDepth: extension.delegation_depth ? Number(extension.delegation_depth) : 0,
      extLeaseId: extension.lease_id || null,
    };
  } catch (e) {
    if (e instanceof SdkError) throw e;
    throw receiptErr('clearing statement malformed');
  }
}

const VALID_EXT_KEYS = new Set(['decision', 'escrow_resolution', 'parent_lease_id', 'delegation_depth', 'lease_id']);

function validExtensionValue(k, v) {
  if (typeof v !== 'string' || v.length === 0 || v.length > 128) return false;
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    if (c < 0x21 || c > 0x7e) return false;
  }
  if (k === 'decision') return v === 'ALLOW' || v === 'DENY';
  if (k === 'escrow_resolution') return v === 'AUTO_RELEASED' || v === 'VETOED' || v === 'APPROVED';
  if (k === 'parent_lease_id' || k === 'lease_id') return /^[0-9a-f]{32}$/.test(v);
  if (k === 'delegation_depth') return /^[1-9][0-9]{0,2}$/.test(v);
  return false;
}

function webhookSigningInput(timestamp, body) {
  return Buffer.concat([Buffer.from(`${timestamp}.`, 'utf8'), Buffer.isBuffer(body) ? body : Buffer.from(body)]);
}

function toSecretBytes(secret) {
  if (secret instanceof Uint8Array) return Buffer.from(secret);
  if (typeof secret === 'string') return Buffer.from(secret, 'utf8');
  throw err('INVALID_ARGUMENT', 'webhook secret must be a Uint8Array or string');
}

export function verifyWebhookSignature(secret, timestamp, body, header, edPublicKey = null) {
  try {
    if (typeof timestamp !== 'string' || !/^[0-9]{1,32}$/.test(timestamp)) return false;
    if (typeof header !== 'string' || header.length === 0 || header.length > 512) return false;
    const bodyBuf = body instanceof Uint8Array ? Buffer.from(body) : (typeof body === 'string' ? Buffer.from(body, 'utf8') : null);
    if (bodyBuf === null) return false;
    let v1 = null;
    let edSig = null;
    for (const rawPart of header.split(',')) {
      const part = rawPart.trim();
      if (part === '') continue;
      const eq = part.indexOf('=');
      if (eq <= 0) return false;
      const k = part.slice(0, eq);
      const v = part.slice(eq + 1);
      if (k === 'v1') {
        if (v1 !== null) return false;
        v1 = v;
      } else if (k === 'ed25519') {
        if (edSig !== null) return false;
        edSig = v;
      } else {
        return false;
      }
    }
    const msg = webhookSigningInput(timestamp, bodyBuf);
    if (secret !== null && secret !== undefined) {
      const secretBytes = toSecretBytes(secret);
      if (secretBytes.length === 0) return false;
      if (typeof v1 !== 'string' || !/^[0-9a-fA-F]{64}$/.test(v1)) return false;
      const want = createHmac('sha256', secretBytes).update(msg).digest();
      const got = Buffer.from(v1.toLowerCase(), 'hex');
      if (got.length !== want.length || !timingSafeEqual(got, want)) return false;
    }
    if (edPublicKey !== null && edPublicKey !== undefined) {
      const pub = fixedBytes(edPublicKey, 32, 'edPublicKey');
      if (typeof edSig !== 'string' || !/^[0-9a-fA-F]{128}$/.test(edSig)) return false;
      if (!ed25519Verify(pub, msg, Buffer.from(edSig.toLowerCase(), 'hex'))) return false;
    } else if (edSig !== null) {
      return false;
    }
    if ((secret === null || secret === undefined) && (edPublicKey === null || edPublicKey === undefined)) return false;
    return true;
  } catch {
    return false;
  }
}

export function verifyClearingReceipt(receiptBytes, publicKey, policy = {}) {
  const receipt = asBytes(receiptBytes, 'receipt');
  const keys = normalizeKeySet(publicKey);
  const requireHybrid = Boolean(policy && policy.requireHybrid);
  if (receipt.length === 0 || receipt.length > CLEARING_RECEIPT_MAX_BYTES) throw err('RECEIPT_TOO_LARGE', 'clearing receipt length');
  let hybrid = false;
  let edRaw = receipt;
  let mlRaw = null;
  const probe = new Decoder(receipt);
  let isHybrid = false;
  try {
    probe.tag(HYBRID_RECEIPT_TAG);
    isHybrid = true;
  } catch {
    isHybrid = false;
  }
  if (isHybrid) {
    const { ed, ml } = decodeHybridReceipt(receipt);
    edRaw = ed;
    mlRaw = ml;
    hybrid = true;
  }
  if (!hybrid && requireHybrid) throw err('HYBRID_REQUIRED', 'hybrid clearing receipt required');
  const ed = decodeClearingCOSE(edRaw);
  if (ed.alg !== COSE_ALG_ED25519 && ed.alg !== COSE_ALG_EDDSA) throw err('ALGORITHM_UNSUPPORTED', 'clearing ed alg');
  const candidates = [{ ed25519: keys.ed25519, mldsa65: keys.mldsa65, previous: false }];
  for (const pk of keys.previousKeys || []) {
    if (keys.revokedKeyIds && keys.revokedKeyIds.has(pk.keyId)) continue;
    candidates.push({ ed25519: pk.logPublicKey, mldsa65: pk.mldsa65PublicKey || null, validUntilMs: pk.validUntilMs, keyId: pk.keyId, previous: true });
  }
  const ssEd = sigStructure(ed.protected, ed.payload);
  let matched = null;
  let revokedMatched = false;
  let sawMldsaKey = false;
  for (const cand of candidates) {
    if (!ed25519Verify(cand.ed25519, ssEd, ed.signature)) continue;
    if (hybrid) {
      if (cand.mldsa65 === null) continue;
      sawMldsaKey = true;
      const ml = decodeClearingCOSE(mlRaw);
      if (ml.alg !== COSE_ALG_MLDSA65) throw err('ALGORITHM_UNSUPPORTED', 'clearing mldsa alg');
      if (!ml.payload.equals(ed.payload)) throw receiptErr('hybrid clearing payload mismatch');
      if (!mldsa65Verify(cand.mldsa65, sigStructure(ml.protected, ml.payload), ml.signature)) continue;
    }
    matched = cand;
    break;
  }
  if (!matched && keys.revokedKeyIds && keys.revokedKeyIds.size > 0) {
    for (const pk of keys.previousKeys || []) {
      if (!keys.revokedKeyIds.has(pk.keyId)) continue;
      if (ed25519Verify(pk.logPublicKey, ssEd, ed.signature)) { revokedMatched = true; break; }
    }
  }
  if (!matched) {
    if (hybrid && !sawMldsaKey && keys.mldsa65 === null) throw err('ALGORITHM_UNSUPPORTED', 'hybrid clearing receipt requires mldsa key');
    if (revokedMatched) throw err('KEY_REVOKED', 'clearing receipt signed by revoked key');
    throw err('RECEIPT_SIGNATURE_INVALID', 'clearing ed signature invalid');
  }
  const statement = decodeClearingStatement(ed.payload);
  if (matched.previous && statement.issuedAtMs > matched.validUntilMs) {
    throw err('KEY_GRACE_EXPIRED', 'clearing receipt signed by rotated key outside grace window');
  }
  const receiptId = createHash('sha256').update(CLEARING_RECEIPT_DOMAIN).update(receipt).digest();
  return { statement, payload: ed.payload, receiptId, hybrid };
}

function trustKeyId(logPub) {
  return createHash('sha256').update('RAIL-KEY-ID-V1', 'ascii').update(logPub).digest('hex');
}

function witnessConfigHash(epoch, pubs) {
  const h = createHash('sha256').update('RAIL-WITNESS-EPOCH-V1', 'ascii');
  const b = Buffer.alloc(12);
  b.writeBigUInt64LE(BigInt(epoch), 0);
  b.writeUInt32LE(pubs.length, 8);
  h.update(b);
  for (const p of pubs) h.update(p);
  return h.digest();
}

function hexBuf(value, len, name) {
  if (value instanceof Uint8Array) {
    if (value.length !== len) throw err('INVALID_ARGUMENT', name);
    return Buffer.from(value);
  }
  if (typeof value !== 'string' || !/^[0-9a-fA-F]+$/.test(value) || value.length !== len * 2) {
    throw err('INVALID_ARGUMENT', name);
  }
  return Buffer.from(value, 'hex');
}

export function verifyTrustBundle(bundleRaw, pinnedEdPublicKey = null, pinnedMldsaPublicKey = null) {
  let bundle;
  if (typeof bundleRaw === 'string' || bundleRaw instanceof Uint8Array) {
    const text = typeof bundleRaw === 'string' ? bundleRaw : Buffer.from(bundleRaw).toString('utf8');
    try {
      bundle = JSON.parse(text);
    } catch {
      throw err('INVALID_ARGUMENT', 'trust bundle JSON');
    }
  } else if (bundleRaw && typeof bundleRaw === 'object') {
    bundle = bundleRaw;
  } else {
    throw err('INVALID_ARGUMENT', 'trust bundle required');
  }
  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) throw err('INVALID_ARGUMENT', 'trust bundle');
  if (bundle.version !== 1) throw err('INVALID_ARGUMENT', 'trust bundle version');
  const logPub = hexBuf(bundle.log_public_key, 32, 'trust bundle log key');
  if (pinnedEdPublicKey !== null && pinnedEdPublicKey !== undefined) {
    const pinned = fixedBytes(pinnedEdPublicKey, 32, 'pinnedEdPublicKey');
    if (!pinned.equals(logPub)) throw err('RECEIPT_SIGNATURE_INVALID', 'trust bundle log key mismatch');
  }
  const sig = hexBuf(bundle.signature, 64, 'trust bundle signature');
  const payload = { ...bundle };
  delete payload.signature;
  delete payload.mldsa65_signature;
  const msg = Buffer.from(TRUST_BUNDLE_DOMAIN, 'ascii');
  const canon = Buffer.from(canonicalJson(payload), 'utf8');
  const signing = Buffer.concat([msg, canon]);
  if (!ed25519Verify(logPub, signing, sig)) throw err('RECEIPT_SIGNATURE_INVALID', 'trust bundle signature invalid');
  let mlPub = null;
  if (bundle.mldsa65_public_key) {
    mlPub = hexBuf(bundle.mldsa65_public_key, MLDSA65_PUBLIC_KEY_BYTES, 'trust bundle mldsa key');
    if (pinnedMldsaPublicKey !== null && pinnedMldsaPublicKey !== undefined) {
      const pinned = fixedBytes(pinnedMldsaPublicKey, MLDSA65_PUBLIC_KEY_BYTES, 'pinnedMldsaPublicKey');
      if (!pinned.equals(mlPub)) throw err('RECEIPT_SIGNATURE_INVALID', 'trust bundle mldsa key mismatch');
    }
    if (!bundle.mldsa65_signature) throw err('RECEIPT_SIGNATURE_INVALID', 'trust bundle mldsa signature missing');
    const mlSig = hexBuf(bundle.mldsa65_signature, MLDSA65_SIGNATURE_BYTES, 'trust bundle mldsa signature');
    if (!mldsa65Verify(mlPub, signing, mlSig)) throw err('RECEIPT_SIGNATURE_INVALID', 'trust bundle mldsa signature invalid');
  } else if (pinnedMldsaPublicKey !== null && pinnedMldsaPublicKey !== undefined) {
    throw err('RECEIPT_SIGNATURE_INVALID', 'trust bundle mldsa key missing');
  }
  if (!Array.isArray(bundle.witness_epochs) || bundle.witness_epochs.length === 0) throw err('INVALID_ARGUMENT', 'trust bundle epochs');
  const epochs = new Map();
  for (const e of bundle.witness_epochs) {
    if (!Number.isInteger(e.epoch) || e.epoch < 1 || !Array.isArray(e.witness_public_keys)) throw err('INVALID_ARGUMENT', 'trust bundle epoch');
    if (e.witness_public_keys.length < 2 || e.witness_public_keys.length > 3) throw err('INVALID_ARGUMENT', 'trust bundle epoch keys');
    if (!Number.isInteger(e.quorum) || e.quorum < 2 || e.quorum > e.witness_public_keys.length) throw err('INVALID_ARGUMENT', 'trust bundle quorum');
    const pubs = e.witness_public_keys.map((k) => hexBuf(k, 32, 'trust bundle witness key'));
    const want = witnessConfigHash(e.epoch, pubs);
    if (hexBuf(e.config_hash, 32, 'trust bundle config hash').compare(want) !== 0) throw err('INVALID_ARGUMENT', 'trust bundle config hash');
    epochs.set(e.epoch, { quorum: e.quorum, witnessPubs: pubs });
  }
  const levels = new Set(bundle.attestation && Array.isArray(bundle.attestation.levels) ? bundle.attestation.levels : []);
  const measurements = (bundle.attestation && Array.isArray(bundle.attestation.measurements) ? bundle.attestation.measurements : []).map((m) => hexBuf(m, 32, 'trust bundle measurement'));
  const escrowApprovers = (bundle.escrow && Array.isArray(bundle.escrow.approvers) ? bundle.escrow.approvers : []).map((a) => hexBuf(a, 32, 'trust bundle approver'));
  const revokedKeyIds = new Set();
  if (bundle.revoked_key_ids !== undefined) {
    if (!Array.isArray(bundle.revoked_key_ids) || bundle.revoked_key_ids.length > 32) throw err('INVALID_ARGUMENT', 'trust bundle revoked keys');
    for (const id of bundle.revoked_key_ids) {
      if (typeof id !== 'string' || !/^[0-9a-f]{64}$/.test(id)) throw err('INVALID_ARGUMENT', 'trust bundle revoked key id');
      if (revokedKeyIds.has(id)) throw err('INVALID_ARGUMENT', 'trust bundle duplicate revoked key id');
      revokedKeyIds.add(id);
    }
  }
  const previousKeys = [];
  if (bundle.previous_keys !== undefined) {
    if (!Array.isArray(bundle.previous_keys) || bundle.previous_keys.length > 8) throw err('INVALID_ARGUMENT', 'trust bundle previous keys');
    const seen = new Set([logPub.toString('hex')]);
    for (const pk of bundle.previous_keys) {
      if (!pk || typeof pk !== 'object' || Array.isArray(pk)) throw err('INVALID_ARGUMENT', 'trust bundle previous key');
      const pEd = hexBuf(pk.log_public_key, 32, 'trust bundle previous log key');
      if (seen.has(pEd.toString('hex'))) throw err('INVALID_ARGUMENT', 'trust bundle duplicate previous key');
      seen.add(pEd.toString('hex'));
      if (!Number.isInteger(pk.valid_until_ms) || pk.valid_until_ms <= 0) throw err('INVALID_ARGUMENT', 'trust bundle previous key grace window');
      let pMl = null;
      if (pk.mldsa65_public_key) pMl = hexBuf(pk.mldsa65_public_key, MLDSA65_PUBLIC_KEY_BYTES, 'trust bundle previous mldsa key');
      const keyId = trustKeyId(pEd);
      previousKeys.push({ logPublicKey: pEd, mldsa65PublicKey: pMl, validUntilMs: BigInt(pk.valid_until_ms), keyId });
    }
  }
  const currentKeyId = trustKeyId(logPub);
  if (revokedKeyIds.has(currentKeyId)) throw err('KEY_REVOKED', 'trust bundle current key revoked');
  return {
    logPublicKey: logPub,
    mldsa65PublicKey: mlPub,
    policyHash: hexBuf(bundle.policy_hash, 32, 'trust bundle policy hash'),
    credentialHeader: String(bundle.credential_header || 'authorization').toLowerCase(),
    epochs,
    attestationLevels: levels,
    measurements,
    escrowRequired: Boolean(bundle.escrow && bundle.escrow.required),
    escrowApprovers,
    previousKeys,
    revokedKeyIds,
    logKeyId: currentKeyId,
    raw: bundle,
  };
}

export function verifyClearingRequestDigestHeaders(receiptHeader, contentDigestHeader, { method, host, path, headers, body, bodyDigest, bodyLen, resolvedReceipt, trust, requireHybrid = false, allowClassicalDowngrade = false, requireHardware = false, requireEscrow = false }) {
  if (!trust || !trust.logPublicKey) throw err('INVALID_ARGUMENT', 'trust keys required');
  let receipt;
  if (resolvedReceipt !== undefined && resolvedReceipt !== null) {
    receipt = asBytes(resolvedReceipt, 'resolvedReceipt');
    if (receipt.length === 0 || receipt.length > CLEARING_RECEIPT_MAX_BYTES) throw err('RECEIPT_MALFORMED', 'clearing receipt decode');
  } else {
    const receiptText = String(receiptHeader ?? '').trim();
    if (!receiptText || !/^[A-Za-z0-9_-]+$/.test(receiptText)) throw err('RECEIPT_UNAVAILABLE', 'clearing receipt header missing');
    receipt = Buffer.from(receiptText, 'base64url');
    if (receipt.length === 0 || receipt.length > CLEARING_RECEIPT_MAX_BYTES) throw err('RECEIPT_MALFORMED', 'clearing receipt header decode');
  }
  const needHybrid = Boolean(requireHybrid || (trust.mldsa65PublicKey && !allowClassicalDowngrade));
  const keySet = { ed25519: trust.logPublicKey, mldsa65: trust.mldsa65PublicKey || null, previousKeys: trust.previousKeys || [], revokedKeyIds: trust.revokedKeyIds || new Set() };
  const { statement, receiptId, hybrid } = verifyClearingReceipt(receipt, keySet, { requireHybrid: needHybrid });
  const hasStreamedDigest = bodyDigest !== undefined && bodyDigest !== null;
  const bodyBuf = typeof body === 'string' ? Buffer.from(body, 'utf8') : body === null || body === undefined ? null : asBytes(body, 'body');
  if (statement.credentialHeader.toLowerCase() !== String(trust.credentialHeader || 'authorization').toLowerCase()) {
    throw err('CLEARING_DENIED', 'credential header mismatch');
  }
  const cd = parseContentDigest(contentDigestHeader);
  const computedDigest = hasStreamedDigest ? asBytes(bodyDigest, 'bodyDigest') : bodyBuf ? sha256(bodyBuf) : sha256(Buffer.alloc(0));
  const computedLen = hasStreamedDigest
    ? (typeof bodyLen === 'bigint' ? bodyLen : BigInt(bodyLen ?? 0))
    : BigInt(bodyBuf ? bodyBuf.length : 0);
  if (!cd.equals(computedDigest) || !statement.contentDigest.equals(computedDigest) || statement.bodyLen !== computedLen) {
    throw err('CONTENT_DIGEST_INVALID', 'content digest mismatch');
  }
  let hostName = String(host || '');
  let port = 443;
  if (hostName.startsWith('[')) throw err('CLEARING_DENIED', 'host form');
  const idx = hostName.lastIndexOf(':');
  if (idx > 0 && hostName.indexOf(':') === idx) {
    const p = Number(hostName.slice(idx + 1));
    if (!Number.isInteger(p) || p < 1 || p > 65535) throw err('CLEARING_DENIED', 'host port');
    hostName = hostName.slice(0, idx);
    port = p;
  }
  hostName = hostName.toLowerCase();
  const pathStr = path || '/';
  const mc = clearingMethodCode(method);
  if (statement.method !== mc || statement.port !== port || statement.host.toLowerCase() !== hostName || statement.path !== pathStr) {
    throw err('CLEARING_DENIED', 'request line mismatch');
  }
  const hd = canonicalClearingHeadersDigest(headers, statement.credentialHeader);
  if (!hd.equals(statement.headersDigest)) throw err('CLEARING_DENIED', 'headers mismatch');
  const binding = canonicalRequestBindingDigest(statement.method, statement.scheme, statement.host, statement.port, statement.path, hd, computedDigest, statement.bodyLen);
  if (!binding.equals(statement.requestBindingDigest)) throw err('CLEARING_DENIED', 'request binding mismatch');
  if (trust.policyHash && trust.policyHash.length === 32 && !trust.policyHash.equals(statement.policyHash)) {
    throw err('POLICY_HASH_MISMATCH', 'clearing policy hash mismatch');
  }
  const levelName = statement.attestationLevel === 1 ? 'hardware' : 'software';
  if (trust.attestationLevels && trust.attestationLevels.size > 0 && !trust.attestationLevels.has(levelName)) {
    throw err('ATTESTATION_REQUIRED', 'attestation level not trusted');
  }
  if (requireHardware && statement.attestationLevel < 1) throw err('ATTESTATION_REQUIRED', 'hardware attestation required');
  if (trust.measurements && trust.measurements.length > 0) {
    if (!trust.measurements.some((m) => m.equals(statement.attestationMeasurement))) {
      throw err('ATTESTATION_INVALID', 'measurement not trusted');
    }
  }
  if (requireEscrow && statement.escrowApprovalDigest.every((b) => b === 0)) throw err('ESCROW_REQUIRED', 'escrow approval required');
  return { statement, receiptId, hybrid, bindingDigest: binding, bodyDigest: computedDigest };
}
