// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

import { createHash, createPublicKey, timingSafeEqual, verify as cryptoVerify } from 'node:crypto';
import net from 'node:net';

export class SdkError extends Error {
  constructor(code, detail = '') {
    super(detail ? `${code}: ${detail}` : code);
    this.name = 'SdkError';
    this.code = code;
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
  const outcome = asSmallInt(e.outcomeCode, 0, 4, 'outcomeCode');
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
  if (outcome > 4n) throw receiptErr('outcome range');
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
  if (policy === undefined || policy === null) return { allowAlg8: true, allowAlg19: true };
  if (typeof policy !== 'object') throw err('INVALID_ARGUMENT', 'policy must be an object');
  return {
    allowAlg8: policy.allowAlg8 !== false,
    allowAlg19: policy.allowAlg19 !== false,
  };
}

function policyAllows(policy, alg) {
  if (alg === COSE_ALG_EDDSA) return policy.allowAlg8;
  if (alg === COSE_ALG_ED25519) return policy.allowAlg19;
  return false;
}

export function defaultSuitePolicy() {
  return { allowAlg8: true, allowAlg19: true };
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

function decodeReceipt(b, rawPolicy) {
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
  const sig = fixedField(take(() => d.bstr(64), 'receipt signature'), 64, 'receipt signature');
  try {
    d.finish();
  } catch {
    throw receiptErr('receipt trailing bytes');
  }
  const parsed = { protected: prot, signature: sig, inclusion: null, consistency: null };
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
  const pub = fixedBytes(publicKey, 32, 'publicKey');
  const pr = decodeReceipt(receipt, policy);
  if (pr.inclusion === null || pr.consistency !== null) throw receiptErr('expected inclusion receipt');
  const inc = pr.inclusion;
  const leaf = leafHash(entry);
  const root = computeInclusionRoot(leaf, inc.leafIndex, inc.treeSize, inc.path);
  const ss = sigStructure(pr.protected, root);
  if (!ed25519Verify(pub, ss, pr.signature)) {
    throw err('RECEIPT_SIGNATURE_INVALID', 'inclusion receipt signature invalid');
  }
  return root;
}

export function verifyConsistencyReceipt(receiptBytes, oldRoot, newRoot, publicKey, policy) {
  const receipt = asBytes(receiptBytes, 'receipt');
  const oldR = fixedBytes(oldRoot, 32, 'oldRoot');
  const newR = fixedBytes(newRoot, 32, 'newRoot');
  const pub = fixedBytes(publicKey, 32, 'publicKey');
  const pr = decodeReceipt(receipt, policy);
  if (pr.consistency === null || pr.inclusion !== null) throw receiptErr('expected consistency receipt');
  const con = pr.consistency;
  const ss = sigStructure(pr.protected, newR);
  if (!ed25519Verify(pub, ss, pr.signature)) {
    throw err('RECEIPT_SIGNATURE_INVALID', 'consistency receipt signature invalid');
  }
  verifyConsistency(con.oldSize, con.newSize, oldR, newR, con.path);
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
    n = d.arrayLen(5);
  } catch {
    throw err('CHECKPOINT_INVALID', 'checkpoint body array');
  }
  if (n !== 5) throw err('CHECKPOINT_INVALID', 'checkpoint body array length');
  const ver = take(() => d.uint(), 'checkpoint version');
  if (ver !== 1n) throw err('CHECKPOINT_INVALID', 'checkpoint version');
  const treeSize = take(() => d.uint(), 'checkpoint tree size');
  if (treeSize === 0n || treeSize > I64_MAX) throw err('CHECKPOINT_INVALID', 'checkpoint tree size');
  const root = take(() => d.bstr(32), 'checkpoint root');
  if (root.length !== 32) throw err('CHECKPOINT_INVALID', 'checkpoint root length');
  const logTimestamp = take(() => d.uint(), 'checkpoint timestamp');
  const prev = take(() => d.bstr(32), 'checkpoint prev hash');
  if (prev.length !== 32) throw err('CHECKPOINT_INVALID', 'checkpoint prev hash length');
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
