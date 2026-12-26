// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

import { createHash, timingSafeEqual } from 'node:crypto';

const MAGIC = Buffer.from('RAILWAL1', 'ascii');
const VERSION = 1;
const KIND_RECEIPT = 1;
const HEADER_SIZE = 64;
const TRAILER_SIZE = 32;
const MAX_PAYLOAD = 4096;
const MAX_FRAME = HEADER_SIZE + MAX_PAYLOAD + TRAILER_SIZE;
const DOMAIN = Buffer.from('RAIL-WAL-FRAME-V1', 'ascii');

export class WireError extends Error {
  constructor(code, detail = '') {
    super(detail ? `${code}: ${detail}` : code);
    this.name = 'WireError';
    this.code = code;
  }
}

function asBytes(value, name) {
  if (value instanceof Uint8Array) return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  throw new WireError('INVALID_ARGUMENT', `${name} must be a Uint8Array`);
}

function asUint64(value, name) {
  let big;
  if (typeof value === 'bigint') {
    big = value;
  } else if (Number.isSafeInteger(value)) {
    big = BigInt(value);
  } else {
    throw new WireError('INVALID_ARGUMENT', `${name} must be a safe integer or bigint`);
  }
  if (big < 1n || big > 0xffffffffffffffffn) {
    throw new WireError('INVALID_ARGUMENT', `${name} out of uint64 range`);
  }
  return big;
}

function frameHash(header, payload) {
  return createHash('sha256').update(DOMAIN).update(header).update(payload).digest();
}

export function encodeWalFrame(sequence, prevHash, payload) {
  const seq = asUint64(sequence, 'sequence');
  const prev = asBytes(prevHash, 'prevHash');
  if (prev.length !== 32) throw new WireError('INVALID_ARGUMENT', 'prevHash must be 32 bytes');
  const body = asBytes(payload, 'payload');
  if (body.length < 1 || body.length > MAX_PAYLOAD) {
    throw new WireError('INVALID_ARGUMENT', 'payload length out of bounds');
  }
  const frameLen = HEADER_SIZE + body.length + TRAILER_SIZE;
  const header = Buffer.alloc(HEADER_SIZE);
  MAGIC.copy(header, 0);
  header[8] = VERSION;
  header[9] = KIND_RECEIPT;
  header.writeUInt16LE(0, 10);
  header.writeUInt32LE(frameLen, 12);
  header.writeBigUInt64LE(seq, 16);
  prev.copy(header, 24);
  header.writeUInt32LE(body.length, 56);
  header.writeUInt32LE(0, 60);
  const trailer = frameHash(header, body);
  return Buffer.concat([header, body, trailer]);
}

export function decodeWalFrame(frame, expectedSequence, expectedPrev) {
  const seq = asUint64(expectedSequence, 'expectedSequence');
  const prev = asBytes(expectedPrev, 'expectedPrev');
  if (prev.length !== 32) throw new WireError('INVALID_ARGUMENT', 'expectedPrev must be 32 bytes');
  const bytes = asBytes(frame, 'frame');
  if (bytes.length < HEADER_SIZE) throw new WireError('WAL_TORN_TAIL');
  const header = bytes.subarray(0, HEADER_SIZE);
  if (!header.subarray(0, 8).equals(MAGIC)) throw new WireError('WAL_CORRUPT', 'magic');
  if (header[8] !== VERSION) throw new WireError('WAL_CORRUPT', 'version');
  if (header[9] !== KIND_RECEIPT) throw new WireError('WAL_CORRUPT', 'kind');
  const frameLen = header.readUInt32LE(12);
  if (frameLen > bytes.length) throw new WireError('WAL_TORN_TAIL');
  if (frameLen !== bytes.length) throw new WireError('WAL_CORRUPT', 'frame length');
  if (frameLen > MAX_FRAME || frameLen < HEADER_SIZE + 1 + TRAILER_SIZE) {
    throw new WireError('WAL_CORRUPT', 'frame length bounds');
  }
  if (header.readUInt16LE(10) !== 0) throw new WireError('WAL_CORRUPT', 'flags');
  if (header.readUInt32LE(60) !== 0) throw new WireError('WAL_CORRUPT', 'reserved');
  if (header.readBigUInt64LE(16) !== seq) throw new WireError('WAL_CORRUPT', 'sequence');
  if (!header.subarray(24, 56).equals(prev)) throw new WireError('WAL_CORRUPT', 'previous hash');
  const payloadLen = header.readUInt32LE(56);
  if (payloadLen < 1 || payloadLen > MAX_PAYLOAD) {
    throw new WireError('WAL_CORRUPT', 'payload length bounds');
  }
  if (HEADER_SIZE + payloadLen + TRAILER_SIZE !== frameLen) {
    throw new WireError('WAL_CORRUPT', 'payload length mismatch');
  }
  const payload = bytes.subarray(HEADER_SIZE, HEADER_SIZE + payloadLen);
  const trailer = bytes.subarray(HEADER_SIZE + payloadLen);
  const want = frameHash(header, payload);
  if (trailer.length !== TRAILER_SIZE || !timingSafeEqual(trailer, want)) {
    throw new WireError('WAL_CORRUPT', 'frame hash');
  }
  return {
    sequence: seq,
    prevHash: Buffer.from(prev),
    payload: Buffer.from(payload),
    frameHash: Buffer.from(want),
  };
}

export {
  POLICY2_HEADER_SIZE,
  POLICY2_INDEX_SIZE,
  POLICY2_RULE_SIZE,
  POLICY2_MAX_RULES,
  POLICY2_MAX_PATH_BYTES,
  POLICY2_HARD_CAP_BYTES,
  POLICY2_MAX_LEASE_TTL,
  POLICY2_DEFAULT_LEASE_TTL,
  POLICY2_MAX_ESCROW,
  POLICY2_DEFAULT_MAX_ESCROW,
  POLICY2_MAX_STREAM_BODY,
  POLICY2_RULE_FLAG_REQUIRE_ESCROW,
  policy2Hash,
  encodePolicy2,
  decodePolicy2,
  lookupPolicy2Rule,
} from './policy2.js';
