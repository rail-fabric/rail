// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

import test from 'node:test';
import assert from 'node:assert/strict';
import { encodeWalFrame, decodeWalFrame, WireError } from '../index.js';

const prev = (seed) => new Uint8Array(32).fill(seed);
const payload = new TextEncoder().encode('rail-wire');

test('round trip and canonical layout', () => {
  const frame = encodeWalFrame(7, prev(0x11), payload);
  assert.equal(Buffer.from(frame.subarray(0, 8)).toString('ascii'), 'RAILWAL1');
  assert.equal(frame[8], 1);
  assert.equal(frame[9], 1);
  assert.equal(frame.length, 64 + payload.length + 32);
  assert.equal(Buffer.from(frame).readUInt32LE(12), frame.length);
  const decoded = decodeWalFrame(frame, 7, prev(0x11));
  assert.equal(decoded.sequence, 7n);
  assert.deepEqual(decoded.payload, Buffer.from(payload));
  assert.equal(decoded.frameHash.length, 32);
});

test('rejects every tamper', () => {
  const base = Buffer.from(encodeWalFrame(1, prev(0), payload));
  for (const pos of [0, 8, 9, 10, 12, 16, 24, 56, 60, 64, base.length - 1]) {
    const bad = Buffer.from(base);
    bad[pos] ^= 1;
    assert.throws(() => decodeWalFrame(bad, 1, prev(0)), WireError, `position ${pos}`);
  }
});

test('torn tail and chain rules', () => {
  const base = Buffer.from(encodeWalFrame(1, prev(0), payload));
  assert.throws(() => decodeWalFrame(base.subarray(0, 10), 1, prev(0)), (err) => err.code === 'WAL_TORN_TAIL');
  assert.throws(() => decodeWalFrame(base.subarray(0, base.length - 1), 1, prev(0)), (err) => err.code === 'WAL_TORN_TAIL');
  assert.throws(() => decodeWalFrame(base, 2, prev(0)), (err) => err.code === 'WAL_CORRUPT' && err.message.includes('sequence'));
  assert.throws(() => decodeWalFrame(base, 1, prev(1)), (err) => err.code === 'WAL_CORRUPT' && err.message.includes('previous hash'));
});

test('bounds and reserved', () => {
  assert.throws(() => encodeWalFrame(0, prev(0), payload), WireError);
  assert.throws(() => encodeWalFrame(1, prev(0), new Uint8Array(0)), WireError);
  assert.throws(() => encodeWalFrame(1, prev(0), new Uint8Array(4097)), WireError);
  const flags = Buffer.from(encodeWalFrame(1, prev(0), payload));
  flags[10] = 1;
  assert.throws(() => decodeWalFrame(flags, 1, prev(0)), (err) => err.message.includes('flags'));
  const reserved = Buffer.from(encodeWalFrame(1, prev(0), payload));
  reserved[60] = 1;
  assert.throws(() => decodeWalFrame(reserved, 1, prev(0)), (err) => err.message.includes('reserved'));
});
