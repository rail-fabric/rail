// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

import test from 'node:test';
import assert from 'node:assert/strict';
import { canonicalClearingHeadersDigest, SdkError } from '../index.js';

test('clearing header trim is linear and preserves interior whitespace', () => {
  const base = canonicalClearingHeadersDigest({ 'X-Test': 'abc def' });
  const padded = canonicalClearingHeadersDigest({ 'X-Test': ' \t abc def \t  ' });
  assert.deepEqual(Buffer.from(padded), Buffer.from(base));
  const longWs = ' '.repeat(200000) + 'x' + '\t'.repeat(200000);
  const trimmed = canonicalClearingHeadersDigest({ 'X-Test': longWs });
  const single = canonicalClearingHeadersDigest({ 'X-Test': 'x' });
  assert.deepEqual(Buffer.from(trimmed), Buffer.from(single));
  assert.throws(() => canonicalClearingHeadersDigest({ 'X-Test': 'a'.repeat(1025) }), (err) => err instanceof SdkError && err.code === 'INVALID_ARGUMENT');
});
