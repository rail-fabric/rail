// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyWebhookSignature } from '../clearing.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(fs.readFileSync(path.join(here, '../../../../specs/vectors/phase3.json'), 'utf8'));

test('phase3 webhook golden vectors', () => {
  const w = vectors.webhook;
  const secret = Buffer.from(w.secret_hex, 'hex');
  const pub = Buffer.from(w.ed25519_pub_hex, 'hex');
  const body = Buffer.from(w.body, 'utf8');
  assert.equal(verifyWebhookSignature(secret, w.timestamp, body, w.header_v1), true);
  assert.equal(verifyWebhookSignature(secret, w.timestamp, body, w.header_v1_ed25519, pub), true);
  assert.equal(verifyWebhookSignature(null, w.timestamp, body, w.header_v1_ed25519, pub), true);
  assert.equal(verifyWebhookSignature(secret, w.timestamp, Buffer.from(w.tampered_body, 'utf8'), w.header_v1_ed25519, pub), false);
  assert.equal(verifyWebhookSignature(secret, w.tampered_timestamp, body, w.header_v1_ed25519, pub), false);
  assert.equal(verifyWebhookSignature(secret, w.timestamp, body, w.unknown_scheme_header), false);
  assert.equal(verifyWebhookSignature(secret, w.timestamp, body, w.header_v1, pub), false);
  assert.equal(verifyWebhookSignature(Buffer.from('wrong-secret-0123456789abcdef', 'hex'), w.timestamp, body, w.header_v1), false);
});
