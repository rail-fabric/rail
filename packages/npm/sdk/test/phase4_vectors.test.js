// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { actionDigest, parseEnvelope } from '../index.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const load = (name) => JSON.parse(fs.readFileSync(path.join(here, '../../../../specs/vectors', name), 'utf8'));

function containsBytes(body, pat) {
  if (!pat) return false;
  return Buffer.from(body).indexOf(Buffer.from(pat)) >= 0;
}

function checkGuard(rule, contentType, body, canaryTokens = []) {
  if (rule.max_request_bytes && Buffer.byteLength(body) > rule.max_request_bytes) return 'max_request_bytes';
  if (rule.allowed_content_types) {
    const ct = (contentType || '').split(';')[0].trim().toLowerCase();
    const allowed = rule.allowed_content_types.split(',').map((s) => s.trim().toLowerCase());
    if (!ct || !allowed.includes(ct)) return 'allowed_content_types';
  }
  if (rule.deny_body_patterns) {
    for (const p of rule.deny_body_patterns.split('\n')) {
      if (p && containsBytes(body, p)) return 'deny_body_patterns';
    }
  }
  for (const token of canaryTokens) {
    if (token && containsBytes(body, token)) return 'canary_token';
  }
  return null;
}

function scrub(values, input) {
  let out = input;
  for (const v of values) {
    if (!v) continue;
    out = out.split(v).join('[REDACTED]');
  }
  return out;
}

test('phase1 envelope golden vector', () => {
  const v = load('phase1.json');
  const env = Buffer.from(v.envelope.hex, 'hex');
  assert.equal(actionDigest(env).toString('hex'), v.envelope.action_digest);
  const parsed = parseEnvelope(env);
  assert.equal(Number(parsed.sequence), v.envelope.sequence);
  assert.equal(Number(parsed.resourceId), v.envelope.resource_id);
  assert.equal(Number(parsed.amountMinor), v.envelope.amount_minor);
  assert.equal(parsed.payload.toString(), v.envelope.payload);
});

test('phase4 egress guard and scrub golden vectors', () => {
  const v = load('phase4.json');
  for (const tc of v.egress_guard) {
    const got = checkGuard(tc.rule, tc.content_type, tc.body, tc.canary_tokens || []);
    assert.equal(got !== null, tc.expect.blocked, tc.name);
    if (tc.expect.detail) assert.equal(got, tc.expect.detail, tc.name);
  }
  for (const tc of v.scrub) {
    assert.equal(scrub(tc.values, tc.input), tc.output, tc.name);
  }
});
