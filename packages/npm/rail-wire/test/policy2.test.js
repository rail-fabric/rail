// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  encodePolicy2,
  decodePolicy2,
  policy2Hash,
  lookupPolicy2Rule,
  WireError,
  POLICY2_HEADER_SIZE,
  POLICY2_RULE_SIZE,
  POLICY2_RULE_FLAG_REQUIRE_ESCROW,
} from '../index.js';

// Reference fixture shared with Go core/policy2_test and Rust policy2.rs.
const FIXTURE_HASH = '51b3ae78cdc6c333d1aeb8d40b42b6005d86d3e614763a2e2a02322745725f6e';

export function fixturePolicy() {
  const rules = [];
  for (let i = 1; i <= 65; i++) {
    rules.push({
      resourceId: i,
      allowedOps: 7,
      flags: i % 2 === 0 ? POLICY2_RULE_FLAG_REQUIRE_ESCROW : 0,
      maxAmountMinor: 1000 + i,
      spendLimitMinor: 100000,
      rateLimit: 100 + i,
      escrowThresholdMinor: 500,
      allowedMethods: 0x3e,
      maxBodyBytes: 1024 * i,
      pathPrefix: `/v1/resource/${i}`,
    });
  }
  return {
    policyEpoch: 7,
    authorityEpoch: 3,
    minPolicyEpoch: 2,
    leaseTtl: 5000,
    maxEscrowTicks: 900000,
    defaultAllowedOps: 0,
    rules,
  };
}

test('RAILPOL2 65-rule fixture matches Go reference hash', () => {
  const bytes = encodePolicy2(fixturePolicy());
  assert.equal(bytes.length, POLICY2_HEADER_SIZE + 65 * (16 + POLICY2_RULE_SIZE));
  assert.equal(Buffer.from(bytes.subarray(0, 8)).toString('ascii'), 'RAILPOL2');
  assert.equal(Buffer.from(policy2Hash(bytes)).toString('hex'), FIXTURE_HASH);
  const decoded = decodePolicy2(bytes);
  assert.equal(decoded.ruleCount, 65);
  assert.equal(decoded.policyEpoch, 7n);
  assert.equal(decoded.authorityEpoch, 3n);
  assert.equal(decoded.minPolicyEpoch, 2n);
  assert.equal(decoded.leaseTtl, 5000n);
  assert.equal(decoded.maxEscrowTicks, 900000n);
  assert.equal(Buffer.from(decoded.hash).toString('hex'), FIXTURE_HASH);
  assert.equal(decoded.rules[0].pathPrefix, '/v1/resource/1');
  assert.equal(decoded.rules[64].resourceId, 65n);
  assert.equal(decoded.rules[64].pathPrefix, '/v1/resource/65');
  assert.equal(decoded.rules[1].flags, POLICY2_RULE_FLAG_REQUIRE_ESCROW);
  assert.equal(decoded.rules[1].escrowThresholdMinor, 500n);
  assert.equal(decoded.index.length, 65);
  assert.equal(lookupPolicy2Rule(decoded, 42).pathPrefix, '/v1/resource/42');
  assert.equal(lookupPolicy2Rule(decoded, 99), null);
});

test('RAILPOL2 rejects malformed arenas and boundary violations', () => {
  const bytes = Buffer.from(encodePolicy2(fixturePolicy()));
  for (const pos of [0, 8, 9, 10, 12, 16, 20, 68, 72, 96, 112, bytes.length - 1]) {
    const bad = Buffer.from(bytes);
    bad[pos] ^= 1;
    assert.throws(() => decodePolicy2(bad), WireError, `position ${pos}`);
  }
  assert.throws(() => decodePolicy2(bytes.subarray(0, 10)), WireError);
  assert.throws(() => decodePolicy2(Buffer.concat([bytes, Buffer.from([0])])), WireError);
  assert.throws(() => encodePolicy2({ ...fixturePolicy(), rules: [] }), WireError);
  const dup = fixturePolicy();
  dup.rules[1].resourceId = 1;
  assert.throws(() => encodePolicy2(dup), WireError);
  const badOps = fixturePolicy();
  badOps.rules[0].allowedOps = 8;
  assert.throws(() => encodePolicy2(badOps), WireError);
  const badPath = fixturePolicy();
  badPath.rules[0].pathPrefix = '/v1/../etc';
  assert.throws(() => encodePolicy2(badPath), WireError);
  const badAmount = fixturePolicy();
  badAmount.rules[0].escrowThresholdMinor = 5000;
  assert.throws(() => encodePolicy2(badAmount), WireError);
  const longPath = fixturePolicy();
  longPath.rules[0].pathPrefix = '/12345678901234567890123456789';
  assert.throws(() => encodePolicy2(longPath), WireError);
});
