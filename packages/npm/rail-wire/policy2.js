// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

// Strict RAILPOL2 indexed policy arena codec (SPEC-007 section 3.5,
// SPEC-013). Wire parity with the Go core/policy2.go implementation.

import { createHash } from 'node:crypto';
import { WireError } from './index.js';

export const POLICY2_HEADER_SIZE = 96;
export const POLICY2_INDEX_SIZE = 16;
export const POLICY2_RULE_SIZE = 80;
export const POLICY2_MAX_RULES = 100000;
export const POLICY2_MAX_PATH_BYTES = 28;
export const POLICY2_HARD_CAP_BYTES =
  POLICY2_HEADER_SIZE + POLICY2_MAX_RULES * (POLICY2_INDEX_SIZE + POLICY2_RULE_SIZE);
export const POLICY2_MAX_LEASE_TTL = 60000;
export const POLICY2_DEFAULT_LEASE_TTL = 5000;
export const POLICY2_MAX_ESCROW = 86400000;
export const POLICY2_DEFAULT_MAX_ESCROW = 900000;
export const POLICY2_MAX_STREAM_BODY = 16 * 1024 * 1024;
export const POLICY2_RULE_FLAG_REQUIRE_ESCROW = 0x0001;
const POLICY2_PREFIX = Buffer.from('RAIL-POLICY-V2', 'ascii');
const POLICY2_MAGIC = Buffer.from('RAILPOL2', 'ascii');
const INT64_MAX = 0x7fffffffffffffffn;

function corrupt(detail) {
  return new WireError('MALFORMED', detail);
}

function invalid(detail) {
  return new WireError('INVALID_ARGUMENT', detail);
}

function asU64(value, name) {
  let big;
  if (typeof value === 'bigint') {
    big = value;
  } else if (Number.isSafeInteger(value)) {
    big = BigInt(value);
  } else {
    throw invalid(`${name} must be a safe integer or bigint`);
  }
  if (big < 0n || big > 0xffffffffffffffffn) {
    throw invalid(`${name} out of uint64 range`);
  }
  return big;
}

function asI64(value, name) {
  const big = asU64(value, name);
  if (big > INT64_MAX) throw invalid(`${name} out of int64 range`);
  return big;
}

function asU32(value, name) {
  const big = asU64(value, name);
  if (big > 0xffffffffn) throw invalid(`${name} out of uint32 range`);
  return Number(big);
}

function asU16(value, name) {
  const big = asU64(value, name);
  if (big > 0xffffn) throw invalid(`${name} out of uint16 range`);
  return Number(big);
}

function validatePathPrefix(path) {
  if (path === undefined || path === null) return '';
  if (typeof path !== 'string') throw invalid('pathPrefix must be a string');
  if (path.length > POLICY2_MAX_PATH_BYTES) throw corrupt('RAILPOL2 rule path');
  if (path.length === 0) return '';
  if (path[0] !== '/') throw corrupt('RAILPOL2 rule path');
  for (let i = 0; i < path.length; i++) {
    const c = path.charCodeAt(i);
    if (c < 0x21 || c > 0x7e || c === 0x23 || c === 0x5c || c === 0x25) {
      throw corrupt('RAILPOL2 rule path byte');
    }
  }
  if (path.includes('..')) throw corrupt('RAILPOL2 rule path segment');
  return path;
}

function validateRuleFields(r) {
  if (r === null || typeof r !== 'object') throw invalid('rule must be an object');
  const resourceId = asU64(r.resourceId ?? r.resource_id, 'resourceId');
  const allowedOps = asU16(r.allowedOps ?? r.allowed_ops ?? 0, 'allowedOps');
  const flags = asU16(r.flags ?? 0, 'flags');
  const maxAmountMinor = asI64(r.maxAmountMinor ?? r.max_amount_minor ?? 0, 'maxAmountMinor');
  const spendLimitMinor = asI64(r.spendLimitMinor ?? r.spend_limit_minor ?? 0, 'spendLimitMinor');
  const rateLimit = asU64(r.rateLimit ?? r.rate_limit ?? 0, 'rateLimit');
  const escrowThresholdMinor = asI64(
    r.escrowThresholdMinor ?? r.escrow_threshold_minor ?? 0,
    'escrowThresholdMinor',
  );
  const allowedMethods = asU32(r.allowedMethods ?? r.allowed_methods ?? 0, 'allowedMethods');
  const maxBodyBytes = asU32(r.maxBodyBytes ?? r.max_body_bytes ?? 0, 'maxBodyBytes');
  const pathPrefix = validatePathPrefix(r.pathPrefix ?? r.path_prefix ?? '');
  if (resourceId === 0n) throw corrupt('RAILPOL2 rule resource id');
  if ((allowedOps & ~0x0007) !== 0) throw corrupt('RAILPOL2 rule ops bits');
  if ((flags & ~POLICY2_RULE_FLAG_REQUIRE_ESCROW) !== 0) throw corrupt('RAILPOL2 rule flags');
  if (maxAmountMinor < 0n || spendLimitMinor < 0n || escrowThresholdMinor < 0n ||
      escrowThresholdMinor > maxAmountMinor) {
    throw corrupt('RAILPOL2 rule amounts');
  }
  if ((allowedMethods & ~0x3e) !== 0) throw corrupt('RAILPOL2 rule methods');
  if (maxBodyBytes > POLICY2_MAX_STREAM_BODY) throw corrupt('RAILPOL2 rule body bound');
  return {
    resourceId,
    allowedOps,
    flags,
    maxAmountMinor,
    spendLimitMinor,
    rateLimit,
    escrowThresholdMinor,
    allowedMethods,
    maxBodyBytes,
    pathPrefix,
  };
}

export function policy2Hash(bytes) {
  if (!(bytes instanceof Uint8Array)) throw invalid('policy bytes must be a Uint8Array');
  return createHash('sha256').update(POLICY2_PREFIX).update(bytes).digest();
}

export function encodePolicy2(policy) {
  if (policy === null || typeof policy !== 'object') throw invalid('policy must be an object');
  const policyEpoch = asU64(policy.policyEpoch ?? policy.policy_epoch, 'policyEpoch');
  const authorityEpoch = asU64(policy.authorityEpoch ?? policy.authority_epoch, 'authorityEpoch');
  const minPolicyEpoch = asU64(policy.minPolicyEpoch ?? policy.min_policy_epoch ?? 0, 'minPolicyEpoch');
  let leaseTtl = asU64(policy.leaseTtl ?? policy.lease_ttl ?? 0, 'leaseTtl');
  let maxEscrowTicks = asU64(policy.maxEscrowTicks ?? policy.max_escrow_ticks ?? 0, 'maxEscrowTicks');
  const defaultAllowedOps = asU16(
    policy.defaultAllowedOps ?? policy.default_allowed_ops ?? 0,
    'defaultAllowedOps',
  );
  if (policyEpoch === 0n || authorityEpoch === 0n) throw corrupt('RAILPOL2 epoch zero');
  if (minPolicyEpoch > policyEpoch) throw corrupt('RAILPOL2 min policy epoch');
  if (leaseTtl === 0n) leaseTtl = BigInt(POLICY2_DEFAULT_LEASE_TTL);
  if (maxEscrowTicks === 0n) maxEscrowTicks = BigInt(POLICY2_DEFAULT_MAX_ESCROW);
  if (leaseTtl < 1n || leaseTtl > BigInt(POLICY2_MAX_LEASE_TTL)) throw corrupt('RAILPOL2 lease ttl');
  if (maxEscrowTicks < 1n || maxEscrowTicks > BigInt(POLICY2_MAX_ESCROW)) {
    throw corrupt('RAILPOL2 max escrow');
  }
  if ((defaultAllowedOps & ~0x0007) !== 0) throw corrupt('RAILPOL2 default ops bits');
  const rawRules = policy.rules;
  if (!Array.isArray(rawRules) || rawRules.length === 0 || rawRules.length > POLICY2_MAX_RULES) {
    throw corrupt('RAILPOL2 rule count');
  }
  const rules = rawRules.map(validateRuleFields);
  for (let i = 0; i < rules.length; i++) {
    if (i > 0 && rules[i].resourceId <= rules[i - 1].resourceId) {
      throw corrupt('RAILPOL2 rules not strictly ascending');
    }
  }
  const total = POLICY2_HEADER_SIZE + rules.length * (POLICY2_INDEX_SIZE + POLICY2_RULE_SIZE);
  const out = Buffer.alloc(total);
  POLICY2_MAGIC.copy(out, 0);
  out[8] = 1;
  out[9] = 1;
  out.writeUInt32LE(rules.length, 12);
  out.writeUInt32LE(POLICY2_HEADER_SIZE, 16);
  const rulesOff = POLICY2_HEADER_SIZE + rules.length * POLICY2_INDEX_SIZE;
  out.writeUInt32LE(rulesOff, 20);
  out.writeBigUInt64LE(policyEpoch, 24);
  out.writeBigUInt64LE(authorityEpoch, 32);
  out.writeBigUInt64LE(minPolicyEpoch, 40);
  out.writeBigUInt64LE(leaseTtl, 48);
  out.writeBigUInt64LE(maxEscrowTicks, 56);
  out.writeUInt16LE(defaultAllowedOps, 64);
  out.writeUInt32LE(total, 68);
  for (let i = 0; i < rules.length; i++) {
    const r = rules[i];
    const ioff = POLICY2_HEADER_SIZE + i * POLICY2_INDEX_SIZE;
    out.writeBigUInt64LE(r.resourceId, ioff);
    out.writeUInt32LE(rulesOff + i * POLICY2_RULE_SIZE, ioff + 8);
    out.writeUInt32LE(POLICY2_RULE_SIZE, ioff + 12);
    const roff = rulesOff + i * POLICY2_RULE_SIZE;
    out.writeBigUInt64LE(r.resourceId, roff);
    out.writeUInt16LE(r.allowedOps, roff + 8);
    out.writeUInt16LE(r.flags, roff + 10);
    out.writeBigUInt64LE(r.maxAmountMinor, roff + 12);
    out.writeBigUInt64LE(r.spendLimitMinor, roff + 20);
    out.writeBigUInt64LE(r.rateLimit, roff + 28);
    out.writeBigUInt64LE(r.escrowThresholdMinor, roff + 36);
    out.writeUInt32LE(r.allowedMethods, roff + 44);
    out.writeUInt32LE(r.maxBodyBytes, roff + 48);
    out.write(r.pathPrefix, roff + 52, 'latin1');
  }
  return out;
}

export function decodePolicy2(bytes) {
  if (!(bytes instanceof Uint8Array)) throw invalid('policy bytes must be a Uint8Array');
  const b = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (b.length > POLICY2_HARD_CAP_BYTES) throw new WireError('RESOURCE_EXHAUSTED', 'policy exceeds RAILPOL2 cap');
  if (b.length < POLICY2_HEADER_SIZE) throw corrupt('RAILPOL2 shorter than header');
  if (!b.subarray(0, 8).equals(POLICY2_MAGIC)) throw corrupt('RAILPOL2 magic');
  if (b[8] !== 1 || b[9] !== 1) throw corrupt('RAILPOL2 version or kind');
  if (b.readUInt16LE(10) !== 0 || b.readUInt16LE(66) !== 0) throw corrupt('RAILPOL2 flags');
  const ruleCount = b.readUInt32LE(12);
  if (ruleCount === 0 || ruleCount > POLICY2_MAX_RULES) throw corrupt('RAILPOL2 rule count');
  const indexOff = b.readUInt32LE(16);
  const rulesOff = b.readUInt32LE(20);
  const total = b.readUInt32LE(68);
  if (total !== b.length) throw corrupt('RAILPOL2 total length');
  const wantIndex = POLICY2_HEADER_SIZE;
  const wantRules = wantIndex + ruleCount * POLICY2_INDEX_SIZE;
  if (indexOff !== wantIndex || rulesOff !== wantRules ||
      b.length !== wantRules + ruleCount * POLICY2_RULE_SIZE) {
    throw corrupt('RAILPOL2 section offsets');
  }
  for (let i = 72; i < 96; i++) if (b[i] !== 0) throw corrupt('RAILPOL2 reserved nonzero');
  const policyEpoch = b.readBigUInt64LE(24);
  const authorityEpoch = b.readBigUInt64LE(32);
  const minPolicyEpoch = b.readBigUInt64LE(40);
  const leaseTtl = b.readBigUInt64LE(48);
  const maxEscrowTicks = b.readBigUInt64LE(56);
  const defaultAllowedOps = b.readUInt16LE(64);
  if (policyEpoch === 0n || authorityEpoch === 0n) throw corrupt('RAILPOL2 epoch zero');
  if (minPolicyEpoch > policyEpoch) throw corrupt('RAILPOL2 min policy epoch');
  if (leaseTtl < 1n || leaseTtl > BigInt(POLICY2_MAX_LEASE_TTL)) throw corrupt('RAILPOL2 lease ttl');
  if (maxEscrowTicks < 1n || maxEscrowTicks > BigInt(POLICY2_MAX_ESCROW)) {
    throw corrupt('RAILPOL2 max escrow');
  }
  if ((defaultAllowedOps & ~0x0007) !== 0) throw corrupt('RAILPOL2 default ops bits');
  const rules = [];
  const index = [];
  let prev = 0n;
  for (let i = 0; i < ruleCount; i++) {
    const ioff = wantIndex + i * POLICY2_INDEX_SIZE;
    const idx = {
      resourceId: b.readBigUInt64LE(ioff),
      offset: b.readUInt32LE(ioff + 8),
      length: b.readUInt32LE(ioff + 12),
    };
    const ro = wantRules + i * POLICY2_RULE_SIZE;
    if (idx.offset !== ro || idx.length !== POLICY2_RULE_SIZE) throw corrupt('RAILPOL2 index entry');
    if (i > 0 && idx.resourceId <= prev) throw corrupt('RAILPOL2 index not ascending');
    const resourceId = b.readBigUInt64LE(ro);
    const allowedOps = b.readUInt16LE(ro + 8);
    const flags = b.readUInt16LE(ro + 10);
    const maxAmountRaw = b.readBigUInt64LE(ro + 12);
    const spendRaw = b.readBigUInt64LE(ro + 20);
    const rateLimit = b.readBigUInt64LE(ro + 28);
    const escrowRaw = b.readBigUInt64LE(ro + 36);
    const allowedMethods = b.readUInt32LE(ro + 44);
    const maxBodyBytes = b.readUInt32LE(ro + 48);
    if (resourceId !== idx.resourceId || resourceId === 0n) throw corrupt('RAILPOL2 rule resource id');
    if ((allowedOps & ~0x0007) !== 0) throw corrupt('RAILPOL2 rule ops bits');
    if ((flags & ~POLICY2_RULE_FLAG_REQUIRE_ESCROW) !== 0) throw corrupt('RAILPOL2 rule flags');
    if (maxAmountRaw > INT64_MAX || spendRaw > INT64_MAX || escrowRaw > INT64_MAX ||
        escrowRaw > maxAmountRaw) {
      throw corrupt('RAILPOL2 rule amounts');
    }
    if ((allowedMethods & ~0x3e) !== 0) throw corrupt('RAILPOL2 rule methods');
    if (maxBodyBytes > POLICY2_MAX_STREAM_BODY) throw corrupt('RAILPOL2 rule body bound');
    const pathBytes = b.subarray(ro + 52, ro + 80);
    let end = 0;
    while (end < pathBytes.length && pathBytes[end] !== 0) end++;
    for (let j = end; j < pathBytes.length; j++) {
      if (pathBytes[j] !== 0) throw corrupt('RAILPOL2 path padding');
    }
    let pathPrefix = '';
    if (end > 0) {
      pathPrefix = pathBytes.subarray(0, end).toString('latin1');
      if (pathPrefix[0] !== '/') throw corrupt('RAILPOL2 path prefix');
      for (let j = 0; j < pathPrefix.length; j++) {
        const c = pathPrefix.charCodeAt(j);
        if (c < 0x21 || c > 0x7e || c === 0x23 || c === 0x5c || c === 0x25) {
          throw corrupt('RAILPOL2 path byte');
        }
      }
      if (pathPrefix.includes('..')) throw corrupt('RAILPOL2 path segment');
    }
    index.push(idx);
    rules.push({
      resourceId,
      allowedOps,
      flags,
      maxAmountMinor: maxAmountRaw,
      spendLimitMinor: spendRaw,
      rateLimit,
      escrowThresholdMinor: escrowRaw,
      allowedMethods,
      maxBodyBytes,
      pathPrefix,
    });
    prev = resourceId;
  }
  return {
    policyEpoch,
    authorityEpoch,
    minPolicyEpoch,
    leaseTtl,
    maxEscrowTicks,
    defaultAllowedOps,
    ruleCount,
    rules,
    index,
    hash: policy2Hash(b),
  };
}

export function lookupPolicy2Rule(policy, resourceId) {
  if (!policy || !Array.isArray(policy.rules)) throw invalid('decoded policy required');
  const id = typeof resourceId === 'bigint' ? resourceId : BigInt(resourceId);
  let lo = 0;
  let hi = policy.rules.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const cur = policy.rules[mid].resourceId;
    if (cur === id) return policy.rules[mid];
    if (cur < id) lo = mid + 1;
    else hi = mid - 1;
  }
  return null;
}
