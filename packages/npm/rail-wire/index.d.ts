// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

export class WireError extends Error {
  code: string;
  constructor(code: string, detail?: string);
}

export interface DecodedFrame {
  sequence: bigint;
  prevHash: Uint8Array;
  payload: Uint8Array;
  frameHash: Uint8Array;
}

export function encodeWalFrame(
  sequence: number | bigint,
  prevHash: Uint8Array,
  payload: Uint8Array,
): Uint8Array;

export function decodeWalFrame(
  frame: Uint8Array,
  expectedSequence: number | bigint,
  expectedPrev: Uint8Array,
): DecodedFrame;

export const POLICY2_HEADER_SIZE: number;
export const POLICY2_INDEX_SIZE: number;
export const POLICY2_RULE_SIZE: number;
export const POLICY2_MAX_RULES: number;
export const POLICY2_MAX_PATH_BYTES: number;
export const POLICY2_HARD_CAP_BYTES: number;
export const POLICY2_MAX_LEASE_TTL: number;
export const POLICY2_DEFAULT_LEASE_TTL: number;
export const POLICY2_MAX_ESCROW: number;
export const POLICY2_DEFAULT_MAX_ESCROW: number;
export const POLICY2_MAX_STREAM_BODY: number;
export const POLICY2_RULE_FLAG_REQUIRE_ESCROW: number;

export interface Policy2RuleInput {
  resourceId: number | bigint;
  allowedOps?: number;
  flags?: number;
  maxAmountMinor?: number | bigint;
  spendLimitMinor?: number | bigint;
  rateLimit?: number | bigint;
  escrowThresholdMinor?: number | bigint;
  allowedMethods?: number;
  maxBodyBytes?: number;
  pathPrefix?: string;
}

export interface Policy2Rule {
  resourceId: bigint;
  allowedOps: number;
  flags: number;
  maxAmountMinor: bigint;
  spendLimitMinor: bigint;
  rateLimit: bigint;
  escrowThresholdMinor: bigint;
  allowedMethods: number;
  maxBodyBytes: number;
  pathPrefix: string;
}

export interface Policy2IndexEntry {
  resourceId: bigint;
  offset: number;
  length: number;
}

export interface DecodedPolicy2 {
  policyEpoch: bigint;
  authorityEpoch: bigint;
  minPolicyEpoch: bigint;
  leaseTtl: bigint;
  maxEscrowTicks: bigint;
  defaultAllowedOps: number;
  ruleCount: number;
  rules: Policy2Rule[];
  index: Policy2IndexEntry[];
  hash: Uint8Array;
}

export function policy2Hash(bytes: Uint8Array): Uint8Array;

export function encodePolicy2(policy: {
  policyEpoch: number | bigint;
  authorityEpoch: number | bigint;
  minPolicyEpoch?: number | bigint;
  leaseTtl?: number | bigint;
  maxEscrowTicks?: number | bigint;
  defaultAllowedOps?: number;
  rules: Policy2RuleInput[];
}): Uint8Array;

export function decodePolicy2(bytes: Uint8Array): DecodedPolicy2;

export function lookupPolicy2Rule(policy: DecodedPolicy2, resourceId: number | bigint): Policy2Rule | null;
