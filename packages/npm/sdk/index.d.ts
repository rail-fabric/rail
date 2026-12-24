// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

export class SdkError extends Error {
  code: string;
  constructor(code: string, detail?: string);
}

export interface SuitePolicy {
  allowAlg8?: boolean;
  allowAlg19?: boolean;
}

export function defaultSuitePolicy(): Required<SuitePolicy>;

export interface DecodedWalFrame {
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
): DecodedWalFrame;

export interface Envelope {
  opcode: number;
  flags: number;
  payloadLen: number;
  policyEpoch: bigint;
  fencingToken: bigint;
  sequence: bigint;
  amountMinor: bigint;
  workloadId: Uint8Array;
  resourceId: bigint;
  idempotencyKey: Uint8Array;
  requestDigest: Uint8Array;
  payload: Uint8Array;
  totalLen: number;
}

export function actionDigest(envelope: Uint8Array): Uint8Array;

export function buildEnvelope(
  opcode: number,
  flags: number,
  policyEpoch: number | bigint,
  fencingToken: number | bigint,
  sequence: number | bigint,
  amountMinor: number | bigint,
  workloadId: Uint8Array,
  resourceId: number | bigint,
  idempotencyKey: Uint8Array,
  payload: Uint8Array,
): Uint8Array;

export function parseEnvelope(bytes: Uint8Array): Envelope;

export interface ReceiptEntry {
  prevEntryHash: Uint8Array;
  sequence: number | bigint;
  actionDigest: Uint8Array;
  decisionDigest: Uint8Array;
  policyHash: Uint8Array;
  fencingToken: number | bigint;
  idempotencyKey: Uint8Array;
  authorityEpoch: number | bigint;
  outcomeCode: number;
}

export interface DecodedReceiptEntry {
  prevEntryHash: Uint8Array;
  sequence: bigint;
  actionDigest: Uint8Array;
  decisionDigest: Uint8Array;
  policyHash: Uint8Array;
  fencingToken: bigint;
  idempotencyKey: Uint8Array;
  authorityEpoch: bigint;
  outcomeCode: number;
}

export function encodeReceiptEntry(entry: ReceiptEntry): Uint8Array;
export function decodeReceiptEntry(bytes: Uint8Array): DecodedReceiptEntry;

export function leafHash(entry: Uint8Array): Uint8Array;

export function computeInclusionRoot(
  leafHash: Uint8Array,
  leafIndex: number | bigint,
  treeSize: number | bigint,
  path: Uint8Array[],
): Uint8Array;

export function verifyInclusion(
  leafHash: Uint8Array,
  leafIndex: number | bigint,
  treeSize: number | bigint,
  path: Uint8Array[],
  root: Uint8Array,
): void;

export function verifyConsistency(
  oldSize: number | bigint,
  newSize: number | bigint,
  oldRoot: Uint8Array,
  newRoot: Uint8Array,
  path: Uint8Array[],
): void;

export function verifyInclusionReceipt(
  receiptBytes: Uint8Array,
  entryCbor: Uint8Array,
  publicKey: Uint8Array,
  policy?: SuitePolicy,
): Uint8Array;

export function verifyConsistencyReceipt(
  receiptBytes: Uint8Array,
  oldRoot: Uint8Array,
  newRoot: Uint8Array,
  publicKey: Uint8Array,
  policy?: SuitePolicy,
): void;

export interface CheckpointBody {
  treeSize: bigint;
  rootHash: Uint8Array;
  logTimestamp: bigint;
  prevCheckpointHash: Uint8Array;
}

export function decodeCheckpointBody(bytes: Uint8Array): CheckpointBody;

export function verifyCheckpointBundle(
  bundleRaw: Uint8Array,
  bodyRaw: Uint8Array,
  logPublic: Uint8Array,
  witnesses: Uint8Array[],
  policy?: SuitePolicy,
): void;

export interface CustodianFrame {
  kind: number;
  op: number;
  requestId: number | bigint;
  reason?: number;
  status?: number;
  workloadId?: Uint8Array;
  payload?: Uint8Array;
}

export interface DecodedCustodianFrame {
  kind: number;
  op: number;
  requestId: bigint;
  reason: number;
  status: number;
  workloadId: Uint8Array;
  payload: Uint8Array;
}

export const CIP_KIND_REQUEST: number;
export const CIP_KIND_RESPONSE: number;
export const CIP_OP_CHALLENGE: number;
export const CIP_OP_ISSUE_LEASE: number;
export const CIP_OP_JIT_CALL: number;
export const CIP_OP_ROTATE_SECRET: number;
export const CIP_OP_HEALTH: number;
export const CIP_STATUS_OK: number;
export const CIP_STATUS_DENIED: number;

export function encodeCustodianFrame(frame: CustodianFrame): Uint8Array;
export function decodeCustodianFrame(bytes: Uint8Array): DecodedCustodianFrame;

export interface CustodianClientOptions {
  timeoutMs?: number;
}

export class CustodianClient {
  readonly socketPath: string;
  readonly timeoutMs: number;
  constructor(socketPath: string, options?: CustodianClientOptions);
  health(requestId?: number | bigint): Promise<DecodedCustodianFrame>;
  call(
    op: number,
    requestId: number | bigint,
    workloadId: Uint8Array,
    payload?: Uint8Array,
  ): Promise<DecodedCustodianFrame>;
  close(): void;
}
