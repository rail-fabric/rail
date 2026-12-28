// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

export class SdkError extends Error {
  code: string;
  detail: string;
  reasonCode?: number;
  requestId?: number | bigint;
  constructor(code: string, detail?: string, reasonCode?: number);
  toJSON(): { code: string; detail: string; reasonCode?: number };
}

export interface SuitePolicy {
  allowAlg8?: boolean;
  allowAlg19?: boolean;
  allowAlg49?: boolean;
  requireHybrid?: boolean;
}

export function defaultSuitePolicy(): Required<SuitePolicy>;

export interface KeySet {
  ed25519: Uint8Array;
  mldsa65?: Uint8Array;
}

export const MLDSA65_PUBLIC_KEY_BYTES: number;
export const MLDSA65_SIGNATURE_BYTES: number;
export function mldsa65Verify(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): boolean;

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
  publicKey: Uint8Array | KeySet,
  policy?: SuitePolicy,
): Uint8Array;

export function verifyInclusionBatch(
  entries: Uint8Array[],
  receipts: Uint8Array[],
  publicKey: Uint8Array | KeySet,
  policy?: SuitePolicy,
): Uint8Array[];

export function verifyConsistencyReceipt(
  receiptBytes: Uint8Array,
  oldRoot: Uint8Array,
  newRoot: Uint8Array,
  publicKey: Uint8Array | KeySet,
  policy?: SuitePolicy,
): void;

export interface CheckpointBody {
  treeSize: bigint;
  rootHash: Uint8Array;
  logTimestamp: bigint;
  prevCheckpointHash: Uint8Array;
  epoch: bigint;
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

// ---------------------------------------------------------------------------
// SPEC-006 §3.6 ergonomic helpers.
// ---------------------------------------------------------------------------

export const REASON_NAMES: readonly string[];
export function reasonName(code: number): string;
export const RAIL_EXEC_SECRET_ID: Uint8Array;
export function canonicalJson(value: unknown): string;

export interface EgressHeader {
  name: string;
  value: string;
}

export type EgressHeaders = EgressHeader[] | Record<string, string>;
export type EgressMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 1 | 2 | 3 | 4 | 5;

export interface EgressRequestInput {
  method: EgressMethod;
  scheme?: number;
  host: string;
  port?: number;
  path: string;
  headers?: EgressHeaders;
  body?: Uint8Array | string;
  workloadId: Uint8Array | string;
  secretId: Uint8Array | string;
  idempotencyKey: Uint8Array | string;
  requestDigest: Uint8Array | string;
}

export interface DecodedEgressRequest {
  method: string;
  methodCode: number;
  scheme: number;
  host: string;
  port: number;
  path: string;
  headers: EgressHeader[];
  body: Uint8Array;
  workloadId: Uint8Array;
  secretId: Uint8Array;
  idempotencyKey: Uint8Array;
  requestDigest: Uint8Array;
}

export interface EgressResponseInput {
  status: number;
  headers?: EgressHeaders;
  body?: Uint8Array | string;
}

export interface EgressResponseResult {
  status: number;
  headers: EgressHeader[];
  body: Uint8Array;
}

export function encodeEgressRequest(req: EgressRequestInput): Uint8Array;
export function decodeEgressRequest(bytes: Uint8Array): DecodedEgressRequest;
export function encodeEgressResponse(resp: EgressResponseInput): Uint8Array;
export function decodeEgressResponse(bytes: Uint8Array): EgressResponseResult;

export interface RailHealth {
  version: number;
  memoryLocked: boolean;
  secrets: number;
  leases: number;
}

export interface RailFetchInit {
  method?: EgressMethod;
  headers?: EgressHeaders;
  body?: Uint8Array | string;
  leaseToken: Uint8Array;
  secretId?: Uint8Array | string;
  idempotencyKey?: Uint8Array | string;
  requestDigest?: Uint8Array | string;
  requestId?: number | bigint;
}

export interface RailToolOptions {
  resourceId: number | bigint;
  opcode?: number;
  flags?: number;
  policyEpoch?: number | bigint;
  fencingToken?: number | bigint;
  sequence?: number | bigint;
  amountMinor?: number | bigint;
  idempotencyKey?: Uint8Array | string;
  handler?: (args: any) => any | Promise<any>;
}

export interface ToolCall<T = undefined> {
  result?: T;
  envelope: Uint8Array;
  actionDigest: Uint8Array;
}

export interface RailClient {
  health(requestId?: number | bigint): Promise<RailHealth>;
  call(
    op: number,
    requestId?: number | bigint,
    payload?: Uint8Array,
  ): Promise<DecodedCustodianFrame>;
  fetch(url: string, init?: RailFetchInit): Promise<EgressResponseResult>;
  callTool<T = undefined>(
    name: string,
    args: unknown,
    options?: RailToolOptions,
  ): Promise<ToolCall<T>>;
  close(): void;
}

export interface CreateRailOptions {
  socketPath: string;
  workloadId: Uint8Array | string;
  timeoutMs?: number;
}

export function createRail(options: CreateRailOptions): RailClient;

export interface WrapToolOptions extends RailToolOptions {
  workloadId: Uint8Array | string;
}

export function wrapTool<T = unknown>(
  name: string,
  handler: (args: any) => T | Promise<T>,
  options: WrapToolOptions,
): (args: any) => Promise<{ result: T; envelope: Uint8Array; actionDigest: Uint8Array }>;

// ---------------------------------------------------------------------------
// SPEC-009 request-bound clearing receipts and trust bundles.
// ---------------------------------------------------------------------------

export interface ClearingStatement {
  version: number;
  resourceId: bigint;
  method: number;
  scheme: number;
  host: string;
  port: number;
  path: string;
  headersDigest: Uint8Array;
  contentDigest: Uint8Array;
  bodyLen: bigint;
  actionDigest: Uint8Array;
  policyHash: Uint8Array;
  workloadId: Uint8Array;
  idempotencyKey: Uint8Array;
  fencingToken: bigint;
  policyEpoch: bigint;
  authorityEpoch: bigint;
  attestationLevel: number;
  attestationMeasurement: Uint8Array;
  attestationResultDigest: Uint8Array;
  credentialHeader: string;
  escrowApprovalDigest: Uint8Array;
  requestDigest: Uint8Array;
  requestBindingDigest: Uint8Array;
  issuedAtMs: bigint;
  expMs: bigint;
  extension?: Record<string, string>;
  extDecision?: string | null;
  extEscrowResolution?: string | null;
  extParentLeaseId?: string | null;
  extDelegationDepth?: number;
  extLeaseId?: string | null;
}

export interface VerifiedClearingReceipt {
  statement: ClearingStatement;
  payload: Uint8Array;
  receiptId: Uint8Array;
  hybrid: boolean;
}

export interface ClearingTrustKeys {
  logPublicKey: Uint8Array;
  mldsa65PublicKey: Uint8Array | null;
  policyHash: Uint8Array;
  credentialHeader: string;
  epochs: Map<number, { quorum: number; witnessPubs: Uint8Array[] }>;
  attestationLevels: Set<string>;
  measurements: Uint8Array[];
  escrowRequired: boolean;
  escrowApprovers: Uint8Array[];
}

export function canonicalClearingHeadersDigest(headers: unknown, credentialHeader?: string): Uint8Array;
export function clearingMethodCode(method: string | number): number;
export function canonicalRequestBindingDigest(
  method: string | number,
  scheme: number,
  host: string,
  port: number,
  path: string,
  headersDigest: Uint8Array,
  contentDigest: Uint8Array,
  bodyLen: bigint | number,
): Uint8Array;
export function requestBindingDigest(req: {
  method: string | number;
  scheme?: number;
  host: string;
  port?: number;
  path?: string;
  headers?: unknown;
  body?: Uint8Array | string;
  credentialHeader?: string;
}): Uint8Array;
export function formatContentDigest(digest: Uint8Array): string;
export function parseContentDigest(value: string): Uint8Array;
export function decodeClearingStatement(bytes: Uint8Array): ClearingStatement;
export function verifyClearingReceipt(
  receiptBytes: Uint8Array,
  publicKey: Uint8Array | { ed25519: Uint8Array; mldsa65?: Uint8Array | null },
  policy?: { requireHybrid?: boolean },
): VerifiedClearingReceipt;
export function verifyTrustBundle(
  bundleRaw: string | Uint8Array | Record<string, unknown>,
  pinnedEdPublicKey?: Uint8Array | null,
  pinnedMldsaPublicKey?: Uint8Array | null,
): ClearingTrustKeys;
export function verifyClearingRequestDigestHeaders(
  receiptHeader: string,
  contentDigestHeader: string,
  req: {
    method: string;
    host: string;
    path: string;
    headers: unknown;
    body: Uint8Array | string;
    trust: ClearingTrustKeys;
    requireHybrid?: boolean;
    allowClassicalDowngrade?: boolean;
    requireHardware?: boolean;
    requireEscrow?: boolean;
  },
): {
  statement: ClearingStatement;
  receiptId: Uint8Array;
  hybrid: boolean;
  bindingDigest: Uint8Array;
  bodyDigest: Uint8Array;
};

export function verifyWebhookSignature(
  secret: Uint8Array | string | null,
  timestamp: string,
  body: Uint8Array | string,
  signatureHeader: string,
  edPublicKey?: Uint8Array | null,
): boolean;
