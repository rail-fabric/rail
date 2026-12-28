// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

export class RailClearingError extends Error {
  code: string;
  detail: string;
  status: number;
  constructor(code: string, detail?: string, status?: number);
}

export interface RailClearingStatement {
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
}

export interface RailVerifiedClearing {
  statement: RailClearingStatement;
  receiptId: Uint8Array;
  hybrid: boolean;
  bindingDigest: Uint8Array;
  bodyDigest: Uint8Array;
}

export interface RailClearingMiddlewareOptions {
  trust: unknown;
  requireHybrid?: boolean;
  allowClassicalDowngrade?: boolean;
  requireHardware?: boolean;
  requireEscrow?: boolean;
  replayWindowMs?: number;
  maxBodyBytes?: number;
  now?: () => number;
  getBody?: (req: unknown) => Buffer | string | Promise<Buffer | string>;
  onDeny?: (res: unknown, err: RailClearingError) => void;
  pinnedLogPublicKey?: Uint8Array | null;
  pinnedMldsaPublicKey?: Uint8Array | null;
}

export function createReplayGuard(options?: { windowMs?: number; maxEntries?: number; now?: () => number }): {
  check(statement: RailClearingStatement, receiptId: Uint8Array): void;
  size(): number;
};

export function assertClearingReceiptLifetime(statement: RailClearingStatement, nowMs?: number, windowMs?: number): void;

export function verifyClearingRequest(req: {
  method: string;
  host: string;
  path?: string;
  headers: unknown;
  body: Buffer | Uint8Array | string;
  trust: unknown;
  requireHybrid?: boolean;
  allowClassicalDowngrade?: boolean;
  requireHardware?: boolean;
  requireEscrow?: boolean;
  pinnedLogPublicKey?: Uint8Array | null;
  pinnedMldsaPublicKey?: Uint8Array | null;
  nowMs?: number;
  now?: () => number;
  replayWindowMs?: number;
}): RailVerifiedClearing;

export function createClearingMiddleware(options: RailClearingMiddlewareOptions): (
  req: any,
  res: any,
  next?: () => unknown,
) => Promise<unknown>;

export function withRailClearing(
  handler: (request: Request, clearing: RailVerifiedClearing, ...args: unknown[]) => unknown,
  options: RailClearingMiddlewareOptions,
): (request: Request, ...args: unknown[]) => Promise<Response>;

export { verifyWebhookSignature } from './index.js';
