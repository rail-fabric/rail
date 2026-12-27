// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

// SPEC-009 zero-dependency downstream clearing verifier middleware for
// Node.js. Works with Express/Fastify/Hono-style (req, res, next) handlers and
// with Fetch API handlers via withRailClearing.

import { SdkError, verifyTrustBundle, verifyClearingRequestDigestHeaders } from './index.js';

export class RailClearingError extends Error {
  constructor(code, detail = '', status = 403) {
    super(detail ? `${code}: ${detail}` : code);
    this.name = 'RailClearingError';
    this.code = code;
    this.detail = detail;
    this.status = status;
  }
}

function statusForCode(code) {
  switch (code) {
    case 'RECEIPT_UNAVAILABLE':
      return 401;
    case 'REPLAY_DETECTED':
    case 'IDEMPOTENCY_CONFLICT':
      return 409;
    case 'RESOURCE_EXHAUSTED':
      return 413;
    case 'MALFORMED':
    case 'EGRESS_REQUEST_INVALID':
    case 'RECEIPT_MALFORMED':
    case 'INVALID_ARGUMENT':
      return 400;
    default:
      return 403;
  }
}

function normalizeTrust(trust, pinnedLogPublicKey, pinnedMldsaPublicKey) {
  if (!trust) throw new RailClearingError('INVALID_ARGUMENT', 'trust is required', 500);
  if (trust.logPublicKey && trust.epochs instanceof Map) return trust;
  if (trust.bundle !== undefined) {
    return verifyTrustBundle(trust.bundle, pinnedLogPublicKey ?? null, pinnedMldsaPublicKey ?? null);
  }
  if (typeof trust === 'string' || trust instanceof Uint8Array || trust.version === 1) {
    return verifyTrustBundle(trust, pinnedLogPublicKey ?? null, pinnedMldsaPublicKey ?? null);
  }
  throw new RailClearingError('INVALID_ARGUMENT', 'unsupported trust input', 500);
}

function headerValue(headers, name) {
  if (!headers) return undefined;
  if (typeof headers.get === 'function') {
    const v = headers.get(name);
    return v === null ? undefined : v;
  }
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) return Array.isArray(v) ? v[0] : v;
  }
  return undefined;
}

export const RECEIPT_TTL_MS = 300000;
export const MAX_CLOCK_SKEW_MS = 5000;

export function assertClearingReceiptLifetime(statement, nowMs = Date.now(), windowMs = RECEIPT_TTL_MS) {
  if (!statement || typeof statement.issuedAtMs !== 'bigint' || typeof statement.expMs !== 'bigint') {
    throw new RailClearingError('RECEIPT_MALFORMED', 'clearing statement lifetime', 400);
  }
  const now = BigInt(Math.trunc(nowMs));
  if (now < 0n) throw new RailClearingError('RECEIPT_EXPIRED', 'receipt verifier clock invalid', 403);
  if (statement.issuedAtMs > now + BigInt(MAX_CLOCK_SKEW_MS)) {
    throw new RailClearingError('RECEIPT_EXPIRED', 'receipt issued in future', 403);
  }
  if (now > statement.expMs) {
    throw new RailClearingError('RECEIPT_EXPIRED', 'receipt expired', 403);
  }
  if (windowMs < 0) return;
  const window = windowMs === 0 || windowMs === undefined ? RECEIPT_TTL_MS : windowMs;
  if (now > statement.issuedAtMs && now - statement.issuedAtMs > BigInt(window)) {
    throw new RailClearingError('RECEIPT_EXPIRED', 'receipt outside replay window', 403);
  }
}

export function createReplayGuard({ windowMs = 300000, maxEntries = 8192, now = Date.now } = {}) {
  const entries = new Map();
  return {
    check(statement, receiptId) {
      const t = now();
      assertClearingReceiptLifetime(statement, t, windowMs);
      if (windowMs < 0) return;
      const key = statement.idempotencyKey.toString('hex');
      const binding = statement.requestBindingDigest.toString('hex');
      const rid = receiptId.toString('hex');
      for (const [k, e] of entries) {
        if (e.expires > t) break;
        entries.delete(k);
      }
      const existing = entries.get(key);
      if (existing && existing.expires > t) {
        if (existing.binding !== binding || existing.rid !== rid) {
          throw new RailClearingError('IDEMPOTENCY_CONFLICT', 'clearing idempotency conflict', 409);
        }
        throw new RailClearingError('REPLAY_DETECTED', 'clearing receipt replay', 409);
      }
      if (entries.size >= maxEntries) {
        throw new RailClearingError('RESOURCE_EXHAUSTED', 'replay cache full', 413);
      }
      entries.set(key, { binding, rid, expires: t + windowMs });
    },
    size() {
      return entries.size;
    },
  };
}

export function verifyClearingRequest({ method, host, path = '/', headers, body, trust, requireHybrid = false, allowClassicalDowngrade = false, requireHardware = false, requireEscrow = false, pinnedLogPublicKey = null, pinnedMldsaPublicKey = null, nowMs, now, replayWindowMs = RECEIPT_TTL_MS }) {
  const keys = normalizeTrust(trust, pinnedLogPublicKey, pinnedMldsaPublicKey);
  const receiptHeader = headerValue(headers, 'rail-clearing-receipt');
  const digestHeader = headerValue(headers, 'content-digest');
  if (!receiptHeader || !digestHeader) {
    throw new RailClearingError('RECEIPT_UNAVAILABLE', 'clearing headers missing', 401);
  }
  try {
    const verified = verifyClearingRequestDigestHeaders(receiptHeader, digestHeader, {
      method, host, path, headers, body, trust: keys,
      requireHybrid, allowClassicalDowngrade, requireHardware, requireEscrow,
    });
    const t = nowMs !== undefined ? nowMs : (typeof now === 'function' ? now() : Date.now());
    assertClearingReceiptLifetime(verified.statement, t, replayWindowMs);
    return verified;
  } catch (e) {
    if (e instanceof RailClearingError) throw e;
    if (e instanceof SdkError) throw new RailClearingError(e.code, e.detail, statusForCode(e.code));
    throw new RailClearingError('CLEARING_DENIED', 'clearing verification failed', 403);
  }
}

function sendDeny(res, err, onDeny) {
  const e = err instanceof RailClearingError
    ? err
    : new RailClearingError('CLEARING_DENIED', 'clearing verification failed', 403);
  if (onDeny) {
    onDeny(res, e);
    return;
  }
  const payload = JSON.stringify({ error: e.code, detail: e.detail });
  if (res && typeof res.status === 'function' && typeof res.json === 'function') {
    res.status(e.status).json({ error: e.code, detail: e.detail });
    return;
  }
  if (res && typeof res.writeHead === 'function') {
    res.writeHead(e.status, { 'Content-Type': 'application/json' });
    res.end(payload);
  }
}

function isReadableRequest(req) {
  return Boolean(req && typeof req.on === 'function' && typeof req.pipe === 'function');
}

function bufferRequestStream(req, maxBodyBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    const cleanup = () => {
      if (typeof req.off === 'function') {
        req.off('data', onData);
        req.off('end', onEnd);
        req.off('aborted', onAborted);
        req.off('error', onError);
      }
    };
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      cleanup();
      fn(value);
    };
    const onData = (chunk) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > maxBodyBytes) {
        if (typeof req.pause === 'function') req.pause();
        finish(reject, new RailClearingError('RESOURCE_EXHAUSTED', 'body too large', 413));
        return;
      }
      chunks.push(buf);
    };
    const onEnd = () => finish(resolve, Buffer.concat(chunks, total));
    const onAborted = () => {
      const err = new RailClearingError('CLEARING_DENIED', 'raw request body required', 400);
      err.aborted = true;
      finish(reject, err);
    };
    const onError = () => {
      const err = new RailClearingError('CLEARING_DENIED', 'raw request body required', 400);
      err.aborted = true;
      finish(reject, err);
    };
    req.on('data', onData);
    req.on('end', onEnd);
    req.on('aborted', onAborted);
    req.on('error', onError);
    if (typeof req.resume === 'function') req.resume();
  });
}

export function createClearingMiddleware(options = {}) {
  if (!options || !options.trust) throw new RailClearingError('INVALID_ARGUMENT', 'trust is required', 500);
  const trust = normalizeTrust(options.trust, options.pinnedLogPublicKey, options.pinnedMldsaPublicKey);
  const replay = options.replayWindowMs === 0 || options.replayWindowMs === undefined
    ? createReplayGuard({ windowMs: 300000, now: options.now })
    : options.replayWindowMs < 0
      ? null
      : createReplayGuard({ windowMs: options.replayWindowMs, now: options.now });
  const maxBodyBytes = options.maxBodyBytes ?? 16 * 1024 * 1024;
  return async function railClearingMiddleware(req, res, next) {
    try {
      const method = req.method;
      const path = req.originalUrl || req.url || '/';
      const headers = req.headers || {};
      const host = headerValue(headers, 'host') || '';
      let body;
      if (typeof options.getBody === 'function') body = await options.getBody(req);
      else if (Buffer.isBuffer(req.rawBody) || typeof req.rawBody === 'string') body = req.rawBody;
      else if (isReadableRequest(req)) {
        if (req.readableEnded || req.destroyed || req.aborted) {
          throw new RailClearingError('CLEARING_DENIED', 'raw request body required', 400);
        }
        body = await bufferRequestStream(req, maxBodyBytes);
        req.rawBody = body;
      } else if (Buffer.isBuffer(req.body) || typeof req.body === 'string') body = req.body;
      else if (req.body === undefined) body = Buffer.alloc(0);
      else throw new RailClearingError('CLEARING_DENIED', 'raw request body required', 400);
      if (Buffer.byteLength(body) > maxBodyBytes) throw new RailClearingError('RESOURCE_EXHAUSTED', 'body too large', 413);
      const nowFn = typeof options.now === 'function' ? options.now : Date.now;
      const windowMs = options.replayWindowMs === 0 || options.replayWindowMs === undefined ? RECEIPT_TTL_MS : options.replayWindowMs;
      const result = verifyClearingRequest({
        method, host, path, headers, body, trust,
        requireHybrid: Boolean(options.requireHybrid),
        allowClassicalDowngrade: Boolean(options.allowClassicalDowngrade),
        requireHardware: Boolean(options.requireHardware),
        requireEscrow: Boolean(options.requireEscrow),
        nowMs: nowFn(),
        replayWindowMs: windowMs,
      });
      if (replay) replay.check(result.statement, result.receiptId);
      req.railClearing = result;
      if (typeof next === 'function') return next();
      return undefined;
    } catch (e) {
      if (e && e.aborted) return undefined;
      if (req && req.aborted) return undefined;
      if (res && res.destroyed) return undefined;
      sendDeny(res, e, options.onDeny);
      return undefined;
    }
  };
}

export function withRailClearing(handler, options = {}) {
  if (typeof handler !== 'function') throw new RailClearingError('INVALID_ARGUMENT', 'handler is required', 500);
  if (!options || !options.trust) throw new RailClearingError('INVALID_ARGUMENT', 'trust is required', 500);
  const trust = normalizeTrust(options.trust, options.pinnedLogPublicKey, options.pinnedMldsaPublicKey);
  const replay = createReplayGuard({ windowMs: options.replayWindowMs ?? 300000, now: options.now });
  const maxBodyBytes = options.maxBodyBytes ?? 16 * 1024 * 1024;
  return async function railClearingFetch(request, ...args) {
    try {
      const url = new URL(request.url);
      const headers = {};
      request.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
      const body = Buffer.from(await request.clone().arrayBuffer());
      if (body.length > maxBodyBytes) throw new RailClearingError('RESOURCE_EXHAUSTED', 'body too large', 413);
      const nowFn = typeof options.now === 'function' ? options.now : Date.now;
      const windowMs = options.replayWindowMs === 0 || options.replayWindowMs === undefined ? RECEIPT_TTL_MS : options.replayWindowMs;
      const result = verifyClearingRequest({
        method: request.method, host: url.host, path: url.pathname + url.search, headers, body, trust,
        requireHybrid: Boolean(options.requireHybrid),
        allowClassicalDowngrade: Boolean(options.allowClassicalDowngrade),
        requireHardware: Boolean(options.requireHardware),
        requireEscrow: Boolean(options.requireEscrow),
        nowMs: nowFn(),
        replayWindowMs: windowMs,
      });
      if (replay) replay.check(result.statement, result.receiptId);
      try { request.railClearing = result; } catch { /* immutable request */ }
      return await handler(request, result, ...args);
    } catch (e) {
      const err = e instanceof RailClearingError ? e : new RailClearingError('CLEARING_DENIED', 'clearing verification failed', 403);
      return new Response(JSON.stringify({ error: err.code }), {
        status: err.status,
        headers: { 'content-type': 'application/json' },
      });
    }
  };
}
