// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

// SPEC-009 zero-dependency downstream clearing verifier middleware for
// Node.js. Works with Express/Fastify/Hono-style (req, res, next) handlers and
// with Fetch API handlers via withRailClearing.

import { createHash, timingSafeEqual } from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { SdkError, parseContentDigest, verifyTrustBundle, verifyClearingRequestDigestHeaders, verifyWebhookSignature } from './index.js';

export { verifyWebhookSignature };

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

export function verifyClearingRequest({ method, host, path = '/', headers, body, bodyDigest, bodyLen, resolvedReceipt, trust, requireHybrid = false, allowClassicalDowngrade = false, requireHardware = false, requireEscrow = false, pinnedLogPublicKey = null, pinnedMldsaPublicKey = null, nowMs, now, replayWindowMs = RECEIPT_TTL_MS }) {
  const keys = normalizeTrust(trust, pinnedLogPublicKey, pinnedMldsaPublicKey);
  const receiptHeader = headerValue(headers, 'rail-clearing-receipt');
  const digestHeader = headerValue(headers, 'content-digest');
  if ((!receiptHeader && !resolvedReceipt) || !digestHeader) {
    throw new RailClearingError('RECEIPT_UNAVAILABLE', 'clearing headers missing', 401);
  }
  try {
    const verified = verifyClearingRequestDigestHeaders(receiptHeader, digestHeader, {
      method, host, path, headers, body, bodyDigest, bodyLen, resolvedReceipt, trust: keys,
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

const RECEIPT_REF_PREFIX = '/.well-known/rail-receipt/';
const RECEIPT_REF_MAX_LEN = 256;
const CLEARING_RECEIPT_MAX = 16384;

function ipAllowed(ip) {
  const kind = net.isIP(ip);
  if (kind === 4) {
    const o = ip.split('.').map(Number);
    if (o.length !== 4 || o.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
    if (o[0] === 0 || o[0] === 10 || o[0] === 127) return false;
    if (o[0] === 100 && o[1] >= 64 && o[1] <= 127) return false;
    if (o[0] === 169 && o[1] === 254) return false;
    if (o[0] === 172 && o[1] >= 16 && o[1] <= 31) return false;
    if (o[0] === 192 && o[1] === 168) return false;
    if (o[0] === 192 && o[1] === 0 && (o[2] === 0 || o[2] === 2)) return false;
    if (o[0] === 198 && (o[1] === 18 || o[1] === 19)) return false;
    if (o[0] === 198 && o[1] === 51 && o[2] === 100) return false;
    if (o[0] === 203 && o[1] === 0 && o[2] === 113) return false;
    if (o[0] >= 224) return false;
    return true;
  }
  if (kind === 6) {
    const low = ip.toLowerCase();
    if (low === '::' || low === '::1') return false;
    if (low.startsWith('fc') || low.startsWith('fd') || low.startsWith('fe8') || low.startsWith('fe9') ||
        low.startsWith('fea') || low.startsWith('feb') || low.startsWith('ff')) return false;
    if (low.startsWith('64:ff9b:') || low.startsWith('2001:db8:') || low.startsWith('2002:')) return false;
    if (low.startsWith('::ffff:')) return ipAllowed(low.slice(7));
    return true;
  }
  return false;
}

export function formatReceiptRef(receipt) {
  const buf = Buffer.from(receipt);
  const id = createHash('sha256').update('RAIL-CLEARING-ID-V1', 'ascii').update(buf).digest('hex');
  const digest = createHash('sha256').update(buf).digest('base64');
  return `${id}; sha-256=:${digest}:`;
}

export function parseReceiptRef(value) {
  const v = String(value ?? '').trim();
  if (!v || v.length > RECEIPT_REF_MAX_LEN) throw new RailClearingError('RECEIPT_REF_INVALID', 'receipt-ref length', 403);
  const m = /^([0-9a-f]{64}); (sha-256=:[A-Za-z0-9+/]{43}=:)$/.exec(v);
  if (!m) throw new RailClearingError('RECEIPT_REF_INVALID', 'receipt-ref format', 403);
  const id = Buffer.from(m[1], 'hex');
  let digest;
  try { digest = parseContentDigest(m[2]); } catch { throw new RailClearingError('RECEIPT_REF_INVALID', 'receipt-ref digest', 403); }
  return { id, digest };
}

async function defaultReceiptOriginRequest(target, { host, port, pinnedIP, family, rootCAs }) {
  return new Promise((resolve, reject) => {
    const req = https.request({
      host,
      port,
      path: target.pathname,
      method: 'GET',
      servername: host,
      ca: rootCAs,
      rejectUnauthorized: true,
      agent: false,
      timeout: 3000,
      lookup: (_hostname, _options, cb) => cb(null, pinnedIP, family),
    }, (res) => {
      if (res.statusCode !== 200) {
        res.resume();
        reject(new RailClearingError('RECEIPT_ORIGIN_DENIED', 'receipt origin status or redirect refused', 403));
        return;
      }
      const chunks = [];
      let total = 0;
      res.on('data', (c) => {
        total += c.length;
        if (total > CLEARING_RECEIPT_MAX) {
          req.destroy();
          reject(new RailClearingError('RECEIPT_REF_INVALID', 'receipt body too large', 403));
          return;
        }
        chunks.push(c);
      });
      res.on('end', () => resolve(Buffer.concat(chunks, total)));
      res.on('error', () => reject(new RailClearingError('RECEIPT_ORIGIN_DENIED', 'receipt origin read failed', 403)));
    });
    req.on('timeout', () => { req.destroy(); reject(new RailClearingError('RECEIPT_ORIGIN_DENIED', 'receipt origin timeout', 403)); });
    req.on('error', () => reject(new RailClearingError('RECEIPT_ORIGIN_DENIED', 'receipt origin fetch failed', 403)));
    req.end();
  });
}

export async function resolveReceiptRef(refHeader, { allowedReceiptOrigins = [], maxBytes = CLEARING_RECEIPT_MAX, rootCAs, lookup, request } = {}) {
  const { id, digest } = parseReceiptRef(refHeader);
  if (!Array.isArray(allowedReceiptOrigins) || allowedReceiptOrigins.length === 0) {
    throw new RailClearingError('RECEIPT_ORIGIN_DENIED', 'no allowed receipt origins configured', 403);
  }
  let lastErr = null;
  for (const origin of allowedReceiptOrigins) {
    let u;
    try { u = new URL(String(origin)); } catch { lastErr = new RailClearingError('RECEIPT_ORIGIN_DENIED', 'receipt origin invalid', 403); continue; }
    if (u.protocol !== 'https:' || u.username || u.password || u.search || u.hash || (u.pathname !== '' && u.pathname !== '/')) {
      lastErr = new RailClearingError('RECEIPT_ORIGIN_DENIED', 'receipt origin must be https without userinfo, query, or path', 403);
      continue;
    }
    const host = u.hostname.toLowerCase();
    if (host === 'localhost' || host.endsWith('.localhost') || host === 'metadata.google.internal' || host.endsWith('.metadata.google.internal')) {
      lastErr = new RailClearingError('RECEIPT_ORIGIN_DENIED', 'receipt origin host denied', 403);
      continue;
    }
    let records;
    try {
      records = lookup ? await lookup(host) : await dns.promises.lookup(host, { all: true, verbatim: true });
    } catch { lastErr = new RailClearingError('RECEIPT_ORIGIN_DENIED', 'receipt origin resolve failed', 403); continue; }
    if (!Array.isArray(records) || records.length === 0 || records.length > 16) {
      lastErr = new RailClearingError('RECEIPT_ORIGIN_DENIED', 'receipt origin resolve failed', 403);
      continue;
    }
    if (!records.every((r) => ipAllowed(r.address))) {
      lastErr = new RailClearingError('RECEIPT_ORIGIN_DENIED', 'receipt origin resolved to denied address', 403);
      continue;
    }
    const pinned = records[0];
    const target = new URL(`${u.origin}${RECEIPT_REF_PREFIX}${id.toString('hex')}`);
    let body;
    try {
      body = request
        ? await request(target.toString(), { host, port: Number(u.port || 443), pinnedIP: pinned.address, family: pinned.family, rootCAs })
        : await defaultReceiptOriginRequest(target, { host, port: Number(u.port || 443), pinnedIP: pinned.address, family: pinned.family, rootCAs });
    } catch (e) {
      lastErr = e instanceof RailClearingError ? e : new RailClearingError('RECEIPT_ORIGIN_DENIED', 'receipt origin fetch failed', 403);
      continue;
    }
    if (!Buffer.isBuffer(body)) body = Buffer.from(body);
    if (body.length === 0 || body.length > Math.min(maxBytes, CLEARING_RECEIPT_MAX)) {
      throw new RailClearingError('RECEIPT_REF_INVALID', 'receipt body size', 403);
    }
    const gotDigest = createHash('sha256').update(body).digest();
    if (gotDigest.length !== digest.length || !timingSafeEqual(gotDigest, digest)) {
      throw new RailClearingError('RECEIPT_DIGEST_MISMATCH', 'receipt-ref sha-256 mismatch', 403);
    }
    const gotID = createHash('sha256').update('RAIL-CLEARING-ID-V1', 'ascii').update(body).digest();
    if (gotID.length !== id.length || !timingSafeEqual(gotID, id)) {
      throw new RailClearingError('RECEIPT_REF_INVALID', 'receipt-ref id mismatch', 403);
    }
    return body;
  }
  throw lastErr || new RailClearingError('RECEIPT_ORIGIN_DENIED', 'receipt origin denied', 403);
}

// streamContentDigest hashes a readable stream with SHA-256 in O(1) memory.
export function streamContentDigest(readable, { maxBytes = 16 * 1024 * 1024 } = {}) {
  return new Promise((resolve, reject) => {
    const hash = createHash('sha256');
    let total = 0;
    let settled = false;
    const cleanup = () => {
      if (typeof readable.off === 'function') {
        readable.off('data', onData);
        readable.off('end', onEnd);
        readable.off('aborted', onAborted);
        readable.off('error', onError);
      }
    };
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      cleanup();
      fn(value);
    };
    const onData = (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > maxBytes) {
        if (typeof readable.pause === 'function') readable.pause();
        finish(reject, new RailClearingError('RESOURCE_EXHAUSTED', 'body too large', 413));
        return;
      }
      hash.update(buf);
    };
    const onEnd = () => finish(resolve, { digest: hash.digest(), length: BigInt(total) });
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
    readable.on('data', onData);
    readable.on('end', onEnd);
    readable.on('aborted', onAborted);
    readable.on('error', onError);
    if (typeof readable.resume === 'function') readable.resume();
  });
}

// spoolRequestStream streams a request body to a temporary file while hashing
// it with SHA-256, keeping memory bounded for multi-megabyte payloads.
function spoolRequestStream(req, maxBodyBytes) {
  return new Promise((resolve, reject) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rail-clearing-'));
    const filePath = path.join(dir, 'body.bin');
    // Open the spool file synchronously so no async open can race a later
    // fail()/cleanup() rmSync of the temp directory (which surfaced as ENOENT
    // under threadpool/CPU load).
    let fd;
    try {
      fd = fs.openSync(filePath, 'wx', 0o600);
    } catch {
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ }
      reject(new RailClearingError('CLEARING_DENIED', 'request body spool failed', 400));
      return;
    }
    const ws = fs.createWriteStream(filePath, { fd, autoClose: true });
    const hash = createHash('sha256');
    let total = 0;
    let settled = false;
    let wsFinished = false;
    const cleanup = () => {
      if (typeof req.off === 'function') {
        req.off('data', onData);
        req.off('end', onEnd);
        req.off('aborted', onAborted);
        req.off('error', onError);
      }
      if (typeof ws.removeListener === 'function') {
        ws.removeListener('finish', onFinish);
        ws.removeListener('close', onClose);
        ws.removeListener('drain', onDrain);
      }
    };
    const removeFile = () => {
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ }
    };
    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      ws.destroy();
      if (ws.closed) removeFile();
      else ws.once('close', removeFile);
      reject(err);
    };
    // Kept attached after settle so a late stream error can never become an
    // unhandled 'error' event; fail() is a no-op once settled.
    const onWsError = () => fail(new RailClearingError('CLEARING_DENIED', 'request body spool failed', 400));
    const onFinish = () => { wsFinished = true; };
    const onClose = () => {
      if (settled) return;
      if (!wsFinished) {
        fail(new RailClearingError('CLEARING_DENIED', 'request body spool failed', 400));
        return;
      }
      settled = true;
      cleanup();
      resolve({ path: filePath, dir, digest: hash.digest(), length: BigInt(total) });
    };
    const onDrain = () => { if (typeof req.resume === 'function') req.resume(); };
    const onData = (chunk) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > maxBodyBytes) {
        if (typeof req.pause === 'function') req.pause();
        fail(new RailClearingError('RESOURCE_EXHAUSTED', 'body too large', 413));
        return;
      }
      hash.update(buf);
      if (!ws.write(buf) && typeof req.pause === 'function') {
        req.pause();
        ws.once('drain', onDrain);
      }
    };
    const onEnd = () => {
      if (settled) return;
      ws.end();
    };
    const onAborted = () => {
      const err = new RailClearingError('CLEARING_DENIED', 'raw request body required', 400);
      err.aborted = true;
      fail(err);
    };
    const onError = () => {
      const err = new RailClearingError('CLEARING_DENIED', 'raw request body required', 400);
      err.aborted = true;
      fail(err);
    };
    ws.on('finish', onFinish);
    ws.on('close', onClose);
    ws.on('error', onWsError);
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
      let streamed = null;
      if (typeof options.getBody === 'function') body = await options.getBody(req);
      else if (Buffer.isBuffer(req.rawBody) || typeof req.rawBody === 'string') body = req.rawBody;
      else if (isReadableRequest(req)) {
        if (req.readableEnded || req.destroyed || req.aborted) {
          throw new RailClearingError('CLEARING_DENIED', 'raw request body required', 400);
        }
        streamed = await spoolRequestStream(req, maxBodyBytes);
        req.railBodyFile = streamed.path;
        let cleaned = false;
        const cleanup = () => {
          if (cleaned) return;
          cleaned = true;
          try { fs.rmSync(streamed.dir, { recursive: true, force: true }); } catch { /* best effort */ }
        };
        if (res && typeof res.once === 'function') {
          res.once('finish', cleanup);
          res.once('close', cleanup);
        } else {
          cleanup();
        }
      } else if (Buffer.isBuffer(req.body) || typeof req.body === 'string') body = req.body;
      else if (req.body === undefined) body = Buffer.alloc(0);
      else throw new RailClearingError('CLEARING_DENIED', 'raw request body required', 400);
      if (!streamed && Buffer.byteLength(body) > maxBodyBytes) throw new RailClearingError('RESOURCE_EXHAUSTED', 'body too large', 413);
      const receiptHeader = headerValue(headers, 'rail-clearing-receipt');
      const refHeader = headerValue(headers, 'rail-receipt-ref');
      if (receiptHeader && refHeader) throw new RailClearingError('RECEIPT_REF_INVALID', 'conflicting clearing receipt headers', 403);
      let resolvedReceipt;
      if (!receiptHeader && refHeader) {
        if (!Array.isArray(options.allowedReceiptOrigins) || options.allowedReceiptOrigins.length === 0) {
          throw new RailClearingError('RECEIPT_ORIGIN_DENIED', 'receipt pointer origins not configured', 403);
        }
        resolvedReceipt = await resolveReceiptRef(refHeader, {
          allowedReceiptOrigins: options.allowedReceiptOrigins,
          maxBytes: CLEARING_RECEIPT_MAX,
          rootCAs: options.receiptOriginRootCAs,
          lookup: options.receiptOriginLookup,
          request: options.receiptOriginRequest,
        });
      }
      const nowFn = typeof options.now === 'function' ? options.now : Date.now;
      const windowMs = options.replayWindowMs === 0 || options.replayWindowMs === undefined ? RECEIPT_TTL_MS : options.replayWindowMs;
      const result = verifyClearingRequest({
        method, host, path, headers, body,
        bodyDigest: streamed ? streamed.digest : undefined,
        bodyLen: streamed ? streamed.length : undefined,
        resolvedReceipt,
        trust,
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
