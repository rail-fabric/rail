// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

// Zero-dependency adapter that lets any TypeScript/JavaScript agent framework
// call a Rail MCP 2026-07-28 gateway (SPEC-007 §3.10) without adopting a
// custom tool protocol. Frameworks that honor HTTP(S)_PROXY can instead use
// railProxyEnv() to route raw HTTP egress through the Rail forward proxy.

export const MCP_PROTOCOL_VERSION = '2026-07-28';
export const MAX_RESPONSE_BYTES = 20 * 1024 * 1024;

function validateHeader(name, value) {
  if (typeof name !== 'string' || !name || /[\r\n\0:]/.test(name)) {
    throw new TypeError('invalid header name');
  }
  if (typeof value !== 'string' || /[\r\n\0]/.test(value)) {
    throw new TypeError('invalid header value');
  }
}

function validateEndpoint(endpoint) {
  if (typeof endpoint !== 'string' || !endpoint) {
    throw new TypeError('endpoint is required');
  }
  let parsed;
  try {
    parsed = new URL(endpoint);
  } catch {
    throw new TypeError('endpoint must be an http(s) URL');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new TypeError('endpoint must be an http(s) URL');
  }
  return endpoint;
}

export class RailMCPError extends Error {
  constructor(message, { code = 'MCP_ERROR', rpcCode = null, data = '' } = {}) {
    super(message);
    this.name = 'RailMCPError';
    this.code = code;
    this.rpcCode = rpcCode;
    this.data = data;
  }
}

export class RailMCPClient {
  constructor({
    endpoint,
    protocolVersion = MCP_PROTOCOL_VERSION,
    timeoutMs = 30000,
    headers = {},
    fetchImpl = globalThis.fetch,
  } = {}) {
    this.endpoint = validateEndpoint(endpoint);
    if (typeof fetchImpl !== 'function') {
      throw new TypeError('fetch implementation is required');
    }
    if (typeof protocolVersion !== 'string' || !protocolVersion || /[\r\n\0]/.test(protocolVersion)) {
      throw new TypeError('invalid protocol version');
    }
    if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new TypeError('timeoutMs must be a positive number');
    }
    if (headers === null || typeof headers !== 'object' || Array.isArray(headers)) {
      throw new TypeError('headers must be an object');
    }
    this.headers = {};
    for (const [k, v] of Object.entries(headers)) {
      validateHeader(k, String(v));
      this.headers[k] = String(v);
    }
    this.protocolVersion = protocolVersion;
    this.timeoutMs = timeoutMs;
    this.fetchImpl = fetchImpl;
    this.seq = 0;
  }

  async callTool(name, args = {}, { id = null, idempotencyKey = null } = {}) {
    if (!name || typeof name !== 'string') {
      throw new TypeError('tool name is required');
    }
    validateHeader('mcp-name', name);
    if (args === null || typeof args !== 'object' || Array.isArray(args)) {
      throw new TypeError('arguments must be an object');
    }
    this.seq += 1;
    const rid = id === null ? `rail-${this.seq}` : id;
    let body;
    try {
      body = JSON.stringify({
        jsonrpc: '2.0',
        id: rid,
        method: 'tools/call',
        params: { name, arguments: args },
      });
    } catch {
      throw new TypeError('arguments must be JSON-serializable');
    }
    const headers = {
      'content-type': 'application/json',
      accept: 'application/json',
      'mcp-method': 'tools/call',
      'mcp-name': name,
      'mcp-protocol-version': this.protocolVersion,
      ...this.headers,
    };
    if (idempotencyKey !== null) {
      const key = String(idempotencyKey);
      validateHeader('idempotency-key', key);
      headers['idempotency-key'] = key;
    }
    for (const [k, v] of Object.entries(headers)) {
      validateHeader(k, v);
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    let res;
    try {
      res = await this.fetchImpl(this.endpoint, { method: 'POST', headers, body, signal: controller.signal });
    } catch (err) {
      throw new RailMCPError(`gateway unreachable: ${err && err.message ? err.message : 'transport error'}`, {
        code: 'TRANSPORT_ERROR',
      });
    } finally {
      clearTimeout(timer);
    }
    let raw;
    try {
      raw = await res.text();
    } catch {
      throw new RailMCPError('gateway response read failed', { code: 'MALFORMED_RESPONSE', rpcCode: res.status });
    }
    if (raw.length > MAX_RESPONSE_BYTES) {
      throw new RailMCPError('gateway response too large', { code: 'MALFORMED_RESPONSE' });
    }
    let payload;
    try {
      payload = JSON.parse(raw);
    } catch {
      throw new RailMCPError('gateway returned malformed JSON', { code: 'MALFORMED_RESPONSE', rpcCode: res.status });
    }
    if (!payload || typeof payload !== 'object' || payload.jsonrpc !== '2.0') {
      throw new RailMCPError('gateway response is not JSON-RPC 2.0', { code: 'MALFORMED_RESPONSE' });
    }
    if (payload.id !== rid) {
      throw new RailMCPError('gateway response id mismatch', { code: 'MALFORMED_RESPONSE' });
    }
    if (payload.error) {
      throw new RailMCPError(payload.error.message || 'rail denied request', {
        code: payload.error.data || 'MCP_ERROR',
        rpcCode: payload.error.code ?? null,
        data: payload.error.data || '',
      });
    }
    return payload.result;
  }
}

export function railProxyEnv(proxyUrl, base = process.env) {
  validateEndpoint(proxyUrl);
  if (base === null || typeof base !== 'object') {
    throw new TypeError('base must be an object');
  }
  const noProxy = base.NO_PROXY ?? base.no_proxy ?? '127.0.0.1,localhost';
  return {
    ...base,
    HTTP_PROXY: proxyUrl,
    HTTPS_PROXY: proxyUrl,
    ALL_PROXY: proxyUrl,
    http_proxy: proxyUrl,
    https_proxy: proxyUrl,
    all_proxy: proxyUrl,
    NO_PROXY: noProxy,
    no_proxy: noProxy,
  };
}
