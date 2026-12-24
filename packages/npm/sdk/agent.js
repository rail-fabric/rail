// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

// Zero-dependency adapter that lets any TypeScript/JavaScript agent framework
// call a Rail MCP 2026-07-28 gateway (SPEC-007 §3.10) without adopting a
// custom tool protocol. Frameworks that honor HTTP(S)_PROXY can instead use
// railProxyEnv() to route raw HTTP egress through the Rail forward proxy.

export const MCP_PROTOCOL_VERSION = '2026-07-28';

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
    if (!endpoint || typeof endpoint !== 'string') {
      throw new TypeError('endpoint is required');
    }
    if (typeof fetchImpl !== 'function') {
      throw new TypeError('fetch implementation is required');
    }
    this.endpoint = endpoint;
    this.protocolVersion = protocolVersion;
    this.timeoutMs = timeoutMs;
    this.headers = { ...headers };
    this.fetchImpl = fetchImpl;
    this.seq = 0;
  }

  async callTool(name, args = {}, { id = null, idempotencyKey = null } = {}) {
    if (!name || typeof name !== 'string') {
      throw new TypeError('tool name is required');
    }
    if (args === null || typeof args !== 'object' || Array.isArray(args)) {
      throw new TypeError('arguments must be an object');
    }
    this.seq += 1;
    const rid = id === null ? `rail-${this.seq}` : id;
    const body = JSON.stringify({
      jsonrpc: '2.0',
      id: rid,
      method: 'tools/call',
      params: { name, arguments: args },
    });
    const headers = {
      'content-type': 'application/json',
      accept: 'application/json',
      'mcp-method': 'tools/call',
      'mcp-name': name,
      'mcp-protocol-version': this.protocolVersion,
      ...this.headers,
    };
    if (idempotencyKey !== null) {
      headers['idempotency-key'] = String(idempotencyKey);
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
    let payload;
    try {
      payload = await res.json();
    } catch {
      throw new RailMCPError('gateway returned malformed JSON', { code: 'MALFORMED_RESPONSE', rpcCode: res.status });
    }
    if (!payload || typeof payload !== 'object' || payload.jsonrpc !== '2.0') {
      throw new RailMCPError('gateway response is not JSON-RPC 2.0', { code: 'MALFORMED_RESPONSE' });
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
  if (!proxyUrl || typeof proxyUrl !== 'string') {
    throw new TypeError('proxyUrl is required');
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
