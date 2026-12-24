// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { MCP_PROTOCOL_VERSION, RailMCPClient, RailMCPError, railProxyEnv } from '../agent.js';

function startMock(handler) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', () => {
        const out = handler({ method: req.method, url: req.url, headers: req.headers, body });
        const raw = JSON.stringify(out.payload);
        res.writeHead(out.status || 200, { 'content-type': 'application/json' });
        res.end(raw);
      });
    });
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ server, url: `http://127.0.0.1:${port}/mcp` });
    });
  });
}

test('RailMCPClient sends stateless MCP headers and returns result', async () => {
  let seen;
  const { server, url } = await startMock((req) => {
    seen = req;
    const parsed = JSON.parse(req.body);
    return {
      payload: {
        jsonrpc: '2.0',
        id: parsed.id,
        result: { content: [{ type: 'text', text: 'ok' }], isError: false },
      },
    };
  });
  try {
    const client = new RailMCPClient({ endpoint: url, headers: { 'x-agent': 'test' } });
    const result = await client.callTool('search', { query: 'hello' }, { id: 'r1', idempotencyKey: 'idem-1' });
    assert.equal(result.content[0].text, 'ok');
    assert.equal(seen.method, 'POST');
    assert.equal(seen.url, '/mcp');
    assert.equal(seen.headers['mcp-method'], 'tools/call');
    assert.equal(seen.headers['mcp-name'], 'search');
    assert.equal(seen.headers['mcp-protocol-version'], MCP_PROTOCOL_VERSION);
    assert.equal(seen.headers['idempotency-key'], 'idem-1');
    assert.equal(seen.headers['x-agent'], 'test');
    assert.equal(seen.headers['mcp-session-id'], undefined);
    const body = JSON.parse(seen.body);
    assert.equal(body.jsonrpc, '2.0');
    assert.equal(body.method, 'tools/call');
    assert.equal(body.id, 'r1');
    assert.deepEqual(body.params, { name: 'search', arguments: { query: 'hello' } });
  } finally {
    server.close();
  }
});

test('RailMCPClient maps gateway errors to RailMCPError', async () => {
  const { server, url } = await startMock((req) => {
    const parsed = JSON.parse(req.body);
    return {
      payload: {
        jsonrpc: '2.0',
        id: parsed.id,
        error: { code: -32000, message: 'rail denied request', data: 'CAPABILITY_DENIED' },
      },
    };
  });
  try {
    const client = new RailMCPClient({ endpoint: url });
    await assert.rejects(
      () => client.callTool('search', { query: 'x' }),
      (e) => e instanceof RailMCPError && e.code === 'CAPABILITY_DENIED' && e.rpcCode === -32000,
    );
  } finally {
    server.close();
  }
});

test('RailMCPClient validates arguments and transport failures', async () => {
  assert.throws(() => new RailMCPClient({}), TypeError);
  const client = new RailMCPClient({ endpoint: 'http://127.0.0.1:1/mcp', timeoutMs: 500 });
  await assert.rejects(() => client.callTool(''), TypeError);
  await assert.rejects(() => client.callTool('search', []), TypeError);
  await assert.rejects(
    () => client.callTool('search', {}),
    (e) => e instanceof RailMCPError && e.code === 'TRANSPORT_ERROR',
  );
});

test('RailMCPClient rejects response id mismatch', async () => {
  const { server, url } = await startMock(() => ({
    payload: { jsonrpc: '2.0', id: 'other', result: { content: [], isError: false } },
  }));
  try {
    const client = new RailMCPClient({ endpoint: url });
    await assert.rejects(
      () => client.callTool('search', {}, { id: 'r1' }),
      (e) => e instanceof RailMCPError && e.code === 'MALFORMED_RESPONSE',
    );
  } finally {
    server.close();
  }
});

test('RailMCPClient validates endpoints, headers, and arguments', async () => {
  for (const bad of ['ftp://127.0.0.1:1/mcp', 'not a url', '']) {
    assert.throws(() => new RailMCPClient({ endpoint: bad }), TypeError);
  }
  assert.throws(() => new RailMCPClient({ endpoint: 'http://127.0.0.1:1/mcp', timeoutMs: 0 }), TypeError);
  assert.throws(
    () => new RailMCPClient({ endpoint: 'http://127.0.0.1:1/mcp', headers: { 'x-bad': 'a\r\nInjected: 1' } }),
    TypeError,
  );
  const client = new RailMCPClient({ endpoint: 'http://127.0.0.1:1/mcp', timeoutMs: 500 });
  await assert.rejects(() => client.callTool('bad\r\nname', {}), TypeError);
  await assert.rejects(() => client.callTool('search', {}, { idempotencyKey: 'k\r\n' }), TypeError);
  const cyclic = {};
  cyclic.self = cyclic;
  await assert.rejects(() => client.callTool('search', cyclic), TypeError);
  assert.throws(() => railProxyEnv('ftp://127.0.0.1:1'), TypeError);
});

test('railProxyEnv sets upper and lower case proxy variables', () => {
  const env = railProxyEnv('http://127.0.0.1:8888', {});
  assert.equal(env.HTTP_PROXY, 'http://127.0.0.1:8888');
  assert.equal(env.HTTPS_PROXY, 'http://127.0.0.1:8888');
  assert.equal(env.https_proxy, 'http://127.0.0.1:8888');
  assert.equal(env.NO_PROXY, '127.0.0.1,localhost');
  assert.throws(() => railProxyEnv(''), TypeError);
});
