// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

// Custodian IPC client tests over a real local socket. On Windows the client
// and this test server use a named pipe path; on POSIX they use a Unix domain
// socket path. Framing and RAILCIP1 semantics are identical.

import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import {
  CustodianClient,
  SdkError,
  encodeCustodianFrame,
  decodeCustodianFrame,
  CIP_KIND_REQUEST,
  CIP_KIND_RESPONSE,
  CIP_OP_CHALLENGE,
  CIP_OP_ISSUE_LEASE,
  CIP_OP_JIT_CALL,
  CIP_OP_HEALTH,
  CIP_STATUS_OK,
  CIP_STATUS_DENIED,
} from '../index.js';

let counter = 0;

function socketPathFor(tag) {
  counter += 1;
  if (process.platform === 'win32') {
    return `\\\\.\\pipe\\rail-sdk-${process.pid}-${tag}-${counter}`;
  }
  return path.join(os.tmpdir(), `rsdk-${process.pid}-${tag}-${counter}.sock`);
}

async function startServer(t, handler) {
  const socketPath = socketPathFor('ipc');
  const server = net.createServer((conn) => {
    let buf = Buffer.alloc(0);
    let chain = Promise.resolve();
    conn.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      chain = chain.then(async () => {
        if (buf.length < 4) return;
        const len = buf.readUInt32BE(0);
        if (len < 1 || len > 65536) {
          conn.destroy();
          return;
        }
        if (buf.length < 4 + len) return;
        const frameBytes = buf.subarray(4, 4 + len);
        buf = buf.subarray(4 + len);
        let req;
        try {
          req = decodeCustodianFrame(frameBytes);
        } catch {
          conn.destroy();
          return;
        }
        const action = await handler(req);
        if (!action || action.ignore) return;
        if (action.delayMs) await new Promise((r) => setTimeout(r, action.delayMs));
        if (action.close) {
          conn.end();
          return;
        }
        const raw = action.raw ? action.raw : action.frame;
        if (!raw) return;
        if (action.raw) {
          conn.write(raw);
          if (action.closeAfter) conn.end();
          return;
        }
        const prefix = Buffer.alloc(4);
        prefix.writeUInt32BE(raw.length, 0);
        conn.write(Buffer.concat([prefix, raw]));
      }).catch(() => {
        conn.destroy();
      });
    });
    conn.on('error', () => {});
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(socketPath, resolve);
  });
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    if (process.platform !== 'win32') {
      try {
        fs.unlinkSync(socketPath);
      } catch {
        // Already removed by close.
      }
    }
  });
  return socketPath;
}

function tickPayload(tick) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(tick), 0);
  return b;
}

function defaultHandler(tick) {
  return async (req) => {
    if (req.op === CIP_OP_HEALTH) {
      return {
        frame: encodeCustodianFrame({
          kind: CIP_KIND_RESPONSE,
          op: CIP_OP_HEALTH,
          requestId: req.requestId,
          status: CIP_STATUS_OK,
          reason: 0,
          payload: tickPayload(tick),
        }),
      };
    }
    if (req.op === CIP_OP_CHALLENGE) {
      return {
        frame: encodeCustodianFrame({
          kind: CIP_KIND_RESPONSE,
          op: CIP_OP_CHALLENGE,
          requestId: req.requestId,
          status: CIP_STATUS_OK,
          reason: 0,
          workloadId: req.workloadId,
          payload: Buffer.alloc(24, 0xaa),
        }),
      };
    }
    if (req.op === CIP_OP_JIT_CALL) {
      return {
        frame: encodeCustodianFrame({
          kind: CIP_KIND_RESPONSE,
          op: CIP_OP_JIT_CALL,
          requestId: req.requestId,
          status: CIP_STATUS_OK,
          reason: 0,
          workloadId: req.workloadId,
          payload: Buffer.alloc(32, 0x55),
        }),
      };
    }
    return {
      frame: encodeCustodianFrame({
        kind: CIP_KIND_RESPONSE,
        op: req.op,
        requestId: req.requestId,
        status: CIP_STATUS_DENIED,
        reason: 7,
        workloadId: req.workloadId,
      }),
    };
  };
}

const wid = () => Buffer.alloc(16, 0x33);

test('constructor validates arguments', () => {
  assert.throws(() => new CustodianClient(''), (e) => e instanceof SdkError && e.code === 'INVALID_ARGUMENT');
  assert.throws(() => new CustodianClient(123), (e) => e instanceof SdkError && e.code === 'INVALID_ARGUMENT');
  assert.throws(() => new CustodianClient('/tmp/x', { timeoutMs: 0 }), (e) => e instanceof SdkError && e.code === 'INVALID_ARGUMENT');
  assert.throws(() => new CustodianClient('/tmp/x', { timeoutMs: 1.5 }), (e) => e instanceof SdkError && e.code === 'INVALID_ARGUMENT');
});

test('health and call roundtrip over local socket', async (t) => {
  const socketPath = await startServer(t, defaultHandler(424242));
  const client = new CustodianClient(socketPath, { timeoutMs: 2000 });
  const h = await client.health(7n);
  assert.equal(h.kind, CIP_KIND_RESPONSE);
  assert.equal(h.op, CIP_OP_HEALTH);
  assert.equal(h.requestId, 7n);
  assert.equal(h.status, CIP_STATUS_OK);
  assert.equal(h.payload.readBigUInt64LE(0), 424242n);

  const ch = await client.call(CIP_OP_CHALLENGE, 9n, wid());
  assert.equal(ch.op, CIP_OP_CHALLENGE);
  assert.equal(ch.requestId, 9n);
  assert.equal(ch.payload.length, 24);
  assert.equal(ch.workloadId[0], 0x33);

  const jitPayload = Buffer.alloc(320, 0x77);
  const jit = await client.call(CIP_OP_JIT_CALL, 11n, wid(), jitPayload);
  assert.equal(jit.op, CIP_OP_JIT_CALL);
  assert.equal(jit.payload.length, 32);
  assert.equal(jit.payload[0], 0x55);

  const leaseReq = Buffer.alloc(252, 0x01);
  const denied = await client.call(CIP_OP_ISSUE_LEASE, 12n, wid(), leaseReq);
  assert.equal(denied.status, CIP_STATUS_DENIED);
  assert.equal(denied.reason, 7);
  assert.equal(denied.payload.length, 0);

  client.close();
  await assert.rejects(() => client.call(CIP_OP_HEALTH, 13n, new Uint8Array(16), new Uint8Array(0)), (e) => e.code === 'IPC_CLOSED');
});

test('overlapping calls on one client are rejected with IPC_BUSY', async (t) => {
  const socketPath = await startServer(t, async (req) => {
    const action = await defaultHandler(1)(req);
    return { ...action, delayMs: 120 };
  });
  const client = new CustodianClient(socketPath, { timeoutMs: 2000 });
  const first = client.health(1n);
  await new Promise((r) => setTimeout(r, 15));
  await assert.rejects(() => client.health(2n), (e) => e.code === 'IPC_BUSY');
  const res = await first;
  assert.equal(res.requestId, 1n);
  // After the first completes the client is usable again.
  const next = await client.health(3n);
  assert.equal(next.requestId, 3n);
  client.close();
});

test('timeout rejects and never retries automatically', async (t) => {
  let hits = 0;
  const socketPath = await startServer(t, async () => {
    hits += 1;
    return { ignore: true };
  });
  const client = new CustodianClient(socketPath, { timeoutMs: 80 });
  const started = Date.now();
  await assert.rejects(() => client.health(1n), (e) => e.code === 'IPC_TIMEOUT');
  const elapsed = Date.now() - started;
  assert.ok(elapsed >= 60 && elapsed < 1500, `elapsed ${elapsed}`);
  assert.equal(hits, 1);
  // The client is not stuck busy after a timeout.
  await assert.rejects(() => client.health(2n), (e) => e.code === 'IPC_TIMEOUT');
  assert.equal(hits, 2);
  client.close();
});

test('malformed, oversized, truncated, and mismatched responses fail closed', async (t) => {
  let mode = 'malformed';
  const socketPath = await startServer(t, async (req) => {
    if (mode === 'malformed') {
      const frame = encodeCustodianFrame({
        kind: CIP_KIND_RESPONSE,
        op: CIP_OP_HEALTH,
        requestId: req.requestId,
        status: CIP_STATUS_OK,
        reason: 0,
        payload: tickPayload(1),
      });
      frame[0] ^= 0xff;
      return { frame };
    }
    if (mode === 'oversize') {
      return { raw: Buffer.from([0x00, 0x01, 0x00, 0x01]) };
    }
    if (mode === 'zero') {
      return { raw: Buffer.alloc(4) };
    }
    if (mode === 'truncated') {
      const prefix = Buffer.alloc(4);
      prefix.writeUInt32BE(64, 0);
      return { raw: Buffer.concat([prefix, Buffer.alloc(10)]), closeAfter: true };
    }
    if (mode === 'wrong-request-id') {
      return {
        frame: encodeCustodianFrame({
          kind: CIP_KIND_RESPONSE,
          op: CIP_OP_HEALTH,
          requestId: req.requestId + 1n,
          status: CIP_STATUS_OK,
          reason: 0,
          payload: tickPayload(1),
        }),
      };
    }
    if (mode === 'wrong-op') {
      return {
        frame: encodeCustodianFrame({
          kind: CIP_KIND_RESPONSE,
          op: CIP_OP_HEALTH,
          requestId: req.requestId,
          status: CIP_STATUS_OK,
          reason: 0,
          payload: tickPayload(1),
        }),
      };
    }
    if (mode === 'wrong-kind') {
      return {
        frame: encodeCustodianFrame({
          kind: CIP_KIND_REQUEST,
          op: CIP_OP_HEALTH,
          requestId: req.requestId,
        }),
      };
    }
    if (mode === 'health-denied') {
      return {
        frame: encodeCustodianFrame({
          kind: CIP_KIND_RESPONSE,
          op: CIP_OP_HEALTH,
          requestId: req.requestId,
          status: CIP_STATUS_DENIED,
          reason: 3,
        }),
      };
    }
    return { ignore: true };
  });
  const client = new CustodianClient(socketPath, { timeoutMs: 300 });

  mode = 'malformed';
  await assert.rejects(() => client.health(1n), (e) => e.code === 'MALFORMED');
  mode = 'oversize';
  await assert.rejects(() => client.health(1n), (e) => e.code === 'IPC_FRAME_INVALID');
  mode = 'zero';
  await assert.rejects(() => client.health(1n), (e) => e.code === 'IPC_FRAME_INVALID');
  mode = 'truncated';
  await assert.rejects(() => client.health(1n), (e) => e.code === 'IPC_CLOSED');
  mode = 'wrong-request-id';
  await assert.rejects(() => client.health(1n), (e) => e.code === 'IPC_RESPONSE_INVALID');
  mode = 'wrong-op';
  await assert.rejects(() => client.call(CIP_OP_CHALLENGE, 1n, wid()), (e) => e.code === 'IPC_RESPONSE_INVALID');
  mode = 'wrong-kind';
  await assert.rejects(() => client.health(1n), (e) => e.code === 'IPC_RESPONSE_INVALID');
  mode = 'health-denied';
  await assert.rejects(() => client.health(1n), (e) => e.code === 'IPC_RESPONSE_INVALID');
  client.close();
});

test('missing socket yields IPC_IO', async () => {
  const socketPath = process.platform === 'win32'
    ? `\\\\.\\pipe\\rail-sdk-missing-${process.pid}-${Date.now()}`
    : path.join(os.tmpdir(), `rsdk-missing-${process.pid}-${Date.now()}.sock`);
  const client = new CustodianClient(socketPath, { timeoutMs: 300 });
  await assert.rejects(() => client.health(1n), (e) => e.code === 'IPC_IO' || e.code === 'IPC_CLOSED');
  client.close();
});
