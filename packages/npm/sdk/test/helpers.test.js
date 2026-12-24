// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

// SPEC-006 §3.6 ergonomic helper tests: reason names, canonical JSON, egress
// codecs against Go reference vectors, createRail over a real local socket,
// tool wrappers, and secret redaction.

import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import {
  SdkError,
  REASON_NAMES,
  reasonName,
  RAIL_EXEC_SECRET_ID,
  canonicalJson,
  encodeEgressRequest,
  decodeEgressRequest,
  encodeEgressResponse,
  decodeEgressResponse,
  createRail,
  wrapTool,
  actionDigest,
  buildEnvelope,
  parseEnvelope,
  encodeCustodianFrame,
  decodeCustodianFrame,
  CIP_KIND_REQUEST,
  CIP_KIND_RESPONSE,
  CIP_OP_JIT_CALL,
  CIP_OP_HEALTH,
  CIP_OP_CHALLENGE,
  CIP_STATUS_OK,
  CIP_STATUS_DENIED,
} from '../index.js';

const REQ_VECTOR = '5241494c4a49543101010000d900000002010f00bb011100020000000a000000111111111111111111111111111111112222222222222222222222222222222233333333333333333333333333333333b1bd8b76b3e6446faf3d992a00dea1f8c1f878fa992f29a83ec92d8961f86e39000000000000000000000000000000006170692e6578616d706c652e636f6d2f76312f6974656d733f6c696d69743d320a000700782d74726163652d69646162632d3132330c000a00636f6e74656e742d74797065746578742f706c61696e68656c6c6f207261696c';
const RSP_VECTOR = '5241494c52535031010100004b000000c90001000b00000000000000000000000c001000636f6e74656e742d747970656170706c69636174696f6e2f6a736f6e7b226f6b223a747275657d';
const TOOL_ENV_VECTOR = '5241494c4143543101010000c100000001010000310000000100000000000000000000000000000001000000000000000000000000000000111111111111111111111111111111110700000000000000333333333333333333333333333333336880c4cfcf0869cd463a977811677acf091fd4ef6574e464764aa832860d6e0e000000000000000000000000000000007b22746f6f6c223a22726561645f66696c65222c22617267756d656e7473223a7b2270617468223a22612e747874227d7d';
const TOOL_DIGEST_VECTOR = '37f7293c53c0b6d0c011741f5af937f4dc45b336015c0f824ce2fc16e83be4e5';

const hex = (s) => Buffer.from(s, 'hex');
const toHex = (b) => Buffer.from(b).toString('hex');

test('reason names match core/reason.go', () => {
  assert.equal(REASON_NAMES.length, 157);
  assert.equal(reasonName(0), 'OK');
  assert.equal(reasonName(1), 'ESCROW_REQUIRED');
  assert.equal(reasonName(100), 'MALFORMED');
  assert.equal(reasonName(113), 'RESOURCE_NOT_ALLOWED');
  assert.equal(reasonName(134), 'CUSTODIAN_DENIED');
  assert.equal(reasonName(143), 'EGRESS_REDIRECT_BLOCKED');
  assert.equal(reasonName(152), 'SECRET_LEAK_DETECTED');
  assert.equal(reasonName(99), 'UNKNOWN_REASON');
  assert.equal(reasonName(153), 'INDETERMINATE_HALT');
  assert.equal(reasonName(154), 'ATTESTATION_REQUIRED');
  assert.equal(reasonName(155), 'CAPABILITY_DENIED');
  assert.equal(reasonName(156), 'HYBRID_REQUIRED');
  assert.equal(reasonName(157), 'UNKNOWN_REASON');
  assert.equal(reasonName(65535), 'UNKNOWN_REASON');
  assert.equal(REASON_NAMES[152], 'SECRET_LEAK_DETECTED');
  assert.equal(REASON_NAMES[50], 'UNKNOWN_REASON');
  assert.throws(() => reasonName(-1), (e) => e instanceof SdkError && e.code === 'INVALID_ARGUMENT');
  assert.throws(() => reasonName(1.5), (e) => e instanceof SdkError && e.code === 'INVALID_ARGUMENT');
});

test('RAIL_EXEC_SECRET_ID equals sha256(rail-exec-secret-v1)[:16]', () => {
  assert.equal(RAIL_EXEC_SECRET_ID.length, 16);
  assert.equal(toHex(RAIL_EXEC_SECRET_ID), '2b468d5c0d60fb205957d30d795a5e74');
});

test('canonicalJson is deterministic and strict', () => {
  assert.equal(canonicalJson(null), 'null');
  assert.equal(canonicalJson(true), 'true');
  assert.equal(canonicalJson(42), '42');
  assert.equal(canonicalJson(-7), '-7');
  assert.equal(canonicalJson(7n), '7');
  assert.equal(canonicalJson('a"b\\c\n'), '"a\\"b\\\\c\\n"');
  assert.equal(canonicalJson([3, 'x', { b: 1, a: 2 }]), '[3,"x",{"a":2,"b":1}]');
  assert.equal(canonicalJson({ b: { d: 1, c: 2 }, a: [true, null] }), '{"a":[true,null],"b":{"c":2,"d":1}}');
  // UTF-16 code unit key order: uppercase before lowercase.
  assert.equal(canonicalJson({ a: 1, B: 2 }), '{"B":2,"a":1}');
  for (const bad of [
    NaN, Infinity, -Infinity, 1.5, 2 ** 53, -(2 ** 53),
    () => {}, Symbol('x'), undefined, new Date(), new Map(), new Set(),
  ]) {
    assert.throws(() => canonicalJson(bad), (e) => e instanceof SdkError && e.code === 'INVALID_ARGUMENT');
  }
  assert.throws(() => canonicalJson({ a: undefined }), (e) => e.code === 'INVALID_ARGUMENT');
  assert.throws(() => canonicalJson([undefined]), (e) => e.code === 'INVALID_ARGUMENT');
  assert.throws(() => canonicalJson(2n ** 60n), (e) => e.code === 'INVALID_ARGUMENT');
  const circular = { a: 1 };
  circular.self = circular;
  assert.throws(() => canonicalJson(circular), (e) => e.code === 'INVALID_ARGUMENT');
  // Depth bound: 16 nested containers accepted, 17 rejected.
  let ok = 'leaf';
  for (let i = 0; i < 16; i++) ok = [ok];
  assert.equal(canonicalJson(ok), '['.repeat(16) + '"leaf"' + ']'.repeat(16));
  let tooDeep = 'leaf';
  for (let i = 0; i < 17; i++) tooDeep = [tooDeep];
  assert.throws(() => canonicalJson(tooDeep), (e) => e.code === 'INVALID_ARGUMENT');
});

test('egress request/response codecs match Go reference vectors', () => {
  const wl = Buffer.alloc(16, 0x11);
  const sid = Buffer.alloc(16, 0x22);
  const idem = Buffer.alloc(16, 0x33);
  const body = Buffer.from('hello rail');
  const digest = hex('b1bd8b76b3e6446faf3d992a00dea1f8c1f878fa992f29a83ec92d8961f86e39');
  const req = {
    method: 'POST', host: 'api.example.com', port: 443, path: '/v1/items?limit=2',
    headers: [{ name: 'x-trace-id', value: 'abc-123' }, { name: 'content-type', value: 'text/plain' }],
    body, workloadId: wl, secretId: sid, idempotencyKey: idem, requestDigest: digest,
  };
  const enc = encodeEgressRequest(req);
  assert.equal(toHex(enc), REQ_VECTOR);
  // Plain-object headers and default port produce the same bytes.
  const enc2 = encodeEgressRequest({
    ...req,
    headers: { 'x-trace-id': 'abc-123', 'content-type': 'text/plain' },
    port: undefined,
  });
  assert.equal(toHex(enc2), REQ_VECTOR);
  const dec = decodeEgressRequest(enc);
  assert.equal(dec.method, 'POST');
  assert.equal(dec.host, 'api.example.com');
  assert.equal(dec.port, 443);
  assert.equal(dec.path, '/v1/items?limit=2');
  assert.deepEqual(dec.headers, req.headers);
  assert.equal(dec.body.toString(), 'hello rail');
  assert.equal(toHex(dec.workloadId), toHex(wl));
  assert.equal(toHex(dec.secretId), toHex(sid));
  assert.equal(toHex(dec.idempotencyKey), toHex(idem));
  assert.equal(toHex(dec.requestDigest), toHex(digest));

  const rsp = encodeEgressResponse({
    status: 201,
    headers: [{ name: 'content-type', value: 'application/json' }],
    body: Buffer.from('{"ok":true}'),
  });
  assert.equal(toHex(rsp), RSP_VECTOR);
  const decRsp = decodeEgressResponse(rsp);
  assert.equal(decRsp.status, 201);
  assert.deepEqual(decRsp.headers, [{ name: 'content-type', value: 'application/json' }]);
  assert.equal(decRsp.body.toString(), '{"ok":true}');
});

test('egress codecs reject unsafe inputs fail-closed', () => {
  const base = {
    method: 'GET', host: 'api.example.com', port: 443, path: '/x',
    headers: [], body: new Uint8Array(0),
    workloadId: Buffer.alloc(16, 0x11), secretId: Buffer.alloc(16, 0x22),
    idempotencyKey: Buffer.alloc(16, 0x33), requestDigest: Buffer.alloc(32, 0x44),
  };
  const expectCode = (fn, code) => assert.throws(fn, (e) => e instanceof SdkError && e.code === code);
  expectCode(() => encodeEgressRequest({ ...base, host: 'API.example.com' }), 'EGRESS_REQUEST_INVALID');
  expectCode(() => encodeEgressRequest({ ...base, host: '127.0.0.1' }), 'EGRESS_HOST_DENIED');
  expectCode(() => encodeEgressRequest({ ...base, host: 'localhost' }), 'EGRESS_HOST_DENIED');
  expectCode(() => encodeEgressRequest({ ...base, host: 'a.localhost' }), 'EGRESS_HOST_DENIED');
  expectCode(() => encodeEgressRequest({ ...base, host: 'metadata.google.internal' }), 'EGRESS_HOST_DENIED');
  expectCode(() => encodeEgressRequest({ ...base, host: 'evil.123' }), 'EGRESS_HOST_DENIED');
  expectCode(() => encodeEgressRequest({ ...base, host: '::1' }), 'EGRESS_HOST_DENIED');
  expectCode(() => encodeEgressRequest({ ...base, path: 'relative' }), 'EGRESS_REQUEST_INVALID');
  expectCode(() => encodeEgressRequest({ ...base, path: '/a/../b' }), 'EGRESS_REQUEST_INVALID');
  expectCode(() => encodeEgressRequest({ ...base, path: '/a#b' }), 'EGRESS_REQUEST_INVALID');
  expectCode(() => encodeEgressRequest({ ...base, path: '/a%2fb' }), 'EGRESS_REQUEST_INVALID');
  expectCode(() => encodeEgressRequest({ ...base, path: '/a b' }), 'EGRESS_REQUEST_INVALID');
  expectCode(() => encodeEgressRequest({ ...base, headers: [{ name: 'authorization', value: 'x' }] }), 'EGRESS_REQUEST_INVALID');
  expectCode(() => encodeEgressRequest({ ...base, headers: [{ name: 'host', value: 'x' }] }), 'EGRESS_REQUEST_INVALID');
  expectCode(() => encodeEgressRequest({ ...base, headers: [{ name: 'x-a', value: '1' }, { name: 'x-a', value: '2' }] }), 'EGRESS_REQUEST_INVALID');
  expectCode(() => encodeEgressRequest({ ...base, headers: [{ name: 'X-Bad', value: '1' }] }), 'EGRESS_REQUEST_INVALID');
  expectCode(() => encodeEgressRequest({ ...base, headers: [{ name: 'x-a', value: 'bad\nvalue' }] }), 'EGRESS_REQUEST_INVALID');
  expectCode(() => encodeEgressRequest({ ...base, method: 'HEAD' }), 'INVALID_ARGUMENT');
  expectCode(() => encodeEgressRequest({ ...base, port: 0 }), 'EGRESS_REQUEST_INVALID');
  expectCode(() => encodeEgressRequest({ ...base, workloadId: Buffer.alloc(16) }), 'EGRESS_REQUEST_INVALID');
  expectCode(() => encodeEgressRequest({ ...base, requestDigest: Buffer.alloc(32) }), 'EGRESS_REQUEST_INVALID');
  expectCode(() => encodeEgressResponse({ status: 302, headers: [], body: Buffer.alloc(0) }), 'EGRESS_REDIRECT_BLOCKED');
  expectCode(() => encodeEgressResponse({ status: 200, headers: [{ name: 'set-cookie', value: 'x' }], body: Buffer.alloc(0) }), 'EGRESS_REQUEST_INVALID');
  expectCode(() => encodeEgressResponse({ status: 99, headers: [], body: Buffer.alloc(0) }), 'EGRESS_REQUEST_INVALID');

  // Tampered vectors are rejected on decode.
  const reqBytes = hex(REQ_VECTOR);
  const badMagic = Buffer.from(reqBytes);
  badMagic[0] = 0;
  expectCode(() => decodeEgressRequest(badMagic), 'EGRESS_REQUEST_INVALID');
  expectCode(() => decodeEgressRequest(reqBytes.subarray(0, reqBytes.length - 1)), 'EGRESS_REQUEST_INVALID');
  const rspBytes = hex(RSP_VECTOR);
  const badStatus = Buffer.from(rspBytes);
  badStatus.writeUInt16LE(302, 16);
  expectCode(() => decodeEgressResponse(badStatus), 'EGRESS_REDIRECT_BLOCKED');
  const badReserved = Buffer.from(rspBytes);
  badReserved[24] = 1;
  expectCode(() => decodeEgressResponse(badReserved), 'EGRESS_REQUEST_INVALID');
});

let counter = 0;

function socketPathFor(tag) {
  counter += 1;
  if (process.platform === 'win32') return `\\\\.\\pipe\\rail-sdk-${process.pid}-${tag}-${counter}`;
  return path.join(os.tmpdir(), `rsdk-${process.pid}-${tag}-${counter}.sock`);
}

async function startServer(t, handler) {
  const socketPath = socketPathFor('helper');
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
        const frame = await handler(req);
        if (!frame) return;
        const prefix = Buffer.alloc(4);
        prefix.writeUInt32BE(frame.length, 0);
        conn.write(Buffer.concat([prefix, frame]));
      }).catch(() => conn.destroy());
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
        // already removed
      }
    }
  });
  return socketPath;
}

function healthFrame(req, payload) {
  return encodeCustodianFrame({
    kind: CIP_KIND_RESPONSE, op: CIP_OP_HEALTH, requestId: req.requestId,
    status: CIP_STATUS_OK, reason: 0, payload,
  });
}

function deniedFrame(req, reason) {
  return encodeCustodianFrame({
    kind: CIP_KIND_RESPONSE, op: req.op, requestId: req.requestId,
    status: CIP_STATUS_DENIED, reason, payload: new Uint8Array(0),
    workloadId: req.workloadId,
  });
}

test('createRail health, call, and denial mapping', async (t) => {
  const wl = Buffer.alloc(16, 0x11);
  const seen = [];
  const socketPath = await startServer(t, async (req) => {
    seen.push(req);
    if (req.op === CIP_OP_HEALTH) {
      const payload = Buffer.alloc(8);
      payload[0] = 1;
      payload[1] = 1;
      payload.writeUInt16LE(2, 2);
      payload.writeUInt16LE(3, 4);
      return healthFrame(req, payload);
    }
    if (req.op === CIP_OP_JIT_CALL) return deniedFrame(req, 143);
    return deniedFrame(req, 134);
  });
  const rail = createRail({ socketPath, workloadId: wl });
  const h = await rail.health();
  assert.deepEqual(h, { version: 1, memoryLocked: true, secrets: 2, leases: 3 });
  // Accepts hex workload id too.
  const rail2 = createRail({ socketPath, workloadId: toHex(wl), timeoutMs: 500 });
  assert.equal((await rail2.health(5)).version, 1);
  rail2.close();
  assert.equal(seen[1].requestId, 5n);
  // Denial maps to SdkError with reason name and reasonCode.
  await assert.rejects(
    () => rail.call(CIP_OP_CHALLENGE, 9, new Uint8Array(0)),
    (e) => {
      assert.ok(e instanceof SdkError);
      assert.equal(e.code, 'CUSTODIAN_DENIED');
      assert.equal(e.reasonCode, 134);
      assert.deepEqual(e.toJSON(), { code: 'CUSTODIAN_DENIED', detail: 'custodian denied request', reasonCode: 134 });
      return true;
    },
  );
  rail.close();
  await assert.rejects(() => rail.health(), (e) => e instanceof SdkError && e.code === 'IPC_CLOSED');
  assert.throws(() => createRail({ socketPath: '', workloadId: wl }), (e) => e.code === 'INVALID_ARGUMENT');
  assert.throws(() => createRail({ socketPath, workloadId: Buffer.alloc(16) }), (e) => e.code === 'INVALID_ARGUMENT');
  assert.throws(() => createRail({ socketPath, workloadId: 'zz' }), (e) => e.code === 'INVALID_ARGUMENT');
});

test('createRail fetch roundtrip over real socket and redacts secrets', async (t) => {
  const wl = Buffer.alloc(16, 0x11);
  const leaseToken = Buffer.alloc(192, 0x5a);
  const leaseSentinel = leaseToken.toString('hex');
  const bodySecret = 'body-sentinel-7f3a';
  let captured = null;
  let denyNext = false;
  const socketPath = await startServer(t, async (req) => {
    if (req.op !== CIP_OP_JIT_CALL) return deniedFrame(req, 134);
    if (denyNext) return deniedFrame(req, 143);
    const token = req.payload.subarray(0, 192);
    const egress = decodeEgressRequest(req.payload.subarray(192));
    captured = { token: Buffer.from(token), egress, workloadId: Buffer.from(req.workloadId), requestId: req.requestId };
    const payload = encodeEgressResponse({
      status: 200,
      headers: [{ name: 'content-type', value: 'application/json' }],
      body: Buffer.from('{"echo":true}'),
    });
    return encodeCustodianFrame({
      kind: CIP_KIND_RESPONSE, op: CIP_OP_JIT_CALL, requestId: req.requestId,
      status: CIP_STATUS_OK, reason: 0, payload, workloadId: req.workloadId,
    });
  });
  const rail = createRail({ socketPath, workloadId: wl });
  const result = await rail.fetch('https://api.example.com/v1/items?limit=2', {
    method: 'POST',
    headers: { 'content-type': 'text/plain', 'x-trace-id': 'abc-123' },
    body: bodySecret,
    leaseToken,
    idempotencyKey: Buffer.alloc(16, 0x33),
  });
  assert.equal(result.status, 200);
  assert.deepEqual(result.headers, [{ name: 'content-type', value: 'application/json' }]);
  assert.ok(result.body instanceof Uint8Array);
  assert.equal(Buffer.from(result.body).toString(), '{"echo":true}');
  assert.equal(captured.token.toString('hex'), leaseSentinel);
  assert.equal(captured.egress.method, 'POST');
  assert.equal(captured.egress.host, 'api.example.com');
  assert.equal(captured.egress.port, 443);
  assert.equal(captured.egress.path, '/v1/items?limit=2');
  assert.equal(captured.egress.body.toString(), bodySecret);
  assert.equal(toHex(captured.egress.workloadId), toHex(wl));
  assert.equal(toHex(captured.egress.secretId), toHex(RAIL_EXEC_SECRET_ID));
  assert.equal(toHex(captured.egress.idempotencyKey), toHex(Buffer.alloc(16, 0x33)));
  assert.equal(toHex(captured.egress.requestDigest), toHex(createHash('sha256').update(bodySecret).digest()));
  assert.equal(captured.workloadId.toString('hex'), wl.toString('hex'));
  assert.equal(captured.requestId, 1n);

  // Denial: error carries reason name, reasonCode and requestId only.
  denyNext = true;
  await assert.rejects(
    () => rail.fetch('https://api.example.com/v1/items', { leaseToken }),
    (e) => {
      assert.ok(e instanceof SdkError);
      assert.equal(e.code, 'EGRESS_REDIRECT_BLOCKED');
      assert.equal(e.reasonCode, 143);
      assert.equal(e.requestId, 2n);
      const serialized = JSON.stringify(e) + e.message + e.stack + JSON.stringify(e.toJSON());
      assert.ok(!serialized.includes(leaseSentinel), 'lease token leaked in error');
      assert.ok(!serialized.includes(leaseToken.toString('base64')), 'lease token base64 leaked');
      assert.ok(!serialized.includes(bodySecret), 'body leaked in error');
      return true;
    },
  );
  // Validation failures do not include the lease token either.
  await assert.rejects(
    () => rail.fetch('http://api.example.com/x', { leaseToken }),
    (e) => e instanceof SdkError && e.code === 'EGRESS_REQUEST_INVALID' && !JSON.stringify(e).includes(leaseSentinel),
  );
  await assert.rejects(
    () => rail.fetch('https://api.example.com/x', { leaseToken: Buffer.alloc(10) }),
    (e) => e.code === 'INVALID_ARGUMENT' && !JSON.stringify(e).includes(leaseSentinel),
  );
  await assert.rejects(
    () => rail.fetch('https://user:pass@api.example.com/x', { leaseToken }),
    (e) => e.code === 'EGRESS_REQUEST_INVALID',
  );
  await assert.rejects(
    () => rail.fetch('https://127.0.0.1/x', { leaseToken }),
    (e) => e.code === 'EGRESS_HOST_DENIED',
  );
  rail.close();
});

test('createRail callTool matches Go envelope vector and wraps handlers', async (t) => {
  const wl = Buffer.alloc(16, 0x11);
  const socketPath = await startServer(t, async (req) => healthFrame(req, Buffer.alloc(8)));
  const rail = createRail({ socketPath, workloadId: wl });
  const args = { path: 'a.txt' };
  const out = await rail.callTool('read_file', args, {
    resourceId: 7,
    sequence: 1,
    idempotencyKey: Buffer.alloc(16, 0x33),
  });
  assert.equal(toHex(out.envelope), TOOL_ENV_VECTOR);
  assert.equal(toHex(out.actionDigest), TOOL_DIGEST_VECTOR);
  assert.equal('result' in out, false);
  const parsed = parseEnvelope(out.envelope);
  assert.equal(Buffer.from(parsed.payload).toString(), '{"tool":"read_file","arguments":{"path":"a.txt"}}');

  // Default idempotency key derives from the provisional zero-key digest and
  // auto-increments the sequence starting at 1.
  const first = await rail.callTool('read_file', { b: 2, a: 1 }, { resourceId: 7 });
  const second = await rail.callTool('read_file', { b: 2, a: 1 }, { resourceId: 7 });
  const p1 = parseEnvelope(first.envelope);
  const p2 = parseEnvelope(second.envelope);
  assert.equal(p1.sequence, 1n);
  assert.equal(p2.sequence, 2n);
  assert.equal(Buffer.from(p1.payload).toString(), '{"tool":"read_file","arguments":{"a":1,"b":2}}');
  assert.notEqual(toHex(p1.idempotencyKey), '00'.repeat(16));
  assert.notEqual(p1.idempotencyKey[0], 0);
  const provisional = buildEnvelope(1, 0, 1n, 0n, 1n, 0n, wl, 7n, Buffer.alloc(16), p1.payload);
  const wantIdem = Buffer.from(actionDigest(provisional).subarray(0, 16));
  if (wantIdem.every((b) => b === 0)) wantIdem[0] = 1;
  assert.equal(toHex(p1.idempotencyKey), toHex(wantIdem));
  // Deterministic for identical inputs.
  const firstAgain = await rail.callTool('read_file', { b: 2, a: 1 }, { resourceId: 7, sequence: 1 });
  assert.equal(toHex(firstAgain.envelope), toHex(first.envelope));
  // Handler form returns the result.
  const withHandler = await rail.callTool('sum', [1, 2], {
    resourceId: 7,
    sequence: 9,
    handler: async (a) => a[0] + a[1],
  });
  assert.equal(withHandler.result, 3);
  assert.equal(parseEnvelope(withHandler.envelope).sequence, 9n);
  await assert.rejects(() => rail.callTool('x', {}, {}), (e) => e.code === 'INVALID_ARGUMENT');
  await assert.rejects(() => rail.callTool('', {}, { resourceId: 7 }), (e) => e.code === 'INVALID_ARGUMENT');
  await assert.rejects(() => rail.callTool('x', { f: () => 1 }, { resourceId: 7 }), (e) => e.code === 'INVALID_ARGUMENT');
  rail.close();

  // wrapTool standalone: requires workloadId, increments sequence per call.
  assert.throws(() => wrapTool('t', () => 1, { resourceId: 1 }), (e) => e.code === 'INVALID_ARGUMENT');
  assert.throws(() => wrapTool('t', 'not-a-function', { workloadId: wl, resourceId: 1 }), (e) => e.code === 'INVALID_ARGUMENT');
  const wrapped = wrapTool('add', async (a) => a.x + a.y, { workloadId: wl, resourceId: 7 });
  const r1 = await wrapped({ x: 2, y: 3 });
  const r2 = await wrapped({ x: 2, y: 3 });
  assert.equal(r1.result, 5);
  assert.equal(parseEnvelope(r1.envelope).sequence, 1n);
  assert.equal(parseEnvelope(r2.envelope).sequence, 2n);
  assert.equal(r1.actionDigest.length, 32);
  assert.equal(toHex(parseEnvelope(r1.envelope).workloadId), toHex(wl));
});
