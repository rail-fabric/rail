#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Rail Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Black-box gateway seal replay. Runs entirely outside the source tree:
# builds the CLI, packs and installs both npm packages, packages and builds an
# empty Rust consumer against the extracted crates, then drives a live
# `rail serve` with an HTTPS upstream and a downstream clearing verifier.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/rail-gateway-seal.XXXXXX")"
if command -v cygpath >/dev/null 2>&1; then
  ROOT="$(cygpath -m "$ROOT")"
  WORK="$(cygpath -m "$WORK")"
fi

PIDS=()
FAILED=0
cleanup() {
  local code=$?
  trap - EXIT INT TERM
  for pid in "${PIDS[@]:-}"; do
    if [ -n "${pid:-}" ]; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  wait 2>/dev/null || true
  rm -rf "$WORK" 2>/dev/null || true
  exit "$code"
}
trap cleanup EXIT INT TERM

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

free_port() {
  node -e 'const net=require("net");const s=net.createServer();s.listen(0,"127.0.0.1",()=>{const p=s.address().port;console.log(p);s.close();});'
}

wait_http() {
  local url="$1" label="$2" i
  for i in $(seq 1 100); do
    if curl -fsS -k "$url" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  fail "$label did not become ready at $url"
}

expect_eq() {
  local name="$1" expected="$2" actual="$3"
  if [ "$expected" = "$actual" ]; then
    echo "PROBE $name PASS expected=$expected actual=$actual"
  else
    echo "PROBE $name FAIL expected=$expected actual=$actual"
    FAILED=1
  fi
}

# 1. Build the CLI outside the source tree.
mkdir -p "$WORK/bin"
(cd "$ROOT/cmd/rail" && go build -trimpath -buildvcs=false -o "$WORK/bin/rail" .)
RAIL="$WORK/bin/rail"
echo "BUILD cli PASS"

# 2. Pack both npm packages and install the tarballs into an empty project.
mkdir -p "$WORK/npm-pack" "$WORK/npm-consumer"
NPM_WIRE_VERSION="$(node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).version)' "$ROOT/packages/npm/rail-wire/package.json")"
NPM_SDK_VERSION="$(node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).version)' "$ROOT/packages/npm/sdk/package.json")"
(cd "$ROOT/packages/npm/rail-wire" && npm pack --pack-destination "$WORK/npm-pack" >/dev/null)
(cd "$ROOT/packages/npm/sdk" && npm pack --pack-destination "$WORK/npm-pack" >/dev/null)
cat > "$WORK/npm-consumer/package.json" <<'JSON'
{"name":"rail-blackbox-consumer","private":true,"type":"module"}
JSON
(cd "$WORK/npm-consumer" && npm install --offline --ignore-scripts --no-audit --no-fund \
  "$WORK/npm-pack/rail-fabric-rail-wire-$NPM_WIRE_VERSION.tgz" \
  "$WORK/npm-pack/rail-fabric-sdk-$NPM_SDK_VERSION.tgz" >/dev/null)
cat > "$WORK/npm-consumer/smoke.mjs" <<'JS'
import { encodeWalFrame, decodeWalFrame, decodePolicy2, policy2Hash } from '@rail-fabric/rail-wire';
import { verifyTrustBundle } from '@rail-fabric/sdk';
import { createClearingMiddleware, withRailClearing } from '@rail-fabric/sdk/clearing';
const prev = new Uint8Array(32);
const payload = new TextEncoder().encode('blackbox');
const frame = encodeWalFrame(1, prev, payload);
const decoded = decodeWalFrame(frame, 1, prev);
if (new TextDecoder().decode(decoded.payload) !== 'blackbox') throw new Error('wal roundtrip');
if (typeof decodePolicy2 !== 'function' || typeof policy2Hash !== 'function') throw new Error('policy2 exports');
if (typeof verifyTrustBundle !== 'function' || typeof createClearingMiddleware !== 'function' || typeof withRailClearing !== 'function') throw new Error('sdk exports');
console.log('npm-consumer-ok');
JS
NPM_SMOKE="$(cd "$WORK/npm-consumer" && node smoke.mjs)"
[ "$NPM_SMOKE" = "npm-consumer-ok" ] || fail "npm consumer smoke: $NPM_SMOKE"
echo "BUILD npm-consumer PASS"

# 3. Package all three Rust crates and build an empty Rust consumer against
#    the extracted packaged crates.
mkdir -p "$WORK/rust-pack" "$WORK/rust-consumer/src"
crate_version() {
  awk -F'"' '/^version = / {print $2; exit}' "$ROOT/packages/rust/$1/Cargo.toml"
}
for crate in rail-wire rail-verify rail-sdk; do
  (cd "$ROOT/packages/rust/$crate" && cargo package --locked --allow-dirty >/dev/null)
  version="$(crate_version "$crate")"
  crate_file="$ROOT/packages/rust/$crate/target/package/$crate-$version.crate"
  [ -f "$crate_file" ] || fail "packaged crate missing: $crate_file"
  tar --force-local -xzf "$crate_file" -C "$WORK/rust-pack"
done
WIRE_VERSION="$(crate_version rail-wire)"
VERIFY_VERSION="$(crate_version rail-verify)"
SDK_VERSION="$(crate_version rail-sdk)"
cat > "$WORK/rust-consumer/Cargo.toml" <<EOF
[package]
name = "rail-consumer"
version = "0.0.0"
edition = "2024"

[dependencies]
rail-wire = { path = "$WORK/rust-pack/rail-wire-$WIRE_VERSION" }
rail-verify = { path = "$WORK/rust-pack/rail-verify-$VERIFY_VERSION" }
rail-sdk = { path = "$WORK/rust-pack/rail-sdk-$SDK_VERSION" }
EOF
cat > "$WORK/rust-consumer/src/main.rs" <<'RS'
use std::env;
use std::fs;

fn main() {
    let path = env::args().nth(1).expect("policy path");
    let bytes = fs::read(path).expect("read policy");
    rail_wire::decode_policy2(&bytes).expect("decode policy2");
    let hash = rail_wire::policy2_hash(&bytes);
    let hex: String = hash.iter().map(|b| format!("{:02x}", b)).collect();
    let _ = rail_verify::clearing::CLEARING_RECEIPT_TTL_MS;
    let _ = std::any::type_name::<rail_sdk::middleware::ClearingVerifier>();
    println!("{hex}");
}
RS
cargo build --quiet --manifest-path "$WORK/rust-consumer/Cargo.toml"
RUST_BIN="$WORK/rust-consumer/target/debug/rail-consumer"
if [ ! -x "$RUST_BIN" ] && [ -x "$RUST_BIN.exe" ]; then
  RUST_BIN="$RUST_BIN.exe"
fi
[ -x "$RUST_BIN" ] || fail "rust consumer binary missing"
echo "BUILD rust-consumer PASS"

# 4. Create a local HTTPS upstream certificate and helper scripts.
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$WORK/upstream.key" -out "$WORK/upstream.crt" -days 1 \
  -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1

cat > "$WORK/upstream.mjs" <<'JS'
import https from 'node:https';
import fs from 'node:fs';
const [keyPath, certPath, portArg, capturePath] = process.argv.slice(2);
const server = https.createServer(
  { key: fs.readFileSync(keyPath), cert: fs.readFileSync(certPath) },
  (req, res) => {
    if (req.method === 'GET' && req.url === '/healthz') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('ok');
      return;
    }
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      fs.writeFileSync(capturePath, JSON.stringify({
        method: req.method,
        url: req.url,
        headers: req.headers,
        body: body.toString('base64'),
      }));
      res.writeHead(201, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, bytes: body.length }));
    });
  },
);
server.listen(Number(portArg), '127.0.0.1');
JS

cat > "$WORK/npm-consumer/downstream.mjs" <<'JS'
import http from 'node:http';
import fs from 'node:fs';
import { verifyTrustBundle } from '@rail-fabric/sdk';
import { createClearingMiddleware } from '@rail-fabric/sdk/clearing';

const [trustPath, portArg, offsetArg] = process.argv.slice(2);
const trust = verifyTrustBundle(fs.readFileSync(trustPath, 'utf8'));
const offset = Number(offsetArg || '0');
const mw = createClearingMiddleware({
  trust,
  replayWindowMs: 300000,
  now: () => Date.now() + offset,
});
const server = http.createServer((req, res) => {
  if (req.method === 'GET' && req.url === '/healthz') {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('ok');
    return;
  }
  Promise.resolve(mw(req, res, () => {
    res.statusCode = 204;
    res.end();
  })).catch((e) => {
    if (!res.destroyed && !res.writableEnded) {
      res.statusCode = 500;
      res.end(String(e));
    }
  });
});
server.listen(Number(portArg), '127.0.0.1');
JS

cat > "$WORK/npm-consumer/probe.mjs" <<'JS'
import fs from 'node:fs';
import http from 'node:http';

const [capturePath, captureEdPath, downstreamPort, expiredPort] = process.argv.slice(2);
const cap = JSON.parse(fs.readFileSync(capturePath, 'utf8'));
const capEd = JSON.parse(fs.readFileSync(captureEdPath, 'utf8'));

function request(port, capture, body, unsigned = false) {
  return new Promise((resolve, reject) => {
    const headers = {};
    for (const [k, v] of Object.entries(capture.headers)) {
      const lk = k.toLowerCase();
      if (['connection', 'keep-alive', 'transfer-encoding', 'content-length'].includes(lk)) continue;
      if (unsigned && (lk === 'rail-clearing-receipt' || lk === 'content-digest')) continue;
      headers[k] = Array.isArray(v) ? v.join(', ') : v;
    }
    const req = http.request({
      host: '127.0.0.1',
      port: Number(port),
      method: capture.method,
      path: capture.url,
      headers,
    }, (res) => {
      res.resume();
      res.on('end', () => resolve(res.statusCode));
    });
    req.on('error', reject);
    req.end(body);
  });
}

const body = Buffer.from(cap.body, 'base64');
const bodyEd = Buffer.from(capEd.body, 'base64');
const results = [];
results.push(['unsigned', await request(downstreamPort, cap, body, true)]);
results.push(['valid', await request(downstreamPort, cap, body, false)]);
results.push(['replay', await request(downstreamPort, cap, body, false)]);
results.push(['body_swap', await request(downstreamPort, cap, Buffer.concat([body, Buffer.from('x')]), false)]);
results.push(['expired', await request(expiredPort, cap, body, false)]);
results.push(['classical_downgrade', await request(downstreamPort, capEd, bodyEd, false)]);
for (const [name, status] of results) console.log(`${name}=${status}`);
JS

cat > "$WORK/npm-consumer/hash.mjs" <<'JS'
import fs from 'node:fs';
import { decodePolicy2, policy2Hash } from '@rail-fabric/rail-wire';
const bytes = fs.readFileSync(process.argv[2]);
decodePolicy2(bytes);
console.log(Buffer.from(policy2Hash(bytes)).toString('hex'));
JS

cat > "$WORK/npm-consumer/mcp_call.mjs" <<'JS'
const [base, id, args, idem] = process.argv.slice(2);
const body = JSON.stringify({
  jsonrpc: '2.0', id, method: 'tools/call',
  params: { name: 'echo', arguments: JSON.parse(args) },
});
const headers = {
  'content-type': 'application/json',
  'Mcp-Method': 'tools/call',
  'Mcp-Name': 'echo',
  'MCP-Protocol-Version': '2026-07-28',
};
if (idem) headers['Idempotency-Key'] = idem;
const res = await fetch(`${base}/mcp`, { method: 'POST', headers, body });
const text = await res.text();
let out = 'BAD_JSON';
try {
  const j = JSON.parse(text);
  out = j.result ? 'OK' : `ERR:${j.error?.data || j.error?.message || 'UNKNOWN'}`;
} catch {}
console.log(out);
JS

# 5. Start an HTTPS upstream and a live rail serve workspace.
UPSTREAM_PORT="$(free_port)"
SERVE_PORT="$(free_port)"
DOWNSTREAM_PORT="$(free_port)"
EXPIRED_PORT="$(free_port)"
ED_UPSTREAM_PORT="$(free_port)"
ED_SERVE_PORT="$(free_port)"

node "$WORK/upstream.mjs" "$WORK/upstream.key" "$WORK/upstream.crt" "$UPSTREAM_PORT" "$WORK/capture.json" \
  >"$WORK/upstream.log" 2>&1 &
PIDS+=("$!")
wait_http "https://127.0.0.1:$UPSTREAM_PORT/healthz" "upstream"

"$RAIL" init --dir "$WORK/ws" --json >/dev/null
cp "$WORK/upstream.crt" "$WORK/ws/upstream.crt"
node - "$WORK/ws/rail.workspace.json" "$UPSTREAM_PORT" <<'NODE'
const fs = require('node:fs');
const [cfgPath, portArg] = process.argv.slice(2);
const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
const port = Number(portArg);
cfg.hosts = ['127.0.0.1'];
cfg.allow_private_hosts = true;
cfg.tls_ca_file = 'upstream.crt';
cfg.serve_tools = [{
  name: 'echo', resource_id: 1, host: '127.0.0.1', port,
  method: 'POST', path: '/v1/echo', amount: 0,
}];
fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2) + '\n');
NODE

"$RAIL" serve --config "$WORK/ws/rail.workspace.json" --listen "127.0.0.1:$SERVE_PORT" --allow-private-hosts --json \
  >"$WORK/serve.log" 2>&1 &
PIDS+=("$!")
wait_http "http://127.0.0.1:$SERVE_PORT/healthz" "rail serve"

curl -fsS -X POST "http://127.0.0.1:$SERVE_PORT/mcp" \
  -H 'Content-Type: application/json' \
  -H 'Mcp-Method: tools/call' \
  -H 'Mcp-Name: echo' \
  -H 'MCP-Protocol-Version: 2026-07-28' \
  -H 'Idempotency-Key: blackbox-hybrid-1' \
  --data '{"jsonrpc":"2.0","id":"hybrid-1","method":"tools/call","params":{"name":"echo","arguments":{}}}' \
  >"$WORK/mcp-hybrid.json"
for i in $(seq 1 50); do [ -s "$WORK/capture.json" ] && break; sleep 0.1; done
[ -s "$WORK/capture.json" ] || fail "hybrid upstream capture missing"

curl -fsS "http://127.0.0.1:$SERVE_PORT/.well-known/rail-trust-bundle.json" -o "$WORK/trust.json"
LOG_PUB="$(node -e 'const fs=require("fs");console.log(JSON.parse(fs.readFileSync(process.argv[1],"utf8")).log_public_key)' "$WORK/trust.json")"

# 5b. Lease renewal past lease_ttl (starter policy lease_ttl=5000 ms).
sleep 6
HEALTH_AFTER_LEASE="$(curl -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:$SERVE_PORT/healthz")"
expect_eq "lease_renewal_health" 200 "$HEALTH_AFTER_LEASE"
LEASE_CALL="$(node "$WORK/npm-consumer/mcp_call.mjs" "http://127.0.0.1:$SERVE_PORT" "lease-renew-1" '{}' "blackbox-lease-renew-1")"
if [ "$LEASE_CALL" = "OK" ]; then
  echo "PROBE lease_renewal_call PASS expected=OK actual=$LEASE_CALL"
else
  echo "PROBE lease_renewal_call FAIL expected=OK actual=$LEASE_CALL"
  FAILED=1
fi
# Refresh capture with the post-renewal receipt used by downstream probes.
for i in $(seq 1 50); do [ -s "$WORK/capture.json" ] && break; sleep 0.1; done

# 5c. Nested/case proxy amount bypasses must fail 403 AMOUNT_INVALID with zero upstream calls.
CAPTURE_HASH_BEFORE="$(sha256sum "$WORK/capture.json" | awk '{print $1}')"
for pair in 'nested_case:{"Amount":1}' 'nested_only:{"payment":{"amount":1000000}}' 'nested_extra:{"amount":1,"payment":{"amount":1000000}}'; do
  probe_name="${pair%%:*}"
  probe_body="${pair#*:}"
  PROXY_STATUS="$(curl -sS -o "$WORK/proxy-deny.out" -w '%{http_code}' \
    -x "http://127.0.0.1:$SERVE_PORT" --noproxy "" \
    -H 'Content-Type: application/json' --data "$probe_body" \
    "http://127.0.0.1:$UPSTREAM_PORT/v1/echo")"
  expect_eq "proxy_${probe_name}_status" 403 "$PROXY_STATUS"
  if grep -q "AMOUNT_INVALID" "$WORK/proxy-deny.out"; then
    echo "PROBE proxy_${probe_name}_code PASS expected=AMOUNT_INVALID actual=AMOUNT_INVALID"
  else
    echo "PROBE proxy_${probe_name}_code FAIL expected=AMOUNT_INVALID actual=$(cat "$WORK/proxy-deny.out")"
    FAILED=1
  fi
done
CAPTURE_HASH_AFTER="$(sha256sum "$WORK/capture.json" | awk '{print $1}')"
if [ "$CAPTURE_HASH_BEFORE" = "$CAPTURE_HASH_AFTER" ]; then
  echo "PROBE proxy_bypass_upstream_calls PASS expected=0 actual=0"
else
  echo "PROBE proxy_bypass_upstream_calls FAIL expected=0 actual=upstream-called"
  FAILED=1
fi

# 6. Start a second Ed25519-only serve workspace sharing the same log key but
#    without ML-DSA-65, to obtain a classical-only receipt for downgrade tests.
# Snapshot only the immutable workspace config and key files for the second
# Ed25519-only workspace: copying .rail wholesale races with the live serve
# worker's WAL/state/lock writes on fast or Windows filesystems.
rm -rf "$WORK/ws-ed"
mkdir -p "$WORK/ws-ed/.rail/receipts" "$WORK/ws-ed/.rail/pending"
for f in rail.toml rail.workspace.json rail.secret upstream.crt; do
  if [ -e "$WORK/ws/$f" ]; then cp "$WORK/ws/$f" "$WORK/ws-ed/$f"; fi
done
for f in "$WORK/ws/.rail/"*.key "$WORK/ws/.rail/"*.pub; do
  [ -e "$f" ] || continue
  cp "$f" "$WORK/ws-ed/.rail/$(basename "$f")"
done
rm -f "$WORK/ws-ed/.rail/mldsa.key" "$WORK/ws-ed/.rail/mldsa.pub"
node - "$WORK/ws-ed/rail.workspace.json" "$ED_UPSTREAM_PORT" <<'NODE'
const fs = require('node:fs');
const [cfgPath, portArg] = process.argv.slice(2);
const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
cfg.serve_tools[0].port = Number(portArg);
fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2) + '\n');
NODE
node "$WORK/upstream.mjs" "$WORK/upstream.key" "$WORK/upstream.crt" "$ED_UPSTREAM_PORT" "$WORK/capture-ed.json" \
  >"$WORK/upstream-ed.log" 2>&1 &
PIDS+=("$!")
wait_http "https://127.0.0.1:$ED_UPSTREAM_PORT/healthz" "upstream-ed"
"$RAIL" serve --config "$WORK/ws-ed/rail.workspace.json" --listen "127.0.0.1:$ED_SERVE_PORT" --allow-private-hosts --json \
  >"$WORK/serve-ed.log" 2>&1 &
PIDS+=("$!")
wait_http "http://127.0.0.1:$ED_SERVE_PORT/healthz" "rail serve-ed"
curl -fsS -X POST "http://127.0.0.1:$ED_SERVE_PORT/mcp" \
  -H 'Content-Type: application/json' \
  -H 'Mcp-Method: tools/call' \
  -H 'Mcp-Name: echo' \
  -H 'MCP-Protocol-Version: 2026-07-28' \
  -H 'Idempotency-Key: blackbox-ed-1' \
  --data '{"jsonrpc":"2.0","id":"ed-1","method":"tools/call","params":{"name":"echo","arguments":{}}}' \
  >"$WORK/mcp-ed.json"
for i in $(seq 1 50); do [ -s "$WORK/capture-ed.json" ] && break; sleep 0.1; done
[ -s "$WORK/capture-ed.json" ] || fail "classical upstream capture missing"

# 7. Start downstream clearing verifiers (normal and future-clock expiry).
node "$WORK/npm-consumer/downstream.mjs" "$WORK/trust.json" "$DOWNSTREAM_PORT" 0 \
  >"$WORK/downstream.log" 2>&1 &
PIDS+=("$!")
wait_http "http://127.0.0.1:$DOWNSTREAM_PORT/healthz" "downstream"
node "$WORK/npm-consumer/downstream.mjs" "$WORK/trust.json" "$EXPIRED_PORT" 400000 \
  >"$WORK/downstream-expired.log" 2>&1 &
PIDS+=("$!")
wait_http "http://127.0.0.1:$EXPIRED_PORT/healthz" "downstream-expired"

# 8. Execute downstream adversarial probes.
node "$WORK/npm-consumer/probe.mjs" "$WORK/capture.json" "$WORK/capture-ed.json" "$DOWNSTREAM_PORT" "$EXPIRED_PORT" \
  >"$WORK/probes.out"
while IFS='=' read -r name status; do
  case "$name" in
    unsigned) expect_eq "$name" 401 "$status" ;;
    valid) expect_eq "$name" 204 "$status" ;;
    replay) expect_eq "$name" 409 "$status" ;;
    body_swap) expect_eq "$name" 403 "$status" ;;
    expired) expect_eq "$name" 403 "$status" ;;
    classical_downgrade) expect_eq "$name" 403 "$status" ;;
    *) fail "unknown probe $name" ;;
  esac
done < "$WORK/probes.out"

# 8b. Restart spend persistence: durable serve authority state survives kill -9.
SPEND_PORT="$(free_port)"
"$RAIL" init --dir "$WORK/ws-spend" --json >/dev/null
cp "$WORK/upstream.crt" "$WORK/ws-spend/upstream.crt"
cat > "$WORK/ws-spend/rail.toml" <<'TOML'
policy_epoch = 1
authority_epoch = 1
min_policy_epoch = 1
lease_ttl = 5000
max_escrow_ticks = 900000
default_allowed_ops = ["read", "authorize_mutation", "escrow_release"]

[[rules]]
resource_id = 1
ops = ["read", "authorize_mutation", "escrow_release"]
max_amount_minor = 1000
spend_limit_minor = 100
rate_limit = 100
escrow_threshold_minor = 500
require_escrow = false
label = "spend"
TOML
node - "$WORK/ws-spend/rail.workspace.json" "$UPSTREAM_PORT" <<'NODE'
const fs = require('node:fs');
const [cfgPath, portArg] = process.argv.slice(2);
const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
const port = Number(portArg);
cfg.hosts = ['127.0.0.1'];
cfg.allow_private_hosts = true;
cfg.tls_ca_file = 'upstream.crt';
cfg.serve_tools = [{
  name: 'echo', resource_id: 1, host: '127.0.0.1', port,
  method: 'POST', path: '/v1/echo',
}];
fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2) + '\n');
NODE
"$RAIL" serve --config "$WORK/ws-spend/rail.workspace.json" --listen "127.0.0.1:$SPEND_PORT" --allow-private-hosts --json \
  >"$WORK/serve-spend.log" 2>&1 &
SPEND_PID=$!
PIDS+=("$SPEND_PID")
wait_http "http://127.0.0.1:$SPEND_PORT/healthz" "rail serve-spend"
SPEND_FIRST="$(node "$WORK/npm-consumer/mcp_call.mjs" "http://127.0.0.1:$SPEND_PORT" "spend-1" '{"amount":60}' "spend-1")"
if [ "$SPEND_FIRST" = "OK" ]; then
  echo "PROBE restart_spend_first PASS expected=OK actual=$SPEND_FIRST"
else
  echo "PROBE restart_spend_first FAIL expected=OK actual=$SPEND_FIRST"
  FAILED=1
fi
kill -9 "$SPEND_PID" 2>/dev/null || true
wait "$SPEND_PID" 2>/dev/null || true
"$RAIL" serve --config "$WORK/ws-spend/rail.workspace.json" --listen "127.0.0.1:$SPEND_PORT" --allow-private-hosts --json \
  >"$WORK/serve-spend-restart.log" 2>&1 &
PIDS+=("$!")
wait_http "http://127.0.0.1:$SPEND_PORT/healthz" "rail serve-spend-restart"
SPEND_SECOND="$(node "$WORK/npm-consumer/mcp_call.mjs" "http://127.0.0.1:$SPEND_PORT" "spend-2" '{"amount":50}' "spend-2")"
expect_eq "restart_spend_persisted" "ERR:SPEND_LIMIT_EXCEEDED" "$SPEND_SECOND"
SPEND_THIRD="$(node "$WORK/npm-consumer/mcp_call.mjs" "http://127.0.0.1:$SPEND_PORT" "spend-3" '{"amount":40}' "spend-3")"
if [ "$SPEND_THIRD" = "OK" ]; then
  echo "PROBE restart_spend_remaining PASS expected=OK actual=$SPEND_THIRD"
else
  echo "PROBE restart_spend_remaining FAIL expected=OK actual=$SPEND_THIRD"
  FAILED=1
fi
# The downstream valid/replay probes above ran through a bare node:http server
# (no pre-read rawBody), so stream buffering is covered by valid=204/replay=409.

# 9. Tampered trust bundle must fail closed with exit 2.
node - "$WORK/trust.json" "$WORK/trust-tampered.json" <<'NODE'
const fs = require('node:fs');
const [src, dst] = process.argv.slice(2);
const bundle = JSON.parse(fs.readFileSync(src, 'utf8'));
bundle.issuer = 'rail-evil';
fs.writeFileSync(dst, JSON.stringify(bundle, null, 2) + '\n');
NODE
set +e
"$RAIL" verify trust-bundle --bundle "$WORK/trust-tampered.json" --pub "$LOG_PUB" --json >"$WORK/tampered.out" 2>&1
TAMPERED_CODE=$?
set -e
expect_eq "tampered_bundle" 2 "$TAMPERED_CODE"

# 10. Go/Node/Rust canonical policy hash parity.
"$RAIL" policy compile --file "$WORK/ws/rail.toml" --out "$WORK/policy.bin" --json >"$WORK/compile.json"
GO_HASH="$(node -e 'const fs=require("fs");console.log(JSON.parse(fs.readFileSync(process.argv[1],"utf8")).policy_hash)' "$WORK/compile.json")"
NODE_HASH="$(cd "$WORK/npm-consumer" && node hash.mjs "$WORK/policy.bin")"
RUST_HASH="$("$RUST_BIN" "$WORK/policy.bin")"
if [ "$GO_HASH" = "$NODE_HASH" ] && [ "$GO_HASH" = "$RUST_HASH" ]; then
  echo "PROBE hash_parity PASS expected=$GO_HASH actual=$GO_HASH node=$NODE_HASH rust=$RUST_HASH"
else
  echo "PROBE hash_parity FAIL go=$GO_HASH node=$NODE_HASH rust=$RUST_HASH"
  FAILED=1
fi

# 11. Linux namespace + seccomp I1 sandbox probe (Linux only).
# Ubuntu 24.04+ restricts unprivileged user namespaces by default
# (kernel.apparmor_restrict_unprivileged_userns=1), so CLONE_NEWUSER returns
# EPERM unless the host/CI runner enables unprivileged user namespaces. The
# probe asks `rail doctor --json` for real availability first:
#   - available: assert the full child isolation probe AND assert fail-closed
#     exit 3 (UNSUPPORTED_SUBSTRATE) via RAIL_SANDBOX_FORCE_EPERM=1;
#   - restricted/EPERM: verify real fail-closed exit 3 with actionable
#     diagnostic and SKIP the child-execution assertion (never falsify PASS);
#   - non-Linux: SKIP.
if [ "$(uname -s)" = "Linux" ]; then
  "$RAIL" init --dir "$WORK/ws-sandbox" --json >/dev/null
  printf 'rail-sandbox-secret-sentinel-0123456789\n' > "$WORK/ws-sandbox/rail.secret"
  chmod 600 "$WORK/ws-sandbox/rail.secret"
  SANDBOX_CHILD_MARKER="$WORK/sandbox-child.marker"
  SANDBOX_CHILD_SCRIPT='set -eu; test ! -e /workspace/rail.secret; test ! -e /workspace/.rail; test ! -e rail.secret; test ! -e .rail; if grep -aq rail-sandbox-secret-sentinel /proc/*/environ 2>/dev/null; then exit 9; fi; grep -q "^Seccomp:[[:space:]]*2" /proc/self/status; echo SANDBOX_CHILD_OK'

  "$RAIL" doctor --workspace "$WORK/ws-sandbox" --json >"$WORK/sandbox-doctor.json" 2>"$WORK/sandbox-doctor.err" || true
  NS_STATUS="$(node -e 'const fs=require("fs");try{const d=JSON.parse(fs.readFileSync(process.argv[1],"utf8"));const c=(d.checks||[]).find((x)=>x.name==="user_namespaces");process.stdout.write(c?c.status:"MISSING");}catch(e){process.stdout.write("MISSING");}' "$WORK/sandbox-doctor.json")"
  NS_DETAIL="$(node -e 'const fs=require("fs");try{const d=JSON.parse(fs.readFileSync(process.argv[1],"utf8"));const c=(d.checks||[]).find((x)=>x.name==="user_namespaces");process.stdout.write(c?c.detail:"missing");}catch(e){process.stdout.write("missing");}' "$WORK/sandbox-doctor.json")"
  echo "PROBE linux_user_namespaces status=$NS_STATUS detail=$(printf '%s' "$NS_DETAIL" | tr '\n' ' ' | cut -c1-200)"

  # Deterministic EPERM simulation: RAIL_SANDBOX_FORCE_EPERM=1 forces the
  # fail-closed probe path (it can only deny) and must exit 3 with the exact
  # EPERM/AppArmor diagnostic without running the child.
  rm -f "$SANDBOX_CHILD_MARKER"
  set +e
  RAIL_SANDBOX_FORCE_EPERM=1 "$RAIL" exec --config "$WORK/ws-sandbox/rail.workspace.json" --sandbox --require-i1 -- /bin/sh -c "echo ran > '$SANDBOX_CHILD_MARKER'" >"$WORK/sandbox-sim.out" 2>"$WORK/sandbox-sim.err"
  SIM_CODE=$?
  set -e
  SIM_ERR="$(tr '\n' ' ' < "$WORK/sandbox-sim.err" | cut -c1-240)"
  if [ "$SIM_CODE" = "3" ] && grep -q "UNSUPPORTED_SUBSTRATE" "$WORK/sandbox-sim.err" && grep -q "EPERM: unprivileged user namespaces restricted by kernel/AppArmor" "$WORK/sandbox-sim.err" && [ ! -e "$SANDBOX_CHILD_MARKER" ]; then
    echo "PROBE linux_sandbox_fail_closed PASS expected=3/UNSUPPORTED_SUBSTRATE actual=$SIM_CODE/$SIM_ERR"
  else
    echo "PROBE linux_sandbox_fail_closed FAIL expected=3/UNSUPPORTED_SUBSTRATE actual=$SIM_CODE/$SIM_ERR"
    FAILED=1
  fi

  if [ "$NS_STATUS" = "PASS" ]; then
    rm -f "$SANDBOX_CHILD_MARKER"
    set +e
    SANDBOX_OUT="$("$RAIL" exec --config "$WORK/ws-sandbox/rail.workspace.json" --sandbox --require-i1 -- /bin/sh -c "$SANDBOX_CHILD_SCRIPT" 2>"$WORK/sandbox.err")"
    SANDBOX_CODE=$?
    set -e
    if [ "$SANDBOX_CODE" = "0" ] && [ "$SANDBOX_OUT" = "SANDBOX_CHILD_OK" ]; then
      echo "PROBE linux_sandbox_isolation PASS expected=0/SANDBOX_CHILD_OK actual=$SANDBOX_CODE/$SANDBOX_OUT"
    else
      echo "PROBE linux_sandbox_isolation FAIL expected=0/SANDBOX_CHILD_OK actual=$SANDBOX_CODE/$SANDBOX_OUT"
      cat "$WORK/sandbox.err" >&2 || true
      FAILED=1
    fi
  else
    # Locked-down host: verify the real probe fails closed and never runs the
    # child, then SKIP the child-execution assertion with a clear diagnostic.
    rm -f "$SANDBOX_CHILD_MARKER"
    set +e
    SANDBOX_OUT="$("$RAIL" exec --config "$WORK/ws-sandbox/rail.workspace.json" --sandbox --require-i1 -- /bin/sh -c "echo ran > '$SANDBOX_CHILD_MARKER'; echo SANDBOX_CHILD_OK" 2>"$WORK/sandbox.err")"
    SANDBOX_CODE=$?
    set -e
    REAL_ERR="$(tr '\n' ' ' < "$WORK/sandbox.err" | cut -c1-240)"
    if [ "$SANDBOX_CODE" = "3" ] && grep -q "UNSUPPORTED_SUBSTRATE" "$WORK/sandbox.err" && [ ! -e "$SANDBOX_CHILD_MARKER" ]; then
      echo "PROBE linux_sandbox_fail_closed_real PASS expected=3/UNSUPPORTED_SUBSTRATE actual=$SANDBOX_CODE/$REAL_ERR"
    else
      echo "PROBE linux_sandbox_fail_closed_real FAIL expected=3/UNSUPPORTED_SUBSTRATE actual=$SANDBOX_CODE/$REAL_ERR"
      FAILED=1
    fi
    echo "PROBE linux_sandbox_isolation SKIP locked-down host: user_namespaces=$NS_STATUS ($NS_DETAIL); child execution requires unprivileged user namespaces (enable kernel.apparmor_restrict_unprivileged_userns=0 on Ubuntu 24.04+)"
  fi
else
  echo "PROBE linux_sandbox_isolation SKIP non-linux host"
fi

if [ "$FAILED" -ne 0 ]; then
  exit 1
fi
echo "GATEWAY SEAL BLACKBOX PASS"
