#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Rail Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Enterprise v0.2.0 end-to-end lifecycle drill (SPEC-029, GATE-0035).
# Runs 11 continuous stages against the compiled rail binary and Go/Rust/Node/
# Python verifiers outside the source tree.

set -euo pipefail
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL='*'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/rail-e2e-v020.XXXXXX")"
if command -v cygpath >/dev/null 2>&1; then
  ROOT="$(cygpath -m "$ROOT")"
  WORK="$(cygpath -m "$WORK")"
fi

PIDS=()
cleanup() {
  local code=$?
  trap - EXIT INT TERM
  for pid in "${PIDS[@]:-}"; do
    if [ -n "${pid:-}" ]; then kill "$pid" 2>/dev/null || true; fi
  done
  wait 2>/dev/null || true
  rm -rf "$WORK" 2>/dev/null || true
  exit "$code"
}
trap cleanup EXIT INT TERM

fail() { echo "E2E FAIL: $*" >&2; exit 1; }
ok() { echo "E2E $1 PASS"; }
free_port() {
  node -e 'const net=require("net");const s=net.createServer();s.listen(0,"127.0.0.1",()=>{const p=s.address().port;console.log(p);s.close();});'
}
wait_http() {
  local url="$1" label="$2" i
  for i in $(seq 1 150); do
    if curl -fsS -k "$url" >/dev/null 2>&1; then return 0; fi
    sleep 0.1
  done
  fail "$label not ready at $url"
}
expect_exit() {
  local label="$1" expected="$2" actual="$3"
  if [ "$expected" = "$actual" ]; then ok "$label exit=$actual"; else fail "$label exit=$actual want=$expected"; fi
}
node_json() { node -e "$1" "$2" "${@:3}"; }

# ---------------------------------------------------------------------------
# Build the CLI outside the source tree and prepare helper scripts.
# ---------------------------------------------------------------------------
mkdir -p "$WORK/bin"
(cd "$ROOT/cmd/rail" && go build -trimpath -buildvcs=false -o "$WORK/bin/rail" .)
RAIL="$WORK/bin/rail"

cat > "$WORK/mcp_call.mjs" <<'JS'
import fs from 'node:fs';
const [base, id, argsArg, idem] = process.argv.slice(2);
const argsText = argsArg.startsWith('@') ? fs.readFileSync(argsArg.slice(1), 'utf8') : argsArg;
const body = JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'echo', arguments: JSON.parse(argsText) } });
const headers = {
  'content-type': 'application/json', 'Mcp-Method': 'tools/call', 'Mcp-Name': 'echo',
  'MCP-Protocol-Version': '2026-07-28',
};
if (idem) headers['Idempotency-Key'] = idem;
const res = await fetch(`${base}/mcp`, { method: 'POST', headers, body });
const text = await res.text();
if (process.env.RAW_OUT) fs.writeFileSync(process.env.RAW_OUT, text);
let out = 'BAD_JSON';
try {
  const j = JSON.parse(text);
  out = j.result ? 'OK' : `ERR:${j.error?.data || j.error?.message || 'UNKNOWN'}`;
} catch {}
console.log(out);
JS

cat > "$WORK/upstream.mjs" <<'JS'
import https from 'node:https';
import fs from 'node:fs';
const [keyPath, certPath, portArg, capturePath, mode] = process.argv.slice(2);
const server = https.createServer({ key: fs.readFileSync(keyPath), cert: fs.readFileSync(certPath) }, (req, res) => {
  if (req.method === 'GET' && req.url === '/healthz') { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('ok'); return; }
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks);
    let prev = 0;
    try { prev = JSON.parse(fs.readFileSync(capturePath, 'utf8')).count || 0; } catch {}
    fs.writeFileSync(capturePath, JSON.stringify({
      count: prev + 1, method: req.method, url: req.url, headers: req.headers, body: body.toString('base64'),
    }));
    if (mode === 'canary') {
      res.writeHead(500, { 'content-type': 'text/plain', 'x-echo': 'leaked CANARY-DRILL-9f3a' });
      res.end('upstream error CANARY-DRILL-9f3a');
      return;
    }
    res.writeHead(201, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, bytes: body.length }));
  });
});
server.listen(Number(portArg), '127.0.0.1');
JS

cat > "$WORK/webhook_sink.mjs" <<'JS'
import http from 'node:http';
import fs from 'node:fs';
const [portArg, outPath] = process.argv.slice(2);
const server = http.createServer((req, res) => {
  if (req.method === 'GET' && req.url === '/healthz') { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('ok'); return; }
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks).toString('utf8');
    fs.appendFileSync(outPath, JSON.stringify({
      id: req.headers['rail-webhook-id'], timestamp: req.headers['rail-webhook-timestamp'],
      signature: req.headers['rail-webhook-signature'], body,
    }) + '\n');
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"ok":true}');
  });
});
server.listen(Number(portArg), '127.0.0.1');
JS

cat > "$WORK/verify_inclusion_node.mjs" <<'JS'
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';
const [sdkIndex, receiptPath, entryPath, pubHex, mlHex] = process.argv.slice(2);
const { verifyInclusionReceipt } = await import(pathToFileURL(sdkIndex).href);
const receipt = fs.readFileSync(receiptPath);
const entry = fs.readFileSync(entryPath);
const keys = { ed25519: Buffer.from(pubHex.trim(), 'hex'), mldsa65: Buffer.from(mlHex.trim(), 'hex') };
const root = verifyInclusionReceipt(receipt, entry, keys, { requireHybrid: true });
console.log(Buffer.from(root).toString('hex'));
JS

cat > "$WORK/verify_clearing_node.mjs" <<'JS'
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';
const [sdkIndex, trustPath, receiptPath] = process.argv.slice(2);
const { verifyClearingReceipt } = await import(pathToFileURL(sdkIndex).href);
const trust = JSON.parse(fs.readFileSync(trustPath, 'utf8'));
const receipt = fs.readFileSync(receiptPath);
const keys = {
  ed25519: Buffer.from(trust.log_public_key, 'hex'),
  mldsa65: trust.mldsa65_public_key ? Buffer.from(trust.mldsa65_public_key, 'hex') : null,
};
const res = verifyClearingReceipt(receipt, keys, { requireHybrid: Boolean(keys.mldsa65) });
const st = res.statement;
if (st.extDecision !== 'ALLOW' || st.extEscrowResolution !== 'AUTO_RELEASED') {
  throw new Error(`unexpected extension decision=${st.extDecision} resolution=${st.extEscrowResolution}`);
}
console.log('CLEARING_OK');
JS

cat > "$WORK/verify_pointer_node.mjs" <<'JS'
import fs from 'node:fs';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
const [clearingPath, capturePath, base] = process.argv.slice(2);
const { resolveReceiptRef } = await import(pathToFileURL(clearingPath).href);
const cap = JSON.parse(fs.readFileSync(capturePath, 'utf8'));
const ref = cap.headers['rail-receipt-ref'];
if (!ref || ref.length > 256) throw new Error('missing/oversized Rail-Receipt-Ref');
if (cap.headers['rail-clearing-receipt']) throw new Error('full receipt emitted in compact mode');
const m = /^([0-9a-f]{64}); sha-256=:([A-Za-z0-9+/=]+):$/.exec(ref);
if (!m) throw new Error(`bad ref format: ${ref}`);
const id = m[1];
const resp = await fetch(`${base}/.well-known/rail-receipt/${id}`);
if (resp.status !== 200 || resp.headers.get('content-type') !== 'application/cbor') throw new Error('receipt fetch failed');
const body = Buffer.from(await resp.arrayBuffer());
const digest = crypto.createHash('sha256').update(body).digest();
if (digest.toString('base64') !== m[2]) throw new Error('receipt digest mismatch');
let denied = false;
try {
  await resolveReceiptRef(ref, { allowedReceiptOrigins: ['https://127.0.0.1:1'] });
} catch (e) {
  denied = e.code === 'RECEIPT_ORIGIN_DENIED' || String(e.message).includes('RECEIPT_ORIGIN_DENIED');
}
if (!denied) throw new Error('SSRF private-IP pointer origin was not denied');
console.log('POINTER_OK');
JS

cat > "$WORK/verify_content_digest_node.mjs" <<'JS'
import fs from 'node:fs';
import crypto from 'node:crypto';
const [capturePath] = process.argv.slice(2);
const cap = JSON.parse(fs.readFileSync(capturePath, 'utf8'));
const body = Buffer.from(cap.body, 'base64');
const cd = cap.headers['content-digest'];
const m = /^sha-256=:([A-Za-z0-9+/=]+):$/.exec(cd || '');
if (!m) throw new Error(`missing Content-Digest: ${cd}`);
const want = crypto.createHash('sha256').update(body).digest('base64');
if (want !== m[1]) throw new Error('Content-Digest mismatch');
console.log(`CONTENT_DIGEST_OK bytes=${body.length}`);
JS

cat > "$WORK/verify_webhooks_node.mjs" <<'JS'
import fs from 'node:fs';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
const [sdkIndex, eventsPath, secretHex, seedHex] = process.argv.slice(2);
const { verifyWebhookSignature } = await import(pathToFileURL(sdkIndex).href);
const secret = Buffer.from(secretHex, 'hex');
const seed = Buffer.from(seedHex, 'hex');
const pkcs8 = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
const priv = crypto.createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
const pubDer = crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' });
const pub = pubDer.subarray(pubDer.length - 32);
const lines = fs.readFileSync(eventsPath, 'utf8').trim().split('\n').filter(Boolean);
if (lines.length === 0) throw new Error('no webhook events');
const types = new Set();
for (const line of lines) {
  const ev = JSON.parse(line);
  if (!/^[0-9a-f]{32}$/.test(ev.id || '')) throw new Error('bad webhook id');
  if (!verifyWebhookSignature(secret, ev.timestamp, Buffer.from(ev.body, 'utf8'), ev.signature, pub)) {
    throw new Error(`webhook signature invalid: ${ev.body}`);
  }
  if (!ev.signature.includes('v1=') || !ev.signature.includes('ed25519=')) throw new Error('missing dual signature');
  types.add(JSON.parse(ev.body).type);
}
for (const want of ['ESCROW_REQUIRED', 'ESCROW_VETOED', 'ESCROW_AUTO_RELEASED', 'VELOCITY_TRIPPED', 'EGRESS_GUARD_BLOCKED', 'LEASE_DELEGATED']) {
  if (!types.has(want)) throw new Error(`missing webhook event ${want}; got ${[...types].join(',')}`);
}
console.log(`WEBHOOK_OK events=${lines.length} types=${[...types].sort().join(',')}`);
JS

# Shared webhook secret/signing key and HTTPS upstream certificate.
SECRET_HEX="$(node -e 'console.log(require("crypto").randomBytes(24).toString("hex"))')"
SEED_HEX="$(node -e 'console.log(require("crypto").randomBytes(32).toString("hex"))')"
printf '%s\n' "$SECRET_HEX" > "$WORK/webhook.secret"
printf '%s\n' "$SEED_HEX" > "$WORK/webhook.key"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/upstream.key" -out "$WORK/upstream.crt" -days 1 \
  -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1

WEBHOOK_PORT="$(free_port)"
WEBHOOK_URL="http://127.0.0.1:$WEBHOOK_PORT/events"
EVENTS_FILE="$WORK/webhook-events.jsonl"
node "$WORK/webhook_sink.mjs" "$WEBHOOK_PORT" "$EVENTS_FILE" >"$WORK/webhook.log" 2>&1 &
PIDS+=("$!")
wait_http "http://127.0.0.1:$WEBHOOK_PORT/healthz" "webhook sink"

# Configure a serve workspace: upstream port, TLS CA, webhook, optional extras.
configure_ws() {
  local ws="$1" port="$2" upstream_port="$3" extra_json="$4"
  cp "$WORK/upstream.crt" "$ws/upstream.crt"
  node - "$ws/rail.workspace.json" "$upstream_port" "$WEBHOOK_URL" "$extra_json" <<'NODE'
const fs = require('node:fs');
const [cfgPath, portArg, webhookUrl, extraRaw] = process.argv.slice(2);
const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
cfg.hosts = ['127.0.0.1'];
cfg.allow_private_hosts = true;
cfg.tls_ca_file = 'upstream.crt';
cfg.serve_tools = [{ name: 'echo', resource_id: 1, host: '127.0.0.1', port: Number(portArg), method: 'POST', path: '/v1/echo', amount: 0 }];
cfg.webhook_url = webhookUrl;
cfg.webhook_secret_file = process.env.WEBHOOK_SECRET_FILE;
cfg.webhook_signing_key_file = process.env.WEBHOOK_KEY_FILE;
const extra = extraRaw ? JSON.parse(extraRaw) : {};
Object.assign(cfg, extra);
fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2) + '\n');
NODE
}

start_serve() {
  local ws="$1" label="$2" port="$3" mport="$4"
  "$RAIL" serve --config "$ws/rail.workspace.json" --listen "127.0.0.1:$port" --allow-private-hosts \
    --metrics-addr "127.0.0.1:$mport" --json >"$WORK/serve-$label.log" 2>&1 &
  PIDS+=("$!")
  wait_http "http://127.0.0.1:$port/healthz" "serve-$label"
}

# ---------------------------------------------------------------------------
# Stage 1: init + doctor.
# ---------------------------------------------------------------------------
WS="$WORK/ws"
VER="$("$RAIL" version)"
[ "$VER" = "0.2.1" ] || fail "rail version=$VER want 0.2.1"
"$RAIL" init --dir "$WS" --json > "$WORK/init.json"
"$RAIL" doctor --workspace "$WS" --json > "$WORK/doctor.json"
node - "$WORK/doctor.json" <<'NODE'
const fs = require('node:fs');
const d = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
if (!d.healthy) throw new Error('doctor unhealthy');
const names = new Set(d.checks.map((c) => c.name));
for (const want of ['substrate', 'clock', 'key_permissions', 'config']) if (!names.has(want)) throw new Error(`doctor missing ${want}`);
NODE
ok "1 init_doctor version=$VER"

# ---------------------------------------------------------------------------
# Stage 2: policy test and policy diff.
# ---------------------------------------------------------------------------
cat > "$WORK/cases.json" <<'JSON'
{"cases":[
  {"name":"small allow","resource":1,"op":"authorize_mutation","amount":100,"expect":"ALLOW","reason":"OK"},
  {"name":"escrow hold","resource":1,"op":"authorize_mutation","amount":600,"expect":"ESCROW","reason":"ESCROW_REQUIRED"}
]}
JSON
"$RAIL" policy test --file "$WS/rail.toml" --cases "$WORK/cases.json" --json > "$WORK/policy-test.json"
node -e 'const j=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); if(!j.passed||j.failed!==0) process.exit(1)' "$WORK/policy-test.json"
node -e 'const fs=require("fs");let s=fs.readFileSync(process.argv[1],"utf8");s=s.replace("max_amount_minor = 1000","max_amount_minor = 500");fs.writeFileSync(process.argv[2],s);' "$WS/rail.toml" "$WORK/rail-new.toml"
set +e
"$RAIL" policy diff --old "$WS/rail.toml" --new "$WORK/rail-new.toml" --cases "$WORK/cases.json" --json > "$WORK/policy-diff.json"
DIFF_CODE=$?
set -e
[ "$DIFF_CODE" -eq 2 ] || fail "policy diff exit=$DIFF_CODE want 2"
node -e 'const j=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); if(!j.changed||j.changed_count<1) process.exit(1)' "$WORK/policy-diff.json"
ok "2 policy_test_diff"

# ---------------------------------------------------------------------------
# Stage 3: lease delegation attenuation.
# ---------------------------------------------------------------------------
"$RAIL" lease delegate --parent root --spend-limit 1000 --ttl 30s --scope "/v1/*" --method POST \
  --workspace "$WS" --json > "$WORK/lease.json"
ROOT_LEASE="$(node -e 'const j=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); if(!/^[0-9a-f]{32}$/.test(j.lease_id)||j.remaining_budget_micros!==1000) process.exit(1); console.log(j.lease_id)' "$WORK/lease.json")"
"$RAIL" lease delegate --parent "$ROOT_LEASE" --spend-limit 400 --ttl 10s --scope "/v1/a" --method POST \
  --workspace "$WS" --json > "$WORK/lease-child.json"
set +e
"$RAIL" lease delegate --parent "$ROOT_LEASE" --spend-limit 2000 --ttl 10s --scope "/v1/*" --method POST \
  --workspace "$WS" --json > "$WORK/lease-over.json" 2>&1
OVER_CODE=$?
set -e
[ "$OVER_CODE" -eq 2 ] || fail "over-budget lease exit=$OVER_CODE want 2"
ok "3 lease_delegate"

# ---------------------------------------------------------------------------
# Stage 4: authorized rail exec + 4-language offline receipt verification.
# ---------------------------------------------------------------------------
set +e
EXEC_OUT="$("$RAIL" exec --config "$WS/rail.workspace.json" --idempotency-key 11111111111111111111111111111111 -- echo DRILL_OK 2>"$WORK/exec.err")"
EXEC_CODE=$?
set -e
[ "$EXEC_CODE" -eq 0 ] || { cat "$WORK/exec.err" >&2; fail "rail exec exit=$EXEC_CODE"; }
echo "$EXEC_OUT" | grep -q DRILL_OK || fail "child output missing DRILL_OK"
REC="$WS/.rail/receipts/receipt.bin"
ENTRY="$WS/.rail/receipts/entry.bin"
PUB="$(cat "$WS/.rail/receipts/log.pub")"
MLPUB="$(cat "$WS/.rail/receipts/mldsa.pub")"
"$RAIL" verify receipt --receipt "$REC" --entry "$ENTRY" --pub "$PUB" --mldsa-pub "$MLPUB" --json > "$WORK/go-verify.json"
GO_ROOT="$(node -e 'const j=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); if(!j.verified) process.exit(1); console.log(j.root)' "$WORK/go-verify.json")"
RUST_ROOT="$(cd "$ROOT/packages/rust/rail-verify" && cargo run --quiet --locked --example verify_receipt -- "$REC" "$ENTRY" "$PUB" "$MLPUB")"
NODE_ROOT="$(node "$WORK/verify_inclusion_node.mjs" "$ROOT/packages/npm/sdk/index.js" "$REC" "$ENTRY" "$PUB" "$MLPUB")"
PY_ROOT="$(python "$ROOT/packages/python/verify_receipt.py" "$REC" "$ENTRY" "$PUB")"
[ "$GO_ROOT" = "$RUST_ROOT" ] && [ "$GO_ROOT" = "$NODE_ROOT" ] && [ "$GO_ROOT" = "$PY_ROOT" ] || fail "receipt roots diverge go=$GO_ROOT rust=$RUST_ROOT node=$NODE_ROOT py=$PY_ROOT"
ok "4 exec_and_verify root=$GO_ROOT"

# ---------------------------------------------------------------------------
# Stage 5: compact Rail-Receipt-Ref, receipt fetch, SSRF denial, Content-Digest.
# ---------------------------------------------------------------------------
WS5="$WORK/ws-serve"
"$RAIL" init --dir "$WS5" --json >/dev/null
UP5_PORT="$(free_port)"; S5_PORT="$(free_port)"; M5_PORT="$(free_port)"
node "$WORK/upstream.mjs" "$WORK/upstream.key" "$WORK/upstream.crt" "$UP5_PORT" "$WORK/capture5.json" ok >"$WORK/upstream5.log" 2>&1 &
PIDS+=("$!")
wait_http "https://127.0.0.1:$UP5_PORT/healthz" "upstream5"
WEBHOOK_SECRET_FILE="$WORK/webhook.secret" WEBHOOK_KEY_FILE="$WORK/webhook.key" configure_ws "$WS5" "$S5_PORT" "$UP5_PORT" '{"compact_receipt_pointers":true}'
start_serve "$WS5" "compact" "$S5_PORT" "$M5_PORT"
SMALL_OK="$(node "$WORK/mcp_call.mjs" "http://127.0.0.1:$S5_PORT" '"c1"' '{"q":"small"}' "compact-small-1")"
[ "$SMALL_OK" = "OK" ] || fail "compact small call: $SMALL_OK"
node "$WORK/verify_pointer_node.mjs" "$ROOT/packages/npm/sdk/clearing.js" "$WORK/capture5.json" "http://127.0.0.1:$S5_PORT"
node "$WORK/verify_content_digest_node.mjs" "$WORK/capture5.json" | grep -q CONTENT_DIGEST_OK || fail "content digest small"
node -e 'const fs=require("fs");fs.writeFileSync(process.argv[1],JSON.stringify({q:"x".repeat(100000)}))' "$WORK/large-args.json"
LARGE_OK="$(node "$WORK/mcp_call.mjs" "http://127.0.0.1:$S5_PORT" '"c2"' "@$WORK/large-args.json" "compact-large-1")"
[ "$LARGE_OK" = "OK" ] || fail "compact large call: $LARGE_OK"
LARGE_DIGEST="$(node "$WORK/verify_content_digest_node.mjs" "$WORK/capture5.json")"
echo "$LARGE_DIGEST" | grep -q "bytes=" || fail "large content digest"
node -e 'const j=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); if(Buffer.from(j.body,"base64").length<=65536) process.exit(1)' "$WORK/capture5.json"
ok "5 compact_pointer_ssrf_content_digest $LARGE_DIGEST"

# ---------------------------------------------------------------------------
# Stage 6: escrow exit 2, veto, auto_release_after_ms -> AUTO_RELEASED.
# ---------------------------------------------------------------------------
WS6V="$WORK/ws-escrow-veto"
"$RAIL" init --dir "$WS6V" --json >/dev/null
node -e 'const fs=require("fs");let s=fs.readFileSync(process.argv[1],"utf8");s=s.replace("require_escrow = false","require_escrow = true\nauto_release_after_ms = 60000");fs.writeFileSync(process.argv[1],s);' "$WS6V/rail.toml"
set +e
"$RAIL" exec --config "$WS6V/rail.workspace.json" --amount 600 --idempotency-key 22222222222222222222222222222222 -- echo ESCROW_CLI >/dev/null 2>"$WORK/escrow-cli.err"
ESCROW_CLI_CODE=$?
set -e
[ "$ESCROW_CLI_CODE" -eq 2 ] || fail "escrow CLI exit=$ESCROW_CLI_CODE want 2"
UP6V_PORT="$(free_port)"; S6V_PORT="$(free_port)"; M6V_PORT="$(free_port)"
node "$WORK/upstream.mjs" "$WORK/upstream.key" "$WORK/upstream.crt" "$UP6V_PORT" "$WORK/capture6v.json" ok >"$WORK/upstream6v.log" 2>&1 &
PIDS+=("$!")
wait_http "https://127.0.0.1:$UP6V_PORT/healthz" "upstream6v"
WEBHOOK_SECRET_FILE="$WORK/webhook.secret" WEBHOOK_KEY_FILE="$WORK/webhook.key" configure_ws "$WS6V" "$S6V_PORT" "$UP6V_PORT" '{}'
node -e 'const fs=require("fs");const p=process.argv[1];const c=JSON.parse(fs.readFileSync(p,"utf8"));c.serve_tools[0].amount=600;fs.writeFileSync(p,JSON.stringify(c,null,2)+"\n");' "$WS6V/rail.workspace.json"
start_serve "$WS6V" "escrow-veto" "$S6V_PORT" "$M6V_PORT"
E1="$(node "$WORK/mcp_call.mjs" "http://127.0.0.1:$S6V_PORT" '"e1"' '{}' "escrow-veto-1")"
[ "$E1" = "ERR:ESCROW_PENDING" ] || fail "escrow veto call: $E1"
"$RAIL" escrow list --workspace "$WS6V" --json > "$WORK/escrow-list1.json"
TID1="$(node -e 'const j=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); if(j.tickets.length!==1||j.tickets[0].status!=="PENDING") process.exit(1); console.log(j.tickets[0].escrow_id)' "$WORK/escrow-list1.json")"
"$RAIL" escrow veto "$TID1" --reason "drill veto" --workspace "$WS6V" --json > "$WORK/veto.json"
sleep 0.35
VSTATUS="$("$RAIL" escrow poll "$TID1" --workspace "$WS6V" --json | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).status))')"
[ "$VSTATUS" = "VETOED" ] || fail "vetoed ticket status=$VSTATUS"
[ ! -e "$WS6V/.rail/escrow-receipts/$TID1.receipt" ] || fail "vetoed ticket produced receipt"

WS6A="$WORK/ws-escrow-auto"
"$RAIL" init --dir "$WS6A" --json >/dev/null
node -e 'const fs=require("fs");let s=fs.readFileSync(process.argv[1],"utf8");s=s.replace("require_escrow = false","require_escrow = true\nauto_release_after_ms = 150");fs.writeFileSync(process.argv[1],s);' "$WS6A/rail.toml"
UP6A_PORT="$(free_port)"; S6A_PORT="$(free_port)"; M6A_PORT="$(free_port)"
node "$WORK/upstream.mjs" "$WORK/upstream.key" "$WORK/upstream.crt" "$UP6A_PORT" "$WORK/capture6a.json" ok >"$WORK/upstream6a.log" 2>&1 &
PIDS+=("$!")
wait_http "https://127.0.0.1:$UP6A_PORT/healthz" "upstream6a"
WEBHOOK_SECRET_FILE="$WORK/webhook.secret" WEBHOOK_KEY_FILE="$WORK/webhook.key" configure_ws "$WS6A" "$S6A_PORT" "$UP6A_PORT" '{}'
node -e 'const fs=require("fs");const p=process.argv[1];const c=JSON.parse(fs.readFileSync(p,"utf8"));c.serve_tools[0].amount=600;fs.writeFileSync(p,JSON.stringify(c,null,2)+"\n");' "$WS6A/rail.workspace.json"
start_serve "$WS6A" "escrow-auto" "$S6A_PORT" "$M6A_PORT"
E2="$(node "$WORK/mcp_call.mjs" "http://127.0.0.1:$S6A_PORT" '"e2"' '{}' "escrow-auto-1")"
[ "$E2" = "ERR:ESCROW_PENDING" ] || fail "escrow auto call: $E2"
"$RAIL" escrow list --workspace "$WS6A" --json > "$WORK/escrow-list2.json"
TID2="$(node -e 'const j=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); if(j.tickets.length!==1) process.exit(1); console.log(j.tickets[0].escrow_id)' "$WORK/escrow-list2.json")"
ST="PENDING"
for i in $(seq 1 100); do
  ST="$("$RAIL" escrow poll "$TID2" --workspace "$WS6A" --json | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).status))')"
  [ "$ST" = "AUTO_RELEASED" ] && break
  sleep 0.05
done
[ "$ST" = "AUTO_RELEASED" ] || fail "ticket not AUTO_RELEASED: $ST"
curl -fsS "http://127.0.0.1:$S6A_PORT/.well-known/rail-trust-bundle.json" -o "$WORK/trust6.json"
node "$WORK/verify_clearing_node.mjs" "$ROOT/packages/npm/sdk/index.js" "$WORK/trust6.json" "$WS6A/.rail/escrow-receipts/$TID2.receipt" | grep -q CLEARING_OK || fail "auto-release receipt verify"
ok "6 escrow_veto_auto_release ticket=$TID2"

# ---------------------------------------------------------------------------
# Stage 7: velocity kill-switch trip, status, reset.
# ---------------------------------------------------------------------------
WS7="$WORK/ws-velocity"
"$RAIL" init --dir "$WS7" --json >/dev/null
node -e 'const fs=require("fs");let s=fs.readFileSync(process.argv[1],"utf8");s=s.replace("rate_limit = 100","rate_limit = 1000\nmax_calls_per_window = 2\nwindow_ms = 60000");fs.writeFileSync(process.argv[1],s);' "$WS7/rail.toml"
UP7_PORT="$(free_port)"; S7_PORT="$(free_port)"; M7_PORT="$(free_port)"
node "$WORK/upstream.mjs" "$WORK/upstream.key" "$WORK/upstream.crt" "$UP7_PORT" "$WORK/capture7.json" ok >"$WORK/upstream7.log" 2>&1 &
PIDS+=("$!")
wait_http "https://127.0.0.1:$UP7_PORT/healthz" "upstream7"
WEBHOOK_SECRET_FILE="$WORK/webhook.secret" WEBHOOK_KEY_FILE="$WORK/webhook.key" configure_ws "$WS7" "$S7_PORT" "$UP7_PORT" '{}'
start_serve "$WS7" "velocity" "$S7_PORT" "$M7_PORT"
for i in 1 2; do
  R="$(node "$WORK/mcp_call.mjs" "http://127.0.0.1:$S7_PORT" "\"v$i\"" '{}' "vel-$i")"
  [ "$R" = "OK" ] || fail "velocity pre-trip call $i: $R"
done
TRIP="$(node "$WORK/mcp_call.mjs" "http://127.0.0.1:$S7_PORT" '"v3"' '{}' "vel-3")"
[ "$TRIP" = "ERR:VELOCITY_TRIPPED" ] || fail "velocity trip: $TRIP"
"$RAIL" circuit status --workspace "$WS7" --json > "$WORK/circuit.json"
node -e 'const j=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); if(!j.circuits.some(c=>c.status==="TRIPPED"&&c.reason==="VELOCITY_TRIPPED")) process.exit(1)' "$WORK/circuit.json"
WL7="$(node -e 'const c=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); console.log(c.workload_id)' "$WS7/rail.workspace.json")"
"$RAIL" circuit reset --lease "$WL7" --workspace "$WS7" --json >/dev/null
for i in $(seq 1 60); do
  CCOUNT="$("$RAIL" circuit status --workspace "$WS7" --json | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log((JSON.parse(s).circuits||[]).length))')"
  [ "$CCOUNT" = "0" ] && break
  sleep 0.05
done
[ "$CCOUNT" = "0" ] || fail "circuit did not reset"
AFTER="$(node "$WORK/mcp_call.mjs" "http://127.0.0.1:$S7_PORT" '"v4"' '{}' "vel-4")"
[ "$AFTER" = "OK" ] || fail "post-reset call: $AFTER"
curl -fsS "http://127.0.0.1:$M7_PORT/metrics" | grep -q 'rail_velocity_trips_total 1' || fail "metrics velocity trips missing"
ok "7 velocity_trip_reset"

# ---------------------------------------------------------------------------
# Stage 8: egress guard block + canary response scrubbing.
# ---------------------------------------------------------------------------
WS8="$WORK/ws-guard"
"$RAIL" init --dir "$WS8" --json >/dev/null
node -e 'const fs=require("fs");let s=fs.readFileSync(process.argv[1],"utf8");s=s.replace("require_escrow = false","require_escrow = false\ndeny_body_patterns = [\"AKIA\"]\nmax_request_bytes = 512");fs.writeFileSync(process.argv[1],s);' "$WS8/rail.toml"
UP8_PORT="$(free_port)"; S8_PORT="$(free_port)"; M8_PORT="$(free_port)"
node "$WORK/upstream.mjs" "$WORK/upstream.key" "$WORK/upstream.crt" "$UP8_PORT" "$WORK/capture8.json" canary >"$WORK/upstream8.log" 2>&1 &
PIDS+=("$!")
wait_http "https://127.0.0.1:$UP8_PORT/healthz" "upstream8"
WEBHOOK_SECRET_FILE="$WORK/webhook.secret" WEBHOOK_KEY_FILE="$WORK/webhook.key" configure_ws "$WS8" "$S8_PORT" "$UP8_PORT" '{"scrub_response_secrets":true,"canary_tokens":["CANARY-DRILL-9f3a"]}'
start_serve "$WS8" "guard" "$S8_PORT" "$M8_PORT"
G1="$(node "$WORK/mcp_call.mjs" "http://127.0.0.1:$S8_PORT" '"g1"' '{"q":"AKIA-secret"}' "guard-1")"
[ "$G1" = "ERR:EGRESS_GUARD_BLOCKED" ] || fail "deny pattern guard: $G1"
node -e 'const fs=require("fs");const p=process.argv[1];let c={count:0};try{c=JSON.parse(fs.readFileSync(p,"utf8"));}catch{};if(c.count!==0)process.exit(1)' "$WORK/capture8.json" || fail "blocked call reached upstream"
node -e 'const fs=require("fs");fs.writeFileSync(process.argv[1],JSON.stringify({q:"y".repeat(900)}))' "$WORK/oversize-args.json"
G2="$(node "$WORK/mcp_call.mjs" "http://127.0.0.1:$S8_PORT" '"g2"' "@$WORK/oversize-args.json" "guard-2")"
[ "$G2" = "ERR:EGRESS_GUARD_BLOCKED" ] || fail "oversize guard: $G2"
RAW_OUT="$WORK/guard-clean.json" G3="$(RAW_OUT="$WORK/guard-clean.json" node "$WORK/mcp_call.mjs" "http://127.0.0.1:$S8_PORT" '"g3"' '{"q":"ok"}' "guard-3")"
[ "$G3" = "OK" ] || fail "clean guard call: $G3"
if grep -q "CANARY-DRILL-9f3a" "$WORK/guard-clean.json"; then fail "canary leaked to workload"; fi
grep -q "\[REDACTED\]" "$WORK/guard-clean.json" || fail "scrubbed marker missing"
ok "8 egress_guard_and_scrub"

# ---------------------------------------------------------------------------
# Stage 9: webhook dual-signature verification and lease delegation event.
# ---------------------------------------------------------------------------
curl -fsS -X POST "http://127.0.0.1:$S7_PORT/rail/ipc/delegate" -H 'Content-Type: application/json' \
  --data '{"parent_lease_id":"root","spend_limit_micros":500,"ttl_ms":30000,"scopes":["/v1/*"],"methods":["POST"]}' >/dev/null
for i in $(seq 1 80); do
  if grep -q 'LEASE_DELEGATED' "$EVENTS_FILE" 2>/dev/null; then break; fi
  sleep 0.05
done
WH_OUT="$(node "$WORK/verify_webhooks_node.mjs" "$ROOT/packages/npm/sdk/index.js" "$EVENTS_FILE" "$SECRET_HEX" "$SEED_HEX")"
echo "$WH_OUT" | grep -q WEBHOOK_OK || fail "webhook verify failed"
ok "9 signed_webhooks ${WH_OUT#WEBHOOK_OK }"

# ---------------------------------------------------------------------------
# Stage 10: audit query.
# ---------------------------------------------------------------------------
"$RAIL" audit query --workspace "$WS6V" --json > "$WORK/audit6v.json"
"$RAIL" audit query --workspace "$WS6A" --json > "$WORK/audit6a.json"
node - "$WORK/audit6v.json" "$WORK/audit6a.json" <<'NODE'
const fs = require('node:fs');
const a = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const b = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));
if (!a.records || !a.records.some((r) => r.decision === 'DENY')) throw new Error('veto audit record missing');
if (!b.records || !b.records.some((r) => r.decision === 'ALLOW' && r.escrow_resolution === 'AUTO_RELEASED')) throw new Error('auto-release audit record missing');
NODE
"$RAIL" audit query --workspace "$WS" --json > "$WORK/audit-ws.json"
node -e 'const j=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); if(!j.records.some(r=>r.action==="exec_launch"&&r.decision==="ALLOW")) process.exit(1)' "$WORK/audit-ws.json"
ok "10 audit_query"

# ---------------------------------------------------------------------------
# Stage 11: crash recovery of truncated WAL tail + tampered receipt.
# ---------------------------------------------------------------------------
printf 'RAILWAL1\001\001\000\000\200\000\000\000' >> "$WS/.rail/cli.wal"
set +e
"$RAIL" recover --workspace "$WS" --dry-run --json > "$WORK/recover-dry.json" 2>&1
REC_DRY_CODE=$?
set -e
[ "$REC_DRY_CODE" -eq 1 ] || fail "recover dry-run exit=$REC_DRY_CODE want 1"
node -e 'const j=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); if(j.ok||!j.issues.some(i=>i.code==="WAL_TORN_TAIL")) process.exit(1)' "$WORK/recover-dry.json"
"$RAIL" recover --workspace "$WS" --repair-tail --json > "$WORK/recover-repair.json"
node -e 'const j=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); if(!j.ok||!j.repaired) process.exit(1)' "$WORK/recover-repair.json"
"$RAIL" verify receipt --receipt "$REC" --entry "$ENTRY" --pub "$PUB" --mldsa-pub "$MLPUB" --json >/dev/null
node -e 'const fs=require("fs");const b=fs.readFileSync(process.argv[1]);b[Math.floor(b.length/2)]^=0x01;fs.writeFileSync(process.argv[2],b);' "$REC" "$WORK/tampered-receipt.bin"
set +e
"$RAIL" verify receipt --receipt "$WORK/tampered-receipt.bin" --entry "$ENTRY" --pub "$PUB" --mldsa-pub "$MLPUB" --json >/dev/null 2>&1
TAMPER_CODE=$?
set -e
[ "$TAMPER_CODE" -eq 2 ] || fail "tampered receipt exit=$TAMPER_CODE want 2"
ok "11 recover_and_tamper"

echo "E2E ENTERPRISE v0.2.1 DRILL PASS (11/11 stages)"
