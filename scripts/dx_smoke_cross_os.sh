#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Rail Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Cross-OS developer-experience smoke test (Linux/macOS).
# Builds rail into a temp folder with spaces, verifies scripts/install.sh
# against a loopback mock release server, then runs the blind SKILL.md-only
# cold-start journey: init, doctor, policy compile/test, exec, hybrid receipt
# verify, escrow approve, and ephemeral-port serve + trust-bundle verify.

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(mktemp -d "${TMPDIR:-/tmp}/rail user smoke.XXXXXX")"
BIN="$ROOT/rail user test/bin"
WS="$ROOT/workspace with spaces"
ASSETS="$ROOT/mock release"
INSTALL_DIR="$ROOT/install bin"
MOCK_DIR="$ROOT/mockserver"
SERVE_PID=""
MOCK_PID=""

cleanup() {
  if [ -n "$SERVE_PID" ] && kill -0 "$SERVE_PID" 2>/dev/null; then
    kill -TERM "$SERVE_PID" 2>/dev/null || true
  fi
  if [ -n "$MOCK_PID" ] && kill -0 "$MOCK_PID" 2>/dev/null; then
    kill -TERM "$MOCK_PID" 2>/dev/null || true
  fi
  rm -rf "$ROOT" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

fail() {
  echo "dx-smoke: $*" >&2
  exit 1
}

PYTHON="python3"
command -v python3 >/dev/null 2>&1 || PYTHON="python"
command -v "$PYTHON" >/dev/null 2>&1 || fail "python3/python is required for JSON validation"

mkdir -p "$BIN" "$WS" "$ASSETS" "$MOCK_DIR"

# 1. Build rail into a temp folder with spaces, not yet on PATH.
(cd "$REPO/cmd/rail" && go build -trimpath -buildvcs=false -o "$BIN/rail" .)

# 2. Loopback mock release server on an OS-assigned port.
cat > "$MOCK_DIR/main.go" <<'GO'
package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		os.Exit(1)
	}
	fmt.Println(ln.Addr().String())
	srv := &http.Server{Handler: http.FileServer(http.Dir(os.Args[1]))}
	go srv.Serve(ln)
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	<-ch
	_ = srv.Close()
}
GO
printf 'module mockserver\n\ngo 1.22\n' > "$MOCK_DIR/go.mod"
(cd "$MOCK_DIR" && go build -trimpath -buildvcs=false -o "$MOCK_DIR/mockserver" .)
"$MOCK_DIR/mockserver" "$ASSETS" > "$ROOT/mock.out" 2> "$ROOT/mock.err" &
MOCK_PID=$!
MOCK_ADDR=""
for _ in $(seq 1 100); do
  if [ -s "$ROOT/mock.out" ]; then
    MOCK_ADDR="$(head -n 1 "$ROOT/mock.out" | tr -d '\r')"
    [ -n "$MOCK_ADDR" ] && break
  fi
  sleep 0.1
done
case "$MOCK_ADDR" in
  127.0.0.1:*) ;;
  *) fail "mock server did not report a loopback address: $MOCK_ADDR" ;;
esac

# 3. Verify scripts/install.sh against the mock server and PATH warning.
os="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$os" in
  linux) os="linux" ;;
  darwin) os="darwin" ;;
  *) fail "unsupported operating system: $os" ;;
esac
arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) arch="amd64" ;;
  aarch64|arm64) arch="arm64" ;;
  *) fail "unsupported architecture: $arch" ;;
esac
ASSET="rail_0.4.0_${os}_${arch}"
cp "$BIN/rail" "$ASSETS/$ASSET"
chmod 0755 "$ASSETS/$ASSET"
if command -v sha256sum >/dev/null 2>&1; then
  HASH="$(sha256sum "$ASSETS/$ASSET" | awk '{print $1}' | sed 's/\\//g')"
else
  HASH="$(shasum -a 256 "$ASSETS/$ASSET" | awk '{print $1}' | sed 's/\\//g')"
fi
printf '%s  %s\n' "$HASH" "$ASSET" > "$ASSETS/SHA256SUMS.txt"

set +e
bash "$REPO/scripts/install.sh" --version 0.4.0 --install-dir "$INSTALL_DIR" --base-url "http://$MOCK_ADDR" > "$ROOT/install.out" 2> "$ROOT/install.err"
INSTALL_CODE=$?
set -e
INSTALL_OUT="$(cat "$ROOT/install.out")$(cat "$ROOT/install.err")"
[ "$INSTALL_CODE" -eq 0 ] || fail "install.sh failed ($INSTALL_CODE): $INSTALL_OUT"
[ -x "$INSTALL_DIR/rail" ] || fail "install.sh did not install an executable rail"
"$INSTALL_DIR/rail" version >/dev/null || fail "installed rail failed version"
printf '%s' "$INSTALL_OUT" | grep -q 'export PATH=' || fail "install.sh missing POSIX PATH warning: $INSTALL_OUT"
printf '%s' "$INSTALL_OUT" | grep -q '\$env:Path' || fail "install.sh missing PowerShell PATH warning: $INSTALL_OUT"
printf '%s' "$INSTALL_OUT" | grep -q '\[Environment\]::SetEnvironmentVariable' || fail "install.sh missing persistent PATH warning: $INSTALL_OUT"

export PATH="$BIN:$PATH"

run_rail() {
  RAIL_OUT="$ROOT/last.out"
  RAIL_ERR="$ROOT/last.err"
  set +e
  rail "$@" > "$RAIL_OUT" 2> "$RAIL_ERR"
  RAIL_CODE=$?
  set -e
  RAIL_STDOUT="$(cat "$RAIL_OUT")"
  RAIL_STDERR="$(cat "$RAIL_ERR")"
}

json_ok() {
  printf '%s' "$1" | "$PYTHON" -c 'import json,sys; json.load(sys.stdin)' >/dev/null 2>&1
}

extract_block() {
  awk -v marker="$2" -v lang="$3" '
    index($0, marker) { found=1; next }
    found && $0 ~ ("^```" lang "$") { inb=1; next }
    inb && /^```/ { exit }
    inb { print }
  ' "$1"
}

# 4. Blind SKILL.md-only cold-start journey.
run_rail version
[ "$RAIL_CODE" -eq 0 ] || fail "rail version exit $RAIL_CODE"
printf '%s' "$RAIL_STDOUT" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+' || fail "unexpected version: $RAIL_STDOUT"

run_rail init --workspace "$WS"
[ "$RAIL_CODE" -eq 0 ] || fail "rail init exit $RAIL_CODE: $RAIL_STDERR"

run_rail doctor --workspace "$WS" --json
case "$RAIL_CODE" in
  0|2) ;;
  *) fail "rail doctor exit $RAIL_CODE: $RAIL_STDERR" ;;
esac
json_ok "$RAIL_STDOUT" || fail "rail doctor did not emit valid JSON: $RAIL_STDOUT"

extract_block "$REPO/SKILL.md" '### 1. `rail.workspace.json`' json > "$ROOT/skill.workspace.json"
extract_block "$REPO/SKILL.md" '### 2. `rail.toml`' toml > "$WS/rail.toml"
extract_block "$REPO/SKILL.md" '### 3. `policy-cases.json`' json > "$WS/policy-cases.json"
[ -s "$ROOT/skill.workspace.json" ] || fail "SKILL.md rail.workspace.json block missing"
[ -s "$WS/rail.toml" ] || fail "SKILL.md rail.toml block missing"
[ -s "$WS/policy-cases.json" ] || fail "SKILL.md policy-cases.json block missing"

init_cfg="$WS/rail.workspace.json"
get_field() {
  sed -n "s/^[[:space:]]*\"$1\": \"\\([^\"]*\\)\".*/\\1/p" "$init_cfg" | head -n 1
}
workload_id="$(get_field workload_id)"
verifier_pub="$(get_field verifier_pub_hex)"
reference_measurement="$(get_field reference_measurement_hex)"
approver_id="$(get_field approver_id)"
[ -n "$workload_id" ] && [ -n "$verifier_pub" ] && [ -n "$reference_measurement" ] && [ -n "$approver_id" ] || fail "could not read init config fields"
sed -e "s|<workload_id from rail init>|$workload_id|g" \
    -e "s|<verifier_pub_hex from rail init>|$verifier_pub|g" \
    -e "s|<reference_measurement_hex from rail init>|$reference_measurement|g" \
    -e "s|<approver_id from rail init>|$approver_id|g" \
    "$ROOT/skill.workspace.json" > "$ROOT/skill.workspace.resolved.json"
if grep -q 'from rail init>' "$ROOT/skill.workspace.resolved.json"; then
  fail "unresolved placeholder in SKILL.md workspace block"
fi
cp "$ROOT/skill.workspace.resolved.json" "$WS/rail.workspace.json"

run_rail policy compile --file "$WS/rail.toml" --out "$WS/.rail/policy.bin"
[ "$RAIL_CODE" -eq 0 ] || fail "policy compile exit $RAIL_CODE: $RAIL_STDERR"
run_rail policy test --file "$WS/.rail/policy.bin" --cases "$WS/policy-cases.json" --json
[ "$RAIL_CODE" -eq 0 ] || fail "policy test exit $RAIL_CODE: $RAIL_STDOUT $RAIL_STDERR"
json_ok "$RAIL_STDOUT" || fail "policy test JSON invalid: $RAIL_STDOUT"
printf '%s' "$RAIL_STDOUT" | grep -q '"passed":true' || fail "policy test not passed: $RAIL_STDOUT"

run_rail exec --workspace "$WS" --idempotency-key 11111111111111111111111111111111 -- /bin/echo ok
[ "$RAIL_CODE" -eq 0 ] || fail "exec exit $RAIL_CODE: $RAIL_STDERR"
printf '%s' "$RAIL_STDOUT" | grep -q 'ok' || fail "exec child output missing: $RAIL_STDOUT"

run_rail exec --workspace "$WS" --idempotency-key 22222222222222222222222222222222 --json -- /bin/echo CHILD_STDOUT_SENTINEL
[ "$RAIL_CODE" -eq 0 ] || fail "exec --json exit $RAIL_CODE: $RAIL_STDERR"
json_ok "$RAIL_STDOUT" || fail "exec --json stdout is not valid JSON: $RAIL_STDOUT"
"$PYTHON" -c 'import json,sys; d=json.load(open(sys.argv[1])); assert "CHILD_STDOUT_SENTINEL" in d.get("child_stdout","")' "$RAIL_OUT" || fail "exec --json child_stdout missing sentinel: $RAIL_STDOUT"
"$PYTHON" -c 'import json,sys; d=json.load(open(sys.argv[1])); assert "child_stderr" in d' "$RAIL_OUT" || fail "exec --json missing child_stderr: $RAIL_STDOUT"
printf '%s' "$RAIL_STDERR" | grep -q 'CHILD_STDOUT_SENTINEL' || fail "child output missing from stderr"

run_rail verify receipt \
  --receipt "$WS/.rail/receipts/receipt.bin" \
  --entry "$WS/.rail/receipts/entry.bin" \
  --pub-file "$WS/.rail/receipts/log.pub" \
  --mldsa-pub-file "$WS/.rail/receipts/mldsa.pub" \
  --alg both --pretty
[ "$RAIL_CODE" -eq 0 ] || fail "verify receipt exit $RAIL_CODE: $RAIL_STDOUT $RAIL_STDERR"
printf '%s' "$RAIL_STDOUT" | grep -q 'RAIL RECEIPT VERIFIED' || fail "verify receipt not verified: $RAIL_STDOUT"

run_rail exec --workspace "$WS" --amount 600 --idempotency-key 33333333333333333333333333333333 -- /bin/echo escrow-demo
[ "$RAIL_CODE" -eq 2 ] || fail "escrow exec exit $RAIL_CODE (want 2): $RAIL_STDOUT $RAIL_STDERR"
escrow_id=""
for f in "$WS/.rail/pending/"*.json; do
  [ -f "$f" ] || continue
  escrow_id="$(basename "$f" .json)"
  break
done
[ -n "$escrow_id" ] || fail "no pending escrow id written"
run_rail approve --workspace "$WS" --escrow-id "$escrow_id" --json
[ "$RAIL_CODE" -eq 0 ] || fail "approve exit $RAIL_CODE: $RAIL_STDOUT $RAIL_STDERR"
json_ok "$RAIL_STDOUT" || fail "approve JSON invalid: $RAIL_STDOUT"
printf '%s' "$RAIL_STDOUT" | grep -q '"approved":true' || fail "approve not approved: $RAIL_STDOUT"

# 5. Ephemeral-port serve, HTTP checks, trust-bundle verify, clean shutdown.
"$BIN/rail" serve --workspace "$WS" --listen 127.0.0.1:0 --json > "$ROOT/serve.out" 2> "$ROOT/serve.err" &
SERVE_PID=$!
LISTEN=""
for _ in $(seq 1 200); do
  if [ -s "$ROOT/serve.out" ]; then
    LISTEN="$(sed -n 's/.*"listening":"\([^"]*\)".*/\1/p' "$ROOT/serve.out" | head -n 1)"
    [ -n "$LISTEN" ] && break
  fi
  if ! kill -0 "$SERVE_PID" 2>/dev/null; then
    break
  fi
  sleep 0.1
done
[ -n "$LISTEN" ] || fail "serve did not report listening: $(cat "$ROOT/serve.out" 2>/dev/null) $(cat "$ROOT/serve.err" 2>/dev/null)"
case "$LISTEN" in
  127.0.0.1:*) ;;
  *) fail "serve reported unexpected address: $LISTEN" ;;
esac
case "$LISTEN" in
  *:0) fail "serve reported unresolved port: $LISTEN" ;;
esac

curl -fsS "http://$LISTEN/healthz" > "$ROOT/healthz.json" || fail "GET /healthz failed"
grep -q '"status":"ok"' "$ROOT/healthz.json" || fail "unexpected /healthz body: $(cat "$ROOT/healthz.json")"
curl -fsS "http://$LISTEN/.well-known/agent-plugin.json" > "$ROOT/discovery.json" || fail "GET discovery failed"
grep -q '"echo"' "$ROOT/discovery.json" || fail "discovery missing echo tool"
curl -fsS "http://$LISTEN/.well-known/rail-trust-bundle.json" -o "$WS/trust-bundle.json" || fail "GET trust bundle failed"

run_rail verify trust-bundle --bundle "$WS/trust-bundle.json" --allow-embedded-keys --json
[ "$RAIL_CODE" -eq 0 ] || fail "verify trust-bundle exit $RAIL_CODE: $RAIL_STDOUT $RAIL_STDERR"
json_ok "$RAIL_STDOUT" || fail "trust-bundle JSON invalid: $RAIL_STDOUT"
printf '%s' "$RAIL_STDOUT" | grep -q '"verified":true' || fail "trust-bundle not verified: $RAIL_STDOUT"

# Standard MCP JSON-RPC 2.0 discovery (initialize + tools/list, no Mcp-Method header).
curl -fsS -X POST "http://$LISTEN/mcp" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":"smoke-init","method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"dx-smoke","version":"1"}}}' > "$ROOT/mcp-init.json" || fail "POST /mcp initialize failed"
"$PYTHON" -c 'import json,sys; d=json.load(open(sys.argv[1])); r=d["result"]; assert r["protocolVersion"]=="2026-07-28" and r["serverInfo"]["name"]=="rail-mcp-gateway" and r["serverInfo"]["version"]=="0.4.0" and "tools" in r["capabilities"]' "$ROOT/mcp-init.json" || fail "unexpected initialize result: $(cat "$ROOT/mcp-init.json")"
curl -fsS -X POST "http://$LISTEN/mcp" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":"smoke-list","method":"tools/list"}' > "$ROOT/mcp-list.json" || fail "POST /mcp tools/list failed"
"$PYTHON" -c 'import json,sys; d=json.load(open(sys.argv[1])); names=[t["name"] for t in d["result"]["tools"]]; assert "echo" in names' "$ROOT/mcp-list.json" || fail "tools/list missing echo: $(cat "$ROOT/mcp-list.json")"
# Fail-closed tools/call validation: missing tool name and malformed JSON-RPC.
curl -sS -X POST "http://$LISTEN/mcp" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":"smoke-bad","method":"tools/call","params":{"arguments":{}}}' > "$ROOT/mcp-bad.json" || fail "POST /mcp fail-closed tools/call request failed"
"$PYTHON" -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["error"]["code"] in (-32600,-32602)' "$ROOT/mcp-bad.json" || fail "missing tool name was not rejected fail-closed: $(cat "$ROOT/mcp-bad.json")"
curl -sS -X POST "http://$LISTEN/mcp" -H 'Content-Type: application/json' -d '{"jsonrpc":' > "$ROOT/mcp-malformed.json" || fail "POST /mcp malformed request failed"
"$PYTHON" -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["error"]["code"] in (-32600,-32602)' "$ROOT/mcp-malformed.json" || fail "malformed JSON-RPC not rejected fail-closed: $(cat "$ROOT/mcp-malformed.json")"

kill -TERM "$SERVE_PID"
for _ in $(seq 1 100); do
  if ! kill -0 "$SERVE_PID" 2>/dev/null; then
    break
  fi
  sleep 0.1
done
if kill -0 "$SERVE_PID" 2>/dev/null; then
  kill -KILL "$SERVE_PID" 2>/dev/null || true
  fail "serve did not stop after SIGTERM"
fi
set +e
wait "$SERVE_PID"
SERVE_CODE=$?
set -e
SERVE_PID=""
[ "$SERVE_CODE" -eq 0 ] || fail "serve exit $SERVE_CODE after SIGTERM"

echo "dx-smoke: PASS"
