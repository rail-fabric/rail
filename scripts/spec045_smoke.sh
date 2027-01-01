#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Rail Contributors
# SPDX-License-Identifier: Apache-2.0
#
# SPEC-045 cross-OS live smoke: builds the real rail binary and exercises the
# v0.4.0 commands end to end on Linux, macOS, and Windows (Git Bash).

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(mktemp -d "${TMPDIR:-/tmp}/rail spec045 smoke.XXXXXX")"
BIN="$ROOT/bin/rail"
WS="$ROOT/workspace"
WS2="$ROOT/wrap workspace"
mkdir -p "$ROOT/bin" "$WS" "$WS2"
if command -v go >/dev/null 2>&1; then :; fi
(cd "$REPO/cmd/rail" && go build -trimpath -buildvcs=false -o "$BIN" .)
if [ -f "$BIN.exe" ]; then BIN="$BIN.exe"; fi

run() { "$BIN" "$@"; }
expect_ok() { "$@" >/dev/null 2>&1 || { echo "spec045-smoke: command failed: $*" >&2; exit 1; }; }
expect_code() { local want="$1"; shift; set +e; "$@" >/dev/null 2>&1; local got=$?; set -e; [ "$got" = "$want" ] || { echo "spec045-smoke: $* exited $got want $want" >&2; exit 1; }; }

# Native no-op child command: Windows Git Bash has no POSIX sh in every
# environment, so use cmd /c exit 0 there and sh -c true elsewhere.
case "$(uname -s 2>/dev/null || echo unknown)" in
  MINGW*|MSYS*|CYGWIN*) CHILD_CMD=(cmd /c exit 0) ;;
  *)
    if [ "${OS:-}" = "Windows_NT" ]; then CHILD_CMD=(cmd /c exit 0); else CHILD_CMD=(sh -c true); fi
    ;;
esac

# init --preset coding + policy compile/check/test/diff + doctor --fix
expect_ok "$BIN" init --dir "$WS" --preset coding --json
expect_ok "$BIN" policy compile --file "$WS/rail.toml" --out "$WS/.rail/policy.bin" --json
expect_ok "$BIN" policy check --file "$WS/.rail/policy.bin" --json
cat > "$ROOT/cases.json" <<'JSON'
{"cases":[{"name":"allow-small","resource":1,"op":"authorize_mutation","amount":100,"expect":"ALLOW"}]}
JSON
expect_ok "$BIN" policy test --file "$WS/rail.toml" --cases "$ROOT/cases.json" --json
expect_ok "$BIN" policy diff --old "$WS/rail.toml" --new "$WS/rail.toml" --cases "$ROOT/cases.json" --json
mv "$WS/.rail/pending" "$ROOT/pending.moved"
mv "$WS/.rail/policy.bin" "$ROOT/policy.moved"
expect_ok "$BIN" doctor --workspace "$WS" --fix --json

# exec + verify receipt + export --html + status/top/replay
expect_ok "$BIN" exec --workspace "$WS" -- "${CHILD_CMD[@]}"
expect_ok "$BIN" verify receipt --receipt "$WS/.rail/receipts/receipt.bin" --entry "$WS/.rail/receipts/entry.bin" --pub-file "$WS/.rail/receipts/log.pub" --mldsa-pub-file "$WS/.rail/receipts/mldsa.pub" --json
expect_ok "$BIN" verify entry --entry "$WS/.rail/receipts/entry.bin" --json
expect_ok "$BIN" export --html "$ROOT/audit.html" --workspace "$WS" --json
[ -s "$ROOT/audit.html" ]
expect_ok "$BIN" status --workspace "$WS" --json
expect_ok "$BIN" top --workspace "$WS" --once --json
expect_ok "$BIN" replay --workspace "$WS" --last 2 --json
expect_ok "$BIN" allow api.github.com --method GET --workspace "$WS" --json
expect_ok "$BIN" compact --workspace "$WS" --json
expect_ok "$BIN" trust install --workspace "$WS" --dry-run --json
[ -s "$WS/.rail/ca/rail-root-ca.pem" ]

# wrap + env import --delete + learn + mcp install/restore
expect_ok "$BIN" wrap --workspace "$WS2" -- "${CHILD_CMD[@]}"
printf 'SMOKE_SECRET="rail-smoke-secret-value"\n' > "$ROOT/.env"
expect_ok "$BIN" env import "$ROOT/.env" --workspace "$WS2" --delete --json
[ ! -f "$ROOT/.env" ]
expect_ok "$BIN" learn --workspace "$WS2" --out "$WS2/learned.toml" -- "${CHILD_CMD[@]}"
expect_ok "$BIN" policy compile --file "$WS2/learned.toml" --json
cat > "$ROOT/mcp.json" <<'JSON'
{"mcpServers":{"smoke":{"command":"sh","args":["-c","true"]}}}
JSON
expect_ok "$BIN" mcp install --config "$ROOT/mcp.json" --workspace "$WS2" --dry-run --json
expect_ok "$BIN" mcp install --config "$ROOT/mcp.json" --workspace "$WS2" --json
expect_ok "$BIN" mcp install --config "$ROOT/mcp.json" --restore --json

# escrow + approve --qr/--web-ui + serve startup
expect_code 2 "$BIN" exec --workspace "$WS" --amount 600 -- "${CHILD_CMD[@]}"
ESCROW_ID="$(ls "$WS/.rail/pending" | sed -n 's/\.env$//p' | head -n 1)"
[ -n "$ESCROW_ID" ]
expect_ok "$BIN" approve --workspace "$WS" --escrow-id "$ESCROW_ID" --qr --json
expect_ok "$BIN" approve --workspace "$WS" --escrow-id "$ESCROW_ID" --web-ui "$ROOT/approve.html" --json
[ -s "$ROOT/approve.html" ]
"$BIN" serve --workspace "$WS" --listen 127.0.0.1:0 --json > "$ROOT/serve.json" 2> "$ROOT/serve.err" &
SERVE_PID=$!
sleep 1
kill -TERM "$SERVE_PID" 2>/dev/null || true
wait "$SERVE_PID" 2>/dev/null || true
expect_ok "$BIN" selftest --json

echo "spec045-smoke: PASS"
