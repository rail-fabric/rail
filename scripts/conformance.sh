#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Rail Contributors
# SPDX-License-Identifier: Apache-2.0
# Unified cross-language conformance suite for shared golden vectors
# specs/vectors/phase1.json .. phase4.json across Go, Rust, Node.js, Python.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

# On Windows Git Bash, prefer the WinLibs GNU toolchain when present.
if command -v cygpath >/dev/null 2>&1; then
  WINLIBS="/c/Users/kreat/AppData/Local/Microsoft/WinGet/Packages/BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe/mingw64/bin"
  if [ -d "$WINLIBS" ]; then
    export PATH="$WINLIBS:$PATH"
  fi
  if [ -d "/c/Users/kreat/.rustup/toolchains/1.90.0-x86_64-pc-windows-gnu" ]; then
    export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-1.90.0-x86_64-pc-windows-gnu}"
  fi
fi
export CARGO_HTTP_TIMEOUT="${CARGO_HTTP_TIMEOUT:-20}"
export CARGO_NET_RETRY="${CARGO_NET_RETRY:-1}"

echo "[conformance] Go phase1-phase4 vectors"
(cd core && go test -count=1 -run 'TestPhase1EnvelopeVector|TestPhase3WebhookVectors|TestPhase4EgressGuardVectors|TestPhase4PolicyV3CompileAndParse|TestPhase4RecoveryInspectionAndRepair' .)
(cd core && go test -count=1 -run 'TestPhase4EgressGuardPolicyCompileJSONAndTOML' ./policyfile)

echo "[conformance] Rust phase1-phase4 vectors"
(cd packages/rust/rail-verify && cargo test --locked)
(cd packages/rust/rail-sdk && cargo test --locked)

echo "[conformance] Node.js phase1-phase4 vectors"
(cd packages/npm/sdk && npm test)

echo "[conformance] Python phase1-phase4 vectors"
(cd packages/python && python -m unittest test_conformance_vectors test_rail_agent)

echo "[conformance] PASS: all shared golden vectors agree across Go, Rust, Node.js, and Python"
