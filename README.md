# Rail

[![Rail CI](https://github.com/rail-fabric/rail/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/rail-fabric/rail/actions/workflows/ci.yml)
[![GitHub](https://img.shields.io/badge/GitHub-rail--fabric%2Frail-181717?logo=github)](https://github.com/rail-fabric/rail)
[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue.svg)](https://github.com/rail-fabric/rail/blob/main/LICENSE)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](https://github.com/rail-fabric/rail/blob/main/LICENSE-APACHE-2.0)
[![crates.io rail-verify](https://img.shields.io/crates/v/rail-verify.svg)](https://crates.io/crates/rail-verify)
[![npm @rail-fabric/sdk](https://img.shields.io/npm/v/@rail-fabric/sdk.svg)](https://www.npmjs.com/package/@rail-fabric/sdk)
[![npm @rail-fabric/rail-wire](https://img.shields.io/npm/v/@rail-fabric/rail-wire.svg)](https://www.npmjs.com/package/@rail-fabric/rail-wire)
[![npm downloads](https://img.shields.io/npm/dt/@rail-fabric/sdk.svg?label=npm%20downloads)](https://www.npmjs.com/package/@rail-fabric/sdk)

**Deterministic secretless execution and cryptographic clearing for autonomous agents.**

Rail sits between untrusted agent workloads and upstream APIs. It keeps raw
credentials out of workload memory and environment, enforces policy, spend,
rate, idempotency, fencing, and escrow decisions in a deterministic
sub-millisecond hot path, and produces offline-verifiable receipts for every
action.

- **Problem:** agents hold real credentials and call real APIs, so a
  prompt-injected or confused-deputy agent can exfiltrate data, mutate state, or
  spend without accountability.
- **Substrate:** a Go core (`core/`) and `rail` CLI, a stateless MCP gateway and
  HTTP/CONNECT proxy (`rail serve`), durable receipt WAL and Merkle
  transparency log, COSE_Sign1 hybrid Ed25519 + ML-DSA-65 receipts, and
  Apache-2.0 SDKs for Rust, Node.js, and Python.
- **Model:** credentials live only in a custodian outside the workload; every
  mediated mutation is authorized, receipted, and independently verifiable
  offline. "Un-bypassable" is always relative to the threat model in
  [`specs/SPEC-000.md`](specs/SPEC-000.md).

> **Security boundary warning (no external isolation).** Without external
> isolation, a same-UID OS child can read `rail.secret` and parent environment
> variables, run `rail approve`, and delete `.rail` CLI state. **I1 is only
> enforced when the workload runs under a verifiable external isolation
> substrate**; `rail selftest --require-i1` refuses otherwise (exit `3`).

## Architecture

```text
  untrusted workload process (rail exec child)
  sanitized env · no raw secrets · no extra FDs
                    │
      RAILCIP1 frame over local Unix-domain socket
                    ▼
  ┌──────────────────────────────────────────────────────────────┐
  │ rail exec custodian trust domain (cmd/rail + core, AGPL)     │
  │                                                              │
  │  rail init ──► rail.toml / rail.workspace.json               │
  │       │        strict TOML/JSON → RAILPOL1/RAILPOL2          │
  │       ▼                                                      │
  │  localipc.Server ──► core.CustodianServer ──► core.Custodian │
  │        │                    │                     │          │
  │        │                    ▼                     ▼          │
  │        │            attestation verify    locked leased      │
  │        │                    │             secret (mlock)     │
  │        │                    ▼                     ▼          │
  │        │          core.MutationAuthority ◄── core.ReceiptLog │
  │        │          policy + escrow hold      durable WAL +    │
  │        │                    │                Merkle log      │
  │        ▼                    ▼                                │
  │  durable CLI state (.rail/cli.wal + .rail/cli.ops)           │
  │                                                              │
  │  transport.Sender: resolve once → public-IP filter →         │
  │  pinned dial → TLS 1.3 verify → one HTTP/1.1 request,        │
  │  no redirects, JIT header injection                          │
  └──────────────────────────────┬───────────────────────────────┘
                                 ▼
                    upstream API (public IP:443)

  rail serve (MCP 2026-07-28 gateway + HTTP/CONNECT proxy):
    /mcp · /healthz · /.well-known/rail-trust-bundle.json
    /.well-known/agent-plugin.json · /rail/proof/<sequence>
    every mediated call gets Rail-Clearing-Receipt + Content-Digest

  offline verification (no network, no secrets):
    rail verify receipt|bundle|trust-bundle|checkpoint
    rail-verify 0.3.0 (Rust) · @rail-fabric/sdk 0.3.0 (Node) · rail-sdk 0.3.0
```

Deep architecture, cross-OS matrix, attestation providers, and benchmark
evidence: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md). Full CLI and gateway
reference: [`docs/CLI.md`](docs/CLI.md). Threat model and residual risks:
[`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md).

## Install, diagnose, and deploy

```bash
# Verified binary install (checks SHA256SUMS.txt; no skip-verification flag).
bash scripts/install.sh --version 0.3.0

# Read-only 3 AM diagnostic with concrete next actions (redacts secrets).
rail doctor --workspace .

# Hardened container: distroless, non-root, read-only-rootfs compatible.
docker build -t rail:0.3.0 .
docker run --rm --read-only --cap-drop=ALL --security-opt no-new-privileges \
  -v rail-state:/workspace -v "$PWD/rail.toml:/workspace/rail.toml:ro" \
  rail:0.3.0 doctor --workspace /workspace
```

```powershell
# Native Windows PowerShell installer (downloads rail_<ver>_windows_<arch>.zip,
# verifies SHA-256 against SHA256SUMS.txt; no -SkipChecksum switch).
powershell -ExecutionPolicy Bypass -File scripts/install.ps1
```

Both installers verify `SHA256SUMS.txt` strictly and print copy-pasteable
`PATH` setup commands when the install directory is not on `PATH`:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

```powershell
$env:Path = "$env:USERPROFILE\.local\bin;$env:Path"
[Environment]::SetEnvironmentVariable("Path", "$env:USERPROFILE\.local\bin;" + [Environment]::GetEnvironmentVariable("Path","User"), "User")
```

Release `v*` tags publish `rail` binaries for `linux/amd64`, `linux/arm64`,
`darwin/amd64`, and `darwin/arm64`, Windows `.zip` archives for
`windows/amd64` and `windows/arm64` (each containing `rail.exe`), with
`SHA256SUMS.txt`, a CycloneDX 1.7 JSON SBOM (`bom.json`), and GitHub build
provenance. `rail serve --workspace <dir> --listen 127.0.0.1:0 --json` and
`rail exec --workspace <dir> -- ...` resolve the workspace config directly.
See [`docs/CLI.md`](docs/CLI.md) for `rail doctor` and
`rail policy test`/`diff`.

## Published packages & registries

| Package | Registry | Install |
|---------|----------|---------|
| `rail` CLI `v0.3.0` | [GitHub Releases v0.3.0](https://github.com/rail-fabric/rail/releases/tag/v0.3.0) | `bash scripts/install.sh --version 0.3.0` · `powershell -ExecutionPolicy Bypass -File scripts/install.ps1` |
| `rail-verify` (Rust) | [crates.io/crates/rail-verify](https://crates.io/crates/rail-verify) | `cargo add rail-verify@0.3.0` |
| `@rail-fabric/sdk` (Node.js) | [npmjs.com/package/@rail-fabric/sdk](https://www.npmjs.com/package/@rail-fabric/sdk) | `npm install @rail-fabric/sdk@0.3.0` |
| `@rail-fabric/rail-wire` (Node.js) | [npmjs.com/package/@rail-fabric/rail-wire](https://www.npmjs.com/package/@rail-fabric/rail-wire) | `npm install @rail-fabric/rail-wire@0.3.0` |

## 20-second quickstart

All steps run offline from a fresh clone (Go 1.26.3, standard library only).
Key files are read directly by `rail` (`--pub-file` / `--mldsa-pub-file`), so
the printed verify commands copy-paste cleanly in PowerShell, `cmd.exe`, Bash
and Zsh.

```bash
# 1. Build the CLI outside the repository.
(cd cmd/rail && go build -o /tmp/rail .)

# 2. Scaffold a workspace and compile the starter policy.
mkdir demo && cd demo
/tmp/rail init
/tmp/rail policy compile --file rail.toml --out .rail/policy.bin

# 3. Run a workload: signed launch receipt precedes the child; env is sanitized.
/tmp/rail exec -- echo "hello from Rail"

# 4. Verify the hybrid receipt offline.
/tmp/rail verify receipt \
  --receipt .rail/receipts/receipt.bin \
  --entry .rail/receipts/entry.bin \
  --pub-file .rail/receipts/log.pub \
  --mldsa-pub-file .rail/receipts/mldsa.pub --pretty

# 5. Escrow: amount 600 exceeds escrow_threshold 500 (exit 2), then approve once.
/tmp/rail exec --amount 600 -- echo "released by approve"
/tmp/rail approve --workspace . --json
```

Expected: `rail init` prints the policy hash and next commands; `rail exec`
prints `rail: launch receipt written: ...`; `rail verify receipt --pretty`
prints `RAIL RECEIPT VERIFIED` and exits `0` (tampered input exits `2`). The
`--amount 600` launch prints `reason: ESCROW_REQUIRED` and exits `2`; a second
`rail approve` exits `2` (`FILE_NOT_FOUND: no pending escrow`). Exit codes: `0`
success; `1` usage/I/O/config; `2` verification, policy, denial, escrow, or
refusal negative; `3` unsupported substrate or refused I1/I4 gate.

## Benchmarks (measured)

Environment: Windows 11 x86-64, 12 logical CPUs (12th Gen Intel Core i5-12450H),
Go 1.26.3, Rust 1.90.0, Node 22.23.4 / npm 10.9.9, measured 2026-12-24 through
2026-12-26. Timings are `MEASURED` on this host; Linux wall-clock timings are
`UNVERIFIED` (Linux functional CI is observed separately in
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)).

| Path | Command | Result |
|------|---------|--------|
| Decision hot path (`SPEC-002`) | `rail-bench decision -duration 2 -burst-duration 1 -tight-ops 2000000` | **193.96 ns/op** tight (5.16M ops/s), **0 allocs/decision**, budgets B1/B2/B12 true |
| 100k-rule `RAILPOL2` lookup (`SPEC-007`) | `go test -run '^$' -bench 'Policy2' -benchmem ./core` | **553.4 ns/op**, **0 B/op**, **0 allocs/op** |
| Merkle build / proof (`SPEC-002/003`) | `rail-bench merkle -leaves 1000000 -iterations 2000` | 1M-leaf build 454.6 ms; inclusion proof 20 hashes / 779 B; consistency 16 hashes / 643 B |
| Offline verify (`SPEC-002/003`) | `rail-bench verify -dir DIR -iterations 5000` | inclusion p99 1.60 ms / p99.9 5.00 ms; consistency p99 1.60 ms; B7 true |
| License/SPDX gate (`SPEC-004`) | `rail-release-check license --repo . --json` | 9/9 canonical license files, SPDX headers valid |
| Cross-compile (`SPEC-006`) | 6 targets × 4 modules (`CGO_ENABLED=0`) | 24/24 builds (`linux`/`darwin`/`windows` × `amd64`/`arm64`) |

Full benchmark and verification evidence: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#5-measured-benchmarks-and-verification-evidence).

## Documentation map

| Document | Contents |
|----------|----------|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Trust domain, egress lifecycle, custodian IPC, hardware attestation providers, cross-OS matrix, measured benchmarks, CI/release automation, repository layout, scope and limitations |
| [`docs/CLI.md`](docs/CLI.md) | Full CLI reference, exit codes, gateway and proxy endpoints, proxy amount/idempotency rules, SDK integration, offline proof export, local checks |
| [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) | Assets, attackers, trust boundaries, I1–I5 invariants, same-UID warning, attestation levels, residual risks |
| [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) | Kubernetes/Helm chart, Kustomize base, Envoy ext_authz template, probes, metrics, crash recovery, and audit query |
| [`CHANGELOG.md`](CHANGELOG.md) | Release notes for `v0.3.0` (`GATE-0050`), `v0.2.3` (`GATE-0048`), `v0.2.2` (`GATE-0046`), `v0.2.1` (`GATE-0044`), `v0.2.0` (`GATE-0035`), and the `v0.1.4` (`GATE-0026`) baseline |
| [`specs/SPEC-000.md`](specs/SPEC-000.md) | Frozen governing specification and threat model |
| [`specs/`](specs/) | Frozen specifications `SPEC-000`–`SPEC-020` plus new post-MVP specs `SPEC-021+` and the hash-chained gate ledger |
| [`LICENSING.md`](LICENSING.md) | Plain-English open-core boundary: `AGPL-3.0-only` core vs. permissive `Apache-2.0` |
| [`ROADMAP.md`](ROADMAP.md) | Post-MVP roadmap and sequential spec-ID policy |
| [`SECURITY.md`](SECURITY.md) | Vulnerability reporting process, supported `0.2.x` versions, cryptographic disclosure expectations |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | DCO `Signed-off-by`, SPDX header rules, Apache-2.0 vs AGPL-3.0-only boundary, conformance tests, gate trailers |
| [`SKILL.md`](SKILL.md) | Canonical agent skill: exact `v0.3.0` CLI commands, flags, exit codes, and fail-closed rules |

## License in one line

`core/**` is `AGPL-3.0-only`; specifications, `cmd/**` source, tools, SDKs, and
documentation are `Apache-2.0`. The `rail` binary links AGPL core code and is
distributed under `AGPL-3.0-only`. See [`LICENSING.md`](LICENSING.md).
