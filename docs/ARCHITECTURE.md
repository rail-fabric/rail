<!-- SPDX-FileCopyrightText: 2026 Rail Contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Rail Architecture

This document holds the deep architectural detail, cross-OS and hardware
attestation matrix, measured benchmark evidence, CI/release automation, and
scope limitations. For the 30-second overview see [`../README.md`](../README.md);
for the CLI and gateway reference see [`CLI.md`](CLI.md); for the threat model
see [`THREAT-MODEL.md`](THREAT-MODEL.md) and
[`../specs/SPEC-000.md`](../specs/SPEC-000.md).

## 1. What Rail solves and core invariants

| Problem | Rail mechanism | Invariant |
|---------|----------------|-----------|
| Credentials sit in agent memory, env, or config and leak through logs, crash dumps, or prompt injection | Out-of-band custodian, just-in-time header injection, locked secret memory, sanitized child environment | **I1** |
| Policy, spend, and rate decisions are slow, nondeterministic, or model-dependent | Deterministic decision kernel (`RAILPOL1` / `RAILPOL2`), zero steady-state allocations, no LLM in the hot path | **I2** |
| Replay, stale fencing, duplicate mutations, or premature escrow release | Monotonic fencing tokens, per-workload sequences, durable CLI state (`.rail/cli.wal` + `.rail/cli.ops`), atomic escrow holds, fail-closed denials | **I3** |
| No trustworthy record of what an agent actually did | Durable receipt WAL, Merkle transparency log, COSE_Sign1 receipts, 2-of-3 witness checkpoints, hybrid Ed25519 + ML-DSA-65 receipts | **I4** |
| Platform lock-in and silent security downgrades | Explicit substrate capability declarations, cross-OS adapters, native Rust/Node/Python SDKs, portable wire formats | **I5** |

| ID | Invariant | Falsified if |
|----|-----------|--------------|
| **I1** | **Zero raw secrets in workload memory.** | A secret, or anything that reconstructs or uses one outside policy, is observable from inside the workload, including by its `root`. |
| **I2** | **Deterministic sub-millisecond hot path.** | Identical inputs and state produce different decisions, or a stated latency/allocation budget is exceeded. |
| **I3** | **Fail-closed, replay-immune mutation.** | A stale, duplicated, reordered, or unauthorized mutation takes effect, or an escrowed one runs before release. |
| **I4** | **Offline-verifiable clearing receipts.** | An action lacks a durable receipt, or alteration, omission, reordering, or forking goes undetected by the specified verifier. |
| **I5** | **Portable distribution.** | The core depends on one substrate, or a substrate silently weakens I1–I4. |

> **Security model (`v0.4.1`, `SPEC-042`).** `rail exec` automatically enforces
> OS-native kernel I1 isolation without Docker or a VM:
>
> - **Linux:** unprivileged user/mount/PID/network namespaces
>   (`CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET`),
>   `PR_SET_NO_NEW_PRIVS`, Landlock LSM filesystem deny rules for `rail.secret`
>   and `.rail/`, and Seccomp-BPF syscall guardrails.
> - **Windows:** Windows AppContainer low-integrity SID + kill-on-close Job
>   Object (`KILL_ON_JOB_CLOSE`), with automatic fallback to kernel DACL
>   `DENY_ACCESS` ACEs on `rail.secret` and `.rail/` when unpackaged Win32/Go
>   binaries run on builds restricting AppContainer unpackaged init.
> - **macOS:** Seatbelt (`sandbox-exec`) profile denying reads/writes to
>   `rail.secret`, `.rail/`, and `~/.ssh`, and denying outbound TCP/UDP sockets
>   so only the local `AF_UNIX` custodian endpoint is reachable.
>
> When `--require-i1` is passed, `rail exec` and `rail selftest --require-i1`
> fail closed (exit `2`) if kernel isolation cannot be established. When
> `--require-i1` is omitted on restricted nested containers that block
> unprivileged user namespaces, `rail exec` emits a structured
> `WARNING: I1_NATIVE_DEGRADED` warning and degrades cleanly. Host-root
> compromise still requires I1-Hardware (Firecracker microVM / confidential
> computing enclaves, tracked in [`../ROADMAP.md`](../ROADMAP.md)).

## 2. Architecture and trust domain

```text
                  untrusted workload process (rail exec child)
                  sanitized env · no raw secrets · no extra FDs
                                    │
                RAILCIP1 frame over local Unix-domain socket
                                    ▼
  ┌───────────────────────────────────────────────────────────────────────┐
  │ rail exec custodian trust domain (cmd/rail + core, AGPL-3.0-only)     │
  │                                                                       │
  │  rail init ──► rail.toml / rail.workspace.json                        │
  │       │        policyfile compiler (strict TOML/JSON → RAILPOL1/2)    │
  │       ▼                                                               │
  │  localipc.Server ──► core.CustodianServer ──► core.Custodian          │
  │        │                     │                      │                 │
  │        │                     ▼                      ▼                 │
  │        │             attestation verify     locked leased secret      │
  │        │                     │                      │                 │
  │        │                     ▼                      ▼                 │
  │        │           core.MutationAuthority ◄── core.ReceiptLog         │
  │        │            policy + escrow hold      durable WAL + Merkle    │
  │        │                     │                      │                 │
  │        ▼                     ▼                      │                 │
  │  durable CLI state (.rail/cli.wal + .rail/cli.ops)  │                 │
  │        │                                             │               │
  │  transport.Sender: resolve once → public-IP filter → pinned dial →    │
  │  TLS 1.3 verify → one HTTP/1.1 request, no redirects, JIT header      │
  └──────────────────────────────────┬────────────────────────────────────┘
                                     ▼
                        upstream API (public IP:443 only)

  Launch gate (rail exec): authorize_mutation → ALLOW writes signed launch
  receipt before the child starts · DENY prints guidance and exits 2 ·
  ESCROW writes pending/<id>.env and the held command, then `rail approve`
  releases it once and executes it.

  rail serve (MCP 2026-07-28 gateway + HTTP/CONNECT proxy + discovery):
    /mcp · /healthz · /.well-known/rail-trust-bundle.json
    /.well-known/agent-plugin.json (Rail discovery metadata) · /rail/proof/<seq>
    every mediated call gets Rail-Clearing-Receipt + Content-Digest

  Offline verification (no network, no secrets):
    rail verify receipt --pretty  ·  rail verify bundle / trust-bundle / checkpoint
    rail-verify 0.4.1 (Rust)  ·  @rail-fabric/sdk 0.4.1 (Node)  ·  rail-sdk 0.4.1 (Rust)
    COSE_Sign1 inclusion/consistency receipts (RFC 9942/9162) + 2-of-3 checkpoint bundles
```

Egress request lifecycle: `RECEIVED → VALIDATED → RESOLVED(pinned) → DIALED(pinned)
→ TLS13 → SENT → RESPONSE → CACHED`. Redirects (`3xx`) are denied before the
body is read; duplicate idempotency keys join the in-flight call and never
re-resolve. Host isolation adapters (`unix-socket-custodian`,
`virtio-vsock-custodian`, `linux-namespace-workload`, `linux-ebpf-egress`)
declare capabilities and run the core startup self-test; a failed probe,
memory-lock failure, or `--require-i1` without kernel isolation refuses to
start (`SELFTEST_FAILED` / `UNSUPPORTED_SUBSTRATE`).

**Custodian IPC across operating systems.** The custodian listens on a
Unix-domain socket (`AF_UNIX`) with a 4-byte big-endian length-prefixed
`RAILCIP1` frame protocol on Linux, macOS, and Windows 10+ (which supports
`AF_UNIX`). On Linux, `SO_PEERCRED` enforces same-UID peer credentials on every
accepted connection; on macOS and Windows the Go standard library exposes no
equivalent peer-UID check, so the socket file's filesystem permissions and
per-process socket path are the trust boundary and `localipc.PeerCredSupported()`
reports `false`. Linux-specific substrates (`virtio-vsock-custodian`,
`linux-namespace-workload`, `linux-ebpf-egress`) are unavailable on Windows and
macOS and fail closed when requested.

## 3. Hardware and platform attestation

| Provider | Evidence / binding | Level |
|----------|--------------------|-------|
| `aws-nitro-nsm` | COSE_Sign1 ES384 NSM attestation document bound to workload nonce and measurement | hardware-rooted |
| `tpm2-quote` | TPM 2.0 quote over nonce-bound workload digest with pinned AK | hardware-rooted |
| `spiffe-x509-svid` | X.509-SVID chain plus `RAILSPF1` workload binding | platform identity |
| `intel-tdx` | DCAP Quote v4 with QE/PCK verification, report-data binding, and deterministic measurements | hardware-rooted |
| `amd-sev-snp` | 1184-byte SEV-SNP attestation report with signature chain and report-data binding | hardware-rooted |
| development key | `rail init` software attestation key (explicitly software level) | software |

Replayed attestations are rejected (`ATTESTATION_REPLAYED`). Offline
verification trusts the log and witness keys pinned in the trust bundle and
does not fetch live Intel PCS or AMD KDS collateral.

## 4. Cross-OS and multi-architecture matrix

All modules cross-compile with `CGO_ENABLED=0` for six targets. `rail platforms
--json` prints this matrix from `core/hostiso.Targets()`.

| Target | Secret memory hardening | Process hardening | I1 default | I2–I5 | Evidence |
|--------|-------------------------|-------------------|------------|-------|----------|
| `linux/amd64` | `mmap` + `mlock` + `MADV_DONTDUMP` | `prctl(PR_SET_DUMPABLE, 0)` | I1-Native: namespaces + Landlock + Seccomp (default; `--require-i1` exit `2`) | enforced | build `PROVEN` (6/6 cross-compile); runtime exercised by `Rail CI` on `ubuntu-24.04` (`MEASURED`) |
| `linux/arm64` | `mmap` + `mlock` + `MADV_DONTDUMP` | `prctl(PR_SET_DUMPABLE, 0)` | I1-Native: namespaces + Landlock + Seccomp (default; `--require-i1` exit `2`) | enforced | build `PROVEN`; runtime `UNVERIFIED` |
| `darwin/amd64` | `mmap` + `mlock` | `setrlimit(RLIMIT_CORE, 0)` | I1-Native: Seatbelt `sandbox-exec` (default; `--require-i1` exit `2`) | enforced | build `PROVEN`; runtime `UNVERIFIED` |
| `darwin/arm64` | `mmap` + `mlock` | `setrlimit(RLIMIT_CORE, 0)` | I1-Native: Seatbelt `sandbox-exec` (default; `--require-i1` exit `2`) | enforced | build `PROVEN`; runtime `UNVERIFIED` |
| `windows/amd64` | `VirtualAlloc` + `VirtualLock` | substrate policy | I1-Native: AppContainer + Job Object, kernel DACL deny fallback (default; `--require-i1` exit `2`) | enforced | build `PROVEN`; runtime `MEASURED` on Windows 11 |
| `windows/arm64` | `VirtualAlloc` + `VirtualLock` | substrate policy | I1-Native: AppContainer + Job Object, kernel DACL deny fallback (default; `--require-i1` exit `2`) | enforced | build `PROVEN`; runtime `UNVERIFIED` |

`v0.4.1` (`SPEC-042`) adds automatic native kernel I1 isolation to
`rail exec`: Linux namespaces + Landlock + Seccomp (non-invasive host-view
helper alongside the legacy pivot-root `--sandbox`), Windows AppContainer
low-integrity SID + kill-on-close Job Object with automatic fallback to kernel
DACL `DENY_ACCESS` ACEs on `rail.secret`/`.rail/` when unpackaged Win32/Go
binaries run on builds restricting AppContainer unpackaged init, and macOS
Seatbelt denying reads/writes to `rail.secret`, `.rail/`, `~/.ssh`, and
outbound TCP/UDP sockets so only local `AF_UNIX` custodian IPC is reachable.
`rail exec --require-i1` and `rail selftest --require-i1` fail closed with exit
`2`; without it a structured `WARNING: I1_NATIVE_DEGRADED` warning is emitted
and the launch degrades smoothly. Host-root compromise still requires
I1-Hardware (Firecracker microVM / confidential-computing enclaves, tracked in
`ROADMAP.md`). `rail init` pins an Ed25519 operator approval public key
(`operator_approval_pubkey`) in `rail.workspace.json`; the private key lives
outside `.rail/` at `~/.rail-operator/approval.key` (override with
`--approval-key` / `RAIL_APPROVAL_KEY`). `rail approve` signs the canonical
`RAIL-APPROVE-V1` message over workspace id, escrow id, request hash, and
`issued_at_unix`; `MutationAuthority.ApproveWithOperator` verifies workspace,
escrow, request hash, freshness, and signature inside the custodian before
release, closing same-session self-approval. Legacy workspaces without the
pinned key keep working.

Linux `rail exec --sandbox` adds a turnkey kernel sandbox substrate
(`linux-sandbox`): user/mount/PID/net namespaces, `pivot_root` to a fresh root
without the workspace, a namespace-local `/proc`, and a seccomp filter denying
`ptrace`, `process_vm_readv`/`writev`, and non-`AF_UNIX` or raw sockets. It is
probed on Linux and fails closed on non-Linux targets.

Substrates: `unix-socket-custodian` is available on every target;
`virtio-vsock-custodian`, `linux-namespace-workload`, and `linux-ebpf-egress`
are available on `linux/*` only (probed at runtime; refuse to start when
missing). The Linux eBPF probe uses the architecture-specific `__NR_bpf`
number (`321` on amd64, `280` on arm64); other Linux architectures fail
closed. `rail exec` and `rail selftest` run out of the box on macOS, Windows,
and Linux for I2–I5; native kernel I1 isolation is attempted by default and
`--require-i1` fails closed with exit `2` when kernel isolation cannot be
initialized. The legacy `--sandbox` flag and a bare self-declared
`--external-isolation` remain refused with exit `3` (`UNSUPPORTED_SUBSTRATE`)
when unverified.

## 5. Measured benchmarks and verification evidence

Benchmark environment: Windows 11 x86-64, 12 logical CPUs (12th Gen Intel Core
i5-12450H), Go 1.26.3, Rust 1.90.0 (GNU toolchain + WinLibs mingw64), Node
22.23.4 / npm 10.9.9, measured 2026-12-24 through 2026-12-26. Timings are
`MEASURED` on this host; Windows timer quantization yields `0` for some paced
percentiles, so tight-loop and batch metrics carry the latency signal. Linux
timings are `UNVERIFIED`; Linux functional CI is observed separately below.

| Spec | Benchmark / command | Measured result |
|------|---------------------|-----------------|
| SPEC-002 | `rail-bench decision -duration 2 -burst-duration 1 -tight-ops 2000000` | 193.96 ns/op tight (5.16M ops/s), **0 allocs/decision**, batch p99 7998 ns / p99.9 31557 ns, budgets B1/B2/B12 true |
| SPEC-002/003 | `rail-bench merkle -leaves 1000000 -iterations 2000 -emit DIR` | 1M-leaf build 454.6 ms; inclusion proof 20 hashes / 779 B receipt; consistency proof 16 hashes / 643 B receipt; inclusion p99 1.31 ms, consistency p99 1.60 ms |
| SPEC-002/003 | `rail-bench verify -dir DIR -iterations 5000` | offline verify incl. Ed25519: inclusion p99 1.60 ms / p99.9 5.00 ms / max 10.56 ms; consistency p99 1.60 ms / p99.9 4.77 ms; B7 (p99 ≤ 10 ms) true |
| SPEC-003 | `rail-bench custodian -iterations 500` | lease p99.9 0.99 ms, JIT call p99 1.00 ms / p99.9 1.32 ms, 500 redacted responses, 0 leak findings, memory-locked secrets 1, B9 true |
| SPEC-003 | `rail-bench checkpoint -iterations 50` | 2-of-3 quorum p50 4.14 ms / p99 10.49 ms, missing quorum and blocked mutation denied, B8 true |
| SPEC-004 | `rail-release-check license --repo . --json` | 9/9 canonical license files, **230/230** SPDX headers valid (GATE-0026) |
| SPEC-004/005/006 | `rail-release-check package --repo . --json` | 15/15 checks true across `rail-wire`, `rail-verify`, `rail-sdk`, `@rail-fabric/rail-wire`, `@rail-fabric/sdk`: cargo package list, publish dry-run, cargo test, npm pack dry-run, npm test, npm consumer smoke for each |
| SPEC-005 | `go test -run '^$' -bench . -benchmem ./transport` | `ValidateHost` 124.6 ns valid / 78–182 ns denied, 0 allocs; `IsPublicIP` 345.6 ns public / 29.3 ns denied, 0 allocs; denied `Send` 156.7 ns **0 allocs**; pinned TLS 1.3 loopback request 3.52 ms/op (131 KB, 890 allocs, handshake-dominated); idempotent replay 1.54 µs/op (314 B, 5 allocs) |
| SPEC-005 | `rail-verify` / `@rail-fabric/sdk` | Rust 16 tests in `rail-verify` and 17 in `rail-sdk`; Node 47/47 in `@rail-fabric/sdk`, 6/6 in `@rail-fabric/rail-wire`, 6/6 in `rail-wire` (Rust); Go, Rust, and Node produce byte-identical envelopes, receipt entries, WAL frames, and RAILPOL2 policies |
| SPEC-005 | `go test -run TestHostileWorkloadEndToEnd -v ./transport` | PASS: env/proc/FD/memory sentinel hits 0, replay `SECRET_LEASE_REPLAYED`, redirect `EGRESS_REDIRECT_BLOCKED`, SSRF `EGRESS_HOST_DENIED`, forged/mismatched/random leases `SECRET_LEASE_INVALID`, effect hits 0 before approval and 1 after, `rail verify receipt` exit 0 (tampered exit 2) |
| SPEC-006 | `go test -run '^$' -bench 'Compile|Explain|Pretty' -benchmem ./core/policyfile ./cmd/rail` | TOML starter compile 2980–3086 ns/op (4224 B, 48 allocs); JSON starter 8585–15462 ns/op (9824 B, 73 allocs); rejected TOML 206–496 ns/op (104 B, 4 allocs); CLI `policy compile` 552 µs/op (88 allocs); CLI `policy explain` 867 µs/op (152 allocs); CLI `verify receipt --pretty` 1.143 ms/op (47 allocs) |
| SPEC-006 | fuzz: `FuzzCompileTOML`, `FuzzCompileJSON`, `FuzzSanitizeTerminal` | PASS: 522,827 / 669,498 / 72,688 execs, no panics, no diagnostics-format violations, no control characters in output |
| SPEC-006 | cross-compile: 6 targets × 4 modules (`CGO_ENABLED=0`) | 24/24 `go build` successes (`linux/darwin/windows` × `amd64/arm64`), zero failures |
| SPEC-006 | `rail-sdk` / `@rail-fabric/sdk` helpers | Rust 17/17 tests (`cargo publish --dry-run --locked` passes); Node 47/47 tests across SDK helpers, agent client, clearing middleware, and hybrid vectors; Python 6/6 |
| SPEC-007 | `go test -run '^$' -bench 'Policy2' -benchmem ./core` | `RAILPOL2` 100k-rule lookup **553.4 ns/op**, 0 B/op, 0 allocs/op; large-payload streaming and MCP gateway tests pass (200 KB tool args, 10 MiB direct payload, replay/conflict/oversize refusals) |
| SPEC-007/008 | cross-language PQ + agent suites | Go, Rust (incl. 11 shared hybrid vectors), Node 47/47 (pure-JS ML-DSA-65), Python 6/6; `rail selftest --multi-node` 3/3 checks pass |
| SPEC-009 | `go test ./core -run 'Clearing|ProofBundle|Gate0015'` + `go test ./cmd/rail -run 'ServeTrustBundle|ProofExport'` | GATE-0015 request-bound clearing, middleware, escrow, trust bundle, proof export, and 50,000-iteration mutation harness pass; Node 47/47 (incl. clearing vectors + 50k loop), Rust clearing/middleware vectors + 50k loop pass |
| SPEC-010 | `go test -race -count=1 ./...` (core, cmd/rail, rail-gate, release-check) | GATE-0016: all four modules pass with the race detector; `TestCheckpointCoordinator`/`TestPipelineConcurrent` pass 50 consecutive runs; `FuzzClearingMiddleware` bounded run 2,097 execs; `BenchmarkPolicy2Lookup100k -benchtime=1x` 2,900 ns/op, 0 B/op, 0 allocs/op; `rail-gate verify` and `release-check dco` PASS |
| SPEC-011 | GATE-0017 pre-publish seal | Full Go, Rust, Node.js, and Python suites pass; `release-check package` 15/15, license 215/215, workflows 7, ruleset 6; `rail-gate verify` PASS; quickstart executed verbatim |
| SPEC-012 | GATE-0018 workflow hardening | `rail-gate verify-range` verifies multi-commit PR and merge-group ranges; trusted builds run from `tools/rail-gate`; `FuzzNormalizeRangeRefs` 100,663 execs; `FuzzParseWorkflow` 110,079 execs; `BenchmarkNormalizeRangeRefs` 1,478 ns/op 0 allocs |
| SPEC-013 | GATE-0019 audit remediation | Durable CLI WAL across processes: replay `REPLAY_DETECTED`, cumulative `spend_limit_minor` denial, escrow approve executes held child once, second approve refused; 65-rule `RAILPOL2` compile/check/explain and Go/Node/Rust decode hash parity `51b3ae78…`; honest `--external-isolation` reporting; `--allow-private-hosts` live `rail serve` → Node clearing middleware handshake; MCP error id echo; all Go/Rust/Node/Python suites pass |
| SPEC-020 | GATE-0026 serve hardening | Background lease renewal, strict proxy amount parser, durable `serve-auth.state`, Node stream buffering, 0.1.4 package sync; all Go/Rust/Node suites and black-box gateway seal pass |
| SPEC-022 | GATE-0028 diagnostics, packaging, release artifacts | `rail doctor` 8 checks on initialized workspace (healthy, 0 residue); `policy test` 5/5 cases + strict-JSON rejections; `BenchmarkPolicyTestEvaluate` 15,851 ns/op (5 cases, 25 allocs/op); `BenchmarkBuildSBOM` 559,948 ns/op; 6/6 `CGO_ENABLED=0` cross-builds; SBOM 17 components; quickstart after build 1,306 ms; `FuzzParsePolicyCases` 89,492 execs / `FuzzParseWorkflow` 52,839 execs (bounded) |

Fuzz targets (`go test -fuzz`): 35 Go targets across the repository — 23 in
`core`, 2 in `core/policyfile`, 2 in `core/transport`, 2 in `cmd/rail`, 3 in
`tools/rail-gate`, and 3 in `tools/release-check` — pass bounded runs; Rust and
Node vector suites include deterministic mutation sweeps and random-byte
property loops that reject malformed, trailing, and non-preferred inputs
without panics. Bounded runs are not universal proofs.

### Continuous integration and release automation

| Workflow | Trigger | What it verifies |
|----------|---------|------------------|
| `Rail CI` | `pull_request`, `push` main, `merge_group` | `gofmt`, `go vet`, `go test -race` across `core`, `cmd/rail`, `tools/rail-gate`, `tools/release-check`; license/workflow/ruleset validators; clearing suites; package dry-runs; Linux runtime and multi-node self-test; Rust, Node.js, and Python suites; DCO/CLA on `pull_request` and `merge_group` source commits |
| `Rail Gate PR` | `pull_request` | Builds the advisory verifier from the PR and runs `rail-gate verify-range` over every commit in the PR |
| `Rail Gate Authoritative` | `workflow_run` on `Rail Gate PR` | Builds the verifier from the default branch, fetches the candidate commit as Git data, verifies the full range, and posts `rail-gate/authoritative` |
| `Rail Gate Merge Group` | `merge_group` | Verifies every non-merge commit in `merge_group.base_sha..github.sha` with `--allow-merge-commits` |
| `Rail Benchmark Diff` | `pull_request`, `merge_group` | Three paired base/candidate runs of `rail-bench decision` with budget thresholds |
| `Rail Release Dry Run` | `pull_request`, `push` main, `merge_group` | release-check tests, verifier build, package dry-runs |
| `Rail Release Publish` | `push` tags `v*` | Builds release-check, validates license/workflows/ruleset, tests and dry-runs all five packages, builds cross-OS `rail` binaries plus `SHA256SUMS.txt` and CycloneDX SBOM, attests provenance, and publishes via GitHub OIDC trusted publishing in the protected `release` environment |

Workflows pin every action to a full commit SHA, use least-privilege
permissions, disable dependency caches, and never execute candidate code in
privileged workflows. `rail-release-check workflows` statically enforces these
invariants. No SLSA level, SOC 2, or ISO 42001 certification is claimed; build
provenance attestations are produced by GitHub Actions for published packages.

## 6. Repository layout

| Path | Contents | License |
|------|----------|---------|
| `core/` | Go 1.26 standard-library-only core: decision kernel, mutation authority, wire formats, receipts, WAL, custodian, egress, clearing, trust bundle, proof bundles, middleware, `policyfile/` (strict TOML/JSON compiler), `transport/` (DNS-pinned TLS 1.3 sender), `localipc/` (Unix-domain-socket IPC; Linux `SO_PEERCRED` peer-UID checks), `hostiso/` (isolation adapters and cross-OS matrix) | `AGPL-3.0-only` |
| `cmd/rail/` | Unified `rail` CLI (`init`, `serve`, `exec`, `approve`, `verify`, `proof`, `policy` incl. `test`/`diff`, `doctor`, `platforms`, `selftest`) | `Apache-2.0` source; combined binary distributed as `AGPL-3.0-only` |
| `specs/` | Frozen specifications `SPEC-000`–`SPEC-020`, post-MVP specs `SPEC-021+`, and the hash-chained gate ledger `specs/gates/LEDGER.md` | `Apache-2.0` |
| `tools/rail-gate/` | Deterministic offline commit gatekeeper: verifies trailers, ledger hash chain, frozen spec hashes, change manifests, and multi-commit ranges | `Apache-2.0` |
| `tools/release-check/` | License/SPDX, workflow, ruleset, DCO/CLA, benchmark-diff, and five-package registry dry-run verifier | `Apache-2.0` |
| `packages/rust/rail-wire/` | `0.4.1` crate: `RAILWAL1` WAL frame codec and `RAILPOL2` compiled-policy codec; one crypto dependency (`sha2`) | `Apache-2.0` |
| `packages/rust/rail-verify/`, `rail-sdk/` | `0.4.1` crates: offline verification SDK, client helpers, and `rail_sdk::middleware` clearing verifier; three minimal crypto dependencies (`sha2`, `ed25519-dalek`, `ml-dsa`) | `Apache-2.0` |
| `packages/npm/rail-wire/` | `0.4.1` npm package `@rail-fabric/rail-wire`: `RAILWAL1` WAL frame codec and `RAILPOL2` compiled-policy codec, zero runtime dependencies | `Apache-2.0` |
| `packages/npm/sdk/` | `0.4.1` npm package `@rail-fabric/sdk`: verification incl. pure-JS ML-DSA-65, RAILCIP1 frames, `CustodianClient`, egress codecs, `createRail`/`wrapTool`, `./agent` MCP client, `./clearing` downstream middleware, zero runtime dependencies | `Apache-2.0` |
| `packages/python/` | Stdlib-only agent adapter (`rail_agent.py`, `MCP_PROTOCOL_VERSION = "2026-07-28"`) with unit tests | `Apache-2.0` |
| `docs/` | Architecture, CLI, and threat-model deep documentation | `Apache-2.0` |
| `scripts/install.sh` | Checksum-verifying binary installer (`SHA256SUMS.txt` mandatory, no skip flag) | `Apache-2.0` |
| `Dockerfile`, `.devcontainer/` | Distroless non-root read-only-rootfs image and dev container definition | `Apache-2.0` |
| `ROADMAP.md` | Post-MVP roadmap and sequential spec-ID policy (`SPEC-021+`) | `Apache-2.0` |
| `.github/` | Workflows, ruleset, issue/PR templates, CODEOWNERS | `Apache-2.0` |

**Dual-licensing.** `core/**` is `AGPL-3.0-only` (`LICENSE`,
`LICENSES/AGPL-3.0-only.txt`). Specifications, `cmd/**` sources, tools, CI,
packages, and documentation are `Apache-2.0` (`LICENSE-APACHE-2.0`,
`LICENSES/Apache-2.0.txt`). The `rail` binary links AGPL-3.0-only core code
with Apache-2.0 CLI source and is distributed under `AGPL-3.0-only`. See
[`../LICENSING.md`](../LICENSING.md), [`../NOTICE`](../NOTICE), and
[`../CLA.md`](../CLA.md); commercial licensing is available separately for the
core under the terms described in `LICENSING.md`.

## 7. Scope and limitations

- "Un-bypassable" is relative to the `SPEC-000` threat model. `rail exec`
  enforces I1-Native kernel isolation by default (namespaces + Landlock +
  Seccomp, AppContainer + Job Object with DACL deny fallback, or Seatbelt);
  host-root compromise still requires I1-Hardware (Firecracker microVM /
  confidential-computing enclaves, tracked in `ROADMAP.md`). A bare
  `--external-isolation` flag is reported as self-declared
  (`i1_self_declared: true`, `i1_enforced: false`) and refused by
  `--require-i1`.
- Offline verification trusts the log and witness keys pinned in the trust
  bundle; it does not fetch live Intel PCS or AMD KDS collateral.
- Replay caches are per verifier instance; horizontally scaled downstream
  services need sticky routing or a shared idempotency store for global replay
  prevention. CLI replay and spend state is local to one workspace
  (`.rail/cli.wal` + `.rail/cli.ops`) and assumes a single-writer workspace.
  `rail serve` enforces amount, cumulative spend, escrow threshold, and rate
  limits through `MutationAuthority` and persists spend, rate, escrow, and
  fencing high-water state to `.rail/receipts/serve-auth.state` before egress
  (corrupt/truncated state fails closed at startup). Distributed Raft/Redis
  state is tracked in [`../ROADMAP.md`](../ROADMAP.md).
- On macOS and Windows, `SO_PEERCRED` is unavailable; custodian IPC relies on
  the socket path and filesystem permissions. Linux-only legacy substrates
  (`virtio-vsock-custodian`, `linux-namespace-workload`, `linux-ebpf-egress`)
  are unavailable there; native I1 isolation uses Seatbelt on macOS and
  AppContainer + Job Object on Windows.
- Node.js ML-DSA-65 verification is pure JavaScript and slower than native
  code; hybrid receipts require `8192`-byte `Rail-Clearing-Receipt` header
  support.
- Bounded fuzz, mutation, and model-check runs are not universal proofs.
- The positive `rail serve` MCP egress path requires a reachable upstream host
  configured in `rail.workspace.json` (or `--allow-private-hosts` for local
  development); the offline test suite exercises it with an in-memory sender.
