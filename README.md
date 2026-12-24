# Rail

Rail is a deterministic execution and cryptographic clearing fabric: an
out-of-band secret custodian, just-in-time egress injector, crash-safe durable
receipt WAL, witness checkpoint coordinator, DNS/TLS-pinned egress adapter,
host isolation substrates, unified `rail` CLI, and offline verification SDKs
for Rust and Node.js.

The core invariants are: **I1** no raw secrets in workload memory or
environment, **I2** a deterministic zero-allocation decision hot path off the
network, **I3** fail-closed replay-immune mutation semantics with monotonic
fencing, **I4** a durable receipt for every applied effect, verifiable offline,
and **I5** portable substrates with explicit enforced/inherited/unavailable
capability declarations.

## Architecture

```
                  untrusted workload process (rail exec child)
                  sanitized env · no raw secrets · no extra FDs
                                    │
                RAILCIP1 frame over local socket (4-byte BE length prefix)
                                    ▼
  ┌───────────────────────────────────────────────────────────────────────┐
  │ rail exec custodian trust domain (cmd/rail + core, AGPL-3.0-only)     │
  │                                                                       │
  │  localipc.Server ──► core.CustodianServer ──► core.Custodian          │
  │        │                     │                      │                 │
  │        │                     ▼                      ▼                 │
  │        │             attestation verify     locked leased secret      │
  │        │                     │                      │                 │
  │        │                     ▼                      ▼                 │
  │        │           core.MutationAuthority ◄── core.ReceiptLog         │
  │        │            policy + escrow hold      durable WAL + Merkle    │
  │        ▼                                             │               │
  │  transport.Sender: resolve once → public-IP filter → pinned dial →    │
  │  TLS 1.3 verify → one HTTP/1.1 request, no redirects, JIT header      │
  └──────────────────────────────────┬────────────────────────────────────┘
                                     ▼
                        upstream API (public IP:443 only)

  Offline verification (no network, no secrets):
    rail verify  ·  rail-verify 0.1.0 (Rust, zero deps)  ·  @rail-fabric/sdk 0.1.0 (Node, zero deps)
    COSE_Sign1 inclusion/consistency receipts (RFC 9942/9162) + 2-of-3 checkpoint bundles
```

Egress request lifecycle: `RECEIVED → VALIDATED → RESOLVED(pinned) → DIALED(pinned)
→ TLS13 → SENT → RESPONSE → CACHED`. Redirects (`3xx`) are denied before the body
is read; duplicate idempotency keys join the in-flight call and never re-resolve.
Host isolation adapters (`unix-socket-custodian`, `virtio-vsock-custodian`,
`linux-namespace-workload`, `linux-ebpf-egress`) declare capabilities and run the
core startup self-test; a failed probe, memory-lock failure, or I1 requirement
without external isolation refuses to start (`SELFTEST_FAILED` /
`UNSUPPORTED_SUBSTRATE`).

## Repository layout

- `core/` — Go 1.26.3 standard-library-only core (AGPL-3.0-only): decision
  kernel, mutation authority, wire formats, receipts, WAL, custodian, egress,
  `transport/` (DNS-pinned TLS 1.3 sender), `localipc/` (Unix-socket IPC
  server/client with peer-UID checks), `hostiso/` (isolation adapters).
- `cmd/rail/` — unified `rail` CLI (`verify`, `policy check`, `selftest`,
  `exec`); Apache-2.0 source, distributed as an AGPL-3.0-only combined binary.
- `specs/` — frozen specifications and the hash-chained gate ledger
  (Apache-2.0).
- `tools/rail-gate/` — deterministic offline commit gatekeeper (Apache-2.0).
- `tools/release-check/` — license, workflow, ruleset, DCO/CLA, benchmark-diff,
  and four-package registry dry-run verifier (Apache-2.0).
- `packages/rust/rail-wire/`, `packages/rust/rail-verify/` — Apache-2.0 crates:
  WAL frame codec and zero-dependency verification SDK (`rail-verify`: pure-Rust
  SHA-256/SHA-512/Ed25519, CBOR, envelopes, receipts).
- `packages/npm/rail-wire/`, `packages/npm/sdk/` — Apache-2.0 npm packages:
  `@rail-fabric/rail-wire` (WAL codec) and `@rail-fabric/sdk` (zero-dependency
  verification, RAILCIP1 frames, `CustodianClient` over local sockets).

## 60-second quickstart

All steps run offline; no credentials, publishing, or network calls to Rail
services are involved.

```sh
# 1. Core + CLI tests, including the hostile-workload chaos proof (S1).
(cd core && go test ./...)
(cd cmd/rail && go test ./...)

# 2. Startup self-test (S2): runs core self-test + Unix-socket adapter probe.
(cd cmd/rail && go run . selftest --json)

# 3. I1 refusal: the default adapter does not declare external isolation.
(cd cmd/rail && go run . selftest --require-i1 --json)   # exits 3 (UNSUPPORTED_SUBSTRATE)

# 4. End-to-end hostile workload (S1): the child scans env/proc/FD/memory,
#    attempts SSRF to 169.254.169.254, 307 redirect credential theft, and an
#    escrow bypass; all fail closed, then an approved escrow effect commits
#    exactly once and `rail verify receipt` exits 0 offline.
(cd core/transport && go test -run TestHostileWorkloadEndToEnd -v .)

# 5. Rust + Node SDK vectors and offline package dry-runs (S5).
(cd packages/rust/rail-verify && cargo test --locked)
(cd packages/npm/sdk && npm test)
(cd tools/release-check && go run . license --repo ../.. --json)
(cd tools/release-check && go run . package --repo ../.. --json)
```

Expected highlights: `rail selftest --json` reports `"passed":true`,
`"memory_locked":true`, `"i1_boundary_verified":true`, `"i4_verified":true`,
`"duration_ticks":53`; the `--require-i1` run exits `3` with
`UNSUPPORTED_SUBSTRATE: substrate does not declare external isolation`; the
hostile test reports `ok` with zero sentinel hits, one `/v1/echo` hit, zero
`/v1/effect` hits until approval, and one effect hit after approval.

CLI commands:

```
rail verify receipt     --receipt F --entry F --pub HEX [--alg 8|19] [--json]
rail verify consistency --receipt F --old-root HEX --new-root HEX --pub HEX [--json]
rail verify checkpoint  --body F --bundle F --log-pub HEX --witness-pubs HEX,HEX[,HEX] [--json]
rail verify entry       --entry F [--json]
rail policy check       --file F [--json]
rail selftest           [--json] [--substrate unix|vsock|namespace|ebpf]
                        [--require-i1] [--external-isolation]
rail exec               --config F --workload-id HEX32 [--require-i1]
                        [--external-isolation] [--namespace] -- <command...>
```

Exit codes: `0` success; `1` usage/I/O/config error; `2` verification, policy,
or self-test negative; `3` unsupported substrate or refused I1/I4 gate.

## MEASURED benchmarks (SPEC-002 – SPEC-005)

Environment: Windows 11 x86-64, 12 logical CPUs (12th Gen Intel Core
i5-12450H), Go 1.26.3, Rust 1.90.0 (GNU toolchain + WinLibs mingw64), Node
22.23.4 / npm 10.9.9, measured 2026-12-24. Timings are `MEASURED` on this host;
Windows timer quantization yields `0` for some paced percentiles, so tight-loop
and batch metrics carry the latency signal. Linux CI numbers are `UNVERIFIED`.

| Spec | Benchmark / command | Measured result |
|------|---------------------|-----------------|
| SPEC-002 | `rail-bench decision -duration 2 -burst-duration 1 -tight-ops 1000000` | 227.5 ns/op tight (4.40M ops/s), **0 allocs/decision**, batch p99 15.6 µs / p99.9 21.7 µs, budgets B1/B2/B12 true |
| SPEC-002/003 | `rail-bench merkle -leaves 1000000 -iterations 2000 -emit DIR` | 1M-leaf build 454.6 ms; inclusion proof 20 hashes / 779 B receipt; consistency proof 16 hashes / 643 B receipt; inclusion p99 1.31 ms, consistency p99 1.60 ms |
| SPEC-002/003 | `rail-bench verify -dir DIR -iterations 5000` | offline verify incl. Ed25519: inclusion p99 1.60 ms / p99.9 5.00 ms / max 10.56 ms; consistency p99 1.60 ms / p99.9 4.77 ms; B7 (p99 ≤ 10 ms) true |
| SPEC-003 | `rail-bench custodian -iterations 500` | lease p99.9 0.99 ms, JIT call p99 1.00 ms / p99.9 1.32 ms, 500 redacted responses, 0 leak findings, memory-locked secrets 1, B9 true |
| SPEC-003 | `rail-bench checkpoint -iterations 50` | 2-of-3 quorum p50 4.14 ms / p99 10.49 ms, missing quorum and blocked mutation denied, B8 true |
| SPEC-004 | `rail-release-check license --repo . --json` | 8/8 canonical license files, 119/119 SPDX headers valid |
| SPEC-004/005 | `rail-release-check package --repo . --json` | 12/12 checks true across `rail-wire`, `rail-verify`, `@rail-fabric/rail-wire`, `@rail-fabric/sdk`: cargo package list, publish dry-run, cargo test, npm pack dry-run, npm test, npm consumer smoke for each |
| SPEC-005 | `go test -run '^$' -bench . -benchmem ./transport` | `ValidateHost` 124.6 ns valid / 78–182 ns denied, 0 allocs; `IsPublicIP` 345.6 ns public / 29.3 ns denied, 0 allocs; denied `Send` 156.7 ns **0 allocs**; pinned TLS 1.3 loopback request 3.52 ms/op (131 KB, 890 allocs, handshake-dominated); idempotent replay 1.54 µs/op (314 B, 5 allocs) |
| SPEC-005 | `go test -run '^$' -bench . -benchmem ./cmd/rail` | `rail verify receipt` 1.39 ms/op (8.7 KB, 35 allocs incl. file I/O + JSON); `rail verify entry` 0.48 ms/op |
| SPEC-005 | `rail-verify` / `@rail-fabric/sdk` | Rust 11/11 tests (RFC 8032 + FIPS + Go vectors, 15 files / 89.9 KiB crate, 23.6 KiB compressed); Node 16/16 tests (6 files / 16.4 KiB tarball); Go, Rust, and Node produce byte-identical envelopes and receipt entries |
| SPEC-005 | `go test -run TestHostileWorkloadEndToEnd -v ./transport` | PASS in 9.56 s: env/proc/FD/memory sentinel hits 0, replay `SECRET_LEASE_REPLAYED`, redirect `EGRESS_REDIRECT_BLOCKED`, SSRF `EGRESS_HOST_DENIED`, forged/mismatched/random leases `SECRET_LEASE_INVALID`, effect hits 0 before approval and 1 after, `rail verify receipt` exit 0 (tampered exit 2) |
| SPEC-005 | `go run . selftest --json` | passed true, 11/11 checks, duration 53 ticks (≤ 5000 budget), memory locked, I1 boundary and I4 verified |

Fuzz targets (`go test -fuzz`): 14 core targets and 2 transport targets
(`FuzzValidateHost`, `FuzzPinnedControl`) pass bounded runs; Rust and Node
vector suites include deterministic mutation sweeps and random-byte property
loops that reject malformed/trailing/non-preferred inputs without panics.

## License

Rail uses a dual-license matrix:

- `core/**` is **AGPL-3.0-only** (`LICENSE`, `LICENSES/AGPL-3.0-only.txt`).
- Specifications, `cmd/**` sources, tools, CI, packages, and documentation are
  **Apache-2.0** (`LICENSE-APACHE-2.0`, `LICENSES/Apache-2.0.txt`).
- The `rail` binary links AGPL-3.0-only core code with Apache-2.0 CLI source
  and is distributed under **AGPL-3.0-only**.

See `LICENSING.md`, `LICENSE`, `LICENSE-APACHE-2.0`, and `NOTICE` for details.
Commercial licensing is available separately for the core under the terms
described in `LICENSING.md`.

## Local checks

```sh
(cd core && gofmt -l . && go vet ./... && go test ./...)
(cd cmd/rail && gofmt -l . && go vet ./... && go test ./...)
(cd tools/rail-gate && go test ./...)
(cd tools/release-check && go test ./...)
(cd tools/release-check && go run . license --repo ../.. --json)
(cd tools/release-check && go run . workflows --repo ../.. --json)
(cd tools/release-check && go run . ruleset --repo ../.. --json)
(cd tools/release-check && go run . package --repo ../.. --json)
(cd packages/rust/rail-wire && cargo test --locked)
(cd packages/rust/rail-verify && cargo test --locked)
(cd packages/npm/rail-wire && npm test)
(cd packages/npm/sdk && npm test)
```

The repository gatekeeper requires every commit to carry `Rail-Change` and
`Rail-Gate` trailers matching the append-only `specs/gates/LEDGER.md`.

## Security and contributing

See `SECURITY.md` and `CONTRIBUTING.md`. Do not open public issues for
vulnerabilities or include secrets in any contribution.
