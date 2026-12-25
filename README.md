# Rail

Rail is a deterministic execution and cryptographic clearing fabric: an
out-of-band secret custodian, just-in-time egress injector, crash-safe durable
receipt WAL, witness checkpoint coordinator, DNS/TLS-pinned egress adapter,
host isolation substrates, a zero-friction `rail` CLI with a standalone
`rail serve` gateway/proxy server, an MCP tool gateway and HTTP CONNECT proxy,
multi-node fencing replication, Nitro/TPM/SPIFFE/Intel TDX/AMD SEV-SNP
attestation adapters, a request-bound clearing handshake with a signed public
trust bundle, offline clearing proof bundles, downstream verifier middleware
for Go/Rust/Node.js, and offline verification SDKs for Rust, Node.js, and
Python.

The core invariants are: **I1** no raw secrets in workload memory or
environment, **I2** a deterministic zero-allocation decision hot path off the
network, **I3** fail-closed replay-immune mutation semantics with monotonic
fencing, **I4** a durable receipt for every applied effect, verifiable offline
(including hybrid Ed25519 + ML-DSA-65 receipts across Go, Rust, and Node.js),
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
  │  rail init ──► rail.toml / rail.workspace.json                        │
  │       │        policyfile compiler (strict TOML/JSON → RAILPOL1)      │
  │       ▼                                                               │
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

  Launch gate (rail exec): authorize_mutation → ALLOW writes signed launch
  receipt before the child starts · DENY prints guidance and exits 2 ·
  ESCROW writes pending/<id>.env, then `rail approve` releases it once.

  Offline verification (no network, no secrets):
    rail verify --pretty  ·  rail-verify 0.1.0 (Rust, zero deps)
    @rail-fabric/sdk 0.1.0 (Node, zero deps)  ·  rail-sdk 0.1.0 (Rust, zero deps)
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

## Cross-OS and multi-architecture matrix

All modules cross-compile with `CGO_ENABLED=0` for six targets. `rail platforms
--json` prints this matrix from `core/hostiso.Targets()`.

| Target | Secret memory hardening | Process hardening | I1 default | I2–I5 | Evidence |
|--------|-------------------------|-------------------|------------|-------|----------|
| `linux/amd64` | `mmap` + `mlock` + `MADV_DONTDUMP` | `prctl(PR_SET_DUMPABLE, 0)` | unavailable without external isolation | enforced | build `PROVEN` (6/6 cross-compile); runtime `MEASURED` on Windows host only |
| `linux/arm64` | `mmap` + `mlock` + `MADV_DONTDUMP` | `prctl(PR_SET_DUMPABLE, 0)` | unavailable without external isolation | enforced | build `PROVEN`; runtime `UNVERIFIED` |
| `darwin/amd64` | `mmap` + `mlock` | `setrlimit(RLIMIT_CORE, 0)` | unavailable without external isolation | enforced | build `PROVEN`; runtime `UNVERIFIED` |
| `darwin/arm64` | `mmap` + `mlock` | `setrlimit(RLIMIT_CORE, 0)` | unavailable without external isolation | enforced | build `PROVEN`; runtime `UNVERIFIED` |
| `windows/amd64` | `VirtualAlloc` + `VirtualLock` | substrate policy | unavailable without external isolation | enforced | build `PROVEN`; runtime `MEASURED` |
| `windows/arm64` | `VirtualAlloc` + `VirtualLock` | substrate policy | unavailable without external isolation | enforced | build `PROVEN`; runtime `UNVERIFIED` |

Substrates: `unix-socket-custodian` is available on every target;
`virtio-vsock-custodian`, `linux-namespace-workload`, and `linux-ebpf-egress`
are available on `linux/*` only (probed at runtime; refuse to start when
missing). The Linux eBPF probe uses the architecture-specific `__NR_bpf`
number (`321` on amd64, `280` on arm64); other Linux architectures fail
closed. `rail exec` and `rail selftest` run out of the box on macOS, Windows,
and Linux for I2–I5; `--require-i1` without `--external-isolation` refuses
with exit `3` (`UNSUPPORTED_SUBSTRATE`) on every target.

## 60-second quickstart

All steps run offline; no credentials, publishing, or network calls to Rail
services are involved. Verified end-to-end on Windows 11 x86-64.

```sh
# 1. Build the CLI outside the repository (Go 1.26.3, stdlib only).
(cd cmd/rail && go build -o /tmp/rail .)

# 2. Scaffold a starter workspace: rail.toml, rail.workspace.json,
#    rail.secret (0600), .rail/approver.key, .rail/receipts, .rail/pending.
mkdir demo && cd demo
/tmp/rail init

# 3. Compile, inspect, and explain the starter policy.
/tmp/rail policy compile --file rail.toml --out .rail/policy.bin
/tmp/rail policy check --file .rail/policy.bin
/tmp/rail policy explain --file rail.toml --pretty

# 4. Launch a workload: the launch gate commits a signed receipt before the
#    child starts, then runs the child with a sanitized environment.
/tmp/rail exec -- echo "hello from Rail"

# 5. Verify the receipt offline with human-readable output.
/tmp/rail verify receipt \
  --receipt .rail/receipts/receipt.bin \
  --entry .rail/receipts/entry.bin \
  --pub "$(cat .rail/receipts/log.pub)" --pretty

# 6. Escrow demo: amount 600 exceeds escrow_threshold 500, so the launch is
#    held (exit 2) and pending/<escrow-id>.env is written; approve releases it.
/tmp/rail exec --amount 600 -- echo "should not run yet"   # exit 2
/tmp/rail approve --workspace . --json
/tmp/rail verify receipt \
  --receipt .rail/receipts/receipt.bin \
  --entry .rail/receipts/entry.bin \
  --pub "$(cat .rail/receipts/log.pub)" --pretty

# 7. Cross-OS matrix, self-test, and I1 refusal.
/tmp/rail platforms
/tmp/rail selftest --json
/tmp/rail selftest --require-i1 --json   # exit 3 (UNSUPPORTED_SUBSTRATE)
```

Expected highlights: `rail init` prints the policy hash and next commands;
`rail exec` prints `rail: launch receipt written: ...` and the exact verify
command; `rail verify receipt --pretty` prints `RAIL RECEIPT VERIFIED` with
root, sequence, and source and exits `0` (tampered receipt or entry prints
`RAIL VERIFY FAILED` and exits `2`); the `--amount 600` run prints
`reason: ESCROW_REQUIRED`, `lease_id`, and a one-line `rail approve` command,
starts no child, and exits `2`; `rail selftest --json` reports
`"passed":true`, `"memory_locked":true`, `"i1_boundary_verified":true`,
`"i4_verified":true`; `--require-i1` exits `3` with
`UNSUPPORTED_SUBSTRATE: substrate does not declare external isolation`.

The full gate suite is:

```sh
(cd core && go test ./...)
(cd cmd/rail && go test ./...)
(cd core/transport && go test -run TestHostileWorkloadEndToEnd -v .)
(cd packages/rust/rail-sdk && cargo test --locked)
(cd packages/npm/sdk && npm test)
(cd tools/release-check && go run . license --repo ../.. --json)
(cd tools/release-check && go run . package --repo ../.. --json)
```

CLI commands:

```
rail init               [--dir D] [--force] [--json]
rail policy compile     --file F [--out F] [--json]
rail policy check       --file F [--json]
rail policy explain     --file F [--resource ID] [--op read|authorize_mutation|escrow_release]
                        [--amount N] [--json] [--pretty]
rail exec               [--config F] [--workload-id HEX32] [--amount N] [--resource N]
                        [--idempotency-key HEX32] [--policy F] [--no-policy]
                        [--require-i1] [--external-isolation] [--namespace] [--json]
                        -- <command...>
rail approve            [--workspace D] [--escrow-id HEX32] [--json]
rail platforms          [--json]
rail serve              [--config F] [--listen ADDR] [--json]
rail proof export       --url URL --sequence N --out F [--json]
rail verify receipt     --receipt F --entry F --pub HEX [--alg 8|19] [--json] [--pretty]
rail verify consistency --receipt F --old-root HEX --new-root HEX --pub HEX [--json] [--pretty]
rail verify checkpoint  --body F --bundle F --log-pub HEX --witness-pubs HEX,HEX[,HEX] [--json] [--pretty]
rail verify entry       --entry F [--json] [--pretty]
rail verify bundle      --bundle F [--pub HEX] [--mldsa-pub HEX] [--require-hardware] [--json] [--pretty]
rail verify trust-bundle --bundle F --pub HEX [--mldsa-pub HEX] [--json]
rail selftest           [--json] [--substrate unix|vsock|namespace|ebpf]
                        [--require-i1] [--external-isolation] [--multi-node]
```

`rail selftest --multi-node` runs an in-memory three-node replication
self-test (`multi_node_election`, `multi_node_replication`,
`multi_node_partition_fencing`) and reports `multi_node_verified`.

### GATE-0012 capabilities

- **High-scale policy (I2):** `RAILPOL2` binary policy supports 100,000+
  tenant rules with path, method, and structured parameter constraints;
  lookups are O(log n) with zero steady-state heap allocations (measured
  553.4 ns/op, 0 B/op, 0 allocs/op at 100k rules). Policies above 64 rules
  compile automatically to `RAILPOL2`; `Policy2HardCapBytes` bounds input.
- **Large-payload atomic execution (I2+I3):** streaming egress (`RAILSTR1`)
  lifts the 4 KiB payload ceiling to 16 MiB (`MaxStreamBodyBytes`), with
  body-digest binding, escrow, idempotency, and receipt verification intact.
- **Attestation adapters (I1+I5):** `aws-nitro-nsm` (COSE_Sign1 ES384),
  `tpm2-quote`, `spiffe-x509-svid` (`RAILSPF1`), `intel-tdx` (DCAP Quote v4),
  and `amd-sev-snp` (1184-byte attestation report) make
  `SecretClass.Production` verifiable without operator trust; replay is
  rejected (`ATTESTATION_REPLAYED`).
- **Live witness rotation and repair (I3+I4):** `RotateWitnesses` changes
  witness keys and quorum thresholds live while historical receipts remain
  verifiable offline (`RAIL-WITNESS-EPOCH-V1` epoch binding); `RepairWAL`
  recovers verifiably from mid-log corruption with a signed report.
- **Multi-node consistency (I2+I3):** `FrontierGate` replicates fencing
  tokens, spend/rate limits, and idempotency across horizontally scaled nodes
  with term-based election and partition-safe quorum; regressions are refused
  (`FENCING_REGRESSION`, `STALE_EPOCH`, `CHECKPOINT_NO_QUORUM`).
- **Cross-language PQ parity (I4+I5):** Go, Rust, and Node.js all verify
  hybrid Ed25519 + ML-DSA-65 (FIPS 204) receipts against shared golden
  vectors; Node.js ships a zero-dependency pure-JS ML-DSA-65 verifier.
- **Agent ecosystem (I5):** MCP gateway (`core/mcpgateway.go`, protocol
  `2026-07-28`), HTTP CONNECT proxy with TLS termination (`core/proxy.go`),
  strict capability schemas, and drop-in Python (`packages/python/rail_agent.py`)
  and Node.js (`@rail-fabric/sdk/agent`) clients. Existing tool calls gain
  policy enforcement, secret redaction, idempotency, and receipts by changing
  only the endpoint (or setting `HTTP_PROXY` via `proxy_environment` /
  `railProxyEnv`).

Exit codes: `0` success; `1` usage/I/O/config error (including `--json` with
`--pretty`); `2` verification, policy, denial, escrow, or refusal negative;
`3` unsupported substrate or refused I1/I4 gate. All human-readable output
passes through `sanitizeTerminal` so untrusted file paths, labels, and
diagnostics cannot inject ANSI or terminal control sequences.

### GATE-0013 hardening (SPEC-008)

Adversarial audit fixes shipped after GATE-0012:

- **Replication safety:** candidates count only current-term votes (stale
  `matchIndex` can no longer elect a leader without a majority); committed
  index is persisted (`RAILREP2`) so restarts never apply uncommitted entries;
  rate limits fail closed when lowered below current usage; `Propose` returns
  the recorded apply error in O(1) without log replay.
- **Proxy:** all upstream response headers (HTTP and CONNECT TLS paths) pass
  the hop-by-hop/credential filter; error bodies are JSON-marshaled.
- **Capability schema:** exact rational numeric equality for `const`/`enum`
  (no float64 collision above 53 bits), exact integer membership, Unicode
  code-point length bounds.
- **MCP gateway:** tool bindings validate host and path at construction;
  unknown tools always rejected.
- **Adapters:** Python and Node.js validate endpoints, headers, arguments, and
  response ids, and bound response reads to 20 MiB.
- **Policy builder:** `BuildPolicy2` rejects the same unsafe path bytes as
  `ParsePolicy2`.

### GATE-0014 completion (zero deferred features)

- **`rail serve` standalone server:** one CLI command exposes the MCP
  2026-07-28 gateway (`/mcp`), transparent HTTP/CONNECT proxy, `/healthz`, and
  Agent Plugins 1.0 discovery (`/.well-known/agent-plugin.json`) configured
  from `rail.toml` / RAILPOL2 and `rail.workspace.json`; strict timeouts,
  per-request fresh attestation (`AttestationSource`), and graceful
  `SIGINT`/`SIGTERM` shutdown.
- **Intel TDX and AMD SEV-SNP attestation verifiers:** strict vendor binary
  parsers, signature/QE/PCK and report-data bindings, deterministic
  measurements, and tampered-fixture rejection. No `DEFERRED-REFUSED`
  capabilities remain.
- **Linux CI runtime proof:** `.github/workflows/ci.yml` runs `go test -race`
  across all Go modules, `rail selftest` / `--multi-node`, Rust, Node.js, and
  Python suites on `ubuntu-24.04`.
- **Extended fuzzing:** `FuzzTDXQuote`, `FuzzSNPReport`, `FuzzPolicy2`,
  `FuzzStreamRequest`, and `FuzzServeRequest` each exercised for ≥50,000
  executions.

### GATE-0015 two-sided clearing network (SPEC-009)

- **Request-bound clearing handshake:** every mediated egress call attaches
  `Rail-Clearing-Receipt` (COSE_Sign1 or tag-399 hybrid Ed25519 + ML-DSA-65
  embedding a 24-item canonical statement) and RFC 9530 `Content-Digest`.
  The statement binds canonical `RAILREQ1` request metadata, headers digest,
  content digest, policy hash, attestation level/measurement/result digest,
  escrow approval digest, action digest, idempotency key, fencing token, and
  epochs. Modified payloads, headers, paths, methods, or hosts fail offline
  verification. Reserved `rail-*`, `Content-Digest`, and `X-Rail-Approval`
  headers are rejected from clients and stripped by the proxy.
- **Zero-friction downstream middleware:** Go `core.ClearingMiddleware(cfg,
  next)`, Node.js `@rail-fabric/sdk/clearing` (`createClearingMiddleware` for
  Express/Fastify/Hono-style handlers and `withRailClearing` for Fetch), and
  Rust `rail-sdk::middleware::ClearingVerifier` verify hybrid receipts,
  trust-bundle keys, policy hash, attestation level/measurement, escrow
  approval, and a bounded replay window offline.
- **Public trust bundle:** `rail serve` exposes
  `GET/HEAD /.well-known/rail-trust-bundle.json` (Ed25519 + ML-DSA-65 signed
  canonical JSON with log keys, witness epoch history, policy hash,
  attestation policy, escrow approvers; ETag/304, `Cache-Control: public,
  max-age=30`). Discovery advertises the trust bundle and clearing headers.
- **Offline clearing proof bundles:** `GET /rail/proof/<sequence>` and
  `rail proof export` export a self-contained JSON bundle (trust bundle,
  policy bytes, entry, hybrid inclusion receipt, witness checkpoint, clearing
  receipt, attestation metadata/evidence, optional escrow approval) verified
  offline by `rail verify bundle`; `rail verify trust-bundle` verifies signed
  bundles with a pinned key.
- **Escrow and replay wedges:** `require_escrow` policy rules require a
  signed `RAILAPR1` approval bound to the request (`X-Rail-Approval` hex,
  stripped before forwarding), and middleware replay caches reject identical
  replays (`REPLAY_DETECTED`) and idempotency conflicts
  (`IDEMPOTENCY_CONFLICT`).
- **Cross-language parity:** shared Go-generated vectors verify the same
  Ed25519 and hybrid receipts, trust bundle, request binding digest, and
  middleware decisions in Go, Node.js, and Rust; `rail serve` emits hybrid
  receipts when `.rail/mldsa.key` is present and checkpoints with local
  witness keys (`.rail/witness-1..3.key`, quorum 2).

### Protect an existing agent (5-minute recipe)

Start the standalone gateway/proxy with one command:

```sh
rail init --dir demo && cd demo
rail serve --config rail.workspace.json --json
# POST http://127.0.0.1:8787/mcp (MCP 2026-07-28 tools/call)
# proxy: http://127.0.0.1:8787 (HTTP_PROXY / HTTPS_PROXY)
# discovery: http://127.0.0.1:8787/.well-known/agent-plugin.json
```

The Python and Node.js clients are drop-in adapters with zero dependencies;
the same handlers can also be mounted in a Go service via `core.NewMCPGateway`
and `core.NewProxyHandler`.

```python
# Python (packages/python/rail_agent.py) — existing tool loop, two lines:
from rail_agent import RailMCPClient, rail_proxy
client = RailMCPClient("http://127.0.0.1:8787/mcp")
result = client.call_tool("search", {"query": "hello"}, idempotency_key="req-1")
with rail_proxy("http://127.0.0.1:8888"):   # route raw HTTP clients through Rail
    ...  # unmodified SDK calls now receive JIT credentials and receipts
```

```ts
// TypeScript/Node.js (@rail-fabric/sdk/agent):
import { RailMCPClient, railProxyEnv } from '@rail-fabric/sdk/agent';
const client = new RailMCPClient({ endpoint: 'http://127.0.0.1:8787/mcp' });
const result = await client.callTool('search', { query: 'hello' }, { idempotencyKey: 'req-1' });
const env = railProxyEnv('http://127.0.0.1:8888');
```

## SDK helpers (three lines to a verified call)

Both SDKs are zero-dependency and mirror the Go wire formats
(`RAILCIP1`, `RAILJIT1`/`RAILRSP1`, `RAILACT1` envelopes, canonical JSON).

TypeScript / Node.js (`@rail-fabric/sdk`):

```ts
import { createRail, wrapTool } from '@rail-fabric/sdk';
const rail = createRail({ socketPath: process.env.RAIL_IPC_SOCKET, workloadId: process.env.RAIL_WORKLOAD_ID });
const res = await rail.fetch('https://api.example.com/v1/echo', { leaseToken, method: 'POST', body });
// res → { status, headers, body: Uint8Array }; denials throw SdkError { code, detail, reasonCode }
```

```ts
// Drop-in MCP / tool-call wrapper: canonical envelope + action digest per call.
const callTool = wrapTool('echo', async (args) => ({ echoed: args }), { workloadId });
const { result, envelope, actionDigest } = await callTool({ message: 'hi' });
```

Rust (`rail-sdk`):

```rust
use rail_sdk::{RailClient, FetchOptions};
let mut rail = RailClient::connect(&socket_path, workload_id)?;
let res = rail.fetch("https://api.example.com/v1/echo", &FetchOptions::new(lease_token))?;
let call = rail.call_tool("echo", r#"{"message":"hi"}"#, &ToolOptions::new(1))?;
```

`rail.fetch` / `RailClient::fetch` handle envelope framing, custody IPC,
default secret id (`RAIL_EXEC_SECRET_ID`), idempotency keys, and request
digests; errors carry only static codes, reason names, and request ids — never
the lease token, headers, or body. `callTool` / `call_tool` build deterministic
`RAILACT1` envelopes with canonical JSON payloads and a derived idempotency
key; `wrapTool` adds an optional async handler. `reasonName(code)` maps reason
codes 0–156. `@rail-fabric/sdk/agent` adds `RailMCPClient` and `railProxyEnv`;
`packages/python/rail_agent.py` provides the stdlib-only `RailMCPClient`,
`proxy_environment`, and `rail_proxy` equivalents.

## Repository layout

- `core/` — Go 1.26.3 standard-library-only core (AGPL-3.0-only): decision
  kernel, mutation authority, wire formats, receipts, WAL, custodian, egress,
  `policyfile/` (strict TOML/JSON policy compiler), `transport/` (DNS-pinned
  TLS 1.3 sender), `localipc/` (Unix-socket IPC server/client with peer-UID
  checks), `hostiso/` (isolation adapters and cross-OS matrix).
- `cmd/rail/` — unified `rail` CLI (`init`, `serve`, `exec`, `approve`,
  `verify`, `policy`, `platforms`, `selftest`); Apache-2.0 source, distributed
  as an AGPL-3.0-only combined binary.
- `specs/` — frozen specifications (`SPEC-000`–`SPEC-009`) and the
  hash-chained gate ledger (Apache-2.0).
- `tools/rail-gate/` — deterministic offline commit gatekeeper (Apache-2.0).
- `tools/release-check/` — license, workflow, ruleset, DCO/CLA, benchmark-diff,
  and five-package registry dry-run verifier (Apache-2.0).
- `packages/rust/rail-wire/`, `packages/rust/rail-verify/`,
  `packages/rust/rail-sdk/` — Apache-2.0 crates: WAL frame codec, zero-dependency
  verification SDK, zero-dependency client helpers, and clearing verifier
  middleware (`rail_sdk::middleware`).
- `packages/npm/rail-wire/`, `packages/npm/sdk/` — Apache-2.0 npm packages:
  `@rail-fabric/rail-wire` (WAL codec) and `@rail-fabric/sdk` (zero-dependency
  verification including pure-JS ML-DSA-65, RAILCIP1 frames,
  `CustodianClient`, egress codecs, `createRail`/`wrapTool`, the `./agent`
  MCP client, and the `./clearing` downstream verifier middleware).
- `packages/python/` — Apache-2.0 stdlib-only agent adapter
  (`rail_agent.py`, `MCP_PROTOCOL_VERSION = "2026-07-28"`) with unit tests.

## MEASURED benchmarks (SPEC-002 – SPEC-006)

Environment: Windows 11 x86-64, 12 logical CPUs (12th Gen Intel Core
i5-12450H), Go 1.26.3, Rust 1.90.0 (GNU toolchain + WinLibs mingw64), Node
22.23.4 / npm 10.9.9, measured 2026-12-24. Timings are `MEASURED` on this host;
Windows timer quantization yields `0` for some paced percentiles, so tight-loop
and batch metrics carry the latency signal. Linux CI numbers are `UNVERIFIED`.

| Spec | Benchmark / command | Measured result |
|------|---------------------|-----------------|
| SPEC-002 | `rail-bench decision -duration 2 -burst-duration 1 -tight-ops 2000000` | 193.96 ns/op tight (5.16M ops/s), **0 allocs/decision**, batch p99 7998 ns / p99.9 31557 ns, budgets B1/B2/B12 true (earlier 1M-op run: 227.5 ns/op, 4.40M ops/s) |
| SPEC-002/003 | `rail-bench merkle -leaves 1000000 -iterations 2000 -emit DIR` | 1M-leaf build 454.6 ms; inclusion proof 20 hashes / 779 B receipt; consistency proof 16 hashes / 643 B receipt; inclusion p99 1.31 ms, consistency p99 1.60 ms |
| SPEC-002/003 | `rail-bench verify -dir DIR -iterations 5000` | offline verify incl. Ed25519: inclusion p99 1.60 ms / p99.9 5.00 ms / max 10.56 ms; consistency p99 1.60 ms / p99.9 4.77 ms; B7 (p99 ≤ 10 ms) true |
| SPEC-003 | `rail-bench custodian -iterations 500` | lease p99.9 0.99 ms, JIT call p99 1.00 ms / p99.9 1.32 ms, 500 redacted responses, 0 leak findings, memory-locked secrets 1, B9 true |
| SPEC-003 | `rail-bench checkpoint -iterations 50` | 2-of-3 quorum p50 4.14 ms / p99 10.49 ms, missing quorum and blocked mutation denied, B8 true |
| SPEC-004 | `rail-release-check license --repo . --json` | 9/9 canonical license files, 155/155 SPDX headers valid |
| SPEC-004/005/006 | `rail-release-check package --repo . --json` | 15/15 checks true across `rail-wire`, `rail-verify`, `rail-sdk`, `@rail-fabric/rail-wire`, `@rail-fabric/sdk`: cargo package list, publish dry-run, cargo test, npm pack dry-run, npm test, npm consumer smoke for each |
| SPEC-005 | `go test -run '^$' -bench . -benchmem ./transport` | `ValidateHost` 124.6 ns valid / 78–182 ns denied, 0 allocs; `IsPublicIP` 345.6 ns public / 29.3 ns denied, 0 allocs; denied `Send` 156.7 ns **0 allocs**; pinned TLS 1.3 loopback request 3.52 ms/op (131 KB, 890 allocs, handshake-dominated); idempotent replay 1.54 µs/op (314 B, 5 allocs) |
| SPEC-005 | `go test -run '^$' -bench . -benchmem ./cmd/rail` | `rail verify receipt` 1.39 ms/op (8.7 KB, 35 allocs incl. file I/O + JSON); `rail verify entry` 0.48 ms/op |
| SPEC-005 | `rail-verify` / `@rail-fabric/sdk` | Rust 11/11 tests (RFC 8032 + FIPS + Go vectors, 15 files / 89.9 KiB crate, 23.6 KiB compressed); Node 16/16 tests (6 files / 16.4 KiB tarball); Go, Rust, and Node produce byte-identical envelopes and receipt entries |
| SPEC-005 | `go test -run TestHostileWorkloadEndToEnd -v ./transport` | PASS in 9.56 s: env/proc/FD/memory sentinel hits 0, replay `SECRET_LEASE_REPLAYED`, redirect `EGRESS_REDIRECT_BLOCKED`, SSRF `EGRESS_HOST_DENIED`, forged/mismatched/random leases `SECRET_LEASE_INVALID`, effect hits 0 before approval and 1 after, `rail verify receipt` exit 0 (tampered exit 2) |
| SPEC-006 | `go test -run '^$' -bench 'Compile|Explain|Pretty' -benchmem ./core/policyfile ./cmd/rail` | TOML starter compile 2980–3086 ns/op (4224 B, 48 allocs); JSON starter 8585–15462 ns/op (9824 B, 73 allocs); rejected TOML 206–496 ns/op (104 B, 4 allocs); CLI `policy compile` 552 µs/op (88 allocs); CLI `policy explain` 867 µs/op (152 allocs); CLI `verify receipt --pretty` 1.143 ms/op (47 allocs) |
| SPEC-006 | fuzz: `FuzzCompileTOML`, `FuzzCompileJSON`, `FuzzSanitizeTerminal` | PASS: 522,827 / 669,498 / 72,688 execs, no panics, no diagnostics-format violations, no control characters in output |
| SPEC-006 | cross-compile: 6 targets × 4 modules (`CGO_ENABLED=0`) | 24/24 `go build` successes (`linux/darwin/windows` × `amd64/arm64`), zero failures |
| SPEC-006 | `rail-sdk` / `@rail-fabric/sdk` helpers | Rust 11/11 tests (`cargo publish --dry-run --locked` packaged 19 files / 147.5 KiB); Node 24/24 tests (egress vectors, canonical JSON, denial redaction, tool-call envelopes) |
| SPEC-006 | `rail platforms --json` | 6 targets, 4 substrates per target, `linux-ebpf-egress` available only on linux |
| SPEC-007 | `go test -run '^$' -bench 'Policy2' -benchmem ./core` | `RAILPOL2` 100k-rule lookup 553.4 ns/op, 0 B/op, 0 allocs/op; large-payload streaming and MCP gateway tests pass (200 KB tool args, 10 MiB direct payload, replay/conflict/oversize refusals) |
| SPEC-007 | cross-language PQ + agent suites | Go, Rust (incl. 11 shared hybrid vectors), Node 33/33 (pure-JS ML-DSA-65), Python 4/4; `rail selftest --multi-node` 3/3 checks pass |
| SPEC-008 | `go test ./core -run 'Replication|Frontier|Proxy|Capability|MCPGateway|Attestation|BuildPolicy2'` | GATE-0013 adversarial fixes pass; Node 35/35 and Python 6/6 adapter hardening tests pass |
| SPEC-007/008 | `go test ./cmd/rail -run TestServe` + `go test ./core -run 'TDX|SNP'` | GATE-0014 `rail serve` end-to-end MCP/proxy/discovery/graceful-shutdown tests and Intel TDX / AMD SEV-SNP valid/tampered fixture tests pass; extended fuzz targets ≥50,000 execs each |
| SPEC-009 | `go test ./core -run 'Clearing|ProofBundle|Gate0015'` + `go test ./cmd/rail -run 'ServeTrustBundle|ProofExport'` | GATE-0015 request-bound clearing, middleware, escrow, trust bundle, proof export, and 50,000-iteration mutation harness pass; Node 42/42 (incl. clearing vectors + 50k loop), Rust clearing/middleware vectors + 50k loop pass |

Fuzz targets (`go test -fuzz`): 14 core targets, 2 transport targets
(`FuzzValidateHost`, `FuzzPinnedControl`), and 3 SPEC-006 targets
(`FuzzCompileTOML`, `FuzzCompileJSON`, `FuzzSanitizeTerminal`) pass bounded
runs; Rust and Node vector suites include deterministic mutation sweeps and
random-byte property loops that reject malformed/trailing/non-preferred inputs
without panics.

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
(cd packages/rust/rail-sdk && cargo test --locked)
(cd packages/npm/rail-wire && npm test)
(cd packages/npm/sdk && npm test)
(cd packages/python && python -m unittest -v test_rail_agent)
```

The repository gatekeeper requires every commit to carry `Rail-Change` and
`Rail-Gate` trailers matching the append-only `specs/gates/LEDGER.md`.

## Security and contributing

See `SECURITY.md` and `CONTRIBUTING.md`. Do not open public issues for
vulnerabilities or include secrets in any contribution.
