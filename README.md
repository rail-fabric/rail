# Rail

[![Rail CI](https://github.com/rail-fabric/rail/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/rail-fabric/rail/actions/workflows/ci.yml)

**Deterministic secretless execution and cryptographic clearing for autonomous agents.**

Rail is an open-source execution and clearing fabric that sits between untrusted
agent workloads and upstream APIs. It keeps raw credentials out of workload
memory and environment, enforces policy, spend, rate, idempotency, fencing, and
escrow decisions in a deterministic sub-millisecond hot path, and produces
tamper-evident receipts for every action. The repository ships the Go core and
`rail` CLI, a standalone `rail serve` MCP gateway and HTTP/CONNECT proxy, a
signed public trust bundle, self-contained offline clearing proof bundles,
downstream verifier middleware for Go, Rust, and Node.js, and zero-dependency
verification SDKs for Rust, Node.js, and Python.

Autonomous agents now hold real credentials and call real APIs, so a
prompt-injected or confused-deputy agent can turn authorized-looking tool calls
into data exfiltration, unauthorized mutations, or unaccountable spend. Rail
removes the credential from the agent's reach, makes the decision deterministic
and reviewable, and leaves an evidence chain that a downstream API, auditor, or
insurer can verify offline. "Un-bypassable" in this repository always means
relative to the threat model, assets, and trust boundaries in
[`specs/SPEC-000.md`](specs/SPEC-000.md); the out-of-scope list and residual
risks are recorded there and in `specs/SPEC-008.md`, `specs/SPEC-009.md`, and
`specs/SPEC-011.md`.

## What Rail solves and core invariants

| Problem | Rail mechanism | Invariant |
|---------|----------------|-----------|
| Credentials sit in agent memory, env, or config and leak through logs, crash dumps, or prompt injection | Out-of-band custodian, just-in-time header injection, locked secret memory, sanitized child environment | **I1** |
| Policy, spend, and rate decisions are slow, nondeterministic, or model-dependent | Deterministic decision kernel (`RAILPOL1` / `RAILPOL2`), zero steady-state allocations, no LLM in the hot path | **I2** |
| Replay, stale fencing, duplicate mutations, or premature escrow release | Monotonic fencing tokens, idempotency keys, atomic escrow holds, request-bound approvals, fail-closed denials | **I3** |
| No trustworthy record of what an agent actually did | Durable receipt WAL, Merkle transparency log, COSE_Sign1 receipts, 2-of-3 witness checkpoints, hybrid Ed25519 + ML-DSA-65 receipts | **I4** |
| Platform lock-in and silent security downgrades | Explicit substrate capability declarations, cross-OS adapters, native Rust/Node/Python SDKs, portable wire formats | **I5** |

| ID | Invariant | Falsified if |
|----|-----------|--------------|
| **I1** | **Zero raw secrets in workload memory.** | A secret, or anything that reconstructs or uses one outside policy, is observable from inside the workload, including by its `root`. |
| **I2** | **Deterministic sub-millisecond hot path.** | Identical inputs and state produce different decisions, or a stated latency/allocation budget is exceeded. |
| **I3** | **Fail-closed, replay-immune mutation.** | A stale, duplicated, reordered, or unauthorized mutation takes effect, or an escrowed one runs before release. |
| **I4** | **Offline-verifiable clearing receipts.** | An action lacks a durable receipt, or alteration, omission, reordering, or forking goes undetected by the specified verifier. |
| **I5** | **Portable distribution.** | The core depends on one substrate, or a substrate silently weakens I1–I4. |

## 5-minute agent and downstream API integration

### Start the gateway and proxy

```bash
rail init --dir demo
cd demo
rail serve --config rail.workspace.json --json
```

`rail serve` prints startup diagnostics (listening address, MCP endpoint,
discovery URL, proxy URL, tool count, policy hash) and keeps running until
`SIGINT`/`SIGTERM`. The starter workspace binds one example tool (`echo`) to
`api.example.com:443`; edit `rail.workspace.json` (`hosts`, `serve_tools`,
`serve_addr`) and `rail.toml` for your upstreams before production use.

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/mcp` | `POST` | Stateless MCP `2026-07-28` `tools/call` endpoint. Requires `Mcp-Method: tools/call`, `Mcp-Name: <tool>`, and `MCP-Protocol-Version: 2026-07-28`; optional `Idempotency-Key`. Sessions are rejected. |
| `http://127.0.0.1:8787` | `HTTP` proxy / `CONNECT` | Forward proxy for `HTTP_PROXY`/`HTTPS_PROXY` clients. Disallowed hosts return `403`; redirects are refused. |
| `/healthz` | `GET` | Liveness check: `{"status":"ok"}`. |
| `/.well-known/rail-trust-bundle.json` | `GET`, `HEAD` | Signed canonical-JSON trust bundle (Ed25519 + optional ML-DSA-65) with log key, policy hash, witness epochs, attestation policy, and escrow approvers. Cacheable (`ETag`, `304`, `Cache-Control: public, max-age=30`). |
| `/.well-known/agent-plugin.json` | `GET` | Rail discovery metadata (`extensions["org.rail"]` advertises the MCP endpoint, proxy URL, tools, trust-bundle URL/digest, and clearing headers). This is a Rail discovery document, **not** a claim of Agent Plugins specification conformance; the published Agent Plugins 1.x specification uses `plugin.json` at the plugin root and Rail ships no plugin manifest. |
| `/rail/proof/<sequence>` | `GET` | Self-contained offline clearing proof bundle for a recorded sequence. Unknown sequences return `404`; other methods return `405`. |

### Point an existing agent at Rail

The Python and Node.js clients are drop-in adapters with zero dependencies.
The same handlers can be mounted in a Go service via `core.NewMCPGateway` and
`core.NewProxyHandler`.

```python
# Python (packages/python/rail_agent.py) — existing tool loop, two lines:
from rail_agent import RailMCPClient, rail_proxy

client = RailMCPClient("http://127.0.0.1:8787/mcp")
result = client.call_tool("search", {"query": "hello"}, idempotency_key="req-1")

with rail_proxy("http://127.0.0.1:8787"):   # route raw HTTP clients through Rail
    ...  # unmodified SDK calls now receive JIT credentials and receipts
```

```typescript
// TypeScript / Node.js (@rail-fabric/sdk/agent):
import { RailMCPClient, railProxyEnv } from '@rail-fabric/sdk/agent';

const client = new RailMCPClient({ endpoint: 'http://127.0.0.1:8787/mcp' });
const result = await client.callTool('search', { query: 'hello' }, { idempotencyKey: 'req-1' });
const env = railProxyEnv('http://127.0.0.1:8787');
```

### Verify receipts at the downstream API

Every mediated egress call carries `Rail-Clearing-Receipt` (a COSE_Sign1 or
tag-399 hybrid Ed25519 + ML-DSA-65 receipt embedding a canonical 24-item
statement) and RFC 9530 `Content-Digest`. The statement binds request method,
scheme, host, port, path, headers digest, content digest, policy hash,
attestation level/measurement/result digest, escrow approval digest, action
digest, idempotency key, fencing token, and epochs. Verification is offline and
needs only the trust-bundle keys. Reserved `rail-*`, `Content-Digest`, and
`X-Rail-Approval` headers are rejected from clients and stripped by the proxy.

```go
// Go net/http (core.ClearingMiddleware):
trustRaw, _ := os.ReadFile("trust-bundle.json")
handler := core.ClearingMiddleware(core.ClearingMiddlewareConfig{
    TrustBundleRaw: trustRaw, // or Trust: *core.TrustBundleKeySet
    RequireEscrow:  false,
}, next)
// Inside next: stmt, ok := core.ClearingStatementFromContext(r.Context())
```

```javascript
// Node.js (@rail-fabric/sdk/clearing) — Express/Fastify/Hono-style and Fetch:
import { verifyTrustBundle } from '@rail-fabric/sdk';
import { createClearingMiddleware, withRailClearing } from '@rail-fabric/sdk/clearing';

const trust = verifyTrustBundle(
  await (await fetch('https://api.example.com/.well-known/rail-trust-bundle.json')).text(),
);
app.use(createClearingMiddleware({ trust }));

const handler = withRailClearing(async (request, clearing) => {
  return Response.json({ resourceId: clearing.statement.resourceId.toString() });
}, { trust });
```

```rust
// Rust (rail_sdk::middleware):
use rail_sdk::middleware::{ClearingVerifier, ClearingVerifierConfig, verify_trust_bundle};

let trust = verify_trust_bundle(&trust_bundle_bytes, None, None)?;
let verifier = ClearingVerifier::new(ClearingVerifierConfig {
    trust,
    require_hybrid: true,
    allow_classical_downgrade: false,
    require_hardware: false,
    require_escrow: false,
    replay_window_ms: Some(300_000),
})?;
let verified = verifier.verify_parts(
    "POST", "api.example.com", "/v1/echo", &headers, &body, now_ms,
)?;
```

Middleware denial semantics: missing receipt `401`; malformed input `400`;
exhausted body or replay cache `413`; replay `REPLAY_DETECTED` (`409`);
idempotency conflict `IDEMPOTENCY_CONFLICT` (`409`); other policy, attestation,
escrow, or signature failures `403`. Hybrid receipts are required by default
when the trust bundle publishes an ML-DSA-65 key; `allowClassicalDowngrade` is
an explicit opt-out. Replay caches are per verifier instance.

## 60-second local quickstart and CLI reference

All steps run offline; no credentials, publishing, or network calls to Rail
services are involved. The quickstart was executed verbatim on Windows 11
x86-64 (Git Bash) on 2026-12-25. Shell examples use POSIX `$(cat FILE)`
substitution; `cmd.exe` users should substitute the file contents.

```bash
# 1. Build the CLI outside the repository (Go 1.26.3, standard library only).
(cd cmd/rail && go build -o /tmp/rail .)

# 2. Scaffold a starter workspace: rail.toml, rail.workspace.json,
#    rail.secret (0600), .rail/approver.key, .rail/attest.key, .rail/mldsa.key,
#    .rail/receipts, and .rail/pending.
mkdir demo && cd demo
/tmp/rail init

# 3. Compile, inspect, and explain the starter policy.
/tmp/rail policy compile --file rail.toml --out .rail/policy.bin
/tmp/rail policy check --file .rail/policy.bin
/tmp/rail policy explain --file rail.toml --pretty

# 4. Launch a workload: the launch gate commits a signed receipt before the
#    child starts, then runs the child with a sanitized environment.
/tmp/rail exec -- echo "hello from Rail"

# 5. Verify the hybrid receipt offline with human-readable output.
/tmp/rail verify receipt \
  --receipt .rail/receipts/receipt.bin \
  --entry .rail/receipts/entry.bin \
  --pub "$(cat .rail/receipts/log.pub)" \
  --mldsa-pub "$(cat .rail/receipts/mldsa.pub)" --pretty

# 6. Escrow demo: amount 600 exceeds escrow_threshold 500, so the launch is
#    held (exit 2) and pending/<escrow-id>.env is written; approve releases it.
/tmp/rail exec --amount 600 -- echo "should not run yet"   # exit 2
/tmp/rail approve --workspace . --json
/tmp/rail verify receipt \
  --receipt .rail/receipts/receipt.bin \
  --entry .rail/receipts/entry.bin \
  --pub "$(cat .rail/receipts/log.pub)" \
  --mldsa-pub "$(cat .rail/receipts/mldsa.pub)" --pretty

# 7. Cross-OS matrix, self-test, and I1 refusal.
/tmp/rail platforms
/tmp/rail selftest --json
/tmp/rail selftest --require-i1 --json   # exit 3 (UNSUPPORTED_SUBSTRATE)
```

Expected highlights:

- `rail init` prints the policy hash, workload ID, created files, and a `next`
  list whose verify command includes `--mldsa-pub`.
- `rail exec` prints `rail: launch receipt written: ...` and the exact verify
  command (including `--mldsa-pub`) on stderr; the child sees no
  `RAIL_SECRET`, `*_KEY`, `*_TOKEN`, or `*_PASSWORD` variables from the parent
  environment.
- `rail verify receipt --pretty` prints `RAIL RECEIPT VERIFIED` with root,
  sequence, and source and exits `0`. A tampered receipt or entry prints
  `RAIL VERIFY FAILED` and exits `2`; omitting `--mldsa-pub` on a hybrid
  receipt fails closed with `RECEIPT_MALFORMED: receipt tag` (exit `2`).
- The `--amount 600` run prints `reason: ESCROW_REQUIRED`, `request_id`, and a
  one-line `rail approve` command, starts no child, and exits `2`. A second
  `rail approve` exits `2` (`FILE_NOT_FOUND: no pending escrow`).
- `rail selftest --json` reports `"passed":true`, `"memory_locked":true`,
  `"i1_boundary_verified":true`, `"i4_verified":true`; `--require-i1` exits `3`
  with `UNSUPPORTED_SUBSTRATE: substrate does not declare external isolation`;
  `--multi-node --json` adds `multi_node_election`,
  `multi_node_replication`, and `multi_node_partition_fencing`.

Exit codes: `0` success; `1` usage, I/O, or config error (including `--json`
with `--pretty`); `2` verification, policy, denial, escrow, or refusal
negative; `3` unsupported substrate or refused I1/I4 gate. Human-readable
output passes through `sanitizeTerminal` so untrusted paths, labels, and
diagnostics cannot inject ANSI or terminal control sequences.

### CLI reference

```text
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
rail verify receipt     --receipt F --entry F --pub HEX [--mldsa-pub HEX] [--alg 8|19|both]
                        [--json] [--pretty]
rail verify consistency --receipt F --old-root HEX --new-root HEX --pub HEX
                        [--mldsa-pub HEX] [--alg 8|19|both] [--json] [--pretty]
rail verify checkpoint  --body F --bundle F --log-pub HEX --witness-pubs HEX,HEX[,HEX]
                        [--alg 8|19|both] [--json] [--pretty]
rail verify entry       --entry F [--json] [--pretty]
rail verify bundle      --bundle F [--pub HEX] [--mldsa-pub HEX] [--require-hardware]
                        [--json] [--pretty]
rail verify trust-bundle --bundle F --pub HEX [--mldsa-pub HEX] [--json]
rail selftest           [--json] [--substrate unix|vsock|namespace|ebpf]
                        [--require-i1] [--external-isolation] [--multi-node]
```

`rail verify bundle --require-hardware` fails closed with
`ATTESTATION_REQUIRED` (exit `2`) when the bundle carries only software-level
attestation. `rail proof export` fetches `/rail/proof/<sequence>` from a
running `rail serve` and writes a self-contained JSON bundle for offline
verification with `rail verify bundle`.

## Architecture and cross-OS / hardware attestation matrix

```text
                  untrusted workload process (rail exec child)
                  sanitized env · no raw secrets · no extra FDs
                                    │
                RAILCIP1 frame over local socket (4-byte BE length prefix)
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
  │        ▼                                             │               │
  │  transport.Sender: resolve once → public-IP filter → pinned dial →    │
  │  TLS 1.3 verify → one HTTP/1.1 request, no redirects, JIT header      │
  └──────────────────────────────────┬────────────────────────────────────┘
                                     ▼
                        upstream API (public IP:443 only)

  Launch gate (rail exec): authorize_mutation → ALLOW writes signed launch
  receipt before the child starts · DENY prints guidance and exits 2 ·
  ESCROW writes pending/<id>.env, then `rail approve` releases it once.

  rail serve (MCP 2026-07-28 gateway + HTTP/CONNECT proxy + discovery):
    /mcp · /healthz · /.well-known/rail-trust-bundle.json
    /.well-known/agent-plugin.json (Rail discovery metadata) · /rail/proof/<seq>
    every mediated call gets Rail-Clearing-Receipt + Content-Digest

  Offline verification (no network, no secrets):
    rail verify receipt --pretty  ·  rail verify bundle / trust-bundle / checkpoint
    rail-verify 0.1.0 (Rust)  ·  @rail-fabric/sdk 0.1.0 (Node)  ·  rail-sdk 0.1.0 (Rust)
    COSE_Sign1 inclusion/consistency receipts (RFC 9942/9162) + 2-of-3 checkpoint bundles
```

Egress request lifecycle: `RECEIVED → VALIDATED → RESOLVED(pinned) → DIALED(pinned)
→ TLS13 → SENT → RESPONSE → CACHED`. Redirects (`3xx`) are denied before the
body is read; duplicate idempotency keys join the in-flight call and never
re-resolve. Host isolation adapters (`unix-socket-custodian`,
`virtio-vsock-custodian`, `linux-namespace-workload`, `linux-ebpf-egress`)
declare capabilities and run the core startup self-test; a failed probe,
memory-lock failure, or I1 requirement without external isolation refuses to
start (`SELFTEST_FAILED` / `UNSUPPORTED_SUBSTRATE`).

### Hardware and platform attestation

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

### Cross-OS and multi-architecture matrix

All modules cross-compile with `CGO_ENABLED=0` for six targets. `rail platforms
--json` prints this matrix from `core/hostiso.Targets()`.

| Target | Secret memory hardening | Process hardening | I1 default | I2–I5 | Evidence |
|--------|-------------------------|-------------------|------------|-------|----------|
| `linux/amd64` | `mmap` + `mlock` + `MADV_DONTDUMP` | `prctl(PR_SET_DUMPABLE, 0)` | unavailable without external isolation | enforced | build `PROVEN` (6/6 cross-compile); runtime exercised by `Rail CI` on `ubuntu-24.04` (`MEASURED`, observed 2026-12-25) |
| `linux/arm64` | `mmap` + `mlock` + `MADV_DONTDUMP` | `prctl(PR_SET_DUMPABLE, 0)` | unavailable without external isolation | enforced | build `PROVEN`; runtime `UNVERIFIED` |
| `darwin/amd64` | `mmap` + `mlock` | `setrlimit(RLIMIT_CORE, 0)` | unavailable without external isolation | enforced | build `PROVEN`; runtime `UNVERIFIED` |
| `darwin/arm64` | `mmap` + `mlock` | `setrlimit(RLIMIT_CORE, 0)` | unavailable without external isolation | enforced | build `PROVEN`; runtime `UNVERIFIED` |
| `windows/amd64` | `VirtualAlloc` + `VirtualLock` | substrate policy | unavailable without external isolation | enforced | build `PROVEN`; runtime `MEASURED` on Windows 11 |
| `windows/arm64` | `VirtualAlloc` + `VirtualLock` | substrate policy | unavailable without external isolation | enforced | build `PROVEN`; runtime `UNVERIFIED` |

Substrates: `unix-socket-custodian` is available on every target;
`virtio-vsock-custodian`, `linux-namespace-workload`, and `linux-ebpf-egress`
are available on `linux/*` only (probed at runtime; refuse to start when
missing). The Linux eBPF probe uses the architecture-specific `__NR_bpf`
number (`321` on amd64, `280` on arm64); other Linux architectures fail
closed. `rail exec` and `rail selftest` run out of the box on macOS, Windows,
and Linux for I2–I5; `--require-i1` without `--external-isolation` refuses
with exit `3` (`UNSUPPORTED_SUBSTRATE`) on every target.

## Measured benchmarks and verification evidence

Benchmark environment: Windows 11 x86-64, 12 logical CPUs (12th Gen Intel Core
i5-12450H), Go 1.26.3, Rust 1.90.0 (GNU toolchain + WinLibs mingw64), Node
22.23.4 / npm 10.9.9, measured 2026-12-24. Timings are `MEASURED` on this host;
Windows timer quantization yields `0` for some paced percentiles, so tight-loop
and batch metrics carry the latency signal. Linux timings are `UNVERIFIED`;
Linux functional CI is observed separately below.

| Spec | Benchmark / command | Measured result |
|------|---------------------|-----------------|
| SPEC-002 | `rail-bench decision -duration 2 -burst-duration 1 -tight-ops 2000000` | 193.96 ns/op tight (5.16M ops/s), **0 allocs/decision**, batch p99 7998 ns / p99.9 31557 ns, budgets B1/B2/B12 true (earlier 1M-op run: 227.5 ns/op, 4.40M ops/s) |
| SPEC-002/003 | `rail-bench merkle -leaves 1000000 -iterations 2000 -emit DIR` | 1M-leaf build 454.6 ms; inclusion proof 20 hashes / 779 B receipt; consistency proof 16 hashes / 643 B receipt; inclusion p99 1.31 ms, consistency p99 1.60 ms |
| SPEC-002/003 | `rail-bench verify -dir DIR -iterations 5000` | offline verify incl. Ed25519: inclusion p99 1.60 ms / p99.9 5.00 ms / max 10.56 ms; consistency p99 1.60 ms / p99.9 4.77 ms; B7 (p99 ≤ 10 ms) true |
| SPEC-003 | `rail-bench custodian -iterations 500` | lease p99.9 0.99 ms, JIT call p99 1.00 ms / p99.9 1.32 ms, 500 redacted responses, 0 leak findings, memory-locked secrets 1, B9 true |
| SPEC-003 | `rail-bench checkpoint -iterations 50` | 2-of-3 quorum p50 4.14 ms / p99 10.49 ms, missing quorum and blocked mutation denied, B8 true |
| SPEC-004 | `rail-release-check license --repo . --json` | 9/9 canonical license files, **215/215** SPDX headers valid (GATE-0016) |
| SPEC-004/005/006 | `rail-release-check package --repo . --json` | 15/15 checks true across `rail-wire`, `rail-verify`, `rail-sdk`, `@rail-fabric/rail-wire`, `@rail-fabric/sdk`: cargo package list, publish dry-run, cargo test, npm pack dry-run, npm test, npm consumer smoke for each |
| SPEC-005 | `go test -run '^$' -bench . -benchmem ./transport` | `ValidateHost` 124.6 ns valid / 78–182 ns denied, 0 allocs; `IsPublicIP` 345.6 ns public / 29.3 ns denied, 0 allocs; denied `Send` 156.7 ns **0 allocs**; pinned TLS 1.3 loopback request 3.52 ms/op (131 KB, 890 allocs, handshake-dominated); idempotent replay 1.54 µs/op (314 B, 5 allocs) |
| SPEC-005 | `go test -run '^$' -bench . -benchmem ./cmd/rail` | `rail verify receipt` 1.39 ms/op (8.7 KB, 35 allocs incl. file I/O + JSON); `rail verify entry` 0.48 ms/op |
| SPEC-005 | `rail-verify` / `@rail-fabric/sdk` | Rust 16 tests in `rail-verify` and 16 in `rail-sdk` (RFC 8032 + FIPS + Go vectors + clearing/middleware vectors, 50k-iteration loop); Node 43/43 in `@rail-fabric/sdk` and 4/4 in `@rail-fabric/rail-wire`; Go, Rust, and Node produce byte-identical envelopes and receipt entries |
| SPEC-005 | `go test -run TestHostileWorkloadEndToEnd -v ./transport` | PASS in 9.56 s: env/proc/FD/memory sentinel hits 0, replay `SECRET_LEASE_REPLAYED`, redirect `EGRESS_REDIRECT_BLOCKED`, SSRF `EGRESS_HOST_DENIED`, forged/mismatched/random leases `SECRET_LEASE_INVALID`, effect hits 0 before approval and 1 after, `rail verify receipt` exit 0 (tampered exit 2) |
| SPEC-006 | `go test -run '^$' -bench 'Compile|Explain|Pretty' -benchmem ./core/policyfile ./cmd/rail` | TOML starter compile 2980–3086 ns/op (4224 B, 48 allocs); JSON starter 8585–15462 ns/op (9824 B, 73 allocs); rejected TOML 206–496 ns/op (104 B, 4 allocs); CLI `policy compile` 552 µs/op (88 allocs); CLI `policy explain` 867 µs/op (152 allocs); CLI `verify receipt --pretty` 1.143 ms/op (47 allocs) |
| SPEC-006 | fuzz: `FuzzCompileTOML`, `FuzzCompileJSON`, `FuzzSanitizeTerminal` | PASS: 522,827 / 669,498 / 72,688 execs, no panics, no diagnostics-format violations, no control characters in output |
| SPEC-006 | cross-compile: 6 targets × 4 modules (`CGO_ENABLED=0`) | 24/24 `go build` successes (`linux/darwin/windows` × `amd64/arm64`), zero failures |
| SPEC-006 | `rail-sdk` / `@rail-fabric/sdk` helpers | Rust 16/16 tests (`cargo publish --dry-run --locked` passes); Node 43/43 tests across SDK helpers, agent client, clearing middleware, and hybrid vectors; Python 6/6 |
| SPEC-006 | `rail platforms --json` | 6 targets, 4 substrates per target, `linux-ebpf-egress` available only on linux |
| SPEC-007 | `go test -run '^$' -bench 'Policy2' -benchmem ./core` | `RAILPOL2` 100k-rule lookup 553.4 ns/op, 0 B/op, 0 allocs/op; large-payload streaming and MCP gateway tests pass (200 KB tool args, 10 MiB direct payload, replay/conflict/oversize refusals) |
| SPEC-007 | cross-language PQ + agent suites | Go, Rust (incl. 11 shared hybrid vectors), Node 43/43 (pure-JS ML-DSA-65), Python 6/6; `rail selftest --multi-node` 3/3 checks pass |
| SPEC-008 | `go test ./core -run 'Replication|Frontier|Proxy|Capability|MCPGateway|Attestation|BuildPolicy2'` | GATE-0013 adversarial fixes pass; Node 35/35 and Python 6/6 adapter hardening tests pass |
| SPEC-007/008 | `go test ./cmd/rail -run TestServe` + `go test ./core -run 'TDX|SNP'` | GATE-0014 `rail serve` end-to-end MCP/proxy/discovery/graceful-shutdown tests and Intel TDX / AMD SEV-SNP valid/tampered fixture tests pass; extended fuzz targets ≥50,000 execs each |
| SPEC-009 | `go test ./core -run 'Clearing|ProofBundle|Gate0015'` + `go test ./cmd/rail -run 'ServeTrustBundle|ProofExport'` | GATE-0015 request-bound clearing, middleware, escrow, trust bundle, proof export, and 50,000-iteration mutation harness pass; Node 43/43 (incl. clearing vectors + 50k loop), Rust clearing/middleware vectors + 50k loop pass |
| SPEC-010 | `go test -race -count=1 ./...` (core, cmd/rail, rail-gate, release-check) | GATE-0016: all four modules pass with the race detector; `TestCheckpointCoordinator`/`TestPipelineConcurrent` pass 50 consecutive runs; `FuzzClearingMiddleware` bounded run 2,097 execs; `BenchmarkPolicy2Lookup100k -benchtime=1x` 2,900 ns/op, 0 B/op, 0 allocs/op; `rail-gate verify` and `release-check dco` PASS |
| SPEC-011 | GATE-0017 pre-publish seal | Full Go, Rust, Node.js, and Python suites pass; `release-check package` 15/15, license 215/215, workflows 7, ruleset 6; `rail-gate verify` PASS; quickstart executed verbatim (hybrid verify exit 0, escrow exit 2, second approve exit 2, `--require-i1` exit 3) |

Fuzz targets (`go test -fuzz`): 35 Go targets across the repository — 23 in
`core`, 2 in `core/policyfile`, 2 in `core/transport`, 2 in `cmd/rail`, 3 in
`tools/rail-gate`, and 3 in `tools/release-check` — pass bounded runs; Rust and
Node vector suites include deterministic mutation sweeps and random-byte
property loops that reject malformed, trailing, and non-preferred inputs
without panics. Bounded runs are not universal proofs.

### Live GitHub CI evidence

Observed via the public GitHub REST API on 2026-12-25T14:12Z for commit
`3a9d04f987f5145853d469f1cb5d8dad80ca4988` (`MEASURED`; logs not inspected):

| Workflow / check | Event | Result |
|------------------|-------|--------|
| `Rail CI` (`ci-verify`, `ubuntu-24.04`) | `push` | completed / **success** |
| `Rail Release Dry Run` (`ci-release-dry-run`) | `push` | completed / **success** |
| CodeQL `Analyze (go)`, `Analyze (rust)`, `Analyze (javascript-typescript)`, `Analyze (python)`, `Analyze (actions)` | dynamic | completed / **success** |
| Dependency graph `update-go_modules-graph` | dynamic | completed / **success** |

`Rail CI` runs `gofmt`, `go vet`, `go test -race` across all four Go modules,
the release-check license/workflow/ruleset validators, the GATE-0015 clearing
suites, package dry-runs, and the Linux runtime/multi-node self-test. No SLSA
level, SOC 2, or ISO 42001 certification is claimed.

## Repository layout, dual-licensing, security, and contributing

| Path | Contents | License |
|------|----------|---------|
| `core/` | Go 1.26 standard-library-only core: decision kernel, mutation authority, wire formats, receipts, WAL, custodian, egress, clearing, trust bundle, proof bundles, middleware, `policyfile/` (strict TOML/JSON compiler), `transport/` (DNS-pinned TLS 1.3 sender), `localipc/` (Unix-socket IPC with peer-UID checks), `hostiso/` (isolation adapters and cross-OS matrix) | `AGPL-3.0-only` |
| `cmd/rail/` | Unified `rail` CLI (`init`, `serve`, `exec`, `approve`, `verify`, `proof`, `policy`, `platforms`, `selftest`) | `Apache-2.0` source; combined binary distributed as `AGPL-3.0-only` |
| `specs/` | Frozen specifications `SPEC-000`–`SPEC-011` and the hash-chained gate ledger `specs/gates/LEDGER.md` | `Apache-2.0` |
| `tools/rail-gate/` | Deterministic offline commit gatekeeper: verifies trailers, ledger hash chain, frozen spec hashes, and change manifests | `Apache-2.0` |
| `tools/release-check/` | License/SPDX, workflow, ruleset, DCO/CLA, benchmark-diff, and five-package registry dry-run verifier | `Apache-2.0` |
| `packages/rust/rail-wire/`, `rail-verify/`, `rail-sdk/` | `0.1.0` crates: WAL frame codec, zero-dependency verification SDK, zero-dependency client helpers and `rail_sdk::middleware` clearing verifier | `Apache-2.0` |
| `packages/npm/rail-wire/`, `packages/npm/sdk/` | `0.1.0` npm packages: `@rail-fabric/rail-wire` (WAL codec) and `@rail-fabric/sdk` (verification incl. pure-JS ML-DSA-65, RAILCIP1 frames, `CustodianClient`, egress codecs, `createRail`/`wrapTool`, `./agent` MCP client, `./clearing` downstream middleware) | `Apache-2.0` |
| `packages/python/` | Stdlib-only agent adapter (`rail_agent.py`, `MCP_PROTOCOL_VERSION = "2026-07-28"`) with unit tests | `Apache-2.0` |
| `.github/` | Workflows, ruleset, issue/PR templates, CODEOWNERS | `Apache-2.0` |

**Dual-licensing.** `core/**` is `AGPL-3.0-only` (`LICENSE`,
`LICENSES/AGPL-3.0-only.txt`). Specifications, `cmd/**` sources, tools, CI,
packages, and documentation are `Apache-2.0` (`LICENSE-APACHE-2.0`,
`LICENSES/Apache-2.0.txt`). The `rail` binary links AGPL-3.0-only core code
with Apache-2.0 CLI source and is distributed under `AGPL-3.0-only`. See
`LICENSING.md`, `NOTICE`, and `CLA.md`; commercial licensing is available
separately for the core under the terms described in `LICENSING.md`.

**Security.** See [`SECURITY.md`](SECURITY.md). Do not open public issues for
vulnerabilities and never include secrets in a contribution. Tests generate
ephemeral key material and use real cryptographic implementations.

**Contributing.** See [`CONTRIBUTING.md`](CONTRIBUTING.md). Every commit must
carry `Rail-Change` and `Rail-Gate` trailers matching the append-only
`specs/gates/LEDGER.md`, plus `Rail-CLA: v1` and a DCO
`Signed-off-by`. The gatekeeper verifies the hash chain, frozen spec hashes,
and change manifest offline.

### Local checks

```bash
(cd core && gofmt -l . && go vet ./... && go test ./...)
(cd cmd/rail && gofmt -l . && go vet ./... && go test ./...)
(cd tools/rail-gate && go test ./...)
(cd tools/release-check && go test ./...)
(cd tools/release-check && go run . license --repo ../.. --json)
(cd tools/release-check && go run . workflows --repo ../.. --json)
(cd tools/release-check && go run . ruleset --repo ../.. --json)
(cd tools/release-check && go run . package --repo ../.. --json)
(cd tools/rail-gate && go run . verify --repo ../.. --base 031498fe6689fb5ef56bad6f5f864db1b08e7192 --head HEAD --json)
(cd packages/rust/rail-wire && cargo test --locked)
(cd packages/rust/rail-verify && cargo test --locked)
(cd packages/rust/rail-sdk && cargo test --locked)
(cd packages/npm/rail-wire && npm test)
(cd packages/npm/sdk && npm test)
(cd packages/python && python -m unittest -v test_rail_agent)
```

### Scope and limitations

- "Un-bypassable" is relative to the `SPEC-000` threat model; workload `root`
  is an assumed attacker only when external isolation is declared, and I1 is
  unavailable without it.
- Offline verification trusts the log and witness keys pinned in the trust
  bundle; it does not fetch live Intel PCS or AMD KDS collateral.
- Replay caches are per verifier instance; horizontally scaled downstream
  services need sticky routing or a shared idempotency store for global replay
  prevention.
- Node.js ML-DSA-65 verification is pure JavaScript and slower than native
  code; hybrid receipts require `8192`-byte `Rail-Clearing-Receipt` header
  support.
- Bounded fuzz, mutation, and model-check runs are not universal proofs.
- The positive `rail serve` MCP egress path requires a reachable upstream host
  configured in `rail.workspace.json`; the offline test suite exercises it with
  an in-memory sender.
