# SPEC-005 — Workload Isolation Substrates, DNS/TLS-Pinned Egress Adapter, Unified `rail` CLI, and Complete `crates.io` / `npm` Packages

- **Spec ID:** SPEC-005
- **Status:** FROZEN
- **Version:** 2.0.1
- **Date:** 2026-12-24
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-001.md` — `sha256:c513e5894a4ea9b573a8630dcf106a9b546cd18b5975b30e38ddd499c1691773`, FROZEN; `specs/SPEC-002.md` — `sha256:87c0284767813a228571a6179f73faf80530acbe57dde76a1b9fc92ad827c2e5`, FROZEN (v2.1.0); `specs/SPEC-003.md` — `sha256:a6cd9b0ff8499698b461ed950350fda49cebfc11e7b4e22ffc73d7e0ebbfcb95`, FROZEN (v2.0.1); `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN
- **Freeze rule:** v1.0.0 frozen on 2026-12-24 in `GATE-0009` (hash `sha256:d964ecc8157af4bc6c3b238e13ade4c2c2500f7909463939fe1fe46abcfb35c7`). Amended and refrozen as v2.0.0 on 2026-12-24 in `GATE-0011`; the frozen content hash is recorded in `RESULT-0011`. Header dependency references were refreshed and refrozen on 2026-12-24 in `GATE-0012`; the frozen content hash is recorded in `RESULT-0012`. Any further change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.
- **Time unit:** one tick is one millisecond on authority, lease, and pipeline paths; network timeouts are Go `time.Duration` values and never feed deterministic decisions.

## 1. Scope, non-goals, and invariants

### 1.1 Scope

This specification defines the final execution layer of Rail v0.1.0:

1. A concrete DNS-pinned, TLS-1.3-only `core.EgressSender` adapter (`rail/core/transport`) implementing the SPEC-003 §3.6/§7 contract without adding external Go modules.
2. A concrete local IPC substrate (`rail/core/localipc`) that carries SPEC-003 custodian frames over Unix domain sockets with bounded framing, deadlines, bounded concurrency, and Linux peer-credential checks.
3. Host isolation substrate adapters and declarations (`rail/core/hostiso`) for Unix-socket IPC, `virtio-vsock`, Linux namespaces, and eBPF boundary hooks, plus a mandatory startup self-test gate that refuses to start when I1 or I4 cannot be upheld (SPEC-003 §7, SPEC-000 B10).
4. A standalone `rail` CLI (`cmd/rail`, Apache-2.0 source, module `rail/cmd/rail`) with `exec`, `verify`, `policy check`, and `selftest` subcommands, stable JSON output, and stable exit codes.
5. Complete zero-dependency Rust and TypeScript/Node SDK surfaces: crate `rail-verify` 0.1.0 (`packages/rust/rail-verify`) and npm package `@rail-fabric/sdk` 0.1.0 (`packages/npm/sdk`), alongside the existing `rail-wire` packages, with deterministic envelope construction, receipt/checkpoint verification, and local custodian IPC client bindings.
6. An automated hostile-workload proof and a launch-ready `README.md` with measured v0.1.0 evidence.

### 1.2 Non-goals

- No publishing to crates.io or npm, no pushing to remotes, and no real credentials. All package checks are local `--dry-run` or offline.
- No new external runtime dependency in Go, Rust, or Node. The Rust crate is zero-dependency; the npm package uses only `node:` built-ins; the Go adapter uses only the standard library.
- No custom cryptography. SHA-256, Ed25519, CBOR, COSE, RFC 9162 Merkle proofs, and TLS 1.3 use Go standard library, Node `node:crypto`, or a reviewable pure-Rust implementation of the published Ed25519/SHA-256/SHA-512 algorithms verified against RFC 8032 vectors.
- No full vsock data path or eBPF program loader in v0.1.0; those substrates ship as declarations plus runtime probes that fail closed with `UNSUPPORTED_SUBSTRATE` when the kernel facility is absent. Unix-socket IPC is the concrete local transport.
- No claim that a same-host, same-UID local deployment provides I1 against a hostile workload `root`. The local adapter declares `ExternalIsolation=false`; I1 workloads MUST run on a substrate that declares external isolation (TEE, microVM, or separately isolated custodian trust domain).
- No availability guarantee under network or resource exhaustion; the adapter sheds load with `EGRESS_FAILED`.

### 1.3 Invariants served

| ID | How SPEC-005 serves it |
|----|------------------------|
| I1 | Transport never returns or logs credential bytes; custodian redaction remains authoritative; local IPC carries no secret bytes; startup self-test refuses I1 workloads unless external isolation is declared. Hostile-workload test proves env/FD/memory and IPC paths carry no sentinel. |
| I2 | Transport is off the deterministic decision path; SDK envelope construction and verification are deterministic pure functions; zero-allocation core paths are unchanged. |
| I3 | Transport is idempotent per `idempotency_key`; redirects are refused without a second request; escrow hold cannot be bypassed through the egress path; CLI never mutates without authority. |
| I4 | Every applied effect is accompanied by a durable receipt that `rail verify` and both SDKs verify offline. |
| I5 | Substrate adapters declare enforced/inherited/unavailable capabilities and refuse incompatible workloads; Rust and Node SDKs work offline on native platforms; CLI is a single static-style binary. |

## 2. Threat model delta, TCB, and assumptions

### 2.1 Attackers

- **AM-WORKLOAD** (SPEC-000): hostile workload `root` that controls its environment, file descriptors, child processes, and every IPC request. It attempts to locate secret bytes, induce SSRF/DNS rebinding, follow redirects, replay leases, and bypass escrow.
- **AM-NET** (new): on-path or hostile DNS/upstream peer that answers with private, loopback, link-local, metadata, CGNAT, NAT64, 6to4, or Teredo addresses, returns 3xx redirects, echoes credentials, stalls headers (slow-loris), or resets mid-response.
- **AM-HOST** (SPEC-000): controls scheduling and can disconnect the custodian IPC socket at any byte boundary.

### 2.2 TCB and assumptions

- Go standard library `net`, `crypto/tls`, `crypto/x509`, `crypto/ed25519`, and `crypto/sha256` are trusted (PUBLISHED: Go 1.26.3 release). The DNS resolver is trusted for the single resolution performed; its answer is filtered and pinned.
- The host OS provides correct TCP/TLS and Unix-socket semantics. Peer credentials (`SO_PEERCRED`) are trusted on Linux.
- `rail exec` assumes the workload binary is untrusted and the parent process owns the custodian. On a same-host deployment the parent and workload share a kernel; therefore `ExternalIsolation` defaults to false and `rail selftest --require-i1` MUST fail unless the operator declares a real isolation boundary.
- `rail verify` trusts only the Ed25519 public keys supplied on the command line or in the verification bundle; it performs no network access.

## 3. Exact contracts

### 3.1 DNS/TLS-pinned egress transport (`rail/core/transport`)

`transport.Sender` implements `core.EgressSender`: `Send(req core.UpstreamRequest) (core.UpstreamResponse, *core.Error)`.

**Configuration (defaults are normative):**

| Field | Default | Rule |
|-------|---------|------|
| `Resolver` | `net.DefaultResolver` | Interface `LookupNetIP(ctx, network, host) ([]netip.Addr, error)`; called exactly once per uncached request. |
| `DialTimeout` | 2 s | TCP connect deadline. |
| `TLSHandshakeTimeout` | 2 s | TLS handshake deadline. |
| `ResponseHeaderTimeout` | 3 s | Deadline from request write completion to response headers. |
| `RequestTimeout` | 5 s | Overall deadline for one `Send`. |
| `MaxResponseBytes` | 65536 | Response header+body hard cap; body read with `LimitReader(MaxResponseBytes+1)`. |
| `MaxConcurrent` | 64 | Non-blocking semaphore; saturation returns `EGRESS_FAILED`. |
| `MaxIdempotency` | 4096 | Bounded dedupe table; duplicate keys share one in-flight call and one cached outcome. |
| `RootCAs` | nil (system roots) | Test/private deployments inject a pool; `InsecureSkipVerify` is never configurable. |
| `AllowHosts` | nil (all valid) | Optional suffix/exact allowlist applied after RFC 1123 validation. |
| `AllowPorts` | `{443}` | Ports other than 443 are rejected with `EGRESS_REQUEST_INVALID`. |

**Normative behavior:**

1. Validate `req.Host` with the SPEC-003 host rules: lowercase RFC 1123, length 1..253, no IP literal, no `localhost`/`.localhost`, no `metadata.google.internal`/subdomain, no all-numeric final label. Violations return `EGRESS_HOST_DENIED` or `EGRESS_REQUEST_INVALID`.
2. Resolve once: `LookupNetIP(ctx, "ip", host)`. Every returned address MUST pass `IsPublicIP`; if any resolved address is non-public the request is denied with `EGRESS_HOST_DENIED` (fail closed even for mixed answers). If resolution fails or returns no address, return `EGRESS_FAILED` with a detail that contains no header or body bytes.
3. `IsPublicIP(ip)` unmaps IPv4-in-IPv6 (`netip.Addr.Unmap`), requires `IsValid` and `IsGlobalUnicast`, and rejects every prefix in the deny table: IPv4 `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`; IPv6 `::/128`, `::1/128`, `::ffff:0:0/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, `100::/64`, `2001::/32`, `2001:db8::/32`, `2002::/16`, `fc00::/7`, `fe80::/10`, `ff00::/8`. Addresses with a zone are rejected.
4. Pin: dial the resolved literal IP via `net.JoinHostPort(pinned.String(), port)` using `net.Dialer{Timeout: DialTimeout, KeepAlive: -1, Control: ...}`. `Control` parses the socket address and returns an error unless the destination equals the pinned IP; a mismatch aborts before `connect`. No hostname is passed to the dialer, so a second DNS lookup cannot occur.
5. TLS: wrap the TCP connection with `tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS13, ServerName: req.Host, RootCAs: cfg.RootCAs})`. `InsecureSkipVerify` MUST remain false; `HandshakeContext` uses `TLSHandshakeTimeout`.
6. HTTP/1.1 request is written directly on the pinned TLS connection (no `http.Client`, no redirect logic, no proxy): request line `METHOD path HTTP/1.1`, `Host: host` (append `:port` only when port != 443), `Connection: close`, `Content-Length: len(body)`, request headers from `UpstreamRequest` validated as RFC 7230 tokens/ASCII visible bytes and rejecting forbidden request headers (`host`, `content-length`, `transfer-encoding`, `connection`, `keep-alive`, `te`, `trailer`, `upgrade`, `proxy-connection`, `cookie`, `proxy-authorization`, `set-cookie`), then the body. Exactly one request is sent per `Send` call.
7. Response: parse with `http.ReadResponse` on a bounded buffered reader. Any status 300..399 returns `EGRESS_REDIRECT_BLOCKED` immediately without reading or returning `Location` and without a second request. Response body > `MaxResponseBytes` returns `EGRESS_FAILED`. Hop-by-hop and sensitive headers (`connection`, `keep-alive`, `proxy-authenticate`, `proxy-authorization`, `te`, `trailer`, `transfer-encoding`, `upgrade`, `www-authenticate`, `set-cookie`, `proxy-connection`, `content-length`, `location`) are dropped before returning. Header values are validated as visible ASCII; invalid values return `EGRESS_FAILED`.
8. Idempotency: a request with an `IdempotencyKey` already in the table MUST NOT produce a second upstream request. The first caller executes; concurrent duplicates wait on the in-flight entry up to `RequestTimeout`; completed outcomes (response or error code) are cached in a bounded FIFO table. `MaxIdempotency` overflow evicts the oldest completed entry.
9. Errors returned by `Send` MUST NOT contain any request header value, body byte, or resolved upstream response body. Logging is absent from the package; no `log` import is permitted.
10. `Stats()` returns `Calls`, `Deduped`, `Errors`, `BytesIn`, `BytesOut` for tests and benchmarks.

### 3.2 Local IPC substrate (`rail/core/localipc`)

- Stream framing on a Unix domain socket: 4-byte big-endian `uint32` length `N` followed by `N` bytes of a canonical `RAILCIP1` frame (`core.EncodeCustodianFrame`). `1 <= N <= 65536`; a zero, oversized, or truncated length fails closed and closes the connection. A read or write deadline (default 2 s) bounds every frame; a connection handles at most 64 frames before closing (default; configurable 1..1024).
- `Server` listens on a Unix socket path created with mode `0600`; it refuses an existing path unless `ReplaceStale` is true, in which case only a socket file is removed. On Linux each accepted connection is checked with `SO_PEERCRED`; if `AllowedUIDs` is non-empty, the peer UID MUST be in it, otherwise the connection is closed before reading. On non-Linux the credential hook is a no-op and the declaration reports peer credentials unavailable.
- Concurrency: accept loop bounded by `MaxConns` (default 16); excess connections are closed immediately. Each connection is handled in its own goroutine with panic recovery; a malformed frame yields the canonical denied response from `CustodianServer.Handle` and increments deny statistics. Shutdown closes the listener, cancels contexts, waits for handlers, and removes the socket path.
- `Client` dials with a timeout, sends one frame, reads one response, and never retries a `JITCall` automatically. `Call` returns the raw response frame; callers use `core.DecodeCustodianFrame`.
- The server never inspects or logs payload contents; secret bytes never appear in the stream framing layer.

### 3.3 Substrate adapters and startup self-test (`rail/core/hostiso`)

`Adapter` interface: `Name() string`, `Declaration() core.Declaration`, `Probe(ctx) *core.Error`, `SelfTest(ctx, SelfTestConfig) (SelfTestReport, *core.Error)`, `Start(ctx, StartConfig) *core.Error`.

Built-in declarations (all pass `core.Declaration.Validate` and `core.CheckRequirements`):

| Name | Enforced | Inherited | Unavailable | ExternalIsolation |
|------|----------|-----------|-------------|-------------------|
| `unix-socket-custodian` | I3 monotonic fencing, I4 durable receipt log, I2 deterministic hot path | I1 zero raw secrets via external custodian | I5 Wasm/JS/Rust native bindings (provided by SDKs, not this adapter) | false by default; true only when operator sets `ExternalIsolation=true` for a separately isolated custodian trust domain |
| `virtio-vsock-custodian` | I3, I4, I2 | I1 when TEE declared | I5 Wasm | true only with TEE declaration |
| `linux-namespace-workload` | I3, I4, I2 | I1 when paired with external custodian | I5 Wasm/JS | false; workload isolation does not isolate custodian memory |
| `linux-ebpf-egress` | I3, I4, I2 | I1 when paired with external custodian | I5 Wasm/JS | false; egress boundary declaration only |

**Startup gate:** `Start` MUST call `core.RunSubstrateSelfTest(core.SelfTestConfig{ExternalIsolation: cfg.ExternalIsolation, NowTick: cfg.NowTick})`; MUST refuse to start with `SELFTEST_FAILED` if the report is nil, failed, memory locking failed, or `I1BoundaryVerified`/`I4Verified` is false; MUST call `core.EnforceI4(report)` and, when `RequireI1` is true, `core.EnforceI1(report, cfg.ExternalIsolation)`; MUST refuse with `UNSUPPORTED_SUBSTRATE` if `Probe` fails or if `ExternalIsolation` is true while the adapter's declaration forbids it. `SelfTest` duration MUST be <= 5000 ticks (SPEC-000 B10). On Linux, probes check Unix socket support, `/dev/vsock` + `socket(AF_VSOCK)` availability, `CLONE_NEWUSER|CLONE_NEWNET` unshare capability, and `/sys/fs/bpf` + `bpf` syscall availability respectively; on other platforms the non-Unix adapters return `UNSUPPORTED_SUBSTRATE`. No probe may panic.

### 3.4 Unified `rail` CLI (`cmd/rail`, Apache-2.0 source)

Module `rail/cmd/rail` imports `rail/core` via a local `replace`. Source files carry Apache-2.0 SPDX headers per the SPEC-004 matrix because `cmd/` is outside `core/`; the combined binary links AGPL-3.0-only core code and is distributed under AGPL-3.0-only. This boundary is intentional and documented in README.

Exit codes: `0` success; `1` usage, I/O, or configuration error; `2` verification/policy/self-test negative; `3` unsupported substrate or refused I1/I4 startup gate. Errors print a stable code and ASCII detail to stderr; secret bytes are never printed.

Commands:

- `rail verify receipt --receipt F --entry F --pub HEX [--alg 8|19] [--json]` verifies a COSE_Sign1 inclusion receipt offline and prints `{verified, root, sequence, alg}`; exit 2 on any failure.
- `rail verify consistency --receipt F --old-root HEX --new-root HEX --pub HEX [--json]` verifies a consistency receipt offline.
- `rail verify checkpoint --body F --bundle F --log-pub HEX --witness-pubs HEX,HEX[,HEX] [--json]` verifies a checkpoint body and 2-of-3 witness bundle offline.
- `rail verify entry --entry F [--json]` decodes and validates a canonical receipt entry CBOR.
- `rail policy check --file F [--json]` parses canonical compiled policy bytes and prints `{valid, policy_epoch, authority_epoch, rules, policy_hash}`.
- `rail selftest [--json] [--substrate unix|vsock|namespace|ebpf] [--require-i1] [--external-isolation]` runs the core self-test and the selected adapter gate; prints checks, `duration_ticks`, `i1_boundary_verified`, `i4_verified`, `memory_locked`, `external_isolation`, and declaration; exit 0 only if the self-test passed and the gate enforced; exit 2 on self-test failure; exit 3 on `UNSUPPORTED_SUBSTRATE` or refused I1.
- `rail exec --config F --workload-id HEX32 -- [command args...]` starts an in-process custodian (secret loaded from a file path named in the config, never from env or argv), a local IPC server, and the pinned transport sender; launches the child with a sanitized environment (only allowlisted safe variables `PATH`, `SYSTEMROOT`, `TMP`, `TEMP`, `TMPDIR`, `LANG`, `TZ`, plus `RAIL_IPC_SOCKET` and `RAIL_WORKLOAD_ID`; all parent variables matching secret/token/key/password patterns are dropped by construction because nothing outside the allowlist is inherited), no extra file descriptors, and waits for exit; custodian is closed and zeroized on exit. Exit code is the child's exit code; startup gate failures exit 3.

### 3.5 SDK surfaces (`Apache-2.0`)

**Rust crate `rail-verify` 0.1.0** (`packages/rust/rail-verify`, zero dependencies, `#![forbid(unsafe_code)]`):

- `build_envelope(...) -> Result<Vec<u8>, SdkError>` and `parse_envelope(&[u8]) -> Result<Envelope, SdkError>` matching SPEC-002 §3.1 byte-for-byte (magic `RAILACT1`, little-endian fields, payload digest at bytes 96..128, reserved zeros).
- `decode_receipt_entry(&[u8]) -> Result<ReceiptEntry, SdkError>` and `encode_receipt_entry(&ReceiptEntry) -> Result<Vec<u8>, SdkError>` for the canonical 10-item CBOR array.
- `leaf_hash`, `compute_inclusion_root`, `verify_consistency`, `verify_inclusion_receipt`, `verify_consistency_receipt`, `verify_checkpoint_bundle` implementing RFC 9162/RFC 9942 checks with Ed25519 verification and algorithm policy (`-8`, `-19`).
- `sha256`, `sha512`, and Ed25519 verification implemented in pure Rust with published RFC 8032 test vectors; no external crates.

**npm package `@rail-fabric/sdk` 0.1.0** (`packages/npm/sdk`, ESM, zero dependencies, `node:crypto` and `node:net` only):

- Same envelope and receipt-entry encode/decode, `verifyInclusionReceipt`, `verifyConsistencyReceipt`, `verifyCheckpointBundle`, `leafHash`, `computeInclusionRoot`, `verifyConsistency`, plus `encodeWalFrame`/`decodeWalFrame` (SPEC-003 frame).
- `encodeCustodianFrame`/`decodeCustodianFrame` and `CustodianClient` over a Unix socket with length-prefixed frames, timeouts, and no automatic JIT retry; `health()` and `call(op, requestId, workloadId, payload)`.

Both packages MUST be deterministic (no randomness, no wall clock, no unordered map iteration affecting output), MUST reject malformed/trailing/non-preferred CBOR and non-canonical encodings, and MUST NOT contain placeholders, panics on untrusted input, or mock crypto.

## 4. State machines

### 4.1 Egress request lifecycle

`RECEIVED -> VALIDATED -> RESOLVED(pinned) -> DIALED(pinned) -> TLS13 -> SENT -> RESPONSE -> CACHED`. Any failure moves to `DENIED(code)` or `FAILED(code)`. `3xx` moves directly to `DENIED(EGRESS_REDIRECT_BLOCKED)` before body read. Duplicate `idempotency_key` enters `JOINED(existing)` and never enters `RESOLVED`.

### 4.2 Local IPC connection lifecycle

`ACCEPTED -> PEER_CHECKED -> FRAME_READ -> DISPATCHED -> FRAME_WRITTEN -> ... -> CLOSED`; malformed length, deadline expiry, peer UID denial, frame limit, or server shutdown moves to `CLOSED` and releases resources. Handler panic is recovered and closes the connection without affecting other connections.

### 4.3 Escrow hold and hostile bypass attempts

An escrow-required mutation moves `NONE -> ESCROW_PENDING` with no effect and no receipt. A valid approver signature moves it to `ESCROW_APPROVED`; `EscrowRelease` then writes the durable receipt and commits the effect exactly once. Workload attempts to call the effect endpoint without a lease bound to the exact method/host/path/digest, with a forged lease, with a replayed lease, or with a lease for a different request all end in `DENIED` and leave the effect count at zero. Expiry moves to `ESCROW_EXPIRED`; release is denied.

## 5. Failure semantics

| Condition | Result |
|-----------|--------|
| Host invalid, IP literal, localhost, metadata host | `EGRESS_HOST_DENIED` / `EGRESS_REQUEST_INVALID` |
| DNS resolution error or empty answer | `EGRESS_FAILED` (no host/body echo) |
| Any resolved IP non-public (including mixed answers) | `EGRESS_HOST_DENIED` |
| Socket destination != pinned IP in `Control` | `EGRESS_FAILED`, connection aborted before connect |
| TLS < 1.3 or handshake/cert failure | `EGRESS_FAILED` |
| Status 300..399 | `EGRESS_REDIRECT_BLOCKED`, one request only, no Location |
| Response body/headers exceed cap or invalid | `EGRESS_FAILED` |
| Semaphore or idempotency table saturation | `EGRESS_FAILED` (or eviction for completed cache) |
| IPC frame length 0, >65536, truncated, or timeout | connection closed; malformed canonical response if parsed |
| Peer UID not allowed (Linux) | connection closed before read |
| Self-test failed, memory lock unavailable, or I1 required without external isolation | `SELFTEST_FAILED` / `UNSUPPORTED_SUBSTRATE`, process refuses to start |
| `rail verify` tamper, wrong key, wrong root, non-canonical CBOR | exit 2, stable error code |
| `rail exec` config missing/invalid or secret file unreadable | exit 1 (no secret bytes printed) |

## 6. Concurrency model

- `transport.Sender`: immutable config after `New`; mutex-protected idempotency table and stats; per-call bounded semaphore; each request has its own context and deadlines; no goroutine outlives `Send` except a duplicate waiter that is released by the leader's completion or timeout. Shutdown via context cancellation closes active connections.
- `localipc.Server`: listener + per-connection goroutines bounded by `MaxConns`; shared `CustodianServer` serializes custodian state internally; `Close` is idempotent and waits for handlers.
- `hostiso.Adapter`: `Start` is single-use; self-test runs before the adapter reports ready; no partial start state.
- SDKs: stateless pure functions; `CustodianClient` serializes frames per connection and rejects concurrent overlapping calls on the same socket unless the caller supplies distinct request IDs and awaits each response in order.

## 7. Substrate interfaces, declarations, and self-test

The interface is `core.EgressSender` for egress and `hostiso.Adapter` for isolation. Every substrate MUST provide a declaration that passes `Validate`, a probe that does not panic, and a startup self-test that runs `core.RunSubstrateSelfTest` and enforces I1/I4. Refusal is mandatory; there is no degraded mode. Declarations and self-test results are exposed by `rail selftest --json`.

## 8. Budgets and acceptance tests

| Test | Invariant / budget | Method | Pass condition |
|------|--------------------|--------|----------------|
| S1 | I1, I3, I4, I5; B10 | Hostile-workload chaos test: child process with sanitized env attempts env/proc/FD secret scan, SSRF to `169.254.169.254`/`127.0.0.1`, 307/308 redirect credential theft, and escrow bypass via egress; all four fail closed; applied effect has offline-verifiable receipt | All attacks denied with expected codes; zero sentinel hits; effect count exactly 1 after approval; `rail verify receipt` exit 0 |
| S2 | I1, B10 | Startup self-test gate for Unix socket, vsock, namespace, eBPF adapters, including forced memory-lock failure and I1-without-external-isolation | Adapter refuses start with `SELFTEST_FAILED`/`UNSUPPORTED_SUBSTRATE`; selftest <= 5000 ticks |
| S3 | I4, B7 | Offline receipt/consistency/checkpoint verification in Go, Rust, and Node; tamper matrix | All valid vectors verify; tampered signatures, roots, paths, trailing bytes, and non-canonical CBOR rejected; verification p99 <= 10 ms on R-CI class host for 1,000,000-leaf proofs |
| S4 | I2, I5 | Envelope/receipt deterministic vectors cross-language; allocation/benchmark for egress path and verify | Go, Rust, Node produce byte-identical envelopes and receipt entries; core decision budgets unchanged; egress transport adds zero allocation on denied paths |
| S5 | I5, B11 | `rail-release-check license|workflows|ruleset|package` dry-runs; `go test`/`go vet`/fuzz/property/model checks across modules | All PASS, zero reasons, SPDX headers valid for every new source file, no network imports in governance tools |
| S6 | I4, I5 | README quickstart executed end-to-end locally | Commands succeed offline with documented outputs |

## 9. Compatibility and migration

- Existing SPEC-002/SPEC-003 wire formats, error codes, and APIs are unchanged. New packages import `rail/core`; no existing exported symbol changes.
- Existing `rail-wire` Rust/npm packages remain at 0.1.0 and continue to pass dry-runs; `rail-verify` and `@rail-fabric/sdk` are additive 0.1.0 packages.
- `cmd/rail` is additive; no existing tool is replaced. `rail-gate` and `release-check` behavior is extended only to cover the new package directories and canonical license files; existing reason codes and CLI schemas are preserved.
- License matrix unchanged: `core/**` AGPL-3.0-only; `cmd/**`, `packages/**`, `tools/**`, `specs/**`, `.github/**`, docs Apache-2.0. The `rail` binary combines both and is distributed under AGPL-3.0-only.

## 10. Version 2.0.0 amendment (2026-12-24)

Normative deltas; earlier sections govern where not superseded.

1. **Transport hardening (`core/transport`).** `tls.Config` MUST set
   `SessionTicketsDisabled: true` and leave `ClientSessionCache` nil. `Send` MUST
   validate `Path` with the same strict rule as `core.validPath` (bytes
   0x21..0x7E only, no `#`, `\`, `%`, no `..` segment, no CR/LF). DNS pinning
   MUST validate every resolved address and attempt all validated addresses
   (≤16) with Happy Eyeballs (250 ms stagger), pinning `ServerName` to the
   original host and `Control` to each candidate IP. Response headers MUST be
   emitted in deterministic `(name, value)` byte order. Idempotency entries
   that are still in flight MUST NOT be evicted; only completed entries are
   eligible for FIFO eviction. The credential header MUST be written from the
   caller's locked buffer; request assembly buffers MUST be zeroized after use.
2. **Receipts and SDKs.** Default emission is `-19`; hybrid receipts use CBOR
   tag `399` with ML-DSA-65 `-49` (SPEC-007 §3.4). `rail-verify` and `rail-sdk`
   MUST NOT contain hand-written SHA-256/SHA-512/Ed25519 implementations: they
   MUST use pinned audited crates (`ed25519-dalek`, `sha2`, and `ml-dsa` for
   hybrid verification) with `Cargo.lock` integrity. `@rail-fabric/sdk` uses
   `node:crypto`; Node 22 has no ML-DSA, so hybrid verification there returns
   `HYBRID_REQUIRED`/`ALGORITHM_UNSUPPORTED` rather than accepting a downgrade.
   Batch Merkle multi-proof verification (`verifyBatch`) is added to Go, Rust,
   and Node (SPEC-007 §3.4).
3. **Substrates.** `core.Declaration` adds `BootTimeClock bool`; adapters that
   cannot provide a boot-time clock MUST declare false and refuse production
   secret classes. `AttestationLevel`/`RequireHardwareAttestation` (SPEC-003 §10)
   are enforced by `hostiso.Start` and `rail selftest --require-i1`.
4. **CLI.** `rail exec` and `localipc` use `core.BootTick` for the custodian
   tick domain; secret registration uses the same tick. `rail init` generates a
   development attestation key and writes `verifier_pub_hex` and
   `reference_measurement_hex`; `rail exec` configures the verifier and passes
   `RAIL_ATTEST_KEY_FILE` to the child so local JIT workflows work out of the
   box. `rail verify receipt` accepts hybrid receipts (`--mldsa-pub`).
5. **Reason codes.** `INDETERMINATE_HALT=153`, `ATTESTATION_REQUIRED=154`,
   `CAPABILITY_DENIED=155`, `HYBRID_REQUIRED=156`.

## Appendix A — Gate 1 research record (2026-12-24)

Live research was performed against Go package documentation and IETF/RFC sources on 2026-12-24; claims are labeled per SPEC-000.

- `PUBLISHED`: Go `net.Dialer.Control` is called after creating the network connection but before dialing, and receives the socket address; `Dialer.DialContext` resolves and dials, so passing a literal pinned IP plus a `Control` check removes any second resolution (`https://pkg.go.dev/net`). Go `crypto/tls` defaults `MinVersion` to TLS 1.2 and supports `VersionTLS13`; `ServerName` is used for certificate verification; `InsecureSkipVerify` disables verification and is not used (`https://pkg.go.dev/crypto/tls`). Go 1.26 defaults include hybrid post-quantum key exchanges (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`).
- `PUBLISHED`: `net/netip.Addr` provides `IsPrivate`, `IsLoopback`, `IsLinkLocalUnicast`, `IsMulticast`, `IsUnspecified`, `IsGlobalUnicast`, `Unmap`, and `Prefix.Contains` (`https://pkg.go.dev/net/netip`); explicit deny prefixes cover ranges not classified by `IsPrivate` (CGNAT, documentation, benchmarking, NAT64, 6to4, Teredo, reserved).
- `PUBLISHED`: RFC 9942 defines COSE receipts with Merkle inclusion/consistency proofs; RFC 9943 defines the SCITT architecture; RFC 9162 defines the Merkle tree hash, inclusion, and consistency algorithms; RFC 9052 defines COSE_Sign1 and `Sig_structure` (`https://www.rfc-editor.org/info/rfc9943`). Existing SPEC-002/SPEC-003 implement these layouts and are the compatibility target.
- `PUBLISHED`: Node.js `node:crypto` supports Ed25519 verification with DER/SPKI keys and `crypto.verify(null, data, key, signature)`; `node:net` supports Unix domain sockets on POSIX and Windows 10+.
- `PUBLISHED`: Linux `SO_PEERCRED` returns `struct ucred {pid, uid, gid}` via `getsockopt(SOL_SOCKET, SO_PEERCRED)` on connected Unix stream sockets; Go exposes `syscall.GetsockoptUcred`.
- `PUBLISHED`: Linux isolation primitives include user/network/mount/PID namespaces, seccomp-bpf, cgroup eBPF `connect` hooks, and Landlock network rules (ABI v4+). These are declared as substrate adapters with probes; v0.1.0 does not ship an eBPF loader.
- `UNVERIFIED` at spec freeze, verified in Gate 4: local hostile-workload chaos run, end-to-end egress/receipt latency, and cross-language vector parity.

### A.1 Egress-pinning architecture comparison (criteria fixed before scoring)

Criteria: C1 invariant safety (I1/I3/I4), C2 TOCTOU/rebinding resistance, C3 TCB/dependency size, C4 verifiability/auditability, C5 operability/timeouts/backpressure, C6 portability, C7 license/SPDX fit.

| Architecture | C1 | C2 | C3 | C4 | C5 | C6 | C7 | Decision |
|--------------|----|----|----|----|----|----|----|----------|
| A: `net.Dialer` literal pinned IP + `Control` destination check + raw `tls.Client` + direct HTTP/1.1 write/read | High: one resolution, one request, TLS 1.3 only, no redirect client | High: no hostname reaches dialer; Control re-checks socket address | Small: Go stdlib only | High: explicit byte-level request/response handling | High: deadlines, semaphore, bounded dedupe | High: Linux/macOS/Windows Go | AGPL core adapter | **Selected** |
| B: `http.Transport` with custom `DialContext` resolving once and dialing pinned IP + `CheckRedirect` returning error | Medium: transport may retry on broken connections, proxy env handling, and redirect paths need careful disabling; response header behavior harder to bound | Medium: depends on `DialContext` being called with literal IP and no proxy | Medium: `net/http` client machinery | Medium: hidden retries/redirects | Medium: defaults need many knobs | High | AGPL | Rejected |
| C: external egress proxy/sidecar (eBPF or userspace CONNECT proxy) with workload denied direct sockets | High if proxy enforces | High | Large: separate process, policy duplication, deployment complexity | Medium: two policy engines | Medium | Low for local/CLI quickstart | Mixed | Rejected for v0.1.0; eBPF adapter declaration retained |
| D: manual TLS over raw TCP without `http.ReadResponse` parser | High | High | Small | Low: hand-rolled HTTP parser increases untrusted-input risk | Medium | High | AGPL | Rejected: reuse stdlib response parser with bounded reader |

### A.2 CLI/SDK architecture comparison

| Architecture | Invariants | TCB/deps | Verifiability | Portability | License fit | Decision |
|--------------|-----------|----------|---------------|-------------|-------------|----------|
| CLI in `core/cmd/rail` importing core | Same | Stdlib | High | High | AGPL source (conflicts with Apache CLI directive) | Rejected |
| Standalone module `cmd/rail` importing `rail/core` via local replace | Same | Stdlib + core | High | High | Apache-2.0 source, combined binary AGPL, matches matrix | **Selected** |
| Shell/Python wrapper invoking `rail-bench`/core helpers | Medium: process parsing and shell injection surface | Extra runtime | Low | Medium | Mixed | Rejected |
| Rust crate with `ed25519-dalek`/`sha2` deps vs pure-Rust verification | Same | Larger dep tree and supply-chain surface | High with vectors | High | Apache | Pure-Rust zero-dep **selected** |
| npm SDK depending on `@rail-fabric/rail-wire` vs self-contained `node:` built-ins | Same | Smaller with zero deps | High | High | Apache | Zero-dep **selected** |

Dependency provenance: no new external dependencies were added. Go module `rail/core` remains stdlib-only (Go 1.26.3); `rail/cmd/rail` depends only on `rail/core` via local replace; `rail-verify` has an empty `[dependencies]` table; `@rail-fabric/sdk` has no dependencies and uses `node:crypto`/`node:net`. Existing pins unchanged: `sha2 = "=0.11.3"` in `rail-wire` (checksum `820083d430c52864bf834423fc988cbcf61685d6f9d22a765a64e3f6cfe3521c`).

## Appendix B — Gate 2 attack and failure register

| ID | Class | Attacker capability | Steps | Stopping property | Test/proof |
|----|-------|--------------------|-------|-------------------|------------|
| A1 | TOCTOU DNS rebinding / SSRF | AM-NET controls DNS answers; AM-WORKLOAD can request arbitrary host strings | Request host that resolves to public IP on first lookup and private/metadata IP on second; or request `169.254.169.254`, `127.0.0.1`, `10.0.0.1`, `::ffff:127.0.0.1`, `100.64.0.1`, `64:ff9b::a9fe:a9fe`, `localhost`, numeric literal | Host validation denies literals/localhost/metadata; resolver called exactly once; any non-public answer denied; dialer gets literal pinned IP; `Control` rejects destination mismatch | Unit tests with counting/fake resolver; SSRF table test; TOCTOU test asserts resolver calls == 1 and dial address == pinned IP; hostile child test |
| A2 | HTTP 307/308 redirect credential theft | AM-NET controls upstream response | Upstream returns 307/308 with `Location: https://attacker.example/steal` after receiving injected Authorization header | Sender refuses any 3xx before body read, returns `EGRESS_REDIRECT_BLOCKED`, sends exactly one request, drops Location, never includes secret in error; custodian also blocks 3xx and redacts | TLS test server counts requests and captures no second request; error scan for sentinel; hostile child test |
| A3 | Child workload env/FD/memory secret leak | AM-WORKLOAD is child process with root on same host; reads `/proc/self/environ`, `/proc/self/fd`, its own env, argv, cwd | Parent runs `rail exec` with secret in custodian and a decoy secret in parent env; child scans env, `/proc/self/environ`, `/proc/self/cmdline`, open FD list, and a memory scan for sentinel | Child env built from allowlist only; secret never in argv/env; no ExtraFiles; custodian memory locked and zeroized on close; IPC frames carry no secret bytes; responses redacted | Hostile child helper test scans and reports zero hits; parent asserts sentinel absent from env/FD/argv and IPC frames; LeakScan on all outputs |
| A4 | Escrow hold bypass via egress | AM-WORKLOAD holds a valid lease for an allowed GET and attempts the escrowed POST effect directly or with forged/replayed lease | Send JITCall POST to effect endpoint without lease; with forged lease; with GET-bound lease; replay used lease; after approval, attempt duplicate | Lease binding covers workload/secret/idempotency/request digest and is single-use; escrow-required mutation is denied before sender; effect endpoint count stays 0 until valid approval; duplicate idempotency key does not reapply | Authority/pipeline + localipc + transport test; child helper attempts all variants; effect counter and receipt log assertions |
| C1 | Slow-loris / connection exhaustion | AM-NET delays response headers or accepts connections slowly | Upstream accepts TLS and stalls headers; many concurrent requests | Per-request `ResponseHeaderTimeout`/`RequestTimeout`; non-blocking semaphore returns `EGRESS_FAILED`; bounded idempotency table; no unbounded goroutines; IPC per-frame deadlines and `MaxConns` | Concurrency test with stalling TLS server and semaphore saturation; latency bounded; goroutine count stable |
| C2 | Mid-request custody socket disconnect | AM-HOST closes Unix socket during frame write/read or between JIT call and receipt commit | Truncate length prefix/frame, close after partial write, reconnect and retry same idempotency key | Framing fails closed; connection closes; pipeline durable WAL and idempotency reconciliation prevent dangling escrow or unlogged effect; retry with same key reconciles without duplicate effect; escrow remains pending until explicit approval/expiry | IPC truncation/disconnect tests; pipeline recovery/idempotency tests; hostile test asserts receipt exists for every applied effect and escrow state consistent |

Residual risks: same-host same-UID deployment does not isolate custodian memory from workload root (declared `ExternalIsolation=false`, I1 refused); eBPF/vsock data paths are not implemented in v0.1.0 and fail closed when absent; DoS availability is not promised (fail-closed denial is the guarantee).

## Appendix C — Toolchain and environment

Go 1.26.3 (`core`, `cmd/rail`, tools); Rust 1.90.0 (`rail-wire`, `rail-verify`, local Windows GNU toolchain with WinLibs mingw64); Node.js 22.23.4 / npm 10.9.9 (`@rail-fabric/rail-wire`, `@rail-fabric/sdk`). No network is required for verification, self-test, or SDK unit tests. Package dry-runs are local only.
