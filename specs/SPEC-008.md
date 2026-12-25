# SPEC-008 — Adversarial Hardening and 2027 Survival Amendments

- **Spec ID:** SPEC-008
- **Status:** FROZEN
- **Version:** 1.2.0
- **Date:** 2026-12-24
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-007.md` — `sha256:73f331475fd23ab4c950813bdc799122736c7d59483e87d350f06f5603a63aaa`, FROZEN (v2.2.0)
- **Freeze rule:** Frozen on 2026-12-24 in `GATE-0013`; amended and refrozen as v1.1.0 on 2026-12-24 in `GATE-0014`; amended and refrozen as v1.2.0 on 2026-12-25 in `GATE-0015`; the frozen content hash is recorded in `RESULT-0015`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and precedence

This specification records the adversarial and strategic hardening shipped in
`GATE-0013` after the whole-repo completion of `GATE-0012`. It amends the
behaviour of `SPEC-007` and the shared SDK/adapter surfaces. Where this
specification conflicts with an earlier specification, this specification
prevails for the behaviours listed below. Wire formats for receipts, policies,
egress frames, and MCP requests are unchanged except for the replica
persistence file format (`RAILREP2`, §2.2).

## 2. Distributed replication safety (`SPEC-007` §3.9)

### 2.1 Current-term vote tracking (R1)

A candidate MUST count only vote grants received in its current term. The
replica MUST maintain an explicit per-term vote set, initialized with its own
vote when an election starts and cleared when leadership is assumed or a new
term is observed. Stale `matchIndex` values from a prior leadership term MUST
NOT be interpreted as votes. A candidate that has not received a majority of
current-term votes MUST NOT become leader.

### 2.2 Commit-index durability (R2)

`ReplicaHardState` MUST persist `CommitIndex`. The replica storage file format
magic is `RAILREP2` and carries, in order: magic, term, voted-for,
commit-index, entry count, entries. A file with an unknown magic, a truncated
body, or a commit index greater than the entry count MUST fail closed with
`WAL_CORRUPT`. On restart, a replica MUST apply only entries up to the
persisted commit index; uncommitted suffix entries remain in the log and are
applied only after a later-term leader commits them. The commit index MUST be
persisted whenever committed entries are applied.

### 2.3 Fail-closed rate limits (R3)

`OpRate` MUST reject when the current counter is greater than or equal to the
limit or when adding the amount would exceed the limit; unsigned subtraction
MUST NOT underflow when a limit is lowered below current usage. A rejected
rate operation MUST NOT mutate state and MUST return `RESOURCE_EXHAUSTED`.
`FrontierGate.Rate` MUST reject limits above `MaxInt64` with
`INVALID_ARGUMENT`.

### 2.4 Constant-time propose results (R4)

`Replica.Propose` MUST return the deterministic apply error recorded when the
committed entry was applied. It MUST NOT replay the log to reconstruct the
pre-state on each proposal.

## 3. Forward proxy hardening (`SPEC-007` §3.10)

### 3.1 Response header filtering (P1)

Every upstream response header, on both the plain HTTP forwarding path and the
CONNECT TLS-termination path, MUST pass through the response filter. The
proxy MUST strip `set-cookie`, `www-authenticate`, `proxy-authenticate`,
`proxy-authorization`, `connection`, `keep-alive`, `proxy-connection`, `te`,
`trailer`, `transfer-encoding`, `upgrade`, and `content-length` before writing
the response to the caller.

### 3.2 Error body encoding (P2)

Proxy error responses MUST be encoded with a JSON marshaler (never string
concatenation) and carry `Content-Type: application/json`. The response body
MUST remain valid JSON for any error detail bytes.

## 4. Capability schema exactness (`SPEC-007` §3.11)

### 4.1 Numeric equality and integer membership (C1)

`const` and `enum` numeric comparisons MUST be exact via rational arithmetic,
not float64 conversion, so integers beyond 53 bits cannot collide. The
`integer` type MUST accept only numbers whose exact rational value has
denominator 1 (for example `1e3` is an integer; `1.0000000000000000001` is
not). `minLength` and `maxLength` MUST count Unicode code points, not UTF-8
bytes.

## 5. MCP gateway configuration (`SPEC-007` §3.10)

### 5.1 Tool binding validation (M1)

`NewMCPGateway` MUST validate every tool binding's host with the egress host
rules (lowercase RFC 1123 DNS, no IP literals, no localhost or metadata
hostnames) and its path with the egress path rules (leading `/`, printable
ASCII, no `%`, `\`, `#`, or `..` segments). Invalid bindings MUST fail with
`INVALID_ARGUMENT`. Unknown tool names MUST always be rejected; there is no
wildcard tool mode.

## 6. Attestation determinism (`SPEC-007` §3.2)

### 6.1 Provider listing (A1)

`AttestationVerifier.Providers` MUST return registered provider names in
sorted, deterministic order.

## 7. Agent adapter hardening (`SPEC-007` §3.13)

### 7.1 Python and Node.js adapters (X1)

Both adapters MUST:

- accept only `http` or `https` endpoints and proxy URLs;
- reject header names containing CR, LF, NUL, or `:` and header values
  containing CR, LF, or NUL;
- reject tool names, protocol versions, and idempotency keys containing CR,
  LF, or NUL;
- reject non-JSON-serializable arguments, including NaN/Infinity in Python;
- bound response reads to 20 MiB and reject larger responses with
  `MALFORMED_RESPONSE`;
- reject responses whose JSON-RPC `id` does not equal the request id with
  `MALFORMED_RESPONSE`.

## 8. WAL repair and policy builder (`SPEC-007` §3.5, §3.8)

### 8.1 Repair durability (W1)

`RepairWAL` MUST best-effort fsync the parent directory after truncating the
WAL so the repair is durable on POSIX filesystems.

### 8.2 Builder/parser symmetry (B1)

`BuildPolicy2` MUST reject path prefixes containing bytes outside printable
ASCII, `%`, `\`, `#`, or `..`, matching `ParsePolicy2` exactly.

## 9. Evidence and tests

- R1: `TestReplicationVoteTrackingIgnoresStaleMatchIndex`
- R2/R4: `TestReplicationProposeErrorAndCommittedRestart`,
  `TestReplicationFileStoragePersistence`
- R3: `TestFrontierRateLimitLoweredBelowUsage`
- P1/P2: `TestProxyResponseHeadersFilteredAndErrorsEscaped`,
  `TestProxyConnectTLSTermination`
- C1: `TestCapabilitySchemaNumericExactnessAndRunes`
- M1: `TestMCPGatewayToolBindingValidation`
- A1: `TestAttestationProvidersSortedDeterministic`
- X1: `packages/python/test_rail_agent.py`, `packages/npm/sdk/test/agent.test.js`
- B1: `TestBuildPolicy2PathValidation`

## 10. Compatibility and residual risks

Receipts, policies, egress frames, MCP requests, and SDK APIs are backward
compatible. Replica persistence files written with `RAILREP1` are rejected as
`WAL_CORRUPT`; no production cluster state predates `GATE-0012`. Remaining
risks are tracked in `RESULT-0014`: Linux-only runtime probes are executed by
the Ubuntu CI workflow but were `UNVERIFIED` on the local Windows host;
offline TDX/SNP verifiers do not fetch live platform collateral (Intel PCS
TCB/QE/CRL, AMD KDS CRL) and rely on operator-pinned roots/keys; Rust
`ml-dsa 0.1.3` is not independently audited; bounded model/fuzz checks are
not universal proofs.

## 11. GATE-0014 amendments (2026-12-24)

### 11.1 Hardware attestation completion (I1, I5)

Intel TDX (`ProviderIntelTDX = "intel-tdx"`) and AMD SEV-SNP
(`ProviderAMDSEVSNP = "amd-sev-snp"`) are `ACTIVE` providers per SPEC-007
§3.2. `NewIntelTDXProvider` accepts raw DCAP Quote v4 evidence with pinned
P-256 attestation keys and/or Intel PCK root anchors; `NewAMDSEVSNPProvider`
accepts raw 1184-byte reports with pinned P-384 keys and/or DER endorsement
certificates plus optional AMD trust anchors. Both parse strictly, reject
nonzero reserved/trailing bytes, verify vendor signatures and workload/nonce
bindings, and derive deterministic 32-byte measurements. No feature remains
`DEFERRED-REFUSED`; `UNSUPPORTED_SUBSTRATE` is reserved for unsupported
runtime substrates and CONNECT without TLS termination.

### 11.2 Standalone server (`rail serve`) and discovery (I2, I3, I4, I5)

`cmd/rail/serve.go` implements `rail serve [--config F] [--listen ADDR]
[--json]` per SPEC-007 §3.10. One listener multiplexes the MCP 2026-07-28
gateway (`/mcp`), the transparent forward proxy (CONNECT and absolute-form
requests), Agent Plugins 1.0 discovery
(`/.well-known/agent-plugin.json`), and `/healthz`. Workspace config gains
`serve_addr`, `serve_tools`, `serve_tls_cert_file`, and `serve_tls_key_file`;
tool bindings are validated against the policy (`rail.toml` compiled to
RAILPOL1 converted to RAILPOL2, or a native RAILPOL2 arena) at startup.
Long-lived servers MUST use `AgentEgressConfig.AttestationSource` to mint a
fresh nonce-bound attestation per request rather than reusing a static
result. The server enforces strict read/header/write/idle timeouts and
graceful shutdown on `SIGINT`/`SIGTERM` (10-second shutdown bound), closing
the pipeline, syncing/closing the WAL, and zeroizing custodian secrets.

### 11.3 Linux CI runtime proof automation

`.github/workflows/ci.yml` MUST run on `ubuntu-24.04` with read-only
permissions and SHA-pinned actions:

- `go test -race ./... -count=1` in `core`, `cmd/rail`, `tools/rail-gate`,
  and `tools/release-check`, exercising Linux `CLOCK_BOOTTIME`, `mlock`,
  `MADV_DONTDUMP`, `PR_SET_DUMPABLE`, `SO_PEERCRED`, namespace/eBPF probes;
- `rail selftest --json` and `rail selftest --multi-node --json`;
- `cargo fmt --check && cargo test --locked` for `rail-wire`, `rail-verify`,
  `rail-sdk`; `npm test` for both npm packages; `python3 -m unittest` for the
  Python adapter; and the existing license/workflow/ruleset/DCO checks.

### 11.4 Fuzzing and evidence

New fuzz targets: `FuzzTDXQuote`, `FuzzSNPReport`, `FuzzPolicy2`,
`FuzzStreamRequest` (core) and `FuzzServeRequest` (cmd/rail), plus the
deterministic mutation harnesses `TestGate0014MutationHarness` (50,000
mutations each for TDX, SNP, RAILPOL2, and RAILSTR1) and
`TestServeMutationHarness` (50,000 mutated HTTP requests through the real
serve handler). Gate 4 MUST run bounded Go fuzz passes and both harnesses so
each target reaches at least 50,000 total executions, and record the observed
counts in `RESULT-0014`.


## 12. GATE-0015 clearing network amendments (2026-12-25)

The two-sided clearing network is normatively specified in `SPEC-009`.
This specification records the hardening and compatibility deltas:

- `EgressRequest` gains the in-process `Clearing []EgressHeader` field
  (never serialized in RAILJIT1/RAILSTR1). Untrusted `rail-*`,
  `Content-Digest`, and `X-Rail-Approval` headers are rejected by egress
  validation and stripped by the proxy before policy evaluation.
- `ReceiptLogConfig` accepts an optional `MLDSASigner`; `ReceiptLog` exposes
  `SignClearing`, `LogPublicKey`, and `MLDSAPublicKey`. Clearing receipts are
  hybrid tag-399 when the signer is configured.
- `AgentEgressConfig` gains `CredentialHeader`, `EscrowApprover`, and
  `OnClearing`. Rules with `require_escrow` require a valid `RAILAPR1`
  approval whose digest is bound in the clearing statement.
- `rail serve` now configures local witness keys (default
  `.rail/witness-1..3.key`, quorum 2), loads `.rail/mldsa.key` when present,
  serves the signed trust bundle and proof export endpoints, and exposes the
  clearing metadata in Agent Plugins discovery. Proof export checkpoints the
  log and fails closed with `CHECKPOINT_INVALID` if the log advances between
  checkpoint and inclusion proof.
- Downstream verifiers: Go `core.ClearingMiddleware`, Node.js
  `@rail-fabric/sdk/clearing`, and Rust
  `rail-sdk::middleware::ClearingVerifier` enforce hybrid downgrade
  resistance, policy hash, attestation level/measurement, escrow
  requirement, and a bounded replay window.
- Shared cross-language vectors (`core/clearing_vectors_test.go`, Node
  `clearing_vectors.test.js`, Rust `clearing_vectors.rs` and
  `middleware.rs`) verify the same Ed25519 and hybrid receipts, trust bundle,
  request binding digest, and middleware decisions.
- Residual risks in `SPEC-009 §12` supersede the corresponding earlier
  notes: hardware collateral remains out-of-band; replay caches are
  per-verifier-instance; Node ML-DSA verification is pure JavaScript and
  slower than native code.
