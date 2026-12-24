# SPEC-008 — Adversarial Hardening and 2027 Survival Amendments

- **Spec ID:** SPEC-008
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-24
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-007.md` — `sha256:72913404febe39808902c3cebf7e327ebe097a47e21c7d05f4be92f1c7eda134`, FROZEN (v2.0.0)
- **Freeze rule:** Frozen on 2026-12-24 in `GATE-0013`; the frozen content hash is recorded in `RESULT-0013`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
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
risks are tracked in `RESULT-0013`: Linux-only runtime probes remain
`UNVERIFIED` on Windows hosts, TDX/SEV-SNP attestation remains
`DEFERRED-REFUSED`, and the MCP gateway and proxy remain Go library handlers
rather than a standalone CLI server.
