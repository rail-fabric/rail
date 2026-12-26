# SPEC-017 — Hostile MVP Audit Remediation: Serve Policy Enforcement, Signed Pending Escrow, Receipt Lifetime, and Loopback Proof Verification

- **Spec ID:** SPEC-017
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-26
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-001.md` — `sha256:c513e5894a4ea9b573a8630dcf106a9b546cd18b5975b30e38ddd499c1691773`, FROZEN (v1.0.1); `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1); `specs/SPEC-007.md` — `sha256:73f331475fd23ab4c950813bdc799122736c7d59483e87d350f06f5603a63aaa`, FROZEN (v2.2.0); `specs/SPEC-009.md` — `sha256:d7cf627c2ece808ed86c85047946ebbebcdeab170930a9d2f55bd8d27822459d`, FROZEN (v1.0.0); `specs/SPEC-013.md` — `sha256:7974df5bc53581a27cb3dcde025177a005c3f2d7aa0c82761dc4106d6e43d805`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-26 in `GATE-0023`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope, non-goals, invariants

**Scope.**

1. Enforce policy `max_amount_minor`, cumulative `spend_limit_minor`,
   `escrow_threshold_minor`, and `rate_limit` on every `rail serve` MCP and
   proxy mutation by routing authorization through `MutationAuthority` with
   the tool call's declared monetary amount.
2. Cryptographically sign pending escrow metadata (canonical command,
   arguments, and working-directory digest) with `.rail/approver.key` or
   `.rail/attest.key`; tampering between hold and `rail approve` fails closed
   with `ESCROW_INVALID` (exit `2`).
3. Bind receipt issuance and expiry timestamps into clearing statements and
   enforce lifetime (`now_ms - issued_at_ms <= replay_window_ms`, expiry, and
   future-clock skew) in Go, Node.js, and Rust clearing verifiers so a receipt
   evicted from the replay cache cannot double-settle.
4. Support `--allow-private-hosts` on `rail verify bundle`, record
   `allow_private_hosts` in development proof bundles exported from
   `rail serve --allow-private-hosts`, emit identical canonical `RAILPOL2`
   hashes from `rail policy compile` and `rail serve`, require `--pub` on
   `rail verify bundle` / `trust-bundle` unless `--allow-embedded-keys` is
   explicit, and document `rail verify entry` as structural canonical-CBOR
   decoding only.
5. Finalize `LICENSING.md`, add `ROADMAP.md`, and bump all five packages from
   `0.1.2` to `0.1.3`.

**Non-goals.**

- No change to frozen `SPEC-000` through `SPEC-016` bytes.
- No change to the MCP 2026-07-28 stateless request shape, the `RAILREQ1`
  binding, `RAILPOL2` arena layout, trust-bundle signature format, or receipt
  inclusion/consistency proofs.
- No durable cross-restart `rail serve` authority state; shared Raft/Redis
  state is a roadmap item.
- No new runtime dependency in Go, Rust, or Node.js.

**Invariants served.** I2 (deterministic policy/amount/spend/rate enforcement
without LLMs; canonical encoding), I3 (fail-closed spend/escrow/rate denial,
signed pending escrow, replay-immune clearing), I4 (durable receipt chain,
offline proof verification, receipt lifetime), I5 (identical cross-language
wire formats and vectors in Go, Node.js, and Rust).

## 2. Threat model delta and assumptions

New attackers and abuse paths:

- A tool-calling agent that omits, negates, floats, or under-reports the
  monetary amount to bypass `max_amount_minor`, cumulative spend, escrow
  threshold, or rate limits on MCP or proxy paths.
- A local attacker who can write `.rail/pending/<id>.json` between escrow hold
  and approval to substitute a different command, arguments, or working
  directory.
- A downstream replayer that waits until a verifier evicts a receipt from its
  replay cache (`replay_window_ms`) and resubmits it to double-settle.
- A client that forges a far-future or stale timestamp to extend receipt use.
- An auditor who receives a loopback development proof bundle or a bundle
  without a pinned log key.

Assumptions: the `rail serve` workspace config, `.rail/approver.key`, and
`.rail/attest.key` are operator-controlled; `MutationAuthority` and its
receipt log are trusted in-process; verifier wall clocks are within the
5-second clock-skew bound; TLS is not relied upon for receipt integrity.

## 3. Contracts

### 3.1 Serve policy enforcement and amount binding

- `serve_tools` entries MAY set `amount_field` (the canonical argument name
  carrying a non-negative integer minor-unit amount) or a fixed `amount`
  (non-negative integer). The two are mutually exclusive; invalid config fails
  `INVALID_ARGUMENT`.
- If neither is set, MCP argument objects are scanned for integer `amount` and
  `amount_minor`. If both exist they MUST be non-negative integers and equal.
  Floats, strings, booleans, negatives, and disagreeing values fail
  `AMOUNT_INVALID`.
- If the policy rule sets any of `max_amount_minor > 0`,
  `spend_limit_minor > 0`, `escrow_threshold_minor > 0`, or
  `require_escrow`, a missing or malformed amount fails closed with
  `AMOUNT_INVALID`.
- Proxy requests resolve the amount from a strict JSON object body's `amount`
  / `amount_minor` fields when present; otherwise the configured
  `amount_minor` default applies.
- Every MCP and proxy mutation builds an `OpcodeAuthorizeMutation` envelope
  with a strictly increasing per-workload sequence and the resolved amount,
  submits it to `MutationAuthority`, and only proceeds to lease issuance and
  egress after `DecisionAllow`. `DecisionEscrow` requires a valid `RAILAPR1`
  approval bound to the authority's fencing token, request digest,
  idempotency key, epochs, and expiry; the release envelope uses
  `OpcodeEscrowRelease`. `DecisionDeny` maps reasons to stable error codes:
  `AMOUNT_INVALID`, `SPEND_LIMIT_EXCEEDED`, `RATE_LIMIT_EXCEEDED`,
  `ESCROW_REQUIRED`, `ESCROW_EXPIRED`, `ESCROW_INVALID`, `CAPABILITY_DENIED`.
- Idempotent replays reuse the exact authority envelope stored for the
  idempotency key so the egress pipeline replays without a second effect or
  conflicting action digest.
- The authority receipt log is separate from the durable egress receipt log;
  egress receipts remain durable in `serve.wal`.

### 3.2 Signed pending escrow metadata

- `writePendingEscrow` records `escrow_id`, `workload_id`, `resource_id`,
  `amount_minor`, `policy_hash`, `fencing_token`, `command` (argv including
  arguments), `namespace`, `working_dir`, `working_dir_sha256`, `signer`, and
  `signature` in `.rail/pending/<id>.json`.
- `working_dir_sha256 = hex(SHA-256("RAIL-PENDING-CWD-V1" || working_dir))`
  where `working_dir` is the cleaned absolute working directory at hold time.
- The signature is Ed25519 over
  `"RAIL-PENDING-ESCROW-V1" || canonical-json(metadata-without-signature)`.
  `signer` is `"approver"` when `.rail/approver.key` is available, otherwise
  `"attest"` using `.rail/attest.key`.
- `rail approve` MUST verify the signer key, signature, escrow id, and
  working-directory digest before submitting the envelope or executing the
  child. Any mismatch fails `ESCROW_INVALID` (exit `2`) and the child does not
  run. The child executes with `cmd.Dir = working_dir`.

### 3.3 Clearing statement v2 lifetime

The clearing statement version is `2`, encoded as a deterministic CBOR array
of exactly 26 items. Items 0..23 are unchanged from SPEC-009 §3.2; items 24
and 25 are appended:

| Index | Field | Type | Constraint |
|-------|-------|------|------------|
| 24 | `issued_at_ms` | uint | Unix milliseconds, non-zero |
| 25 | `exp_ms` | uint | `issued_at_ms <= exp_ms <= issued_at_ms + 86400000` |

Issuers set `issued_at_ms = now_ms` and
`exp_ms = issued_at_ms + 300000` (5 minutes). Decoders MUST reject version 1
statements, wrong array lengths, zero `issued_at_ms`, inverted expiry, expiry
intervals over 24 hours, non-canonical CBOR, and trailing bytes.

Verifier lifetime check (Go `ClearingMiddleware`, Node
`@rail-fabric/sdk/clearing`, Rust
`rail_sdk::middleware::ClearingVerifier`):

1. `issued_at_ms > now_ms + 5000` → `RECEIPT_EXPIRED` (`403`).
2. `now_ms > exp_ms` → `RECEIPT_EXPIRED` (`403`).
3. Effective window: `0`/unset → `300000` ms; negative disables the replay-age
   bound only; positive uses the configured value. If
   `now_ms > issued_at_ms` and `now_ms - issued_at_ms > effective_window` →
   `RECEIPT_EXPIRED` (`403`).
4. The lifetime check MUST run before the replay cache check, so an evicted
   replay entry can never make an expired receipt acceptable again.

### 3.4 Proof bundle private-host and pinned-key policy

- `ProofBundle` gains optional `allow_private_hosts` (boolean, omitted when
  false). `rail serve --allow-private-hosts` sets it to `true` on exported
  proof bundles; all other exports leave it absent/false.
- `VerifyProofBundle` accepts `ProofBundleVerifyOptions.AllowPrivateHosts`.
  If the statement host is loopback/private (rejected by strict host
  validation but accepted by `--allow-private-hosts`), verification requires
  BOTH the bundle's `allow_private_hosts: true` and the verifier option. A
  missing bundle flag fails `EGRESS_HOST_DENIED` ("private host flag
  missing"); a missing verifier option fails `EGRESS_HOST_DENIED` ("requires
  --allow-private-hosts").
- `rail verify bundle` and `rail verify trust-bundle` require `--pub` unless
  `--allow-embedded-keys` is explicitly passed; otherwise they fail
  `INVALID_ARGUMENT` (exit `2`). `rail verify bundle` supports
  `--allow-private-hosts` and forwards it to `VerifyProofBundle`.
- `rail verify entry` validates canonical CBOR structure and fields only; its
  usage and output MUST state that it performs no signature, inclusion, or
  checkpoint verification.

### 3.5 Canonical policy hash

`rail policy compile` MUST always emit the canonical `RAILPOL2` arena for
source policies with one or more rules (up to 100,000 rules), including
single-rule and multi-rule policies. `rail serve` builds its snapshot from
the same canonical `RAILPOL2` bytes. Therefore the policy hash printed by
`rail policy compile --json` and `rail serve --json` MUST be identical for
the same source policy. `policy check` and `policy explain` continue to
accept both `RAILPOL1` and `RAILPOL2`.

### 3.6 Licensing, roadmap, and version

- `LICENSING.md` carries
  `Effective: 2026-12-26 (Rail v1.0.0) — Canonical Dual-License Boundaries.`
  and lists `cmd/rail/**` (`Apache-2.0` source; combined binary
  `AGPL-3.0-only`) and `packages/python/**` (`Apache-2.0`).
- `ROADMAP.md` is linked from `README.md` and covers the post-January-7
  `SPEC-014` autonomy track, `auto_release_after_ms` escrow, signed webhooks,
  detached 4 KB receipt pointers, HTTP/2+SSE streaming, KMS/Vault plugins,
  Raft/Redis distributed state, and open-core vs. commercial control-plane
  boundaries.
- All five packages (`@rail-fabric/rail-wire`, `@rail-fabric/sdk`,
  `rail-wire`, `rail-verify`, `rail-sdk`), their `Cargo.lock` entries, release
  workflow artifact paths/commands, and README version references are
  `0.1.3`.

## 4. Failure semantics

| Condition | Result |
|---|---|
| MCP missing/invalid amount under policy limits | `AMOUNT_INVALID` JSON-RPC error data; no lease, no upstream call |
| Amount over `max_amount_minor` | `AMOUNT_INVALID`; no upstream call |
| Cumulative amount over `spend_limit_minor` | `SPEND_LIMIT_EXCEEDED`; no upstream call |
| Rate exhausted | `RATE_LIMIT_EXCEEDED` (proxy HTTP `429`); no upstream call |
| Escrow threshold without approval | `ESCROW_REQUIRED` (proxy HTTP `403`); no upstream call |
| Tampered pending escrow metadata | `ESCROW_INVALID`, exit `2`; child not executed |
| Receipt stale/expired/future beyond skew | `RECEIPT_EXPIRED` (`403`) in Go/Node/Rust middleware |
| Loopback proof without bundle flag or verifier flag | `EGRESS_HOST_DENIED`, exit `2` |
| `verify bundle` / `trust-bundle` without `--pub` and without `--allow-embedded-keys` | `INVALID_ARGUMENT`, exit `2` |
| Invalid serve tool amount config | `INVALID_ARGUMENT` at runtime startup |

## 5. Concurrency and state model

- `serveRuntime` allocates strictly increasing envelope sequences with an
  atomic counter; `MutationAuthority` serializes submissions under its mutex,
  enforces idempotency and escrow state transitions, and publishes immutable
  snapshots. MCP/proxy calls race safely against each other; no spend/rate
  double-count occurs on idempotent replay.
- Authority envelope lookup (`EnvelopeFor`) is mutex-protected and returns a
  copy; the egress pipeline continues to serialize its own records and WAL
  appends.
- Pending escrow metadata is written atomically (`writeFileAtomic`) after
  signing and verified before any release transition.
- Clearing verifiers check lifetime before taking the replay-cache lock; the
  replay cache remains bounded (8192 entries) and per instance.

## 6. Budgets and acceptance tests

- Canonical statement encode/decode remains bounded by 1024 bytes and zero
  extra allocation on decode beyond the statement value.
- Amount extraction is O(number of top-level JSON keys) on canonical JSON;
  no LLM, no unbounded recursion.
- Acceptance evidence (Gate 4): `go test -race ./...` for `core` and
  `cmd/rail`; Rust `cargo test --locked` for `rail-wire`, `rail-verify`, and
  `rail-sdk`; `npm test` for both npm packages; shared v2 clearing vectors in
  Go/Node/Rust; `TestMVP0023*` tests for MCP/proxy amount/spend/rate/escrow,
  signed pending escrow tamper rejection, receipt expiry after replay-window
  eviction, loopback proof verification, policy hash parity, and structural
  `verify entry`; Node and Rust expiry tests; `rail-gate verify-staged`,
  `rail-gate verify`, and release-check `package`, `license`, `workflows`,
  `ruleset`, `dco`.
- Bounded checks are not universal proofs.

## 7. Compatibility and migration

- Clearing statements bump from version 1 (24 items) to version 2 (26 items);
  old receipts without timestamps are rejected by design and must be
  re-issued. Go, Node.js, and Rust decoders and vectors move together.
- Proof bundles remain version 1; `allow_private_hosts` is additive and
  omitted for non-development bundles.
- `rail policy compile` output changes from `RAILPOL1` (for ≤64 rules) to
  canonical `RAILPOL2`; `ParsePolicy` still accepts `RAILPOL1` binaries, and
  `serve` converts `RAILPOL1` inputs to `RAILPOL2` snapshots.
- Existing workspace configs without `amount`/`amount_field` fail closed only
  when the matched policy sets amount/spend/escrow/rate limits; the starter
  workspace sets `"amount": 0` for its echo tool to preserve the quickstart.
- `rail verify bundle` / `trust-bundle` unpinned invocations now fail unless
  `--allow-embedded-keys` is explicit.

## 8. Gate 2 attack register

- **A1 — Under-reported MCP amount.** Attacker: tool-calling agent. Steps:
  omit `amount`, send string/float, or disagree `amount`/`amount_minor`.
  Stopping property: strict integer extraction and policy-limit fail-closed
  check in `extractMCPAmountMinor`; `MutationAuthority` evaluates the resolved
  amount. Tests: `TestMVP0023MCPAmountSpendRateAndEscrowEnforcement`.
- **A2 — Cumulative spend/rate bypass across calls.** Attacker: repeated
  calls with new idempotency keys. Stopping property: authority snapshot
  accounting; idempotent replay returns stored response without incrementing.
  Tests: same test, spend and rate subtests; proxy test.
- **A3 — Pending escrow command substitution.** Attacker: local file writer.
  Steps: edit `.rail/pending/<id>.json` command/working dir. Stopping
  property: Ed25519 signature over canonical metadata and working-directory
  digest verified before release. Test:
  `TestMVP0023SignedPendingEscrowTamperRejected`.
- **A4 — Double settlement after replay-cache eviction.** Attacker:
  downstream replayer waiting past `replay_window_ms`. Stopping property:
  lifetime check runs before replay check and uses signed `issued_at_ms` /
  `exp_ms`. Tests: Go `TestClearingReceiptLifetimeExpiryAfterReplayEviction`,
  Node `receipt lifetime rejects evicted replays...`, Rust
  `verifier_rejects_receipts_after_replay_window_eviction_and_future_skew`.
- **A5 — Future timestamp / clock-skew abuse.** Stopping property: 5-second
  skew bound rejects future issuance as `RECEIPT_EXPIRED`.
- **C1 — Concurrent MCP/proxy sequence and spend race.** Stopping property:
  atomic sequence allocation plus authority mutex and immutable snapshots;
  race suite exercises concurrent calls.
- **C2 — Replay after authority state loss.** Residual risk: `rail serve`
  authority state is in-process; a restart resets spend/rate/escrow state
  while durable egress receipts remain. Documented in README and roadmap;
  single-process enforcement is proven by tests.

## 9. Gate 1 research record (2026-12-26)

- IETF SCITT Architecture RFC 9943 (June 2026, Standards Track):
  https://www.rfc-editor.org/info/rfc9943 — `PUBLISHED`: COSE receipts
  (RFC 9942) provide offline-verifiable signed proofs; receipt validity can
  change per issuance, supporting explicit issuance/expiry binding.
- RFC Editor index confirming RFC 10103 SCITT Reference APIs (December 2026):
  https://www.rfc-editor.org/ — `PUBLISHED`.
- MCP Transports specification 2025-06-18 / latest 2026-07-28:
  https://modelcontextprotocol.io/specification/2025-06-18/basic/transports —
  `PUBLISHED`: Streamable HTTP uses POST + optional SSE, `Last-Event-ID`
  resumability, `Mcp-Session-Id`; localhost binding and Origin validation
  guidance.
- HashiCorp Vault lease/renew/revoke documentation (updated 2026):
  https://developer.hashicorp.com/vault/docs/concepts/lease — `PUBLISHED`:
  dynamic secrets carry TTL leases and automatic/manual revocation.
- SPIFFE/SPIRE use cases: https://spiffe.io/docs/latest/spire-about/use-cases/
  — `PUBLISHED`: runtime workload attestation and short-lived rotated
  X.509-SVID/JWT-SVID credentials.
- Three-way options evaluated in SPEC-017: (a) replay-cache-only protection
  (rejected: eviction permits double-settle), (b) signed issuance/expiry in
  the clearing statement with verifier-enforced window (selected), (c)
  online revocation/transparency lookup per request (rejected for offline
  verification and latency); (a) per-tool policy checks in serve handlers
  (rejected: bypassable/duplicated), (b) route all MCP/proxy mutations through
  `MutationAuthority` (selected), (c) embed authority in custodian only
  (rejected: serve would still lack cumulative accounting); (a) unsigned
  pending metadata with local file permissions (rejected), (b) Ed25519-signed
  canonical metadata with working-directory digest (selected), (c) OS keyring
  only (not portable across targets). Labels: `PUBLISHED` for cited standards
  and vendor docs; `MEASURED` for local tests in RESULT-0023.
