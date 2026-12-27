# SPEC-026 — Autonomous Sub-Agent Budget Delegation and Signed Outbound Webhooks

- **Spec ID:** SPEC-026
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-27
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1); `specs/SPEC-009.md` — `sha256:d7cf627c2ece808ed86c85047946ebbebcdeab170930a9d2f55bd8d27822459d`, FROZEN (v1.0.0); `specs/SPEC-024.md` — `sha256:5532a20fa5ca4e0ffadf07b39695b6998a4167007223eb516874ec4a94735b73`, FROZEN (v1.0.0); `specs/SPEC-025.md` (this milestone)
- **Freeze rule:** Frozen on 2026-12-27 in `GATE-0032`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope.**

1. Autonomous sub-agent budget delegation (`rail lease delegate` and local
   custodian IPC endpoint `POST /rail/ipc/delegate`):
   - Child attenuation invariants: `child.spend_limit <= parent.remaining_budget`
     (atomic parent budget reservation so `sum(children) <= parent` holds under
     concurrency), `child.expires_at <= parent.expires_at`,
     `child.allowed_scopes ⊆ parent.allowed_scopes`,
     `child.allowed_methods ⊆ parent.allowed_methods`.
   - Bounded delegation depth (`max_delegation_depth = 4`) and cascading
     revocation (revoking a parent immediately revokes all descendants).
   - Deterministic lease id and checksummed durable store
     `.rail/delegations.json`.
   - Clearing receipt extension metadata embeds `parent_lease_id` and
     `delegation_depth` (and optional `lease_id`) for offline chain audit.
2. Signed outbound webhooks in `rail serve`:
   - `--webhook-url <url>`, `--webhook-secret-file`, and
     `--webhook-signing-key-file` (or workspace config equivalents).
   - Event types: `ESCROW_REQUIRED`, `ESCROW_AUTO_RELEASED`, `ESCROW_VETOED`,
     `VELOCITY_TRIPPED`, `LEASE_DELEGATED`, `WITNESS_EQUIVOCATION`, `DENY`.
   - Headers: `Rail-Webhook-Id` (32 hex), `Rail-Webhook-Timestamp` (decimal
     Unix milliseconds), `Rail-Webhook-Signature`
     (`v1=<64 hex HMAC-SHA256>[, ed25519=<128 hex>]` over
     `timestamp + "." + body`).
   - Bounded non-blocking ring queue (256 entries; overflow dropped, never
     stalls the clearing hot path), at most 3 delivery attempts with
     exponential backoff, redirects refused, SSRF protection (HTTPS required
     except loopback `http://127.0.0.1` / `localhost`; metadata hosts, userinfo,
     query, fragment, and private/link-local resolved addresses denied; dial
     pinned to a validated address).
3. Go, Rust, and Node SDK webhook verification helpers
   (`VerifyWebhookSignature`, `verify_webhook_signature`,
   `verifyWebhookSignature`) validated against shared golden vectors in
   `specs/vectors/phase3.json`.

**Non-goals.** No change to the AGPL/Apache license boundary; no new network
dependency in SDKs; no inbound webhook listener; no push/tag/hosted CI.

## 2. Decisions and alternatives

| Decision | Alternatives considered | Why selected |
|----------|-------------------------|--------------|
| Durable checksummed delegation store with lock-file transactions | In-memory only; JWT-like signed tokens; external DB | Preserves atomic budget reservation under concurrency and survives restarts; deterministic and offline-verifiable. |
| Deterministic lease id from parent, limit, expiry, counter | Random UUID; hash of time | Stable across retries and auditable; counter under store lock guarantees uniqueness. |
| Loopback-only HTTP IPC endpoint on serve | Unix socket only; shell-only CLI | Works on Windows and Linux hosts, gives parent agents in-process delegation without shell overhead, and fails closed for non-loopback callers. |
| Bounded channel ring queue with drop counter | Unbounded queue; synchronous dispatch | Guarantees clearing hot path never blocks on a slow or down receiver. |
| Signature header `v1=<hmac>[, ed25519=<sig>]` | Separate headers; JWT bearer | Matches common webhook signature conventions; single header is easy to verify across Go/Rust/Node. |
| Extension metadata inside signed clearing statement | Unprotected header; separate receipt file | Signed binding prevents tampering and lets offline verifiers audit delegation chains. |

## 3. Requirements

### 3.1 Delegation

- `DelegateLease` MUST reject `spend_limit == 0`, `ttl == 0`, invalid scopes,
  and methods outside `{GET, POST, PUT, PATCH, DELETE}`.
- For a non-root parent, all attenuation checks MUST run under the store lock
  in the same transaction that decrements `parent.remaining_budget_micros` and
  increments `parent.reserved_micros`; failed checks MUST NOT mutate state.
- Child scopes default to the parent's scopes when omitted; provided child
  scopes MUST each be covered by a parent scope (exact match or parent pattern
  ending in `*`). Child methods default to parent methods when omitted;
  provided child methods MUST be a subset of parent methods.
- Depth of root is 0; children increment depth; depth > 4 MUST fail.
- `RevokeDelegationLease` MUST mark the lease and every transitive descendant
  `REVOKED`; non-descendants remain unchanged.
- `ConsumeDelegationBudget` MUST check active status, expiry, scope, method,
  and remaining budget atomically before debiting.
- CLI: `rail lease delegate --parent <lease-id|root> --spend-limit <micros>
  --ttl <duration> [--scope <pattern>...] [--method <GET|POST|...>] [--json]`,
  plus `rail lease list` and `rail lease revoke <id> [--reason]`.
- Local IPC: `POST /rail/ipc/delegate` MUST accept only loopback peers,
  bounded JSON bodies (<= 8192 bytes), and return the created lease or a
  fail-closed JSON error.

### 3.2 Signed outbound webhooks

- URL validation: scheme MUST be `https`, or `http` only for loopback hosts
  `127.0.0.1`, `localhost`, `::1`; userinfo, query, fragment, metadata hosts,
  and URLs over 2048 bytes MUST be rejected. At least one of HMAC secret or
  Ed25519 signer MUST be configured.
- Resolved addresses MUST be validated before dialing; loopback is permitted
  only for loopback URLs; non-loopback hosts MUST resolve exclusively to
  global unicast non-private, non-link-local, non-multicast addresses.
  Connections dial the validated address; redirects MUST NOT be followed.
- Delivery: JSON body `{id, type, timestamp, data}` bounded to 16384 bytes;
  enqueue MUST be non-blocking; queue capacity 256; overflow increments a
  drop counter; at most 3 attempts with exponential backoff (50 ms, 100 ms).
- Event hooks: escrow required/auto-released/vetoed, velocity trip, lease
  delegated, witness equivocation (dispatcher supports the type), and denied
  egress attempts (excluding dedicated pending/tripped events).

### 3.3 SDK verification helpers

- Go: `core.VerifyWebhookSignature(secret, edPub, timestamp, body, header) *Error`
  returns nil only when every supplied verifier matches; tampered body,
  tampered timestamp, unknown schemes, duplicate schemes, missing required
  components, and non-numeric timestamps fail closed with `WEBHOOK_INVALID`.
- Rust: `rail_sdk::verify_webhook_signature(secret, ed_public, timestamp,
  body, header) -> Result<(), SdkError>`.
- Node: `verifyWebhookSignature(secret, timestamp, body, header, edPublicKey?)`
  exported from the SDK root and `./clearing`; returns boolean.
- All three MUST agree on the shared golden vectors in
  `specs/vectors/phase3.json`, including tampered body/timestamp and unknown
  scheme rejections.

## 4. Adversarial analysis

- **A1 — Concurrent child delegation exceeding parent budget.** Stopping
  property: store lock serializes reservation; 20 concurrent 100-micro
  requests against a 1000-micro parent yield exactly 10 successes and
  remaining budget 0 (test).
- **A2 — Child widening scope/method or expiry.** Stopping property:
  attenuation rejects over-budget, over-expiry, over-scope, and over-method
  children without mutating parent budget.
- **A3 — Revocation leaves usable descendant.** Stopping property: revocation
  computes the transitive descendant closure and marks all revoked;
  `ConsumeDelegationBudget` rejects non-active leases.
- **A4 — Slow or malicious webhook receiver stalls clearing.** Stopping
  property: non-blocking enqueue with bounded queue and drop counter; test
  enqueues 4x capacity to a dead receiver in under 500 ms.
- **A5 — Webhook SSRF / redirect / DNS rebinding.** Stopping property: URL
  validation denies non-loopback HTTP, metadata, userinfo, query; dialer
  validates every resolved address and pins the connection; redirects refused.
- **A6 — Forged/tampered webhook payload or timestamp.** Stopping property:
  HMAC-SHA256 and Ed25519 cover `timestamp + "." + body`; tampered body,
  timestamp, unknown scheme, missing signature, and wrong secret fail closed
  across Go, Rust, and Node golden vector tests.
- **A7 — Non-loopback caller invoking delegation IPC.** Stopping property:
  handler checks `RemoteAddr` loopback and returns 403 for other addresses.
- **A8 — Forged delegation metadata in receipt.** Stopping property:
  `parent_lease_id`/`delegation_depth` are inside the signed clearing
  statement extension; mutating bytes fails signature verification.

## 5. Acceptance evidence

- Go race tests covering concurrent delegation contention, revocation cascade,
  receipt extension metadata, webhook queue/signing/SSRF, and serve end-to-end
  escrow/velocity/delegate IPC.
- Rust `cargo test` for `rail-sdk` and `rail-verify`; Node `npm test`;
  Python `pytest`/`unittest` regression.
- Fuzz runs for affected parsers/state decoders; `tools/blackbox/gateway_seal.sh`;
  `release-check package` and `release-check license`.
- Ledger entry `GATE-0032` / `RESULT-032` with manifest hash and SSH-signed
  commit on `feat/frontier-2027-v2`.
