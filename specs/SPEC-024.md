# SPEC-024 — Compact `Rail-Receipt-Ref` Pointers, Trust-Bundle Key Rotation/Revocation, and Witness Equivocation Detection

- **Spec ID:** SPEC-024
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-27
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1); `specs/SPEC-009.md` — `sha256:d7cf627c2ece808ed86c85047946ebbebcdeab170930a9d2f55bd8d27822459d`, FROZEN (v1.0.0); `specs/SPEC-019.md` — `sha256:68cc881111e3c59331db0f5b1449875694eda89cb215041f733ff0bd06700e53`, FROZEN (v1.0.0); `specs/SPEC-023.md` — `sha256:2c138ad356470cf0abbab03dcdcf7da7285f2bb326c88208e826a9fc11322ab8`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-27 in `GATE-0030`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope.**

1. Compact detached receipt pointers (`compact_receipt_pointers = true` in
   `rail.workspace.json`): `rail serve` emits
   `Rail-Receipt-Ref: <64 lowercase hex receipt_id>; sha-256=:<base64 sha256(receipt)>:`
   (under 256 bytes) instead of the full `Rail-Clearing-Receipt` header, and
   serves the full signed COSE/hybrid receipt at
   `GET /.well-known/rail-receipt/<receipt_id>` with strict 64-hex id
   validation, 5-minute bounded retention (256 entries), GET/HEAD only, and
   the existing 16 KiB receipt cap.
2. Opt-in pinned-origin pointer resolution in Go and Node clearing verifiers:
   `AllowedReceiptOrigins` / `allowedReceiptOrigins` is an explicit allowlist;
   HTTPS only, pinned CA bundle, no userinfo/query/path, no redirects, DNS
   resolved once and pinned, private/loopback/link-local/metadata addresses
   denied, strict 16 KiB cap, and mandatory SHA-256 + receipt-id match against
   the header. Unallowlisted origins, SSRF attempts, redirects, conflicting
   headers, and digest mismatches fail closed with HTTP 403.
   Rust provides allowlist gating, strict ref parsing, digest/id binding, and
   verification with an explicitly supplied resolved receipt; its live HTTPS
   fetch is `BLOCKED` (zero-dependency crate has no TLS client).
3. Trust-bundle key rotation and revocation across Go, Rust, and Node:
   `previous_keys` entries `{log_public_key, mldsa65_public_key?, valid_until_ms}`
   allow historical receipts signed by a rotated key to verify offline while
   `statement.issued_at_ms <= valid_until_ms` (grace window) and fail with
   `KEY_GRACE_EXPIRED` afterwards; `revoked_key_ids` (derived as
   `hex(sha256("RAIL-KEY-ID-V1" || log_public_key))`) rejects compromised keys
   immediately with `KEY_REVOKED`, including a self-revoked current key.
4. Witness equivocation detection across Go, Rust, and Node:
   `verify_checkpoint_set` / `VerifyCheckpointSet` verifies every bundle and
   fails closed with `WITNESS_EQUIVOCATION` when two valid checkpoints claim
   the same `(tree_size, epoch)` with different `root_hash` or
   `previous_checkpoint_hash`.
5. Shared cross-language golden vectors in `specs/vectors/phase2.json`
   covering rollover acceptance, grace expiry, revocation rejection, and
   witness equivocation, exercised by Go, Rust, and Node tests.

**Non-goals.** No change to the clearing statement layout, receipt wire
format, or decision kernel; no new receipt version; no online revocation
lookup; no witness gossip protocol; no package version bump; no push/tag.

## 2. Decisions and alternatives

| Decision | Alternatives considered | Why selected |
|----------|-------------------------|--------------|
| Header `Rail-Receipt-Ref` with id + SHA-256 digest | URL-only pointer; opaque token | Binds pointer to exact receipt bytes and receipt id without trusting the origin; under 256 bytes. |
| Origin allowlist + DNS pinning + no redirects + private-IP denial | URL regex only; rely on client redirect handling | Closes DNS-rebinding TOCTOU, metadata SSRF, and redirect bypasses; explicit opt-in avoids insecure default. |
| `previous_keys` with per-key `valid_until_ms` | Unbounded old keys; global rotation cutoff | Historical receipts remain verifiable while bounding compromise exposure; revocation overrides grace. |
| Key ID = SHA-256("RAIL-KEY-ID-V1" || pubkey) | Fingerprint strings; ordinal key numbers | Deterministic, collision-resistant, derivable in all languages without extra fields. |
| Equivocation check over verified checkpoint sets | Trust first checkpoint; compare only latest | Detects two individually valid conflicting checkpoints at same tree size/epoch; fails closed. |

## 3. Requirements

### 3.1 Pointer emission and serving

- `rail serve` with `compact_receipt_pointers = true` MUST emit
  `Rail-Receipt-Ref` and MUST NOT emit `Rail-Clearing-Receipt` on mediated
  egress.
- `ParseReceiptRef` MUST accept exactly `<64 lowercase hex>; sha-256=:<44-char
  base64>:` and reject uppercase hex, wrong separators, wrong algorithms,
  malformed base64, and values over 256 bytes.
- `GET /.well-known/rail-receipt/<id>` MUST return `application/cbor`,
  `Cache-Control: no-store`; reject non-GET/HEAD with 405, malformed/uppercase
  ids with 400, unknown or expired ids with 404.
- Receipt index MUST be bounded (256 entries, 5-minute TTL) and thread-safe.

### 3.2 Pointer resolution

- Both full receipt and ref headers present MUST fail closed
  (`RECEIPT_REF_INVALID`).
- Empty allowlist MUST refuse pointer mode (`RECEIPT_ORIGIN_DENIED`).
- Origins MUST be `https://` with no userinfo, query, fragment, or path;
  `localhost`, `*.localhost`, `metadata.google.internal`, and
  `*.metadata.google.internal` MUST be denied.
- Host MUST be resolved once; every resolved address MUST be public; the
  connection MUST dial the pinned address with TLS verification against the
  original hostname and pinned CA roots; redirects MUST NOT be followed.
- Response MUST be HTTP 200 and 1..16384 bytes; SHA-256 MUST equal the ref
  digest (`RECEIPT_DIGEST_MISMATCH`); receipt id MUST equal the ref id
  (`RECEIPT_REF_INVALID`).
- Go and Node MUST implement the live pinned HTTPS fetch; Rust MUST fail
  closed unless a resolved receipt is supplied via
  `verify_parts_with_resolved_receipt` (documented `BLOCKED` for Rust live
  fetch).

### 3.3 Key rotation and revocation

- Trust bundle JSON MAY include `previous_keys` (≤8, unique, distinct from
  current key, each with valid Ed25519 key, optional valid ML-DSA-65 key, and
  `valid_until_ms > 0`) and `revoked_key_ids` (≤32 unique 64-hex ids). Both
  fields MUST be covered by the bundle signature.
- Verification MUST try the current key, then non-revoked previous keys.
  Historical receipt accepted under a previous key MUST satisfy
  `statement.issued_at_ms <= valid_until_ms`, else `KEY_GRACE_EXPIRED`.
- A receipt signed by a revoked previous key MUST fail with `KEY_REVOKED`; a
  bundle whose current key id is in `revoked_key_ids` MUST fail with
  `KEY_REVOKED`.
- All three languages MUST agree on key id derivation and canonical signing
  bytes; bundles without the new fields MUST remain byte-compatible with
  existing vectors.

### 3.4 Witness equivocation

- `VerifyCheckpointSet` / `verify_checkpoint_set` / `verifyCheckpointSet`
  MUST verify each bundle with the supplied log key, witness registry, and
  policy, then reject any two checkpoints with equal `(tree_size, epoch)` and
  differing `root_hash` or `previous_checkpoint_hash` with
  `WITNESS_EQUIVOCATION`.
- Identical checkpoints at the same `(tree_size, epoch)` are permitted;
  different tree sizes or epochs are not equivocation.

## 4. Adversarial analysis

- **A1 — Pointer SSRF to loopback/metadata/private address.** Stopping
  property: private/loopback resolution denied before dial; `http://`,
  localhost, and metadata host names rejected; tests assert
  `RECEIPT_ORIGIN_DENIED`.
- **A2 — DNS rebinding between validation and connect.** Stopping property:
  resolve once, validate all addresses, dial pinned IP with Host/SNI bound to
  the allowlisted hostname.
- **A3 — Origin returns a different receipt with valid signature.** Stopping
  property: ref SHA-256 and receipt id are both checked; mismatch returns
  `RECEIPT_DIGEST_MISMATCH` / `RECEIPT_REF_INVALID`.
- **A4 — Redirect from allowlisted origin to internal host.** Stopping
  property: redirects refused; non-200 (including 3xx) fails closed.
- **A5 — Conflicting full receipt and ref headers.** Stopping property:
  both present fails closed `RECEIPT_REF_INVALID`.
- **A6 — Compromised previous key after rotation.** Stopping property:
  `revoked_key_ids` rejects immediately with `KEY_REVOKED`, overriding grace.
- **A7 — Old key used beyond grace window.** Stopping property:
  `issued_at_ms > valid_until_ms` fails `KEY_GRACE_EXPIRED`; tampering with
  `previous_keys` invalidates the bundle signature.
- **A8 — Self-revoked current key bundle.** Stopping property: verification
  fails `KEY_REVOKED` even though the signature verifies.
- **A9 — Two valid conflicting checkpoints at same tree size/epoch.** Stopping
  property: set verifier rejects `WITNESS_EQUIVOCATION`; invalid bundle still
  rejected before equivocation.
- **C1 — Concurrent serve receipt lookups/eviction.** Stopping property:
  receipt index protected by mutex; race tests run `go test -race`.
- **C2 — Bounded retention under load.** Stopping property: index capped at
  256 entries with TTL eviction; malformed ids rejected before map lookup.

## 5. Acceptance tests

- Go: `go test -race ./...`; `TestReceiptRefFormatParseAndRejections`,
  `TestClearingMiddlewareResolvesReceiptRefPinnedOrigin`,
  `TestServeCompactReceiptPointers`,
  `TestTrustBundleKeyRotationGraceAndRevocation`,
  `TestCheckpointEquivocationDetection`, golden vector test.
- Rust: `cargo test --locked` in all three crates; `phase2_vectors_*` test in
  `rail-sdk/tests/middleware.rs`.
- Node: `npm test`; phase2 vector test for rotation/revocation/equivocation
  and pointer resolution tests.
- Blackbox: `bash tools/blackbox/gateway_seal.sh`; governance validators and
  `rail-gate verify`.

## 6. Residual risks

- **Rust live HTTPS pointer fetch is `BLOCKED`:** `rail-sdk` is
  zero-dependency and has no TLS client; `verify_parts` fails closed with
  `RECEIPT_ORIGIN_DENIED` on `Rail-Receipt-Ref`, while
  `verify_parts_with_resolved_receipt` verifies a caller-supplied receipt
  after allowlist/digest/id checks. Unblock: add a reviewed TLS dependency or
  a caller-injected fetch adapter with pinned-origin tests.
- Pointer resolution fetches synchronously inside the middleware request path
  with a 3-second timeout; a slow origin adds latency. Caching is left to the
  caller.
- Receipt retention is in-memory per serve process (256 entries, 5 minutes);
  restart loses pointer targets (clients fall back to full receipt mode).
- Revocation is only as fresh as the signed trust bundle; offline verifiers
  must refresh bundles to learn of compromise.
- Equivocation detection operates on the checkpoint set supplied to the
  verifier; collecting checkpoints from multiple witnesses/log views is the
  caller's responsibility.
- Bounded fuzz/benchmark runs are not universal proofs.
