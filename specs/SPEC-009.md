# SPEC-009 — Two-Sided Cryptographic Clearing Network

- **Spec ID:** SPEC-009
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-25
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-007.md` — `sha256:73f331475fd23ab4c950813bdc799122736c7d59483e87d350f06f5603a63aaa`, FROZEN (v2.2.0); `specs/SPEC-008.md` — `sha256:5af231249c4c0e1ff85bc7fdb28911007885d8f31552216ff8c7482dd01bc1fd`, FROZEN (v1.2.0)
- **Freeze rule:** Frozen on 2026-12-25 in `GATE-0015`; the frozen content hash is recorded in `RESULT-0015`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope, non-goals, invariants

This specification turns Rail from a standalone execution binary into a
two-sided cryptographic clearing network between agents (the producers of
mediated egress mutations) and downstream APIs, auditors, and insurers (the
consumers of offline proof). It defines:

1. A request-bound clearing handshake (`§3`) that binds every outgoing egress
   mutation to the exact canonical HTTP request metadata, headers digest,
   content digest, policy hash, attestation result, escrow approval, and
   receipt-chain action digest inside a signed clearing receipt attached to
   the outgoing request (`I1`, `I3`, `I4`).
2. Zero-friction downstream verifier middleware for Go (`net/http`),
   TypeScript/Node.js (Express/Fastify/Hono-style and Fetch), and Rust
   (Tower/Axum/Actix-compatible parts) that verifies hybrid classical +
   post-quantum receipts, attestation level, policy hash, escrow approval,
   and replay windows offline (`I4`, `I5`).
3. A signed, cacheable public trust-bundle discovery endpoint on `rail serve`
   publishing log keys, witness epoch key history, policy hash, attestation
   root policy, and escrow approvers (`I4`, `I5`).
4. Self-contained Clearing Proof Bundles exported by `rail serve` and
   verified offline by `rail verify bundle`, plus `rail verify trust-bundle`
   and `rail proof export` (`I4`).
5. Additional adoption and forensic wedges: per-receipt replay protection,
   request-bound human escrow approval for egress, trust-bundle pinning and
   ETag/304 caching, and discovery metadata advertising clearing endpoints.

Non-goals: live platform collateral retrieval (Intel PCS / AMD KDS),
centralized revocation, payment rail settlement, and workload-side receipt
signing. Receipts prove authorization by the Rail clearing node under the
trusted keys published in the trust bundle; they do not prove that a
downstream API executed its own business logic.

Invariants served: **I1** (no raw secret enters the clearing statement or
downstream verifier), **I2** (canonical digests and header attachment are
deterministic and allocation-bounded on the egress hot path), **I3**
(idempotency keys, fencing tokens, escrow approval, and replay windows make
replay across modified payloads fail closed), **I4** (request-bound receipts
plus inclusion proofs, witness checkpoints, and proof bundles are verifiable
offline), **I5** (Go, Rust, and Node.js verify the same vectors with zero
third-party dependencies).

## 2. Threat model delta and assumptions

New assets: the binding between an outgoing HTTP request and its
authorization; the trust bundle and its key history; escrow approval
signatures; the replay cache; proof bundles exported to auditors.

New attackers:

- A malicious downstream or on-path proxy that alters the body, path, method,
  headers, or host after Rail signs the request.
- A workload or client that supplies forged `Rail-*`, `Content-Digest`, or
  `X-Rail-Approval` headers to spoof authorization or bypass policy.
- A replayer that resubmits an identical authorized request or reuses an
  idempotency key with a different binding.
- A trust-bundle rollback attacker that serves an older witness epoch or an
  older log key.
- An auditor or insurer that receives a tampered proof bundle.

Assumptions: the log Ed25519 key (and ML-DSA-65 key when published) is
trusted by the downstream verifier; witness keys in the trust bundle are
independent; the downstream verifier's clock is monotonic enough for the
configured replay window; TLS protects transport but is not relied upon for
receipt integrity.

## 3. Wire and memory layouts

### 3.1 Canonical request binding (`RAILREQ1`)

All integers are little-endian. The fixed 96-byte header is:

| Offset | Size | Field |
|--------|------|-------|
| 0 | 8 | magic `RAILREQ1` |
| 8 | 1 | version `1` |
| 9 | 1 | flags `0` |
| 10 | 1 | method (`1` GET, `2` POST, `3` PUT, `4` PATCH, `5` DELETE) |
| 11 | 1 | scheme (`1` = https) |
| 12 | 2 | port (u16, non-zero) |
| 14 | 2 | reserved zero |
| 16 | 2 | host length (1..253) |
| 18 | 2 | path length (1..2048) |
| 20 | 8 | body length (u64, ≤ 16 MiB) |
| 28 | 4 | reserved zero |
| 32 | 32 | headers digest |
| 64 | 32 | content digest (`SHA-256(body)`) |
| 96 | host length | host bytes |
| .. | path length | path bytes (path plus query) |

`RequestBindingDigest = SHA-256("RAIL-REQBIND-V1" || RAILREQ1 bytes)`.
`HeadersDigest = SHA-256("RAIL-REQHDR-V1" || entries)` where entries are the
non-excluded headers sorted by lowercase name then trimmed value; each entry
is `u16le(name_len) || u16le(value_len) || name || value`. Excluded headers
(case-insensitive): `host`, `content-length`, `connection`, `keep-alive`,
`proxy-authenticate`, `proxy-authorization`, `proxy-connection`, `te`,
`trailer`, `transfer-encoding`, `upgrade`, `cookie`, `set-cookie`,
`www-authenticate`, `content-digest`, `x-rail-approval`, any `rail-*`
header, and the credential header named in the clearing statement. Header
names and values MUST be ASCII 0x20..0x7E, names ≤ 64 bytes, values ≤ 1024
bytes, at most 128 entries. Any violation fails closed with
`EGRESS_REQUEST_INVALID` / `CLEARING_DENIED`.

### 3.2 Clearing statement (canonical CBOR)

A deterministic CBOR array of exactly 24 items:

| Index | Field | Type |
|-------|-------|------|
| 0 | version | uint = 1 |
| 1 | resource_id | uint > 0 |
| 2 | method | uint 1..5 |
| 3 | scheme | uint = 1 |
| 4 | host | tstr |
| 5 | port | uint 1..65535 |
| 6 | path | tstr |
| 7 | headers_digest | bstr 32 |
| 8 | content_digest | bstr 32 |
| 9 | body_len | uint |
| 10 | action_digest | bstr 32 |
| 11 | policy_hash | bstr 32 |
| 12 | workload_id | bstr 16 |
| 13 | idempotency_key | bstr 16 |
| 14 | fencing_token | uint > 0 |
| 15 | policy_epoch | uint > 0 |
| 16 | authority_epoch | uint > 0 |
| 17 | attestation_level | uint 0 (software) or 1 (hardware) |
| 18 | attestation_measurement | bstr 32 |
| 19 | attestation_result_digest | bstr 32 |
| 20 | credential_header | tstr (lowercase, valid header token) |
| 21 | escrow_approval_digest | bstr 32 (zero when absent) |
| 22 | request_digest | bstr 32 |
| 23 | request_binding_digest | bstr 32 |

The encoded statement MUST be ≤ 1024 bytes. Decoders MUST reject wrong
lengths, non-preferred CBOR integers, trailing bytes, out-of-range fields,
invalid hosts/paths, and any non-canonical re-encoding.

### 3.3 Clearing receipt

The clearing receipt is a COSE_Sign1 (tag 18) with a protected header map
`{1: alg}` (`-19` Ed25519 or `-8` EdDSA), an empty unprotected map `{}`, an
embedded payload equal to the canonical clearing statement bytes, and a
64-byte Ed25519 signature over the standard `Sig_structure`
`["Signature1", protected, h'', payload]`. A hybrid receipt is tag `399`
over `[bstr(Ed25519 COSE_Sign1), bstr(ML-DSA-65 COSE_Sign1)]`; both receipts
MUST embed byte-identical statements; the ML-DSA-65 receipt uses alg `-49`
and a 3309-byte signature. Receipts MUST be ≤ 16384 bytes. Verifiers MUST
reject: single ML-DSA-65 receipts, algorithm mismatches, proof/payload
mismatches, invalid signatures, hybrid receipts without an ML-DSA key, and
classical receipts when `requireHybrid` is set or when the trust bundle
publishes an ML-DSA-65 key and classical downgrade is not explicitly
allowed.

### 3.4 Outgoing headers and escrow approval

When an agent egress call commits, Rail MUST attach to the upstream request:

- `Rail-Clearing-Receipt: <unpadded base64url(clearing receipt)>` (value
  ≤ 8192 bytes).
- `Content-Digest: sha-256=:<standard base64(SHA-256(body))>:` per RFC 9530.

The headers are carried in the in-process `EgressRequest.Clearing` field and
are never serialized in `RAILJIT1`/`RAILSTR1` frames. Untrusted callers MUST
be rejected (`EGRESS_REQUEST_INVALID`) if they supply any `rail-*` header,
`Content-Digest`, or `X-Rail-Approval`; the proxy MUST strip those headers
from inbound requests before policy evaluation and forwarding. The transport
allows at most `EgressMaxHeaders + 2` headers and 8192-byte values only for
`Rail-Clearing-Receipt` and `Content-Digest`.

For a policy rule with `require_escrow`, egress MUST require a valid 192-byte
`RAILAPR1` Approval signed by the configured escrow approver, bound to the
request digest, idempotency key, fencing token, policy epoch, authority
epoch, and an unexpired tick. The approval is supplied as
`X-Rail-Approval: <hex>` on the gateway/proxy request, is stripped before
forwarding, and its SHA-256 digest is stored in the statement's
`escrow_approval_digest`. Missing approval fails with `ESCROW_REQUIRED`;
invalid/expired approval fails with `APPROVAL_INVALID`/`APPROVAL_EXPIRED`.
When a policy does not require escrow, a valid approval MAY still be
attached; an invalid supplied approval MUST fail closed.

### 3.5 Trust bundle (`/.well-known/rail-trust-bundle.json`)

A JSON object with fields: `version` (1), `issuer`, `log_public_key` (64
hex), `mldsa65_public_key` (3904 hex or empty), `policy_hash` (64 hex),
`credential_header`, `witness_epochs` (non-empty array of `{epoch, quorum,
config_hash, start_sequence, witness_public_keys}`), `attestation`
(`{levels, measurements, providers}`), `escrow` (`{required, approvers}`),
`updated_tick`, `next_update_tick`, `signature` (128 hex), and optional
`mldsa65_signature` (6618 hex). Witness `config_hash` MUST equal
`SHA-256("RAIL-WITNESS-EPOCH-V1" || LE64(epoch) || LE32(len(pubs)) || pubs)`.
The signed message is `"RAIL-TRUST-BUNDLE-V1" || canonicalJSON(payload)`
where payload is the object without `signature` and `mldsa65_signature`,
canonical JSON sorts object keys, uses no whitespace, and emits integers as
decimal. Every array field MUST be encoded as an array (never `null`).
Verification MUST check the Ed25519 signature with the pinned log key (or
the bundle key when unpinned), the optional ML-DSA-65 signature when
`mldsa65_public_key` is non-empty, key lengths, epoch ordering, quorum
bounds (2..len), duplicate witnesses, config hashes, and update window.

`rail serve` MUST expose the bundle with `Cache-Control: public, max-age=30`
and `ETag: "sha256:<bundle sha256>"`, answer `If-None-Match` with 304, allow
GET/HEAD only (405 with `Allow: GET` otherwise), and advertise
`trust_bundle_url`, `trust_bundle_sha256`, clearing header names, and
`clearing_version` in the Agent Plugins discovery document.

### 3.6 Clearing proof bundle

A JSON object with `version` (1), `trust_bundle` (embedded JSON object),
`policy` (hex policy bytes), `entry` (hex 10-item receipt entry CBOR),
`inclusion_receipt` (hex COSE/hybrid inclusion receipt), `clearing_receipt`
(hex clearing receipt), `checkpoint_body` (hex), `checkpoint_bundle` (hex),
optional `attestation` (`{level, measurement, nonce, verified_tick,
expires_tick, evidence_digest, result_digest, evidence?, public_key?,
provider?}`), and optional `escrow_approval` (hex 192-byte approval). Max
bundle size 32 MiB.

Verification MUST, offline and fail-closed:

1. Verify the embedded trust bundle (optional pinned Ed25519 / ML-DSA keys)
   and enforce hybrid receipts when the bundle carries an ML-DSA key.
2. Verify the clearing receipt and require `credential_header` to match the
   trust bundle.
3. Decode the entry and require action digest, idempotency key, fencing
   token, policy hash, and authority epoch to equal the clearing statement;
   require trust `policy_hash` to equal both.
4. Verify the inclusion receipt (hybrid when the bundle carries ML-DSA) and
   require `leaf_index + 1 == entry.sequence`.
5. Verify the checkpoint body against the inclusion tree size and root, and
   verify the checkpoint bundle quorum using the witness keys of the body's
   epoch (`epoch 0` means 1).
6. Parse the policy bytes, require `PolicyHash(policy)` to equal the entry
   policy hash, require the resource rule to exist, allow the op bit for the
   statement method, and pass `CheckRuleConstraints`; determine
   `escrow_required` from the rule flags.
7. Require attestation level and measurement to be allowed by the trust
   bundle; if an attestation block is present, recompute
   `AttestationResultDigest` from the statement workload, measurement, nonce,
   ticks, evidence digest, and level and require equality; for software
   attestation require evidence and public key, verify the evidence
   signature and its binding fields; for hardware attestation verify the
   evidence digest when evidence is present (provider collateral remains an
   operator-pinned trust decision).
8. If `escrow_approval` is present, verify its signature against a trusted
   escrow approver, its binding fields, and its digest; if the statement
   digest is non-zero the approval MUST be present; if the policy requires
   escrow the approval MUST be valid.

### 3.7 Verifier middleware and replay guard

Go (`core.ClearingMiddleware(cfg, next)`), Node.js
(`@rail-fabric/sdk/clearing`: `createClearingMiddleware` for Express/Fastify/
Hono-style handlers and `withRailClearing` for Fetch), and Rust
(`rail-sdk::middleware::ClearingVerifier::verify_parts` /
`verify_header_map`) MUST verify: receipt presence, hybrid policy, content
digest, request line, headers digest, request binding digest, policy hash,
attestation level/measurement, escrow requirement, and replay state. On
failure they MUST respond with a JSON `{ "error": "<CODE>" }` and status:
401 for `RECEIPT_UNAVAILABLE`, 409 for `REPLAY_DETECTED` /
`IDEMPOTENCY_CONFLICT`, 413 for `RESOURCE_EXHAUSTED`, 400 for malformed
input, and 403 for all other denials. Replay state is keyed by the 16-byte
idempotency key with the request binding digest and receipt id; an identical
replay within the window fails with `REPLAY_DETECTED`, a different binding
or receipt with the same key fails with `IDEMPOTENCY_CONFLICT`, and the
cache is bounded (8192 entries; full cache fails closed). A negative/zero
window disables caching only when explicitly configured.

## 4. State machines

Clearing egress: `IDLE → ATTESTED → APPROVED? → SIGNED → DURABLE → SENT →
COMMITTED`. Missing attestation, missing/invalid approval for an escrow rule,
signing failure, or header validation failure MUST stop before lease
issuance or before any upstream effect. A replay cache entry moves
`ABSENT → PRESENT(unexpired) → EXPIRED/EVICTED`; only the first verification
of a `(idempotency_key, binding, receipt_id)` triple is admitted.

Proof export: `REQUESTED → ENTRY_FOUND? → CHECKPOINTED → BUNDLED → SERVED`.
Unknown sequence → 404; checkpoint/quorum/tree mismatch → 409; no state
mutation occurs on failure.

## 5. Failure semantics

| Condition | Result |
|-----------|--------|
| Missing/malformed clearing headers | `RECEIPT_UNAVAILABLE` (401) / `RECEIPT_MALFORMED` |
| Content digest or body length mismatch | `CONTENT_DIGEST_INVALID` / `RECEIPT_ROOT_MISMATCH` |
| Request line/header binding mismatch | `CLEARING_DENIED` |
| Invalid signature or wrong key | `RECEIPT_SIGNATURE_INVALID` |
| Hybrid required but classical supplied | `HYBRID_REQUIRED` |
| Policy hash mismatch | `POLICY_HASH_MISMATCH` |
| Untrusted attestation level/measurement | `ATTESTATION_REQUIRED` / `ATTESTATION_INVALID` |
| Escrow approval missing/invalid/expired | `ESCROW_REQUIRED` / `APPROVAL_INVALID` / `APPROVAL_EXPIRED` |
| Replay / idempotency conflict | `REPLAY_DETECTED` (409) / `IDEMPOTENCY_CONFLICT` (409) |
| Proof bundle missing artifact/checkpoint/witness quorum | `INVALID_ARGUMENT` / `CHECKPOINT_INVALID` / `CHECKPOINT_NO_QUORUM` |
| Tampered trust bundle/proof/policy | `RECEIPT_SIGNATURE_INVALID` / `POLICY_HASH_MISMATCH` |

## 6. Concurrency model

The egress hot path computes canonical digests, builds the statement, and
signs before lease issuance; no locks beyond existing pipeline/custodian
boundaries are added. The clearing signer reads immutable key material under
the receipt-log mutex and releases it before signing. Middleware replay state
is protected by a mutex in Go and Rust and a single-threaded map in Node.js;
cache capacity is bounded and full caches deny. Proof export checkpoints the
log and then takes an inclusion proof; if the log advances between the two,
export fails closed with `CHECKPOINT_INVALID` rather than serving a
mismatched bundle. Trust bundle construction is cached under a mutex.

## 7. Substrate interfaces and declarations

Clearing verification is pure computation over bytes and requires no
syscalls, no network, and no third-party dependencies in Go, Rust, or Node.js
(Node uses built-in `crypto` and the existing pure-JS ML-DSA-65 verifier).
The egress attachment rides existing `EgressSender`/`StreamingSender`
transports and therefore inherits their host pinning, redirect blocking, and
TLS guarantees. `rail serve` exposes the trust bundle and proof export over
the existing HTTP listener with the same timeouts and graceful shutdown.

## 8. Budgets and acceptance tests

- Canonical request binding + statement encoding + Ed25519/ML-DSA signing
  occur once per egress mutation and add no heap allocations to denied hot
  paths (`TestDeniedPathsZeroAlloc` remains green).
- Middleware verification is O(body + headers) and bounded: body ≤ 16 MiB,
  headers ≤ 128, receipt ≤ 16 KiB, trust bundle ≤ 64 KiB, proof bundle ≤
  32 MiB.
- Acceptance tests (mapped to invariants):
  - `I1`: statement/headers contain no secret; credential header excluded;
    injected credential is the only sensitive header.
  - `I2`: deterministic statement/receipt/trust-bundle/proof-bundle bytes;
    zero-allocation denied transport paths.
  - `I3`: modified body/header/path/method/host rejected; replay and
    idempotency conflicts rejected; escrow approval binding enforced.
  - `I4`: inclusion receipt + checkpoint + trust bundle + proof bundle
    verified offline in Go, Node.js, and Rust against shared vectors; tamper
    rejection in every component.
  - `I5`: identical cross-language vectors (`TestClearingVectors`, Node
    `clearing_vectors.test.js`, Rust `clearing_vectors.rs`/`middleware.rs`)
    pass with zero external dependencies.

## 9. Compatibility and migration

Existing receipts, checkpoints, policies, egress frames, MCP requests, and
SDK APIs are unchanged. `EgressRequest.Clearing` is in-process only and is
never serialized; existing RAILJIT1/RAILSTR1 decoders remain compatible.
Agent egress calls now attach two extra headers; downstream APIs that do not
verify Rail receipts ignore them, while APIs that adopt the middleware
require them. `rail serve` now persists local witness keys under
`.rail/witness-*.key` when no witness key files are configured, so the
trust bundle always carries a witness epoch; existing workspaces require no
migration. Trust bundles and proof bundles are new versioned JSON formats.

## 10. Gate 1 decision records (2026-12-25)

Criteria written before comparison: invariants first (I1–I5), then
determinism and cross-language verifiability, trusted computing base size,
offline operability, ecosystem compatibility, and migration cost.

1. **Request binding.** Evaluated (a) RFC 9421 HTTP Message Signatures with
   RFC 9530 Content-Digest, (b) a custom binary canonical digest, and (c)
   OAuth DPoP-style bearer proofs. Chosen: a Rail-specific canonical
   `RAILREQ1` digest plus RFC 9530 `Content-Digest` carried in a COSE_Sign1
   receipt. RFC 9421 (`PUBLISHED`, IETF, 2024-02) is expressive but requires
   a component registry and canonicalization choices that vary across
   frameworks; DPoP (`PUBLISHED`, RFC 9449) binds tokens, not payloads.
   `RAILREQ1` is deterministic, cross-language, and composes with RFC 9530.
2. **Receipt format.** Evaluated (a) embedded-payload COSE_Sign1, (b)
   detached COSE payloads, and (c) JWS/JWT. Chosen: embedded-payload
   COSE_Sign1 with tag-399 hybrid Ed25519 + ML-DSA-65, matching existing
   Rail receipts (`PUBLISHED`, RFC 9052/9942) and verified by the existing
   Go/Rust/Node primitives.
3. **Trust discovery.** Evaluated (a) signed canonical-JSON trust bundle,
   (b) IETF SCITT transparency service APIs (`PUBLISHED`,
   draft-ietf-scitt-scrapi-11, 2026), and (c) static operator config.
   Chosen: signed cacheable JSON bundle with witness epoch history; SCITT is
   a broader registry protocol requiring service infrastructure, while a
   signed bundle is offline-verifiable with zero coupling and can later be
   mirrored into a SCITT service.
4. **Proof bundle.** Evaluated (a) self-contained JSON with raw artifacts,
   (b) a PDF/claim narrative, and (c) a live API query. Chosen: (a) because
   auditors and insurers can verify it offline with the same Go/Rust/Node
   verifiers and no live Rail node.
5. **Middleware shape.** Evaluated (a) framework-neutral verifier core with
   thin adapters, (b) separate per-framework packages, and (c) an external
   reverse proxy only. Chosen: (a) zero dependencies, one-line adoption in
   Go `net/http`, Node Express/Fetch, and Rust framework parts.
6. **Adoption wedges.** Chosen beyond the four primary capabilities: replay
   guard, request-bound escrow approval, trust-bundle pinning/ETag caching,
   and CLI proof export/offline verification (`PUBLISHED` context: 2026
   agent-security incidents and enterprise procurement/insurance demand
   verifiable audit evidence; MCP 2026-07-28 stateless enterprise
   authorization; Agent Plugins 1.0 discovery).

## 11. Gate 2 attack register (delta)

| ID | Attack | Neutralization | Test |
|----|--------|----------------|------|
| A21 | Modify body or header after Rail signs the request | Content digest + canonical headers digest + request binding digest recomputed by middleware | `TestClearingRequestBindingAndHeaders`, `TestClearingMiddlewareVerifiesAndRejects` |
| A22 | Replay an authorized request or reuse an idempotency key with a different payload | Replay guard keyed by idempotency key with binding/receipt id; conflict vs replay codes | `TestClearingMiddlewareVerifiesAndRejects`, Node/Rust middleware tests |
| A23 | Spoof `Rail-Clearing-Receipt`, `Content-Digest`, or `X-Rail-Approval` headers from the client | Reserved headers rejected by egress validation, stripped by proxy, overwritten by Rail; transport allows only the two Rail headers | `TestClearingHeaderSpoofingStrippedByProxy`, `TestClearingRequestBindingAndHeaders` |
| A24 | Downgrade a hybrid receipt to classical when the trust bundle publishes ML-DSA | Hybrid required by default when trust carries ML-DSA; explicit downgrade flag only | `TestClearingReceiptEd25519AndHybrid`, Node/Rust middleware tests |
| A25 | Tamper the trust bundle or roll back keys | Signed canonical JSON over log + ML-DSA; pinned key comparison; epoch config hash and ordering validation | `TestClearingVectors`, `TestClearingMiddlewareVerifiesAndRejects`, Node/Rust trust tests |
| A26 | Tamper proof bundle policy, entry, inclusion, checkpoint, attestation, or approval | Independent re-verification of every binding and signature; pinned keys; strict JSON | `TestClearingEscrowApprovalAndProofBundle` |
| A27 | Escrow approval replay across a different request | Approval binds request digest, idempotency key, fencing token, epochs, expiry; digest bound in statement | `TestClearingEscrowApprovalAndProofBundle` |
| A28 | Exhaust replay cache or send oversized bodies/headers | Bounded 8192-entry cache denies when full; 16 MiB body cap; strict header/receipt limits | `TestGate0015ClearingMutationHarness`, middleware tests |
| A29 | Cross-language divergence hides a verification bug | Shared Go-generated vectors verified by Go, Node, and Rust with identical field expectations | `TestClearingVectors`, `clearing_vectors.test.js`, `clearing_vectors.rs` |
| A30 | Forged `Content-Digest` with a valid-looking base64 value | Strict RFC 9530 single-value parse and byte equality against SHA-256(body) and statement | `TestClearingRequestBindingAndHeaders` |

Concurrency/distribution failures:

- C11: Log advances between checkpoint and inclusion proof during proof
  export → export fails closed with `CHECKPOINT_INVALID` instead of serving a
  mismatched bundle (`exportProof`).
- C12: Concurrent egress calls share clearing signer key material → signer
  reads key under lock and signs without holding locks; statements are
  request-local (`SignClearing`).
- C13: Replay cache contention under concurrent verification → mutex-protected
  map with expiry purge and fail-closed full-cache denial (Go/Rust/Node).
- C14: Proxy forwards client-supplied clearing headers to upstream or strips
  only one casing → case-insensitive reserved-header filtering in
  `proxyRequestHeaders` and transport validation.

## 12. Residual risks

- Offline verification trusts the log key and witness keys pinned in the
  trust bundle; trust-bundle distribution (DNS/TLS) is out of scope.
- Hardware attestation evidence is bound by digest/level/measurement in
  proof bundles; live platform collateral (Intel PCS, AMD KDS) is not
  fetched offline.
- Replay caches are per verifier instance; horizontally scaled downstream
  services need sticky routing or a shared idempotency store for global
  replay prevention.
- ML-DSA-65 verification in Node.js is pure JavaScript and slower than
  native code; hybrid receipts are ~4.2 KiB and require 8192-byte Rail
  header support.
- Linux runtime probes remain CI-verified only on Windows hosts.
