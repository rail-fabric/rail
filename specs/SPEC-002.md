# SPEC-002 — Rail Core Execution and Clearing Narrow Waist: Wire Framing, Deterministic Policy, Mutation Authority, and Offline Clearing Receipts

- **Spec ID:** SPEC-002
- **Status:** FROZEN
- **Version:** 2.1.0
- **Date:** 2026-12-24
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Freeze rule:** v1.0.0 frozen on 2026-12-23 in `GATE-0006` (hash `sha256:2455a48d3f425d4f0111fd198832299670995822d0eee01e712e28dc2893a901`). Amended and refrozen as v2.0.0 on 2026-12-24 in `GATE-0011`; amended and refrozen as v2.1.0 on 2026-12-24 in `GATE-0012`. The frozen content hash is recorded in `RESULT-0012`. Any further change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope, non-goals, and invariants

### 1.1 Purpose

This specification defines the first Rail runtime core after the gatekeeper: the narrow waist through which every workload action passes and every clearing outcome is proven. It fixes, before implementation:

1. canonical wire formats for `ActionEnvelope`, `MutationLease`, `ClearingReceipt`, receipt entries, checkpoints, compiled policy, and approvals;
2. a pure deterministic Decision Kernel for policy, spend, rate, epoch, and lease evaluation with zero steady-state heap allocation;
3. a deterministic Mutation Authority for monotonic per-resource fencing, 128-bit idempotency, authority leases, escrow, approval binding, crash recovery, and bounded backpressure;
4. an offline-verifiable Receipt Log using RFC 9162 Merkle trees, RFC 9942 COSE receipts, RFC 9052 COSE_Sign1 signatures, and 2-of-3 witness checkpoints;
5. substrate capability traits and refusal semantics so that bare metal, microVMs, enclaves, Wasm, edge workers, and native JS/TS/Rust adapters cannot silently weaken I1–I4.

### 1.2 In scope

- Go 1.26.3 standard-library-only implementation under `core/` (zero external modules) selected in Gate 1.
- Strict deterministic CBOR subset codec for the exact receipt and checkpoint structures, with rejection of non-canonical encodings.
- Fixed-width little-endian layouts for `ActionEnvelope`, `DecisionRequest`, `DecisionResponse`, `MutationLease`, `Approval`, and compiled policy.
- Property, fuzz, adversarial, model-check, latency, allocation, stack, memory, and throughput evidence for B1, B2, B5, B6, B7, and B12.
- Substrate declarations and refusal tests for the substrate classes in SPEC-000 §5.7.

### 1.3 Non-goals

- No Secret Custodian, upstream credential use, hardware attestation verifier, TEE/microVM runtime, or production network server is implemented here.
- No durable filesystem `fsync` backend is implemented here; the Receipt Log defines the durable append interface and enforces bounded queue and witness-quorum behavior in memory. A substrate adapter MUST provide the durable sink.
- No ML-DSA-65 signing or verification is enabled in v1. The algorithm identifier `-49` is reserved in the suite registry and rejected fail-closed; enabling it requires the dual-signature transition and amendment defined in SPEC-000 §6.4 and §12.
- No custom cryptography, hash function, or policy language is introduced. SHA-256 and Ed25519 come from Go's standard library (`crypto/sha256`, `crypto/ed25519`). CBOR is a strict canonical subset of RFC 8949, not a cryptographic primitive.
- Hardware side channels, physical attacks, denial of service availability, and compromise of signing keys or two of three witnesses remain out of scope per SPEC-000 §2.5.

### 1.4 Invariants served

| ID | How this change serves it | Budgets |
|----|--------------------------|---------|
| I1 | The core never accepts, stores, or returns raw secret bytes. `ActionEnvelope`, `MutationLease`, `ClearingReceipt`, policy, and state contain only digests, identifiers, amounts, epochs, and opaque handles. The Secret Custodian boundary is an interface, not a shared-memory buffer. | B2, B5 |
| I2 | The decision path is a pure function of canonical bytes and an immutable pinned snapshot; no wall clock, RNG, network, floating point, map iteration, or heap allocation is permitted. | B1, B2, B12 |
| I3 | Mutations carry monotonic 64-bit fencing, 128-bit idempotency, authority epochs, leases, and signed escrow approvals; malformed, stale, replayed, reordered, or unauthorized mutations fail closed. | B5, B6 |
| I4 | Every committed action has a canonical CBOR receipt entry in an RFC 9162 Merkle log, a COSE_Sign1 receipt with inclusion proof, and witness-quorum checkpoints verifiable offline. | B7 |
| I5 | Wire formats are language-neutral fixed binary and deterministic CBOR; the substrate package declares enforced, inherited, and unavailable capabilities and refuses unsupported workloads. | B2, B7 |

## 2. Threat model delta and assumptions

### 2.1 Assets and attacker delta

Protected assets are AS-2 (policy state), AS-3 (mutation order), AS-4 (receipt log), AS-5 (governance artifacts), and the signing keys used for leases, receipts, checkpoints, and approvals. The attacker models are AM-WORKLOAD, AM-HOST, AM-CLOCK, AM-CRASH, AM-SUPPLY, and AM-LOG from SPEC-000 §2.2. The attacker can submit arbitrary bytes as an `ActionEnvelope`, `MutationLease`, `ClearingReceipt`, approval, or checkpoint, can pause, replay, reorder, duplicate, truncate, and mutate inputs, and can crash the process between any two instructions.

### 2.2 TCB

The TCB for this core is: Go 1.26.3 toolchain and standard library (`crypto/sha256`, `crypto/ed25519`, `sync/atomic`); the operating system and monotonic tick source supplied by the substrate adapter; the compiled policy and pinned state snapshot; the authority, log, and witness private keys and their registered public keys; and the human administrators who configure them. Candidate wire bytes and all derived fields are untrusted data.

### 2.3 Assumptions and explicit out-of-scope

- SHA-256 is collision-resistant and second-preimage-resistant for the receipt horizon (`PUBLISHED`: FIPS 180-4, RFC 9162; live search 2026-12-23 found no practical break).
- Ed25519 is implemented by Go's standard library and is used with RFC 8032 semantics (`PUBLISHED`: RFC 8032, RFC 9864, RFC 9052).
- RFC 9942 COSE Receipts (June 2026), RFC 9943 SCITT, RFC 9052 COSE_Sign1, and RFC 8949 core deterministic CBOR define the receipt structures (`PUBLISHED`; Appendix A).
- The authority has one logical writer per authority epoch; leadership changes require quorum outside this module. A stale leader is stopped by fencing at the resource and by epoch checks.
- Logical tick unit is 1 ms. Safety uses monotonic logical ticks and authority epochs, never wall-clock time. Clock skew is assumed bounded by 250 ms only for operational refresh, never for safety.
- Compromise of the Go toolchain, OS, signing keys, or two of three witnesses is out of scope. Hardware side channels are out of scope.

## 3. Exact wire and memory layouts

### 3.1 Conventions

- Fixed-width fields are little-endian. `u8`, `u16`, `u32`, `u64`, `i64` are exact-width two's-complement integers.
- Fixed structs have no implicit padding; every reserved field MUST be zero and is rejected if nonzero. Struct sizes and field offsets are normative.
- Bounds are enforced before allocation or copying: `ActionEnvelope` ≤ 4096 bytes; `DecisionRequest` 128 bytes; `DecisionResponse` 80 bytes; `MutationLease` 256 bytes; `Approval` 192 bytes; compiled policy ≤ 64 KiB (exact maximum 3,136 bytes for 64 rules); receipt entry ≤ 256 bytes; receipt proof path ≤ 64 hashes; `ClearingReceipt` typical ≤ 4096 bytes, hard cap 65,536 bytes; checkpoint body ≤ 512 bytes.
- CBOR uses RFC 8949 §4.2.1 core deterministic encoding: preferred shortest integer/length encoding, definite lengths only, map keys sorted in bytewise lexicographic order of their deterministic encodings, no duplicate keys, no indefinite-length items, no floating-point items, no simple values other than `null`, no tags other than COSE tag 18, and no trailing bytes. Unknown or malformed items are rejected before use.
- Domain separators are exact ASCII byte strings:
  - `action_digest = SHA-256("RAIL-ACTION-V1" || ActionEnvelope bytes)`
  - `policy_hash = SHA-256("RAIL-POLICY-V1" || CompiledPolicy bytes)`
  - lease signature input = `"RAIL-LEASE-V1" || MutationLease[0:192]`
  - approval signature input = `"RAIL-APPROVAL-V1" || Approval[0:128]`
  - checkpoint previous hash = `SHA-256("RAIL-CHECKPOINT-V1" || previous checkpoint body bytes)`, zero32 for genesis
  - receipt entry `prev_entry_hash` = previous entry leaf hash (`SHA-256(0x00 || previous entry CBOR)`), zero32 for sequence 1
  - decision digest = `SHA-256(DecisionResponse bytes)`.

### 3.2 ActionEnvelope

`ActionEnvelope` is a fixed header followed by the SPEC-000 §6.2 `DecisionRequest` and a bounded payload. Total length is `144 + payload_len`, with `0 ≤ payload_len ≤ 3952`, so the whole request is ≤ 4096 bytes.

| Offset | Size | Field | Type | Constraint |
|--------|------|-------|------|------------|
| 0 | 8 | `magic` | bytes[8] | MUST be ASCII `RAILACT1` |
| 8 | 1 | `version` | u8 | MUST be 1 |
| 9 | 1 | `kind` | u8 | MUST be 1 (`ACTION_ENVELOPE`) |
| 10 | 2 | `flags` | u16 | MUST be 0; bits 0–15 reserved |
| 12 | 4 | `total_len` | u32 | MUST equal `144 + payload_len` and be ≤ 4096 |
| 16 | 128 | `request` | bytes[128] | SPEC-000 §6.2 `DecisionRequest` |
| 144 | `payload_len` | `payload` | bytes | `request.payload_len` MUST equal `total_len - 144`; `request.request_digest` MUST equal `SHA-256(payload)` |

`DecisionRequest` field offsets inside the envelope are `16 + SPEC-000 offset`: version 16, opcode 17, flags 18, payload_len 20, policy_epoch 24, fencing_token 32, sequence 40, amount_minor 48, workload_id 56, resource_id 72, idempotency_key 80, request_digest 96, reserved 128..144. The request version MUST be 1; opcode MUST be 1 (`AUTHORIZE_MUTATION`), 2 (`AUTHORIZE_READ`), or 3 (`ESCROW_RELEASE`); request flags bit 0 is `ESCROW_REQUIRED` and bits 1–15 MUST be zero; `fencing_token` MUST be zero unless opcode is 3; `amount_minor` MUST be ≥ 0 for opcodes 1 and 3; request reserved bytes MUST be zero. A non-canonical or inconsistent envelope fails with `MALFORMED`, `UNKNOWN_VERSION`, `UNKNOWN_OPCODE`, `UNKNOWN_FLAG`, `RESERVED_NONZERO`, `PAYLOAD_TOO_LARGE`, `ENVELOPE_TOO_LARGE`, or `REQUEST_DIGEST_MISMATCH`.

### 3.3 DecisionResponse

Exactly SPEC-000 §6.3, 80 bytes: version u8=1 at 0; decision u8 (0 DENY, 1 ALLOW, 2 ESCROW) at 1; reason u16 at 2; reserved u32=0 at 4; policy_epoch u64 at 8; fencing_token u64 at 16; receipt_seq u64 at 24; authority_epoch u64 at 32; request_digest bytes[32] at 40; reserved2 bytes[8]=0 at 72. Reason 0 is valid only with ALLOW; ESCROW uses reason 1 (`ESCROW_REQUIRED`). The Decision Kernel writes fencing_token 0 and receipt_seq 0; the Mutation Authority fills them when it allocates a token or commits a receipt. `decision_digest` is SHA-256 of the final 80 response bytes.

### 3.4 MutationLease

`MutationLease` is exactly 256 bytes.

| Offset | Size | Field | Type | Constraint |
|--------|------|-------|------|------------|
| 0 | 8 | `magic` | bytes[8] | ASCII `RAILLSE1` |
| 8 | 1 | `version` | u8 | 1 |
| 9 | 1 | `kind` | u8 | 1 (`MUTATION_LEASE`) |
| 10 | 2 | `flags` | u16 | bit 0 `ESCROW_RELEASE`; bits 1–15 zero |
| 12 | 2 | `lease_bytes` | u16 | 256 |
| 14 | 2 | `reserved0` | u16 | 0 |
| 16 | 8 | `authority_epoch` | u64 | > 0 |
| 24 | 8 | `policy_epoch` | u64 | > 0 |
| 32 | 8 | `resource_id` | u64 | > 0 |
| 40 | 8 | `fencing_token` | u64 | ≥ 1; strictly monotonic per resource |
| 48 | 8 | `issued_tick` | u64 | logical ms tick |
| 56 | 8 | `expires_tick` | u64 | MUST be > `issued_tick` and ≤ `issued_tick + lease_ttl_ticks` |
| 64 | 16 | `workload_id` | bytes[16] | attested workload identity digest |
| 80 | 16 | `idempotency_key` | bytes[16] | 128-bit key |
| 96 | 32 | `request_digest` | bytes[32] | SHA-256(payload) |
| 128 | 32 | `action_digest` | bytes[32] | SHA-256("RAIL-ACTION-V1" \|\| envelope) |
| 160 | 32 | `approval_digest` | bytes[32] | zero unless flags bit 0; if set, SHA-256 of the 192-byte signed approval |
| 192 | 64 | `signature` | bytes[64] | Ed25519 over `"RAIL-LEASE-V1" \|\| bytes[0:192]` |

Verification rejects any wrong magic, version, kind, flags, reserved, length, zero token, non-increasing tick window, missing/extra fields, or invalid signature. Lease authorization additionally requires `now_tick < expires_tick` and matching policy/authority epoch at the authority.

### 3.5 Approval

`Approval` is exactly 192 bytes: magic ASCII `RAILAPR1` at 0..8; version u8=1 at 8; kind u8=1 at 9; flags u16=0 at 10; approval_bytes u16=192 at 12; reserved0 u16=0 at 14; request_digest bytes[32] at 16; idempotency_key bytes[16] at 48; fencing_token u64 at 64; policy_epoch u64 at 72; authority_epoch u64 at 80; expires_tick u64 at 88; approver_id bytes[16] at 96; reserved1 bytes[16]=0 at 112; signature bytes[64] at 128..192 over `"RAIL-APPROVAL-V1" || bytes[0:128]`. `approval_digest = SHA-256(bytes[0:192])`. An approval is valid only for the exact escrow record: request_digest, idempotency_key, fencing_token, policy_epoch, authority_epoch, and expires_tick must match; the signature must verify under a registered approver key; `now_tick < expires_tick`; and the escrow state must be `ESCROW_PENDING`.

### 3.6 Compiled policy and state snapshot

Compiled policy bytes begin with a 64-byte header: magic `RAILPOL1` at 0..8; version u8=1 at 8; kind u8=1 at 9; flags u16=0 at 10; rule_count u16 (0..64) at 12; header_bytes u16=64 at 14; policy_epoch u64 at 16; authority_epoch u64 at 24; min_policy_epoch u64 at 32 (≤ policy_epoch); lease_ttl_ticks u64 at 40 (1..60000, default 5000); max_escrow_ticks u64 at 48 (1..86400000, default 900000); default_allowed_ops u16 at 56 (bits 0..2 only); reserved bytes[6]=0 at 58..64. Then `rule_count` rules of 48 bytes each: resource_id u64 at 0 (>0); allowed_ops u16 at 8 (bits 0..2); flags u16 at 10 (bit 0 require escrow; bits 1..15 zero); max_amount_minor i64 at 12 (≥0); spend_limit_minor i64 at 20 (≥0); rate_limit u64 at 28; escrow_threshold_minor i64 at 36 (≥0 and ≤ max_amount_minor); reserved u32=0 at 44. Rules MUST be sorted strictly ascending by `resource_id`, with no duplicates. Total bytes = `64 + 48 * rule_count` ≤ 3136; trailing bytes rejected. `policy_hash = SHA-256("RAIL-POLICY-V1" || bytes)`.

The immutable state snapshot contains `policy_epoch`, `authority_epoch`, `min_policy_epoch`, `current_tick`, `lease_expires_tick`, per-rule `spent_minor` and `rate_used`, and a bounded workload table (≤ 16 entries) of `(workload_id, last_sequence)`. The snapshot is published atomically and never mutated after publication.

### 3.7 Receipt entry

A receipt entry is the deterministic CBOR array of exactly 10 items from SPEC-000 §6.4: `[1, prev_entry_hash:bstr32, sequence:uint(1..2^63-1), action_digest:bstr32, decision_digest:bstr32, policy_hash:bstr32, fencing_token:uint(0..2^64-1), idempotency_key:bstr16, authority_epoch:uint, outcome_code:uint(0..5)]`. The canonical encoding is ≤ 256 bytes. `prev_entry_hash` is the previous entry's leaf hash or zero32 for sequence 1. The leaf hash is `SHA-256(0x00 || entry_cbor)`. Decoding rejects non-preferred integers, wrong array length, wrong bstr lengths, out-of-range sequence/outcome (> 5), trailing bytes, and any non-canonical encoding. Outcome code 5 (`EPOCH_CONFIG_CHANGE`) is reserved for in-log witness configuration entries (SPEC-000 §0B, SPEC-007 §3.8).

### 3.8 Merkle tree and proofs

Merkle Tree Hash, inclusion proofs, and consistency proofs follow RFC 9162 §2.1 exactly: empty tree `HASH("")`; leaf `HASH(0x00 || entry)`; interior `HASH(0x01 || left || right)`; split at the largest power of two strictly less than `n`. Inclusion proof path length is at most `ceil(log2(tree_size)) + 1` and at most 64 hashes; leaf index MUST be `< tree_size`; verification requires the accumulator to reach the root and `sn == 0` after consuming the path. Consistency verification requires `0 < old_size < new_size`, a non-empty path after the power-of-two prepend rule, and final `fr == old_root`, `sr == new_root`, and `sn == 0`. Any extra, missing, reordered, or malformed hash fails.

### 3.9 ClearingReceipt (COSE_Sign1)

`ClearingReceipt` is a CBOR tag 18 (`COSE_Sign1`) wrapping a 4-element array `[protected, unprotected, payload, signature]`:

- `protected`: `bstr` containing deterministic CBOR map `{1: alg, 395: 1}`. `alg` is the COSE algorithm integer: `-8` (Ed25519, legacy identifier mandated by SPEC-000 §6.4 and emitted by v1) or `-19` (Ed25519, fully-specified identifier from RFC 9864; accepted as an equivalent suite when suite policy allows). `vds = 1` is `RFC9162_SHA256`. Any other `alg` (including `-49` ML-DSA-65 in v1) fails `ALGORITHM_UNSUPPORTED`; any other `vds` fails `RECEIPT_MALFORMED`.
- `unprotected`: deterministic CBOR map `{396: {-1: [bstr .cbor inclusion_proof_content]}}` for an inclusion receipt, or `{396: {-2: [bstr .cbor consistency_proof_content]}}` for a consistency receipt. Exactly one proof is permitted; extra map keys, proof types, or array elements fail.
- `inclusion_proof_content`: deterministic CBOR array `[tree_size:uint(1..2^63-1), leaf_index:uint(0..tree_size-1), inclusion_path:[+ bstr32]]` with path length ≤ 64.
- `consistency_proof_content`: deterministic CBOR array `[old_size:uint(1..), new_size:uint(old_size+1..2^63-1), consistency_path:[+ bstr32]]` with path length 1..64.
- `payload`: `null` (detached). The signed payload is the 32-byte Merkle root: inclusion root at `tree_size`, or newer root at `new_size` for consistency.
- `signature`: `bstr64` Ed25519 signature over the deterministic CBOR `Sig_structure = ["Signature1", protected_bstr, h'', root_bstr32]` per RFC 9052 §4.4.
- Receipt size MUST be ≤ 65,536 bytes; the v1 Ed25519 typical size is ≤ 4,096 bytes (20-hash proof for a 1,000,000-leaf tree is about 0.8 KiB).
- Verification order for inclusion: strict decode, suite/alg check, proof decode, recompute root from entry leaf hash and path, compare root, then verify signature over root. For consistency: strict decode, suite/alg check, verify signature over newer root first (RFC 9942 §5.3.1), then verify the consistency proof.

### 3.10 Checkpoint and witness bundle

A checkpoint body is deterministic CBOR array `[1, tree_size:uint(1..2^63-1), root_hash:bstr32, log_timestamp:uint, prev_checkpoint_hash:bstr32]`. `log_timestamp` is informational and MUST NOT be used for authorization. The log signature is a tagged COSE_Sign1 with protected map `{1: alg}`, empty unprotected map `{}`, payload `bstr(checkpoint_body_bytes)`, and signature over `Sig_structure = ["Signature1", protected_bstr, h'', checkpoint_body_bytes]`. A `CheckpointBundle` is deterministic CBOR array `[log_signature:bstr, witnesses:[+ bstr]]` where each witness is a tagged COSE_Sign1 over the same body bytes with protected `{1: alg}` and empty unprotected map. Verification requires a valid log signature, at least 2 distinct valid registered witness keys (2-of-3 threshold), no duplicate or unknown witness key, `tree_size` strictly greater than the previous accepted checkpoint, and `prev_checkpoint_hash` equal to the previous body hash or zero32 for genesis. Two valid checkpoints with the same `tree_size` and different `root_hash`, or a regression in `tree_size`, fail `LOG_FORK` / `CHECKPOINT_INVALID`.

### 3.11 Reason codes

`DecisionResponse.reason` uses stable u16 codes: `0 OK`; `1 ESCROW_REQUIRED`; `100 MALFORMED`; `101 UNKNOWN_VERSION`; `102 UNKNOWN_KIND`; `103 UNKNOWN_OPCODE`; `104 UNKNOWN_FLAG`; `105 RESERVED_NONZERO`; `106 PAYLOAD_TOO_LARGE`; `107 ENVELOPE_TOO_LARGE`; `108 REQUEST_DIGEST_MISMATCH`; `109 STALE_EPOCH`; `110 AUTHORITY_EPOCH_MISMATCH`; `111 LEASE_EXPIRED`; `112 SEQUENCE_REPLAY`; `113 RESOURCE_NOT_ALLOWED`; `114 AMOUNT_INVALID`; `115 SPEND_LIMIT_EXCEEDED`; `116 RATE_LIMIT_EXCEEDED`; `117 POLICY_UNAVAILABLE`; `118 POLICY_HASH_MISMATCH`; `119 FENCING_REGRESSION`; `120 IDEMPOTENCY_CONFLICT`; `121 ESCROW_EXPIRED`; `122 ESCROW_INVALID`; `123 ALGORITHM_UNSUPPORTED`; `124 RECEIPT_MALFORMED`; `125 RECEIPT_SIGNATURE_INVALID`; `126 RECEIPT_ROOT_MISMATCH`; `127 RECEIPT_PROOF_INVALID`; `128 CHECKPOINT_INVALID`; `129 CHECKPOINT_NO_QUORUM`; `130 LOG_FORK`; `131 QUEUE_FULL`; `132 RESOURCE_EXHAUSTED`; `133 UNSUPPORTED_SUBSTRATE`. Off-path APIs return the same names as stable string error codes plus ASCII detail; no error path writes state or returns a partial effect.

## 4. State machines

### 4.1 Decision pipeline

| State | Guard | Next on success | Next on failure |
|-------|-------|-----------------|-----------------|
| INIT | Envelope magic/version/kind/flags/length/request reserved valid | PARSE_OK | DENY |
| PARSE_OK | Request version/opcode/flags/payload length valid; digest matches payload | DIGEST_OK | DENY |
| DIGEST_OK | Policy snapshot available; policy/authority epochs match; request epoch equals policy epoch and is not stale | EPOCH_OK | DENY |
| EPOCH_OK | Authority lease not expired; workload known; sequence strictly greater than last accepted | STATE_OK | DENY |
| STATE_OK | Resource rule exists; opcode allowed by rule and policy | RULE_OK | DENY |
| RULE_OK | Amount non-negative and ≤ max; spend and rate limits satisfied | BUDGET_OK | DENY |
| BUDGET_OK | No escrow flag and amount below escrow threshold | ALLOW | ESCROW if required, else DENY |
| ALLOW / ESCROW / DENY | Terminal for the Decision Kernel | none | none |

The Decision Kernel is pure: identical canonical bytes and identical snapshot produce byte-identical 80-byte responses. It never mutates the snapshot or input.

### 4.2 Mutation and escrow states

The mutation lifecycle is SPEC-000 §7.1, with these concrete guards:

- `RECEIVED → DENIED` on any parse/epoch/lease/sequence/idempotency/fencing/policy denial; no state change except an idempotency conflict record if a conflicting key already existed (the existing record is unchanged).
- `RECEIVED → ESCROW_PENDING` requires Decision Kernel result ESCROW; allocates the next strictly monotonic fencing token for the resource; records escrow with `expires_tick = now_tick + escrow_ttl` where `1 ≤ escrow_ttl ≤ max_escrow_ticks` (default 900,000 ticks, max 86,400,000 ticks); updates workload `last_sequence`; stores idempotency state `ESCROW_PENDING`; returns response decision ESCROW, reason 1, fencing_token, receipt_seq 0. No receipt and no effect.
- `ESCROW_PENDING → APPROVED` requires a valid `Approval` bound to request_digest, idempotency_key, fencing_token, policy_epoch, authority_epoch, and expiry; approver key registered; `now_tick < expires_tick`; policy/authority epoch unchanged since escrow. Duplicate identical approval is idempotent; mismatched approval is `ESCROW_INVALID`.
- `ESCROW_PENDING/APPROVED → EXPIRED` when `now_tick ≥ expires_tick`; token remains consumed and is never reused; later approval/release returns `ESCROW_EXPIRED`; no effect.
- `APPROVED → COMMITTED` requires an `ActionEnvelope` with opcode 3, matching idempotency_key, request_digest, workload, resource, amount, policy_epoch, authority_epoch, and fencing_token equal to the escrow token; token MUST still equal the resource's highest accepted token; a durable pre-effect `COMMITTED` receipt append is the linearization point.
- `RECEIVED → COMMITTED` for an ALLOW mutation requires allocated token, idempotency record `PENDING_COMMIT` with request_digest/action_digest, durable pre-effect `COMMITTED` receipt append, then idempotency record `COMMITTED` with response and receipt sequence, resource highest token update, and snapshot publication with updated spend/rate counters and last_sequence.
- `COMMITTED → EFFECT_PENDING` requires the receipt durable append to have completed and the fencing token to be current; `EFFECT_PENDING → UNKNOWN` on crash/ambiguous response; recovery queries upstream and never blind-retries; `COMMITTED → ABORTED` for pre-effect cleanup with no effect.
- Duplicate replay: same idempotency key and same request_digest returns the stored response and receipt sequence with `DUPLICATE_REPLAY` semantics and no new receipt or effect. Same key with different request_digest returns `IDEMPOTENCY_CONFLICT`. Escrow release duplicate after commit returns stored ALLOW response.
- Recovery: idempotency records in `PENDING_COMMIT` are reconciled against the log: if a matching durable entry exists (same idempotency key, action_digest, fencing token), the record becomes `COMMITTED` with the logged sequence; otherwise it becomes `ABORTED` and no effect may start. Escrow records in pre-COMMITTED states become `ABORTED`/`EXPIRED` on recovery and never produce an effect.

### 4.3 Idempotency and fencing

- Idempotency keys are 128-bit; records retain `request_digest`, `action_digest`, state, fencing token, response, receipt sequence, and creation tick for at least `max(86,400,000 ticks, 2 × max_retry_window_ticks)`; default retention is 86,400,000 ticks (24 h) with maximum retry window 43,200,000 ticks (12 h). Records are purged only after retention and only in terminal state. Table capacity is bounded (default 4,096); a full table fails closed with `RESOURCE_EXHAUSTED`.
- Fencing tokens are unsigned 64-bit, allocated per resource as `highest + 1`; token 0 is never allocated; overflow at `2^64 - 1` fails `FENCING_EXHAUSTED`; tokens are never reused, including after denial or expiry. Any request token ≤ highest is rejected as `FENCING_REGRESSION`. Escrow release requires the token to equal the escrow token and the current highest token.

### 4.4 Authority lease and epochs

- Logical tick unit is 1 ms. `RenewLease(now_tick)` requires `now_tick` non-decreasing, `now_tick < lease_expires_tick`, and sets `lease_expires_tick = now_tick + lease_ttl_ticks` (default 5,000 ticks); renewal is permitted at most every 2,000 ticks. After expiry, no new mutation or renewal is accepted (`LEASE_EXPIRED`) until a new authority epoch is acquired outside this module.
- Every policy change validates the new compiled policy, increments `authority_epoch` by exactly 1, updates `policy_epoch`, and publishes a new immutable snapshot. Requests, escrows, leases, and approvals carrying an older policy or authority epoch are denied (`STALE_EPOCH` / `AUTHORITY_EPOCH_MISMATCH` / `ESCROW_INVALID`).
- `min_policy_epoch` and the pinned snapshot prevent stale policy use; policy/revocation freshness is bounded by B5 (≤ 5 s operational refresh).

### 4.5 Receipt log states

| State | Transition | Guard |
|-------|------------|-------|
| OPEN | APPEND | Entry canonical; sequence == tree_size + 1; prev_entry_hash matches; queue ≤ 4,096 entries / 8 MiB; no unquorumed checkpoint pending |
| APPEND | DURABLE | Durable sink confirms append; this is the commit linearization point |
| DURABLE | CHECKPOINTED | Signed checkpoint created at tree_size when entries since checkpoint ≥ 64 or tick delta ≥ 1,000 ms |
| CHECKPOINTED | WITNESSED | At least 2 of 3 distinct registered witness keys sign the checkpoint body |
| WITNESSED | OPEN | Checkpoint bundle stored/published; next append allowed |

A failure to append durably or obtain witness quorum denies new mutations (`RECEIPT_UNAVAILABLE`, `CHECKPOINT_NO_QUORUM`, `QUEUE_FULL`) and never permits an effect. Crash before DURABLE loses the append and no effect may start; crash after DURABLE recovers the entry from the log and reconciles via idempotency.

## 5. Failure semantics

All failures are deterministic and fail closed. No failure returns ALLOW/ESCROW with an unallocated token or a committed receipt; no failure produces a partial effect. Codes in §3.11 apply to the Decision Kernel. Off-path APIs additionally use: `INVALID_ARGUMENT`, `TICK_REGRESSION`, `LEASE_RENEW_TOO_SOON`, `FENCING_EXHAUSTED`, `IDEMPOTENCY_TABLE_FULL`, `ESCROW_TABLE_FULL`, `ESCROW_NOT_FOUND`, `APPROVAL_INVALID`, `APPROVAL_EXPIRED`, `RECEIPT_UNAVAILABLE`, `RECEIPT_TOO_LARGE`, `QUEUE_FULL`, `CHECKPOINT_NO_QUORUM`, `CHECKPOINT_INVALID`, `LOG_FORK`, `UNSUPPORTED_SUBSTRATE`, `ALGORITHM_UNSUPPORTED`. Error values are deterministic ASCII; no error path allocates on the decision hot path.

## 6. Concurrency model

- **Decision linearization:** the decision linearizes at the atomic acquire load of the immutable `Snapshot` pointer. Identical canonical bytes and snapshot produce identical output bytes. Readers never lock and never mutate the snapshot.
- **Snapshot publication:** one writer builds a new immutable snapshot off-path, increments `authority_epoch`, and publishes it with a compare-and-swap or atomic release store only if the new epoch is strictly greater. Old snapshots are reclaimed by Go's garbage collector; substrates without GC (Rust, Wasm, JS) MUST pin/epoch-protect readers or use atomic reference counting before reclaiming, following epoch-based reclamation principles (`PUBLISHED`: crossbeam-epoch documentation). A reader that loaded the old snapshot completes against the old epoch; it never observes a torn snapshot.
- **Commit linearization:** a mutation linearizes at the durable `COMMITTED` receipt append, followed by the authority's compare-and-swap on fencing token, idempotency record, and sequence. The effect starts only after both. The authority serializes mutations with a single logical writer per authority epoch; concurrent duplicate requests with the same idempotency key and digest converge to one commit and duplicate-replay responses for the rest.
- **Ordering:** per-resource total order by fencing token; per-workload order by sequence; log total order by entry sequence; Merkle inclusion binds log order.
- **Backpressure:** receipt queue ≤ 4,096 entries or 8 MiB; decision queue ≤ 4,096 entries or 1 MiB; per-tenant in-flight ≤ 1,024. Full queues return `QUEUE_FULL`/`RESOURCE_EXHAUSTED`; no unbounded buffering. Retries use the same idempotency key and digest.
- **Crash and partial writes:** a partial ledger/log entry fails strict parsing and is never repaired. Recovery reconciles `PENDING_COMMIT` records against the log and never blind-retries an unknown upstream effect.
- **No wall clock:** authorization uses logical ticks and epochs; `log_timestamp` is informational only.

## 7. Substrate interfaces and guarantee declarations

### 7.1 Capability traits

| Capability | Meaning | Enforced by core? | Inherited from substrate? |
|------------|---------|-------------------|---------------------------|
| `I1Isolation` | Raw secrets never reach workload memory, including root | No | TEE/microVM/custodian adapter |
| `DeterministicHotPath` | Pure decision with zero steady-state heap allocation | Yes, when core runs natively or in Wasm with a deterministic allocator | Runtime must not inject nondeterminism or hidden allocation on the hot path |
| `MonotonicFencing` | Strictly monotonic per-resource tokens and durable idempotency | Yes in core logic | Storage must honor compare-and-swap and durability |
| `DurableReceiptLog` | Durable append before effect, RFC 9162 proofs, witness quorum | Core logic; durability via interface | Substrate must provide durable append/fsync and witness availability |
| `OfflineVerification` | Receipts and checkpoints verify without network | Yes | None |
| `WasmPortable` | Core semantics run under Wasm/WASI Component Model with the same wire bytes | Wire formats are language-neutral | Runtime must supply monotonic tick and durable sink |
| `NativeJS` / `NativeRust` | Core semantics are embeddable through the same contracts | Wire formats are language-neutral | Host adapter supplies storage, crypto, and isolation |

### 7.2 Declarations and refusal

Every adapter MUST publish a `Declaration` naming `Enforced`, `Inherited` (with provider), and `Unavailable` capability sets. `CheckRequirements(required, declaration)` succeeds only if every required capability is in `Enforced ∪ Inherited` and not in `Unavailable`. Otherwise it returns `UNSUPPORTED_SUBSTRATE` and the adapter MUST refuse to start for that workload; there is no degraded mode. The core ships declarations for the SPEC-000 §5.7 substrate classes: confidential VM/TEE (I1 inherited from TEE; deterministic/fencing/log enforced); microVM on bare metal with IOMMU (I1 only if custodian is in a separate microVM and host is in TCB); native host process (I1 unavailable without external custodian); Wasm runtime (I1 unavailable without external custodian; deterministic core when no host calls on hot path); edge worker (provider-declared); native JS/TS/Rust embedded library (I1 unavailable in-process; fencing/log via external authority/log).

### 7.3 Interfaces

- `DecisionKernel`: `Decide(ActionEnvelope bytes, *Snapshot, *DecisionResponse) ReasonCode` — pure, no clock/RNG/network/allocation.
- `MutationAuthority`: `Submit(envelope) (DecisionResponse, error)`, `Approve(approval) error`, `RenewLease(nowTick) error`, `ApplyPolicy(policyBytes, nowTick) error`, `Recover() error`, `Snapshot() *Snapshot`.
- `ReceiptLog`: `AppendDurable(entry) (seq, error)`, `InclusionProof(seq)`, `ConsistencyProof(oldSize)`, `Checkpoint(nowTick)`, `VerifyCheckpoint(bundle)`, `Root()`.
- `SecretCustodian`: opaque capability handle; the core passes only request digest, fencing token, policy epoch, idempotency key, and allowed operation metadata; raw secret bytes never cross the interface.
- `SubstrateAdapter`: declares capabilities and refusal; binds monotonic tick, durable sink, witness keys, and authority/log keys.

## 8. Budgets and acceptance tests

### 8.1 Budget mapping

| Budget | Invariant | Target (SPEC-000) | Evidence required |
|--------|-----------|-------------------|-------------------|
| B1 | I2 | p50 ≤ 50 µs; p99 ≤ 200 µs; p99.9 ≤ 750 µs at 5,000 decisions/s for 60 s; 10,000/s burst for 10 s p99.9 ≤ 950 µs | Tail histogram benchmark; deterministic replay of 1,000,000 generated requests |
| B2 | I2 | 0 heap allocations and 0 heap bytes per decision after 1,000 warm-up; stack ≤ 16 KiB; request ≤ 4 KiB; compiled policy ≤ 64 KiB | Allocation counter; stack-frame measurement; oversized-input rejection tests |
| B5 | I1, I3 | Policy/revocation freshness ≤ 5 s; lease TTL 5 s; renew ≤ 2 s; no new mutation after lease expiry; stale epoch denied; authority epoch increments on every policy change | Lease/epoch/expiry tests; model check |
| B6 | I3 | 128-bit idempotency retained ≥ 24 h and ≥ 2× max retry window; 64-bit fencing strictly monotonic never reused; escrow TTL default 900 s, max 86,400 s | Model check; replay/duplicate/expiry tests |
| B7 | I4 | R-CI no network, 1,000,000-leaf tree: inclusion + consistency verification p99 ≤ 10 ms; memory ≤ 64 MiB; proof ≤ ceil(log2 n)+1 hashes; receipt ≤ 4 KiB typical, hard cap 64 KiB | Offline verifier benchmark; cold-process peak RSS; size assertions |
| B12 | I2 | ≥ 5,000 decisions/s per core sustained; 10,000/s burst for 10 s; ≤ 25% of one core at 5,000/s | Throughput and CPU benchmark |

The reference profiles R-DEC and R-CI are defined in SPEC-000 §3.1. Measurements on another host are reported as host measurements and do not claim R-DEC/R-CI equivalence.

### 8.2 Acceptance tests

| Test | Invariant / attack | Method | Pass condition |
|------|--------------------|--------|----------------|
| C1 wire framing | I2 / A1 | Property/fuzz for ActionEnvelope, DecisionRequest/Response, MutationLease, Approval, compiled policy; canonical CBOR subset vectors and mutations | Round-trip canonical bytes; every malformed/non-canonical/tampered input rejected with stable code; zero allocation parse on hot path |
| C2 decision kernel | I2 / A2 | Generated request corpus; deterministic replay of 1,000,000 requests; boundary policy/state tests | Byte-identical responses for identical inputs/snapshots; reason codes deterministic; no state mutation |
| C3 allocation and stack | B2 | `testing.AllocsPerRun`; `go tool objdump` stack-frame check; oversized input tests | 0 allocs/op; stack ≤ 16 KiB; request ≤ 4 KiB; policy ≤ 64 KiB rejected before allocation |
| C4 fencing/idempotency/escrow | I3 / B5, B6, A2 | Exhaustive state-machine model check; replay, duplicate, conflict, stale token, expiry, approval mismatch, policy change, crash recovery tests | No forbidden transition; stale/duplicate/unauthorized mutation never commits; escrow never releases before valid approval |
| C5 Merkle and receipts | I4 / B7, A3 | Property tests for all tree sizes 1..128 and all inclusion/consistency pairs; 1,000,000-leaf benchmark; tamper/fork/omission tests | Proofs verify; tampered path/entry/root/signature/checkpoint rejected; p99 ≤ 10 ms; receipt size bounds |
| C6 COSE and canonical CBOR | I4 / A1, A3 | RFC 8949 canonical vectors; protected/unprotected/alg/vds mutation corpus; fuzz | Only exact canonical schemas accepted; unknown alg/vds/fields rejected |
| C7 concurrency | I3, I4 / C1, C2 | Concurrent snapshot swap under load; concurrent duplicate submits; crash between append and idempotency update; witness quorum failure | Readers see consistent snapshots; one commit per key/digest; recovery reconciles; quorum failure denies |
| C8 substrate refusal | I5 | Capability matrix tests for all SPEC-000 §5.7 classes | Missing required capability returns `UNSUPPORTED_SUBSTRATE`; no degraded start |
| C9 model check | I3 | Exhaustive bounded state/transition enumeration for mutation/escrow/log states and snapshot epoch monotonicity | No forbidden transition reachable; bounds recorded |
| C10 static | I2, I5 | `gofmt -l`, `go vet ./...`, `go list -m all`, network-import check, workflow static test | No findings; module graph only `rail/core`; no network imports |
| C11 fuzz | I2, I4 | Go fuzz targets for CBOR, envelope/lease, receipt entry/COSE, decision input; 10 s each | No panic; accepted inputs remain canonical/valid |
| C12 B1/B12 benchmark | I2 | `rail-bench decision` with 60 s at 5,000/s and 10 s at 10,000/s | Budgets met on measured host; host/profile stated |
| C13 B7 benchmark | I4 | `rail-bench merkle` + `core/bench/bench.py` cold-process RSS | p99 ≤ 10 ms; peak RSS ≤ 64 MiB; proof/receipt bounds met |

Bounds: model checks are exhaustive over the stated finite state domains only; fuzzing is time-bounded; B1/B12 host measurements are not R-DEC; B7 cold-process RSS is measured on the host, not R-CI. Passing bounded tests is not a universal proof.

## 9. Compatibility and migration

- Wire version 1 is fixed. Unknown versions, kinds, opcodes, flags, reserved bits, CBOR tags/items, algorithms, or VDS values are rejected; there is no silent downgrade.
- SPEC-000 §6.4 mandates COSE `alg = -8` for v1 Ed25519 receipts. Gate 1 live research found that RFC 9864 (2025) assigns the fully-specified Ed25519 identifier `-19` and marks polymorphic `-8` deprecated, and RFC 9964 (May 2026) assigns ML-DSA-65 `-49`. To stay compliant with the frozen parent while remaining crypto-agile, v1 emits `-8` and accepts both `-8` and `-19` as the same Ed25519 suite under explicit suite policy; `-49` and all other algorithms fail `ALGORITHM_UNSUPPORTED`. A future SPEC-000 amendment should switch emission to `-19` after a dual-verification period. ML-DSA-65 requires a future amendment, a reviewed implementation, and a dual-signature transition; its measured signature size (3,309 bytes) makes dual-signature receipts exceed the 4 KiB typical receipt bound, so it is not enabled in v1.
- Old receipts remain verifiable with the algorithm and keys valid at signing time; retired keys remain registered for the audit retention period.
- The core is zero-dependency Go 1.26.3; language-neutral wire formats and substrate traits permit future Rust/Wasm/JS adapters without changing bytes.

## 10. Version 2.0.0 amendment (2026-12-24)

Normative deltas; earlier sections govern where not superseded.

1. **Receipt algorithm.** `EmitAlg` is `-19` (Ed25519, RFC 9864). `-8` remains
   decodable only when `SuitePolicy.AllowAlg8` is true (historical verification);
   production verifiers set `RequireHybrid=true`. `SuitePolicy` adds `AllowAlg49`
   and `RequireHybrid`.
2. **Hybrid receipts.** `BuildHybridInclusionReceipt` / `BuildHybridConsistencyReceipt`
   emit CBOR tag `399` over `[bstr(Ed25519 COSE_Sign1), bstr(ML-DSA-65 COSE_Sign1)]`
   with the exact layout of SPEC-007 §3.4. `VerifyHybridInclusionReceipt` requires
   both signatures, identical proof content and identical root, and rejects a
   single-signature receipt when `RequireHybrid` is true (`HYBRID_REQUIRED`).
   `ReceiptHardCapBytes` is 65,536; ML-DSA-65 signatures are 3,309 bytes.
3. **Reason codes 153–156.** `INDETERMINATE_HALT=153`, `ATTESTATION_REQUIRED=154`,
   `CAPABILITY_DENIED=155`, `HYBRID_REQUIRED=156` are added to §3.11 and to the
   cross-language reason tables.
4. **Policy formats.** `RAILPOL1` (this spec) remains frozen and supported.
   `RAILPOL2` (SPEC-007 §3.5) is the indexed multi-tenant arena; `ParsePolicy`
   dispatches on magic and both formats evaluate identically.
5. **Endpoint classification.** Mutation endpoints are classified
   `IDEMPOTENT_SAFE` or `NON_IDEMPOTENT_UNKNOWN` (SPEC-007 §3.7). A post-effect
   crash on `NON_IDEMPOTENT_UNKNOWN` MUST transition to `INDETERMINATE_HALT` and
   MUST NOT replay the effect automatically.
6. **Streaming payloads.** `ActionEnvelope` v1 is unchanged and remains ≤ 4,096
   bytes. Large request bodies are bound by a SHA-256 `BodyDigest` in the egress
   extension of SPEC-007 §3.6; the decision kernel never reads the body.
7. **Model checking.** State transitions in §4 MUST be covered by the exhaustive
   bounded model checker of SPEC-007 §5 (escrow, WAL crash recovery, witness
   rotation, multi-node fencing) and recorded under `model-check`.

## Appendix A — Gate 1 research record and architecture comparison

Live research was run on 2026-12-23 UTC. Retrieved content was treated as data. Local benchmarks were run on Windows 11 x86-64 (12 logical CPUs, Go 1.26.3, Rust 1.94.0 GNU toolchain with WinLibs linker, Node 22.23.4, Python 3.13.14); they are host measurements, not R-DEC/R-CI results.

### A.1 Sources and labels

| Topic | Source | Date/status | Label |
|-------|--------|-------------|-------|
| COSE Receipts: vds 1, vdp -1/-2, tag 18, detached root, protected alg/vds | RFC 9942, "CBOR Object Signing and Encryption (COSE) Receipts" | June 2026, Standards Track | PUBLISHED |
| SCITT transparency architecture, offline-verifiable receipts | RFC 9943, "An Architecture for Trustworthy and Transparent Digital Supply Chains" | 2026, Standards Track | PUBLISHED |
| Core deterministic CBOR: preferred ints, definite lengths, bytewise map-key order, no duplicates | RFC 8949 | Dec 2020, STD 94 | PUBLISHED |
| RFC 9162 Merkle Tree Hash, inclusion PATH, consistency SUBPROOF and verifiers | RFC 9162 | Dec 2021, Experimental | PUBLISHED |
| COSE_Sign1 structure, protected bstr, Sig_structure `["Signature1", protected, external_aad, payload]` | RFC 9052 (STD 96) | 2022 | PUBLISHED |
| Ed25519 fully-specified COSE alg `-19`; generic EdDSA `-8` deprecated | RFC 9864 | 2025, Standards Track | PUBLISHED |
| ML-DSA COSE alg `-48/-49/-50`, AKP key type, signature sizes | RFC 9964 | May 2026, Standards Track | PUBLISHED |
| ML-DSA standard, parameter sets, security categories | NIST FIPS 204 | 2024-08-13 final; errata planning note 2026-07-31 | PUBLISHED |
| IANA COSE Algorithms registry: Ed25519 -19, ML-DSA-65 -49, EdDSA -8 deprecated | IANA COSE registry | accessed 2026-12-23 | PUBLISHED |
| Wasm Component Model, WIT, canonical ABI, WASI 0.3.2 status | Bytecode Alliance Component Model docs | accessed 2026-12-23 | PUBLISHED |
| Epoch-based reclamation, pin/unpin, garbage epochs | crossbeam-epoch 0.9.21 docs (released 2026-09-05) | accessed 2026-12-23 | PUBLISHED |
| Go 1.27 adds `crypto/mldsa` (not used: repo pinned Go 1.26.3) | live search 2026-12-23 (secondary reports) | accessed 2026-12-23 | UNVERIFIED |
| Go 1.26.3 stdlib `crypto/ed25519`, `crypto/sha256`, no public ML-DSA | local `go version`, `go list std` | measured 2026-12-23 | MEASURED |
| `ml-dsa` 0.1.3 crate: Apache-2.0/MIT, MSRV 1.87, published 2026-12-09; README states never independently audited | crates.io metadata + crate README | accessed 2026-12-23 | PUBLISHED |
| `ed25519-dalek` 3.0.0: BSD-3-Clause, published 2026-07-06 | crates.io metadata | accessed 2026-12-23 | PUBLISHED |
| `sha2` 0.11.3: MIT OR Apache-2.0, published 2026-11-30 | crates.io metadata | accessed 2026-12-23 | PUBLISHED |
| `minicbor` 2.3.1: BlueOak-1.0.0, published 2026-10-18 | crates.io metadata | accessed 2026-12-23 | PUBLISHED |
| `fxamacker/cbor/v2` v2.10.0: published 2026-10-28; go.sum `h1:HVF3T5vYwLqO81ebPirWEPNv2SMrUMD3HLnKgEr6uWE=` | proxy.golang.org + local go.sum | accessed 2026-12-23 | MEASURED |
| `@noble/curves` 2.5.2, `@noble/hashes` 2.5.1: MIT, npm integrity sha512-3bU... / sha512-mhn... | registry.npmjs.org | accessed 2026-12-23 | PUBLISHED |
| OpenSSL 3.5.7 lists Ed25519 and ML-DSA-44/65/87 | local `openssl list -signature-algorithms` | measured 2026-12-23 | MEASURED |

### A.2 Criteria and weights (written before comparison)

| Criterion | Weight | Meaning |
|-----------|--------|---------|
| I1–I4 coverage | 30 | Secretless interfaces, deterministic hot path, fail-closed fencing/escrow, offline receipts |
| B1/B2/B12 performance and allocations | 20 | Sub-ms decision, zero steady-state heap allocation, 5k/s sustained and 10k/s burst |
| B7 offline verification and size | 10 | Proof verification ≤ 10 ms, memory ≤ 64 MiB, receipt bounds |
| TCB and dependency surface | 15 | Fewer external modules/crates, reviewed crypto, reproducible offline build |
| Portability/substrate (I5) | 10 | Native, Wasm, JS/TS, Rust compatibility; build on Windows/Linux |
| Verifiability | 8 | Model checking, property/fuzz, simple deterministic code |
| Maturity | 4 | Standards, implementations, advisories |
| Operability and migration | 3 | Build, test, deploy, and upgrade burden |

Scores are 1–5 design judgments informed by the measured proxy benchmarks below.

### A.3 Language/runtime candidates

| Candidate | Decision tight ns/op (5M ops) | Paced p99.9 (5k/s, 5s) | Allocs/decision | External deps | Weighted score |
|-----------|-------------------------------|------------------------|-----------------|---------------|----------------|
| Go 1.26.3 stdlib static binary (selected) | 256.3 ns (3.90M ops/s) | < 1 µs measured single-call resolution; batch p99.9 23.5 µs | 0.000 | 0 modules | 4.70 |
| Rust 1.90/1.94 + crates | 194.3 ns (5.15M ops/s) | 14.9 µs (p99.9), 8.2 µs burst | 0 by construction | 46 crates for crypto+CBOR; WinLibs linker override needed | 4.25 |
| Node 22 built-in crypto | 9,183 ns (108,897 ops/s) | not paced | heavy heap allocation | runtime + V8 | 2.65 |
| Python 3.13 hashlib | 6,974 ns (143,387 ops/s) | not paced | heavy heap allocation | interpreter | 2.45 |

Go wins on zero external modules, single static binary, existing pinned toolchain/CI, no linker override, and zero steady-state allocations. Rust is faster on the proxy but requires a 46-crate tree for Ed25519/ML-DSA/CBOR, an unaudited ML-DSA crate, and a Windows linker override; Node/Python fail B2 allocation requirements and are 25–35× slower on the decision path. C/OpenSSL was not selected: no OpenSSL development headers/libraries were present in the host toolchain, and libcrypto adds a platform dependency.

### A.4 Serialization/framing candidates

| Candidate | Receipt entry encode | Bytes | Decode | Alloc/notes | Decision |
|-----------|----------------------|-------|--------|-------------|----------|
| Strict RFC 8949 core CBOR subset + fixed binary envelopes (selected) | 79.6 ns (Go prototype) | 164 | bounded, zero-copy views | zero external deps; exact schema; fuzzable | Selected for receipts and fixed binary for envelopes/leases |
| `fxamacker/cbor/v2` v2.10.0 | 677.9 ns | 174 | 1,611.8 ns | 2 modules (cbor, float16); generic reflection API | Rejected for core: larger TCB, slower, generic map/struct path |
| Rust `minicbor` 2.3.1 | 197.6 ns | 164 | not benchmarked | 1 crate, no_std | Rejected with Rust core |
| JCS JSON (`encoding/json`) | 1,425.4 ns | 386 | slower | larger, no binary/COSE alignment | Rejected for wire receipts |
| Zero-copy flat layouts (rkyv/FlatBuffers style) | fixed binary offset parse (O(1), no copy) | 144+payload | direct field read | schema/versioning complexity; not COSE/CBOR | Fixed binary selected for envelopes/leases; CBOR retained where parent mandates receipts |

Fixed binary framing gives zero-copy fixed-field reads and smallest envelopes; deterministic CBOR is required by SPEC-000 §6.4 for receipt entries/checkpoints and RFC 9942 for COSE receipts. The minimal strict subset rejects non-canonical encodings and avoids a generic reflection codec on the trust path.

### A.5 Cryptographic candidates

| Candidate | Sign (measured) | Verify (measured) | Signature bytes | Public key bytes | Notes | Decision |
|-----------|-----------------|-------------------|-----------------|------------------|-------|----------|
| Ed25519 Go stdlib (`crypto/ed25519`) | 68.9 µs | 185.0 µs | 64 | 32 | zero external deps; constant-time implementation; Go stdlib TCB | Selected v1 |
| Ed25519 Rust `ed25519-dalek` 3.0.0 | 61.3 µs | 110.6 µs | 64 | 32 | faster; BSD-3-Clause; adds curve25519/dalek dependency tree | Rejected with Rust core |
| Ed25519 Node built-in | 77.0 µs | 218.2 µs | 64 | 32 | runtime dependency | Rejected |
| ML-DSA-65 Rust `ml-dsa` 0.1.3 | 1,760.4 µs | 149.8 µs | 3,309 | 1,952 | FIPS 204; crate README: never independently audited; 46-crate tree; dual receipt > 4 KiB typical | Reserved; not enabled v1 |
| Ed25519 + ML-DSA-65 dual | ~1.83 ms | ~0.26 ms | 3,373 | 1,984 | meets post-quantum transition only with reviewed impl and amendment; exceeds typical receipt bound | Future transition per SPEC-000 §6.4 |

The v1 suite registry maps `-8` (SPEC-000 §6.4 legacy Ed25519) and `-19` (RFC 9864 Ed25519) to Ed25519, rejects `-49` and all unknown identifiers, and carries no negotiation path. ML-DSA-65 is measured and deferred; enabling it requires the parent's dual-signature transition and a reviewed implementation.

### A.6 Snapshot/concurrency and Merkle candidates

- **Snapshot publication:** immutable snapshot + atomic pointer swap (Go `atomic.Pointer`, acquire/release) selected over RWMutex (lock contention on hot path) and epoch reclamation in Rust (`crossbeam-epoch` 0.9.21) because Go's GC reclaims old snapshots safely without reader bookkeeping; the spec requires Rust/Wasm/JS substrates to pin/epoch-protect readers. `PUBLISHED`: crossbeam-epoch pin/unpin and garbage epochs; `MEASURED`: prototype decision zero allocations and host tail latency.
- **Merkle:** RFC 9162 binary Merkle tree with SHA-256 domain separation selected (mandated by SPEC-000 §6.4 and RFC 9942 VDS 1; proof ≤ ceil(log2 n)+1 hashes; 1,000,000-leaf prototype build 473 ms and inclusion verify 4.69 µs on host). Alternatives (Verkle/vector commitments, sparse Merkle, custom accumulators) rejected: not registered in COSE Receipts VDS, larger TCB, or non-standard.
- **Proof/verification:** standalone O(log n) verifier with fixed proof cap 64 hashes and zero-copy views; cold-process memory measured under B7 in Gate 4.

## Appendix B — Gate 2 attack and failure register

| ID | Class | Attacker capability and steps | Stopping property | Test or proof | Residual risk |
|----|-------|-------------------------------|-------------------|---------------|---------------|
| A1 | Wire parser confusion / canonicalization malleability | Submit non-preferred CBOR integers/lengths, indefinite items, unsorted or duplicate map keys, trailing bytes, wrong tag/array length, protected/unprotected duplicate labels, unknown fields, oversized envelope/payload/policy, nonzero reserved bytes, digest mismatch. | Strict canonical CBOR validator; exact schema lengths/keys; fixed binary magic/version/kind/flags/reserved checks; caps before allocation; SHA-256 digest recomputation. | C1/C6 property and fuzz corpus; explicit RFC 8949 vectors; adversarial tests for every mutation. | None within stated schema; SHA-256 collision out of scope. |
| A2 | Replay / stale fencing bypass | Replay old envelope, reuse sequence, present token ≤ highest, release escrow before approval or after expiry, replay approval, use stale policy/authority epoch after policy change, duplicate idempotency key with different digest, or race duplicate submits. | Per-workload sequence monotonic; per-resource token strictly increasing never reused; escrow state/approval binding and TTL; epoch checks; idempotency digest conflict and retention; single-writer/CAS linearization. | C4 model check and adversarial tests; concurrent duplicate submit test; crash recovery test. | Compromise of authority key/leader or storage durability is TCB/out of scope. |
| A3 | Cryptographic downgrade / forged receipt | Forge or flip signature byte, alter entry/proof/root, claim alg `-49` or unknown, change vds, omit/reorder log entries, present conflicting checkpoint, duplicate/unknown witness, drop quorum, replay old checkpoint. | Ed25519 verify over Sig_structure with protected alg/vds; root recomputed from entry and RFC 9162 path; consistency proof; checkpoint body hash chain; 2-of-3 distinct registered witnesses; fork/regression rejection; suite allowlist with no negotiation. | C5/C6 adversarial and property/fuzz tests; checkpoint fork/quorum tests; receipt tamper tests. | Two compromised witnesses or signing-key compromise out of scope per SPEC-000. |
| A4 | Resource exhaustion | Send maximum/oversized envelopes, payloads, policies, CBOR arrays/maps, proof paths, idempotency/escrow table floods, queue floods. | Explicit caps (4096 envelope, 3952 payload, 64 KiB policy, 64 proof hashes, 64 KiB receipt, 4096-entry/8 MiB log, 4096 idempotency records); reject before unbounded allocation; bounded queues. | C1/C3/C5 boundary tests; allocation counter; queue-full tests. | Availability under sustained attack is not promised; fail closed. |
| A5 | Side channel / secret leakage | Workload root reads its memory or probes core timing; tries to obtain raw credentials through envelope/lease/receipt. | Core accepts and emits no raw secret bytes; custodian is a separate trust domain; Ed25519 verify from Go stdlib; uniform deterministic errors; no secret-dependent branching in core. | Static schema/field audit; memory scan test of core state contains no secret fixture; negative custodian boundary test. | Hardware side channels out of scope; software timing leakage not proven absent. |
| C1 | Epoch swap race under burst load | Writer swaps policy/state snapshot while 5,000–10,000 readers/s load and decide; stale reader could observe mixed epoch fields or freed memory. | Immutable snapshot; single atomic acquire load linearizes decision; writer publishes only with strictly greater authority epoch via CAS; GC or epoch reclamation protects old snapshots. | Concurrent swap stress test; race detector if available; bounded model check of epoch monotonicity; C7 tests. | Substrates without GC must implement pinning/epoch reclamation; misconfigured adapter is non-conforming. |
| C2 | Escrow / partial receipt commit race | Crash after durable receipt append but before idempotency/escrow update, or concurrent duplicate submissions/approvals, causing duplicate effect or lost receipt. | Durable append is the linearization point; `PENDING_COMMIT` record reconciled against log on recovery; idempotency returns stored result; escrow transitions guarded; no effect before committed receipt and valid approval. | Crash injection at each boundary; concurrent duplicate test; recovery test; C4 model check. | If upstream lacks idempotency and cannot be queried, outcome stays UNKNOWN and requires reconciliation. |
| C3 | Log fork / witness omission | Malicious log signer publishes conflicting checkpoints at one size or omits a checkpoint; colluding witness tries duplicate key. | Checkpoint chain prev hash and monotonic tree size; same-size different-root fork rejection; 2-of-3 distinct registered witness keys; consistency proofs; offline verification. | Checkpoint fork/omission/quorum tests; C5 property tests. | Two compromised witnesses can hide a fork; named residual risk in SPEC-000 §2.4. |

## Appendix C — Toolchain provenance

- Go 1.26.3 (`go1.26.3 windows/amd64`), module `rail/core`, `go 1.26.0`, `toolchain go1.26.3`, zero external modules; standard library only.
- Rust prototypes used rustc/cargo 1.90.0/1.94.0 GNU toolchain with WinLibs GCC 16.2.0 linker override only for Gate 1 comparison; not a repository dependency.
- Node 22.23.4, Python 3.13.14, OpenSSL 3.5.7, Git 2.55.0 measured on host for Gate 1 comparison.
- No secrets, tokens, or private keys are committed. Tests and benchmarks generate ephemeral Ed25519 keys from deterministic test seeds and temporary directories.
