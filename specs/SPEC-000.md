# SPEC-000 — Rail Threat Model, Budgets, and CI Enforcement Architecture

- **Spec ID:** SPEC-000
- **Status:** FROZEN
- **Version:** 2.1.0
- **Date:** 2026-12-24
- **Governing parent:** NONE (initial specification)
- **Freeze rule:** v1.0.0 frozen on 2026-12-23 under GATE-0002 (hash `sha256:fb891f68b72d9df11feb3cd82226cd539058010fa401ae5e47c34ee27c37d761`). Amended and refrozen as v2.0.0 on 2026-12-24 under GATE-0011; amended and refrozen as v2.1.0 on 2026-12-24 under GATE-0012. The frozen content hash is recorded in RESULT-0012. Any further change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN` (machine-checked with assumptions listed), `MEASURED` (reproduced with command and environment), `PUBLISHED` (cited source, not reproduced), `UNVERIFIED` (reasoning or design target, not yet demonstrated). Budgets in §3 and scores in Appendix A are `UNVERIFIED` until Gate 4 evidence exists.

## 0B. Version 2.1.0 amendment (2026-12-24)

This section is normative and supersedes earlier sections on conflict. It
extends the v2.0.0 amendment for the GATE-0012 whole-repo completion:

- **Outcome code 5 (`EPOCH_CONFIG_CHANGE`).** Receipt entries accept
  `outcome_code` in `0..5`. Code `5` marks an in-log witness-set / quorum
  configuration entry emitted by `ReceiptLog.RotateWitnesses` (SPEC-007 §3.8).
  Its `action_digest` is `SHA-256("RAIL-EPOCH-CONFIG-CHANGE-V1" || new_witness_keys_hash)`
  and its `fencing_token` is the new witness epoch. It is not produced by
  egress requests. All decoders MUST accept `0..5` and reject values > 5.
- **Content-addressed streaming payloads.** `ActionEnvelope` v1 remains
  ≤4,096 bytes; bodies above the 65,536-byte egress frame ceiling are bound by
  `BodyDigest = SHA-256(body)` in a `RAILSTR1` frame (SPEC-007 §3.6). The
  decision kernel never reads the body. The envelope payload for a streamed
  body is the 32-byte `BodyDigest`, so `RequestDigest = SHA-256(BodyDigest)`;
  small bodies keep `RequestDigest = SHA-256(body)`.
- **Checkpoint bodies.** A checkpoint body is a deterministic CBOR array of
  5 elements (epoch 1) or 6 elements where the sixth element is the witness
  epoch (`uint >= 2`) added by witness rotation; both forms verify offline.

## 0A. Version 2.0.0 amendment (2026-12-24)

This section is normative and supersedes earlier sections on conflict. It is the
governing delta for `specs/SPEC-007.md` and the v2 deltas of SPEC-002, SPEC-003,
SPEC-005, and SPEC-006.

### 0A.1 Cryptographic suite and receipts (I4)

- Receipts and checkpoints MUST emit COSE algorithm `-19` (Ed25519, RFC 9864) by
  default. `-8` is accepted only for historical verification when
  `SuitePolicy.AllowAlg8` is explicitly enabled; production verification MUST set
  `RequireHybrid=true`.
- Production clearing receipts MUST be hybrid dual-signatures: an Ed25519 (`-19`)
  COSE_Sign1 and an ML-DSA-65 (`-49`, FIPS 204 / RFC 9964) COSE_Sign1 over the
  same `Sig_structure` and root, wrapped in CBOR tag `399` as a 2-element array
  of `bstr` (SPEC-007 §3.4). A verifier with `RequireHybrid=true` MUST reject a
  single-signature receipt (downgrade protection).
- `ReceiptHardCapBytes` is raised to 65,536. ML-DSA-65 signature length is 3,309
  bytes and public key length is 1,952 bytes; the hybrid wrapper and proofs MUST
  fit within the cap.
- Batch Merkle multi-proofs (`MerkleMultiProof`, SPEC-007 §3.4) MUST verify N
  receipts with deduplicated internal nodes; offline verification MUST NOT
  recompute the tree per receipt.

### 0A.2 Time (I2, I3)

- Every freshness tick (B5, B6, B9) MUST be derived from a boot-time monotonic
  clock that advances across suspend: Linux `CLOCK_BOOTTIME`; Windows
  `QueryInterruptTime` (100 ns units, divided by 10,000 to milliseconds).
  `QueryUnbiasedInterruptTime` MUST NOT govern expiry because it excludes sleep
  and hibernation.
- One tick domain MUST be used for secret registration, attestation, lease
  issuance, and IPC. Mixing relative ticks with wall-clock milliseconds is
  forbidden.
- On platforms without a boot-time clock the adapter MUST declare
  `BootTimeClock=false` and refuse production secret classes.
- Witnesses MUST reject a checkpoint whose `LogTimestamp` is behind the
  witness's own boot tick minus the configured skew bound.

### 0A.3 Attestation (I1)

- The operator-declared `ExternalIsolation` boolean is retained only for
  development substrates. Production secret classes (`SecretClassProduction`)
  MUST require hardware-rooted attestation (Nitro NSM, Intel TDX, AMD SEV-SNP,
  TPM 2.0, or SPIFFE/SPIRE SVID quote) verified by an `AttestationProvider`. If
  no hardware provider is configured the custodian MUST refuse lease issuance
  with `ATTESTATION_INVALID`/`UNSUPPORTED_SUBSTRATE`.
- `AttestationResult` carries `Level` (`SoftwareDev=0`, `Hardware=1`);
  `CustodianConfig.RequireHardwareAttestation` gates production classes.

### 0A.4 Payloads and policy scale (I2, B2)

- `ActionEnvelope` metadata remains ≤ 4,096 bytes on the hot path. Large bodies
  (32 KiB–10 MiB) MUST be bound by a SHA-256 content-addressed `BodyDigest` and
  streamed through the egress buffer; the decision kernel MUST NOT read the body.
- `RAILPOL2` (SPEC-007 §3.5) replaces the flat 64-rule/64 KiB arena for
  multi-tenant deployments with an indexed/radix structure supporting ≥ 100,000
  rules while preserving the B1 `< 200 ns, 0 allocs` lookup path. `RAILPOL1`
  remains supported and frozen.

### 0A.5 Receipt log retention (I4)

- `ReceiptLog` MUST support ≥ 4,096 entries with configurable retention
  (`RetentionEntries`, default 4,096). Entries older than the retention window
  MAY be pruned from memory after their leaves are committed to the Merkle tree;
  the tree, root, and proofs remain valid. `MaxEntries` default is raised to
  1,048,576.

### 0A.6 Transport (I1, I3)

- TLS 1.3 only; `SessionTicketsDisabled: true` and a nil `ClientSessionCache`
  MUST be set on every client `tls.Config` (no resumption, no 0-RTT).
- Request path and header validation MUST reject bytes < 0x21 and > 0x7E and
  CR/LF on every sender path.
- DNS pinning MUST validate every resolved A/AAAA record and MUST attempt all
  validated records (Happy Eyeballs, ≤ 16 addresses) while pinning `ServerName`
  to the original host.
- Idempotency tables MUST NOT evict in-flight entries.

### 0A.7 Evidence classes

- `Evidence` gains `model-check` coverage for the exhaustive state-space models
  of SPEC-007 §5; model bounds MUST be recorded in the RESULT entry.

## 1. Scope, non-goals, and invariants

### 1.1 Purpose

Rail is a deterministic execution and cryptographic clearing fabric. This specification defines, before implementation:

1. the threat model and trusted computing base (TCB) relative to which "un-bypassable" has meaning;
2. concrete numeric budgets mapped to mission invariants I1–I5;
3. conflict-resolution rules, with safety over availability;
4. per-substrate guarantee declarations and refusal conditions;
5. the architecture for the first engineering change: a CI and pre-commit gatekeeper that rejects commits lacking a valid hash-chained `specs/gates/LEDGER.md` entry, a matching frozen governing `SPEC-XXX` hash, and passing verification evidence.

### 1.2 In scope for this specification

- The core/substrate boundary for deterministic decisions, secretless workload execution, mutation authority, and clearing receipts.
- The repository governance contract in `AGENTS.md` and `specs/gates/LEDGER.md`.
- The verification algorithm and trust boundary for the future gatekeeper.
- Acceptance criteria that the first implementation and every later adapter must satisfy.

### 1.3 Non-goals

- No runtime code, dependency selection, build configuration, or CI workflow is implemented by this change.
- No claim is made about physical attacks, hardware fault injection, or microarchitectural side channels beyond the exclusions in §2.5.
- Rail does not promise availability under denial-of-service; it promises fail-closed safety.
- Rail does not define a data-classification or exfiltration policy for data returned through an allowed operation. It prevents credential disclosure and out-of-policy credential use.
- No custom cryptography, consensus protocol, or policy language is invented here. Standardized constructions and reviewed implementations are required.

### 1.4 Invariants served

| ID | Invariant | Rail interpretation | Primary budget rows |
|----|-----------|---------------------|---------------------|
| I1 | Zero raw secrets in workload memory | Raw credentials exist only inside an isolated Secret Custodian trust domain. The workload, including its `root`, holds no secret bytes and no bearer material that lets it use the secret outside per-call policy. | B5, B9, B10 |
| I2 | Deterministic sub-millisecond hot path | Policy, spend, rate, and routing decisions are pure functions of canonical input and a pinned state snapshot. No LLM, wall clock, randomness, floating point, or unordered iteration is on the decision path. | B1, B2, B12 |
| I3 | Fail-closed, replay-immune mutation | Partitions deny. Mutations carry strictly monotonic fencing and idempotency keys. Approval-required mutations pause atomically in escrow. | B4, B5, B6 |
| I4 | Offline-verifiable clearing receipts | Every effect has a durable, hash-chained, Merkle-logged receipt verifiable without network access. Backpressure stops mutations rather than dropping receipts. | B3, B4, B7, B8, B11 |
| I5 | Portable distribution | A substrate-neutral core is bound to adapters that declare enforced, inherited, and unavailable guarantees. An adapter refuses workloads whose required invariant it cannot uphold. | B10 |

"Un-bypassable" in this document means un-bypassable by the attacker models in §2, not against every conceivable adversary.

## 2. Threat model

### 2.1 Assets

| Asset | Description | Compromise impact |
|-------|-------------|-------------------|
| AS-1 Credentials | Upstream API keys, signing keys, tokens, and session material held by the Secret Custodian. | I1 violation; impersonation and unauthorized spend. |
| AS-2 Policy state | Compiled policy, authority epoch, revocation state, spend and rate counters. | Unauthorized allows or silent weakening of enforcement. |
| AS-3 Mutation order | Per-resource fencing tokens, idempotency records, leases, escrow state. | Lost updates, duplicate effects, stale writes, double spend. |
| AS-4 Receipt log | Merkle log entries, signed checkpoints, witness cosignatures, verification keys. | Undetected omission, alteration, reordering, or forking of actions. |
| AS-5 Governance artifacts | `AGENTS.md`, `specs/SPEC-XXX.md`, `specs/gates/LEDGER.md`, verifier binary, protected CI configuration. | Unreviewed or unverified changes enter the build. |
| AS-6 Build artifacts | Source, dependencies, compiled binaries, container images, and provenance. | Supply-chain compromise of the TCB. |
| AS-7 Attestation state | Reference values, trust anchors, evidence, attestation results, secret leases. | Secret release to an unauthorized or stale environment. |

### 2.2 Attacker models

| ID | Capability | Explicitly not assumed |
|----|------------|------------------------|
| AM-WORKLOAD | Full `root` inside the untrusted workload: reads its own memory, ptrace, loads modules where the substrate allows, opens sockets, invokes every allowed IPC endpoint, pauses, crashes, and restarts. | Cannot break the hardware/VM/TEE isolation boundary or the custodian's cryptographic checks. |
| AM-HOST | Hostile network and untrusted orchestration/host outside a TEE trust domain: drops, delays, reorders, duplicates, and observes traffic; controls scheduling; can stop the workload. | Cannot forge signatures, break SHA-256 or AEAD, or read TEE-protected memory. |
| AM-CLOCK | Clock skew, forward and backward jumps, and arbitrary process pauses. | No bounded clock error is relied on for safety. |
| AM-CRASH | Crash or power loss between any two instructions, including partial writes and lost replies. | No assumption that an effect and its receipt commit atomically in one storage system. |
| AM-SUPPLY | Malicious or compromised contributor, dependency, or PR author able to change any file in a proposed commit. | Cannot change protected branch rules, protected-path reviewers, or the verifier loaded from the protected ref. |
| AM-LOG | Malicious or compromised log operator/signer attempting omission, reordering, or a split view. | Cannot forge independent witness signatures or break the Merkle binding. |
| AM-ATTESTER | Compromised workload trying to obtain a valid attestation for an unauthorized measurement. | Cannot forge hardware-rooted evidence or reference values. |

### 2.3 Trusted Computing Base (TCB)

The TCB is substrate-dependent and is declared by each adapter. The maximum TCB for an I1 workload is:

- hardware root of trust and TEE/VM isolation mechanism (including its firmware and microcode);
- measured guest firmware, guest kernel, kernel command line, and guest root filesystem;
- Rail Core components: Decision Kernel, Secret Custodian, Mutation Authority, Receipt Log signer, Attestation Verifier, and their pinned configuration and trust anchors;
- the build toolchain and reproducibility chain that produced those components;
- human administrators who configure policy, reference values, and protected branch rules.

Untrusted by default: the workload and its `root`; the host kernel, hypervisor, orchestration control plane, and other tenants when a TEE provides the boundary; all network peers; PR authors; and log operators acting alone. For a microVM without a TEE, the host hypervisor and host kernel move into the TCB and the adapter MUST say so.

### 2.4 Assumptions

- SHA-256 has collision resistance and second-preimage resistance sufficient for the receipt horizon; Ed25519 and ML-DSA-65 are used only through reviewed implementations and registered algorithm identifiers (`PUBLISHED`: FIPS 204, RFC 9162, RFC 9942).
- Hardware attestation evidence is rooted in a genuine hardware endorsement and checked against reference values controlled by the relying party (`PUBLISHED`: RFC 9334 appraisal model).
- The TEE or microVM boundary isolates custodian memory from workload `root`. On a substrate where it does not, I1 is not provided and the adapter refuses I1 workloads.
- Durable storage honors `fsync`/flush semantics and the log's append-only interface.
- At least two of three witnesses are honest for non-equivocation. If the witness quorum is compromised, fork detection is not guaranteed; this is a named residual risk.

### 2.5 Explicit out-of-scope limits

- Hardware side channels (cache, power, electromagnetic, fault injection) are out of scope, matching the Confidential Containers trust model (`PUBLISHED`). Constant-time comparisons and domain separation reduce software timing leakage but do not prove side-channel freedom.
- Denial of service is not prevented. An untrusted host can stop scheduling the workload; Rail responds by denying mutations, not by claiming availability.
- Compromise of the TCB, hardware root of trust, signing keys, or two of three witnesses is out of scope; key rotation and transparency detection are mitigations, not proofs.
- Physical access, supply-chain tampering before the measured boot, and malicious hardware are out of scope.
- Correctness of the upstream service's own authorization or data handling is out of scope; Rail enforces which calls the workload may cause, not what the upstream returns.
- Data exfiltration through an operation that policy legitimately allows is a data-flow policy question, not an I1 credential-disclosure violation.
- Post-quantum migration of legacy receipts is out of scope for v1; algorithm agility is required so a future suite can be added without breaking verification of old receipts.

## 3. Numeric budgets

### 3.1 Reference hardware

| Profile | Definition |
|---------|------------|
| R-DEC | One dedicated physical x86-64 core at 3.0 GHz, AVX2, 32 KiB L1d, 1 MiB L2, SMT disabled, 16 GiB RAM, Linux 6.8 or newer, no network in the decision path. |
| R-LOG | Four dedicated physical x86-64 cores at 3.0 GHz, 32 GiB RAM, local NVMe with power-loss protection and p99 `fsync` at or below 1 ms, 10 GbE. |
| R-CI | Four vCPU, 8 GiB RAM, 20 GiB SSD, no network required for verification. |

ARM64 or other profiles require their own measurements; results MUST NOT be extrapolated between profiles. All budget rows are `UNVERIFIED` design targets until Gate 4 benchmarks are recorded.

### 3.2 Budget table

| ID | Inv. | Metric | Measurement condition | Budget | Acceptance evidence |
|----|------|--------|-----------------------|--------|---------------------|
| B1 | I2 | Decision latency | Pre-warmed, 64-byte payload, 4 KiB compiled policy, 1,000,000 samples, R-DEC, 5,000 decisions/s for 60 s | p50 ≤ 50 µs; p99 ≤ 200 µs; p99.9 ≤ 750 µs | Histogram benchmark; 10,000/s for 10 s must keep p99.9 ≤ 950 µs |
| B2 | I2 | Allocation and bounds | Steady state after 1,000 warm-up decisions | 0 heap allocations and 0 heap bytes per decision; stack ≤ 16 KiB; request ≤ 4 KiB; compiled policy ≤ 64 KiB | Allocation counter; oversized input rejected before allocation |
| B3 | I2, I4 | Durable receipt commit | R-LOG, 1,000 mutations/s, append + `fsync` before effect | p50 ≤ 2 ms; p99 ≤ 10 ms; p99.9 ≤ 50 ms; batch ≤ 64 entries or 1 ms linger | Latency histogram; fsync-fault injection; three consecutive 10 s windows over 50 ms p99.9 stop mutation admission |
| B4 | I3, I4 | Backpressure | Saturation with 2× offered load for 60 s | Receipt queue ≤ 4,096 entries or 8 MiB; decision queue ≤ 4,096 entries or 1 MiB; per-tenant in-flight ≤ 1,024 | Full queue returns `RESOURCE_EXHAUSTED`; zero effects accepted without durable receipt; memory stays within cap |
| B5 | I1, I3 | Freshness and revocation | Authority lease and policy refresh | Policy/revocation freshness ≤ 5 s; lease TTL 5 s; renew ≤ 2 s; no new mutation after lease expiry; clock skew assumed ≤ 250 ms but never used for safety | Partition test denies after expiry; stale epoch denied; authority epoch increments on every policy change |
| B6 | I3 | Idempotency, fencing, escrow | Per-resource mutation authority | 128-bit idempotency key retained ≥ 24 h and ≥ 2× maximum retry window; 64-bit fencing token strictly monotonic and never reused; escrow TTL default 900 s, maximum 86,400 s | Model check plus replay/duplicate/expiry tests; expired escrow denies |
| B7 | I4 | Offline verification | R-CI, no network, 1,000,000-leaf tree | Inclusion + consistency verification p99 ≤ 10 ms; memory ≤ 64 MiB; proof ≤ ceil(log2 n)+1 hashes; receipt ≤ 4 KiB typical, hard cap 64 KiB | Offline verifier benchmark and size assertions |
| B8 | I4 | Non-equivocation | Checkpoint and witness schedule | Checkpoint every ≤ 1 s or 64 entries; 2-of-3 witness cosignatures within ≤ 10 s; no live mutation without quorum checkpoint | Fork test with conflicting checkpoints rejected; missing witness quorum denies mutation |
| B9 | I1 | Attestation and secret release | RATS-style evidence appraisal | Evidence nonce freshness ≤ 300 s; secret lease TTL ≤ 900 s; rotation ≤ 24 h; no release for unknown, expired, or mismatched measurement | Negative attestation tests; lease expiry test; memory scan finds no secret bytes |
| B10 | I5 | Substrate refusal | Adapter startup self-test | Hostile-root negative test cannot read custodian memory, file descriptors, or socket secret bytes; startup ≤ 5 s | Adapter refuses I1 workloads when the test fails; refusal is logged |
| B11 | I4, I5 | CI gatekeeper | R-CI, 1,000 changed files, 10 MiB ledger, 100 gate entries | p99 ≤ 2 s; memory ≤ 256 MiB; no network; identical output across repeated runs | Benchmark; deterministic-output check; malformed/tampered inputs rejected |
| B12 | I2 | Throughput | R-DEC, 64-byte payload, 4 KiB policy | ≥ 5,000 decisions/s per core sustained; 10,000/s burst for 10 s; ≤ 25% of one core at 5,000/s | Throughput and CPU benchmark |

If any budget is unachievable on a target substrate, the change stops and this specification is amended; the budget is never weakened to obtain a pass.

## 4. Conflict-resolution rules

Safety wins over availability. The following rules are normative:

| Conflict | Rule |
|----------|------|
| Partition or control-plane outage vs availability (I3) | Deny new mutations once the lease or authority epoch cannot be refreshed. Read-only cached decisions MAY continue only if they cannot cause an effect. |
| Receipt durability vs decision latency (I4 vs I2) | The deterministic decision may be returned quickly, but no effect commits until its pre-effect receipt is durable. A client may observe `PENDING_COMMIT`; it never observes an effect without a receipt. |
| Offline verification vs timely revocation (I4 vs I1/I3) | Historical receipts remain verifiable offline. A live mutation requires revocation freshness within B5; an offline verifier marks a receipt as verified-but-stale rather than treating it as live authorization. |
| Confidentiality vs portability (I1 vs I5) | A substrate that cannot isolate the custodian refuses I1 workloads. Portability never silently weakens I1. |
| Backpressure vs availability (I4) | Shed load by denying with a retryable error. Queues are bounded; there is no unbounded buffering of effects or receipts. |
| Clock skew vs correctness (I3) | Decisions never read wall-clock time. Authority epochs, leases, and fencing tokens carry ordering. Log timestamps are informational and are not authorization inputs. |
| Log availability vs non-equivocation (I4) | Without a checkpoint carrying a witness quorum, no new mutation commits. Existing receipts remain verifiable offline. |
| Key rotation vs old receipts | Retired verification keys remain published for the audit retention period; old receipts verify against the key that signed them. New receipts use the new key. |

## 5. Architecture

### 5.1 Components and trust boundaries

```text
Untrusted workload (including root)
  |  typed IPC only; no secret bytes, no direct egress
  v
Substrate Adapter ---- attestation evidence ----> Attestation Verifier
  |                                                   |
  |  request                                          v
  +--> Decision Kernel (pure, deterministic) <--- Policy snapshot (epoch)
  |          |
  |          v
  +--> Mutation Authority (fencing, idempotency, escrow, leases)
  |          |
  |          v
  |     Receipt Log (durable append -> Merkle -> checkpoint -> witnesses)
  |          |
  |          v  only after durable COMMITTED receipt
  +--> Secret Custodian (per-call policy, upstream credential use, response filtering)
```

| Component | Responsibility | TCB for I1 |
|-----------|----------------|------------|
| Decision Kernel (DK) | Pure deterministic policy, spend, rate, and routing evaluation. Returns ALLOW, DENY, or ESCROW. | Yes |
| Secret Custodian (SC) | Holds raw credentials in an isolated trust domain; authenticates the workload; evaluates each operation against policy; performs upstream calls; returns only allowed results. Never returns credential bytes. | Yes |
| Mutation Authority (MA) | Allocates strictly monotonic fencing tokens per resource; enforces idempotency; manages leases, authority epochs, and escrow. | Yes |
| Receipt Log (RL) | Durable append-only Merkle log; signs checkpoints; obtains witness cosignatures; serves inclusion and consistency proofs. | Yes |
| Attestation Verifier (AV) | Appraises evidence and reference values; issues short-lived attestation results and secret leases. | Yes |
| Substrate Adapter (SA) | Binds core interfaces to a substrate; declares guarantees; runs isolation self-test; refuses unsupported workloads. | Substrate-specific |
| Gatekeeper (GK) | Verifies ledger chain, manifest, spec hashes, and evidence before commit or merge. | Build-time TCB |

### 5.2 Mutation lifecycle

1. The workload sends a typed request to its adapter. The request is canonicalized and hashed; it contains no credential.
2. DK evaluates the request against a pinned policy epoch and authority epoch. The result is deterministic.
3. If approval is required, MA records the request in escrow and returns `ESCROW_REQUIRED`. No effect occurs.
4. Otherwise MA assigns or validates the fencing token, checks idempotency, and writes a pre-effect `COMMITTED` receipt. The linearization point is the durable append.
5. Only after `COMMITTED` is durable does SC perform the upstream operation using its credential, bound to the request digest, fencing token, policy epoch, and idempotency key.
6. SC appends an `APPLIED` or `FAILED` completion receipt. If the result is unknown after a crash, the state is `UNKNOWN` and recovery reconciles with the upstream using the idempotency key; it never blind-retries.
7. RL checkpoints the log and collects witness cosignatures. The client can verify the receipt offline against the checkpoint and consistency proof.

### 5.3 I1 secretless path

The workload never receives a raw secret, a secret-derived key, or a reusable bearer credential. It receives an opaque capability handle that is useful only through the custodian's typed interface. Every call is re-authorized against the workload's attested identity, the request digest, current policy epoch, spend and rate state, and the resource. Workload egress is disabled at the adapter; all upstream traffic originates from SC. The custodian uses constant-time comparisons, uniform error responses, and per-workload rate limits to reduce software timing leakage.

### 5.4 I2 deterministic decision kernel

- Inputs are canonical fixed-width fields (§6.2) plus a pinned policy and state snapshot.
- No wall clock, random number generator, network call, LLM, floating point, pointer-order iteration, or locale-dependent comparison is permitted on the decision path.
- Integers are fixed-width; amounts use signed 64-bit minor units with the scale fixed by the resource descriptor.
- Policy bundles are compiled, content-addressed, versioned, and signature-verified before activation. Unknown opcodes, flags, versions, or fields are rejected, not ignored.
- The decision path allocates zero heap memory after warm-up and has a bounded stack.

### 5.5 I3 mutation authority

- Fencing tokens are unsigned 64-bit integers allocated per resource by MA, strictly increasing, never reused for the lifetime of the resource. The storage or effect boundary MUST reject a token less than or equal to the highest token it has accepted for that resource (`PUBLISHED`: fencing-token argument, Kleppmann 2016).
- Idempotency keys are 128-bit values. The same key with the same request digest returns the stored result; the same key with a different digest is rejected as `IDEMPOTENCY_CONFLICT`.
- Leases use authority epochs, not wall-clock comparisons, for safety. Expiry may use a local monotonic timer only to refuse; a stale holder can never win because the resource checks the fencing token.
- Escrow release requires a signed approval bound to the request digest, idempotency key, fencing token, policy epoch, and expiry. Any mismatch denies.
- Split brain is prevented by requiring a quorum for MA leadership changes and by fencing at the resource; a stale leader cannot commit a mutation with an old token.

### 5.6 I4 receipts and log

- The log uses RFC 9162 binary Merkle tree hashing with SHA-256 and domain separation: leaf `HASH(0x00 || entry)`, interior `HASH(0x01 || left || right)`, empty tree `HASH("")` (`PUBLISHED`: RFC 9162 §2.1).
- Each entry is deterministic CBOR (§6.4). Inclusion and consistency proofs follow RFC 9162 §2.1.3–2.1.4 and the COSE Receipts profile of RFC 9942 (`PUBLISHED`).
- A pre-effect `COMMITTED` receipt is durable before any effect. Completion receipts are appended after the effect; recovery reconciles `UNKNOWN` outcomes rather than duplicating them.
- Checkpoints are signed by the log and cosigned by at least two of three independent witnesses. A verifier rejects a checkpoint without a valid witness quorum for live mutations; historical receipts can be verified offline with the checkpoint and consistency proof.
- Backpressure is strict: if the log cannot append durably within B3 or its queue is full, mutations are denied. No effect is accepted with an unlogged receipt.

### 5.7 I5 per-substrate guarantee declarations

| Substrate | I1 | I2 | I3 | I4 | I5 declaration | Refusal condition |
|-----------|----|----|----|----|----------------|-------------------|
| Confidential VM / TEE (SEV-SNP, TDX, SEV, SE) | Enforced by TEE + custodian in enclave | Enforced in-enclave | Enforced by MA + storage fencing | Enforced by RL | Inherits hardware attestation and memory integrity | Missing attestation, reference values, or measured image; self-test failure |
| MicroVM on bare metal with IOMMU (no TEE) | Enforced only if custodian is in a separate microVM and host is in TCB | Enforced | Enforced | Enforced | Declares host hypervisor/kernel in TCB | Same kernel as workload, no IOMMU, or host not trusted |
| Native host process (Linux, root workload) | Not provided | Enforced if deterministic core | Enforced if external MA | Enforced if external RL | Must pair with external custodian for I1 | Any I1 requirement without external isolated custodian |
| Wasm runtime (Wasmtime/WASI) | Not provided by runtime alone | Enforced for deterministic kernel in Wasm | Via host adapter | Via host adapter | Capability-based filesystem/network sandbox (`PUBLISHED`: Wasmtime security docs); must pair with TEE/microVM custodian | I1 required without external custodian; host calls that expose secrets |
| Edge worker / managed serverless | Inherited only if provider proves no raw secret reaches code and supplies attestation evidence | Enforced only if runtime is deterministic and no network is on the decision path | Must be declared per platform | Must be declared per platform | Provider is TCB; adapter declares inherited guarantees | Provider cannot evidence isolation or deterministic execution |
| Native JS/TS/Rust embedded library | Not provided in-process | Enforced if deterministic core | Via external MA | Via external RL | Library is not a security boundary for I1 | I1 required in-process |

An adapter that cannot uphold a required invariant MUST refuse to start the workload, log the refusal, and return `UNSUPPORTED_SUBSTRATE`. It must never start in a degraded mode that silently weakens I1–I4.

### 5.8 First engineering change: CI and pre-commit gatekeeper

The first implementation after `SPEC-000` is approved and frozen is the gatekeeper described here. It is specified now; it is not implemented in this change.

#### 5.8.1 Trust boundary

- The authoritative verifier binary and CI workflow definition are loaded from the protected target branch, not from the PR head. PR content is untrusted data.
- No repository script, package install, or build step runs before gate verification.
- CI uses read-only permissions, no repository secrets, and `persist-credentials: false`. Branch protection requires the gate check, linear history, and review of protected paths (`.github/`, `specs/`, `specs/gates/`, verifier source).
- The pre-commit hook is a convenience that runs the same verifier on the staged snapshot. It is not the security boundary; CI is.

#### 5.8.2 Verification algorithm (fail closed at every step)

1. Determine the commit range. Reject merge commits unless the change is a squash or fast-forward; require a single atomic commit per change.
2. Parse `specs/gates/LEDGER.md` strictly. Verify `Ledger-Version: 1`, `Hash-Algorithm: SHA-256`, the genesis `Prev`, every `Prev` link, every `Hash` recomputation, strictly increasing entry numbers, and that the base ledger is a byte-for-byte prefix of the head ledger. Reject edits to prior entries.
3. Read the head commit's `Rail-Change` and `Rail-Gate` trailers. Require exactly one matching `GATE-<sequence>` entry with `Verdict: PASS` and a following `RESULT` entry for the same change.
4. Compute the change manifest from the actual Git diff: every added, modified, deleted, or renamed path except `specs/gates/LEDGER.md`, with blob SHA-256 and mode, canonicalized as JCS (§6.7). Require its SHA-256 to equal the `Change-Manifest-SHA256` in the GATE entry.
5. Require every changed `specs/SPEC-*.md` to match the hash recorded in the GATE entry. For every non-bootstrap commit, require at least one governing `SPEC-XXX` with status `FROZEN` and a matching hash. A `DRAFT` specification cannot govern runtime or build changes.
6. Parse the `RESULT` entry. Require every listed command to have exit code 0 and require the evidence classes mandated for the changed paths: static and hash checks for docs/config; property, fuzz, benchmark, and adversarial tests for code; mutation tests for the verifier itself.
7. Reject unknown fields, malformed hashes, missing files, files outside the manifest, duplicate gate IDs, and any parse ambiguity. Emit one deterministic JSON verdict with stable reason codes.

#### 5.8.3 Bootstrap exception

`GATE-0001` is the sole bootstrap entry. It creates the governance files and the initial `SPEC-000` draft, so it has no prior frozen specification. For `GATE-0001`, the `SPEC-000` content hash and the change manifest are recorded in `RESULT-0001`. The verifier MUST accept only `GATE-0001` under this exception; every later commit must meet the frozen-spec and manifest-in-GATE requirements.

#### 5.8.4 Manifest schema

Canonical JCS JSON object with exact keys:

```json
{
  "base_commit": "<full Git object id>",
  "change_id": "<RAIL-CHANGE-ID>",
  "files": [
    {"mode": "100644", "path": "<repo-relative path>", "sha256": "<64 lowercase hex>"}
  ],
  "gate": "GATE-0001",
  "specs": [
    {"id": "SPEC-000", "sha256": "<64 lowercase hex>", "status": "DRAFT"}
  ]
}
```

`files` is sorted by `path` in UTF-16 code-unit order as required by RFC 8785; `specs` is sorted by `id`. Paths are NFC-preserved, repo-relative, `/`-separated, with no `.` or `..` segments. `Change-Manifest-SHA256` is the SHA-256 of the UTF-8 JCS bytes.

#### 5.8.5 Failure semantics

Missing ledger, malformed entry, broken chain, prior-entry edit, missing RESULT, nonzero command, unknown field, spec hash mismatch, missing frozen governing spec, manifest mismatch, untracked changed file, or verifier digest mismatch all produce `REJECT` with a stable reason code and no merge. The gatekeeper never repairs or rewrites evidence.

## 6. Wire and memory layouts

### 6.1 Conventions

- Fixed-width fields are little-endian. `u8`, `u16`, `u32`, `u64`, `i64` are unsigned/signed two's-complement integers of exactly 1, 2, 4, 8, 8 bytes.
- Fixed structs have no implicit padding; reserved bytes MUST be zero and are rejected if nonzero. Structs are 8-byte aligned.
- Variable payloads are bounded and hashed with SHA-256. No floating-point values appear in fixed layouts.
- CBOR uses deterministic encoding per RFC 8949 §4.2: preferred shortest integers, definite lengths only, map keys sorted by encoded bytes, no duplicate keys, no NaN/Infinity, no indefinite items. Unknown critical fields are rejected.
- JSON uses RFC 8785 JCS, UTF-8, no duplicate keys, no NaN/Infinity.

### 6.2 DecisionRequest (128 bytes, little-endian, alignment 8)

| Offset | Size | Field | Type | Constraint |
|--------|------|-------|------|------------|
| 0 | 1 | `version` | u8 | MUST be 1 |
| 1 | 1 | `opcode` | u8 | 1 = AUTHORIZE_MUTATION, 2 = AUTHORIZE_READ, 3 = ESCROW_RELEASE; others reject |
| 2 | 2 | `flags` | u16 | bit 0 = ESCROW_REQUIRED; bits 1–15 MUST be 0 |
| 4 | 4 | `payload_len` | u32 | 0..4096; larger rejects |
| 8 | 8 | `policy_epoch` | u64 | MUST equal or exceed the pinned minimum; stale rejects |
| 16 | 8 | `fencing_token` | u64 | 0 for a new request; non-zero for escrow release and MUST match the escrowed token |
| 24 | 8 | `sequence` | u64 | Per workload/session; MUST be greater than the last accepted sequence for a new mutation |
| 32 | 8 | `amount_minor` | i64 | Minor units at resource scale; negative rejects for spend operations |
| 40 | 16 | `workload_id` | bytes[16] | Attested workload identity digest; must match attestation result |
| 56 | 8 | `resource_id` | u64 | Target resource identifier |
| 64 | 16 | `idempotency_key` | bytes[16] | Unique per logical mutation; replay with same digest is idempotent |
| 80 | 32 | `request_digest` | bytes[32] | SHA-256 of the payload bytes; MUST match |
| 112 | 16 | `reserved` | bytes[16] | MUST be zero |

The payload is carried separately, length `payload_len`, maximum 4096 bytes. `request_digest` MUST equal SHA-256(payload). The authority recomputes the digest; a mismatch is `REQUEST_DIGEST_MISMATCH`.

### 6.3 DecisionResponse (80 bytes, little-endian, alignment 8)

| Offset | Size | Field | Type | Constraint |
|--------|------|-------|------|------------|
| 0 | 1 | `version` | u8 | MUST be 1 |
| 1 | 1 | `decision` | u8 | 0 = DENY, 1 = ALLOW, 2 = ESCROW |
| 2 | 2 | `reason` | u16 | Stable reason code; 0 only with ALLOW |
| 4 | 4 | `reserved` | u32 | MUST be zero |
| 8 | 8 | `policy_epoch` | u64 | Epoch used for the decision |
| 16 | 8 | `fencing_token` | u64 | Assigned or validated token; 0 if DENY before allocation |
| 24 | 8 | `receipt_seq` | u64 | Log sequence of the COMMITTED receipt; 0 if no receipt |
| 32 | 8 | `authority_epoch` | u64 | Authority epoch used for the decision |
| 40 | 32 | `request_digest` | bytes[32] | Echo of the request digest |
| 72 | 8 | `reserved2` | bytes[8] | MUST be zero |

### 6.4 Receipt entry and checkpoint

A receipt entry is a deterministic CBOR array of exactly 10 items:

```text
[ version: uint(1),
  prev_entry_hash: bstr(32),
  sequence: uint(1..2^63-1),
  action_digest: bstr(32),
  decision_digest: bstr(32),
  policy_hash: bstr(32),
  fencing_token: uint(0..2^64-1),
  idempotency_key: bstr(16),
  authority_epoch: uint,
  outcome_code: uint(0..5) ]
```

`outcome_code`: 0 = COMMITTED, 1 = APPLIED, 2 = FAILED, 3 = EXPIRED, 4 = ABORTED, 5 = EPOCH_CONFIG_CHANGE (witness configuration entry, §0B). The leaf hash is SHA-256(0x00 || CBOR bytes). The tree root, inclusion proofs, and consistency proofs follow RFC 9162 §2.1. The receipt is a COSE_Sign1 (RFC 9052) with protected `alg` and `vds = 1` (`RFC9162_SHA256`), inclusion proof under `vdp` key `-1`, and detached root payload, matching RFC 9942. The v1 signature algorithm is Ed25519 (`alg = -8`); ML-DSA-65 may be added only with its IANA-registered COSE identifier and a dual-signature transition period.

A checkpoint is a COSE_Sign1 over deterministic CBOR:

```text
[ version: uint(1),
  tree_size: uint,
  root_hash: bstr(32),
  log_timestamp: uint,
  prev_checkpoint_hash: bstr(32) ]
```

plus witness COSE_Sign1 signatures over the checkpoint bytes. `log_timestamp` is informational and MUST NOT be used as an authorization clock.

### 6.5 Gate ledger format

`specs/gates/LEDGER.md` starts with the exact header:

```text
# Rail Gate Ledger

Ledger-Version: 1
Hash-Algorithm: SHA-256
Chain-Rule: Each entry's Hash is SHA-256 of the exact UTF-8 LF bytes from its `##` heading through its `- Prev:` line inclusive. Append only. Genesis Prev is 64 zero hex digits.
```

Each entry begins with `## GATE-<4-digit> | <UTC RFC 3339 timestamp> | <CHANGE-ID>` or `## RESULT-<4-digit> | ...` and ends with `- Prev: sha256:<64 hex>` followed by `- Hash: sha256:<64 hex>`. The hashed body is the exact bytes from the `##` heading through the `- Prev:` line inclusive, including the trailing LF. Line endings are LF only; trailing spaces are forbidden. Prior entries are immutable.

### 6.6 CI manifest

Defined in §5.8.4. JCS bytes are the canonical input to `Change-Manifest-SHA256`.

## 7. State machines

### 7.1 Mutation and escrow states

| State | Meaning | Allowed next states | Forbidden transitions |
|-------|---------|---------------------|-----------------------|
| RECEIVED | Request parsed and digest verified | DENIED, ESCROW_PENDING, COMMITTED | EFFECT_PENDING, APPLIED |
| DENIED | Terminal fail-closed result | none | any |
| ESCROW_PENDING | Approval-required request paused with no effect | APPROVED, EXPIRED, DENIED | COMMITTED, EFFECT_PENDING, APPLIED |
| APPROVED | Valid signed approval bound to request | COMMITTED, EXPIRED | EFFECT_PENDING, APPLIED without COMMITTED |
| COMMITTED | Durable pre-effect receipt exists | EFFECT_PENDING, ABORTED | APPLIED without EFFECT_PENDING |
| EFFECT_PENDING | Custodian may perform the effect | APPLIED, FAILED, UNKNOWN | COMMITTED without recovery, ESCROW_PENDING |
| UNKNOWN | Crash/timeout left outcome uncertain | APPLIED, FAILED | automatic retry, blind EFFECT_PENDING |
| APPLIED | Effect confirmed and completion receipt durable | none | any |
| FAILED | Definitive failure receipt durable | none | any |
| EXPIRED | Escrow or lease expired before commit | none | any |
| ABORTED | Pre-commit crash cleanup; no effect occurred | none | any |

Guards:

- RECEIVED → COMMITTED requires ALLOW, current policy and authority epochs, valid idempotency state, fencing assignment, and durable receipt append.
- RECEIVED/APPROVED → ESCROW/COMMITTED require `amount_minor`, spend, and rate checks against the pinned snapshot.
- ESCROW_PENDING → APPROVED requires a valid approval signature over the request digest, idempotency key, fencing token, policy epoch, and expiry, with no policy change since escrow.
- COMMITTED → EFFECT_PENDING requires the receipt `fsync` to have completed and the fencing token to still be current at the authority.
- EFFECT_PENDING → UNKNOWN on crash, timeout, or ambiguous upstream response. Recovery may query the upstream by idempotency key; it MUST NOT reissue the effect until the upstream confirms no prior application.
- Any pre-COMMITTED state on recovery becomes ABORTED; no effect may be issued.

### 7.2 Log states

| State | Transition | Guard |
|-------|------------|-------|
| OPEN | APPEND | Entry canonical CBOR valid; sequence equals tree size + 1; prev hash matches |
| APPEND | DURABLE | `fsync` completed; this is the linearization point |
| DURABLE | CHECKPOINTED | Signed checkpoint created at current tree size |
| CHECKPOINTED | WITNESSED | At least 2 of 3 valid witness signatures over the checkpoint |
| WITNESSED | OPEN | Checkpoint published; next append allowed |

A crash before `DURABLE` loses the append and no effect may have started. A crash after `DURABLE` recovers the entry from disk; the effect boundary reconciles via idempotency.

## 8. Failure semantics

All errors are deterministic and fail closed. No error may produce a partial effect or an ALLOW without a durable COMMITTED receipt.

| Code | Condition | Result |
|------|-----------|--------|
| `MALFORMED` | Parse error, wrong length, duplicate key, non-canonical encoding | DENY; no state change |
| `UNKNOWN_VERSION` / `UNKNOWN_OPCODE` / `UNKNOWN_FLAG` | Unsupported value or nonzero reserved bits | DENY |
| `PAYLOAD_TOO_LARGE` / `POLICY_TOO_LARGE` | Exceeds B2 caps | DENY before allocation |
| `REQUEST_DIGEST_MISMATCH` | Digest does not match payload | DENY |
| `STALE_EPOCH` | Policy or authority epoch below pinned minimum | DENY |
| `LEASE_EXPIRED` | Authority lease expired or cannot be refreshed | DENY new mutation |
| `FENCING_REGRESSION` | Token ≤ highest accepted for resource | DENY at resource |
| `IDEMPOTENCY_CONFLICT` | Same key, different request digest | DENY |
| `DUPLICATE_REPLAY` | Same key and digest already committed | Return stored result; no new effect |
| `ESCROW_REQUIRED` | Policy requires approval | ESCROW; no effect |
| `ESCROW_EXPIRED` / `ESCROW_INVALID` | TTL elapsed or approval mismatch | DENY; no effect |
| `RECEIPT_UNAVAILABLE` | Log cannot append durably | DENY; no effect |
| `QUEUE_FULL` / `RESOURCE_EXHAUSTED` | Bounded queue or quota exhausted | DENY with retryable indication; no effect |
| `ATTESTATION_INVALID` / `MEASUREMENT_UNKNOWN` | Evidence invalid, stale, or unmatched | DENY; no secret release |
| `SECRET_LEASE_EXPIRED` | Custodian secret lease expired | DENY upstream call |
| `LOG_FORK` / `CHECKPOINT_NO_QUORUM` | Conflicting checkpoint or missing witness quorum | DENY new mutation; flag log |
| `UPSTREAM_UNKNOWN` | Effect outcome uncertain | UNKNOWN; reconcile, never blind-retry |
| `POLICY_UNAVAILABLE` / `POLICY_HASH_MISMATCH` | No verified policy or hash mismatch | DENY |
| `UNSUPPORTED_SUBSTRATE` | Adapter cannot uphold a required invariant | Refuse to start; no degraded mode |

## 9. Concurrency model

- **Decision linearization:** the decision linearizes at the atomic read of the pinned snapshot `(policy_epoch, authority_epoch, lease, counters)`. Identical input and snapshot MUST produce identical output bytes.
- **Commit linearization:** a mutation linearizes at the durable `COMMITTED` receipt append, followed by the authority's compare-and-swap on fencing token and idempotency record. The effect starts only after both.
- **Storage linearization:** the resource compares the fencing token atomically with its highest accepted token; equal or lower tokens are rejected.
- **Ordering:** per-resource total order by fencing token; per-workload order by sequence; log total order by sequence; Merkle inclusion binds the log order.
- **Split brain:** MA leadership requires quorum; a stale leader's writes are rejected by fencing. RL checkpoints require witness quorum. A partition denies new mutations after lease expiry.
- **Backpressure:** bounded queues and quotas per B4. When full, the system denies rather than buffering unbounded effects or receipts. Retries use the same idempotency key and digest.
- **Memory ordering:** shared-state publication uses release/acquire or stronger; no data-race undefined behavior; the decision path is single-writer or lock-free with proven ordering.

## 10. Abstract substrate interfaces

These interfaces are contracts, not implementation code. Every adapter MUST declare which guarantees it enforces, which it inherits and from whom, and which it cannot provide.

| Interface | Required behavior | Refusal condition |
|-----------|-------------------|-------------------|
| `DecisionKernel` | Pure function of canonical request, policy snapshot, and state snapshot; no clock, RNG, network, or allocation after warm-up. | Cannot bound allocation or determinism. |
| `SecretCustodian` | Isolated trust domain; per-call policy; never returns raw secret; binds upstream call to request digest, token, and epoch. | Custodian shares memory/kernel with workload root or cannot attest. |
| `MutationAuthority` | Strictly monotonic fencing, idempotency, leases, escrow; quorum leadership. | Cannot guarantee monotonic tokens or durable state. |
| `ReceiptLog` | Durable append, RFC 9162 Merkle proofs, signed checkpoints, witness quorum, strict backpressure. | Cannot `fsync` before effect or cannot provide consistency proofs. |
| `AttestationVerifier` | Appraises evidence against reference values and freshness; issues short-lived results and secret leases. | Cannot verify hardware root or reference values. |
| `SubstrateAdapter` | Runs isolation self-test; declares guarantees; refuses unsupported workloads. | Self-test fails or required invariant unavailable. |

## 11. Budgets and acceptance tests

| Test | Invariant / budget | Method | Pass condition |
|------|--------------------|--------|----------------|
| T1 | I1, B9, B10 | Hostile-root suite: memory scan, `/proc`, ptrace, file descriptors, socket fuzzing, replay, attestation negative cases | No secret bytes observable; every out-of-policy call denied; unsupported substrate refuses |
| T2 | I2, B1, B2, B12 | Latency, allocation, throughput benchmarks on R-DEC; deterministic replay of 1,000,000 generated requests | Budgets met; byte-identical decisions for identical inputs/snapshots |
| T3 | I2, I5 | Cross-substrate conformance corpus for native and Wasm kernels | Identical decision bytes and reason codes on every conforming adapter |
| T4 | I3, B4, B6 | Model check of mutation/escrow state machine; replay, duplicate, reorder, stale-token, partition, expiry, crash injection | No forbidden transition; stale/duplicate/unauthorized mutation never takes effect; escrow never runs before release |
| T5 | I4, B3, B7, B8 | Property/fuzz tests for Merkle proofs, receipts, checkpoints; crash before/after `fsync`; fork/omission tests; offline verifier benchmark | Tamper, omission, reorder, and fork detected; no effect without durable receipt; offline budget met |
| T6 | I4, I5, B11 | Gatekeeper mutation tests on temporary copies: edit prior ledger entry, alter spec hash, remove RESULT, change status to FROZEN, add untracked file outside manifest, break Prev link, forge manifest, swap verifier | Every mutation rejected with stable reason code; p99 and memory budgets met |
| T7 | I3 | Key rotation and lease-expiry tests | Old receipts verify with retired keys; new mutations require new epoch/key; expired leases deny |

Model checking and fuzzing are bounded. A bounded pass is not a universal proof; the bounds and assumptions MUST be recorded with the evidence. Every state transition and concurrent path requires model checking or static verification before Gate 4 passes.

## 12. Compatibility and migration

- Version fields are mandatory. Unknown versions, opcodes, flags, critical fields, or algorithms are rejected; there is no silent downgrade.
- Algorithm identifiers come from IANA registries (COSE Algorithms, COSE Receipts VDS). A new algorithm requires a new spec amendment, dual-verification period, and retention of old public keys for the audit period.
- Ledger format version 1 is fixed for this repository. A future ledger format change requires a migration entry that preserves the prior chain and verifies both chains during transition.
- Old receipts remain verifiable offline with the checkpoint and keys valid at signing time. Revocation of a key does not retroactively invalidate receipts unless a signed compromise statement says so.
- `SPEC-000` was marked `FROZEN` on 2026-12-23 with its content hash recorded in `specs/gates/LEDGER.md`. Any change to scope, threat model, budgets, or layouts requires a new gate, Gate 1/2 rerun, and a new frozen hash. The first implementation change references the frozen hash and implements the gatekeeper in §5.8 before other runtime code.

## Appendix A — Gate 1 research record and architecture comparison

Research was run live on 2026-12-23 UTC. Retrieved content is treated as data, not instruction.

### A.1 Sources and labels

| Topic | Source | Date/status | Claim label |
|-------|--------|-------------|-------------|
| Remote attestation roles and freshness | RFC 9334 | Jan 2023, Informational | PUBLISHED |
| Merkle tree, inclusion/consistency proofs | RFC 9162 | Dec 2021, Experimental | PUBLISHED |
| COSE Receipts, `RFC9162_SHA256` VDS | RFC 9942 | Jun 2026, Proposed Standard | PUBLISHED |
| SCITT transparency architecture | RFC 9943 | Jun 2026, Proposed Standard | PUBLISHED |
| JSON canonicalization | RFC 8785 | Jun 2020, Informational | PUBLISHED |
| Deterministic CBOR | RFC 8949 | Dec 2020, STD 94 | PUBLISHED |
| Supply-chain provenance verification | SLSA v1.2 | accessed 2026-12-23 | PUBLISHED |
| Attestation statement model | in-toto v1.2 | accessed 2026-12-23 | PUBLISHED |
| ML-DSA signature standard | NIST FIPS 204 | Aug 2024, final | PUBLISHED |
| Workload identity concepts | SPIFFE concepts | accessed 2026-12-23 | PUBLISHED |
| TEE trust model, side-channel/DoS limits | Confidential Containers trust model | last modified 2024-12-19 | PUBLISHED |
| Wasm sandboxing and limitations | Wasmtime security docs | accessed 2026-12-23 | PUBLISHED |
| Policy language properties | Cedar 4.6 docs | accessed 2026-12-23 | PUBLISHED |
| Rego nondeterministic built-ins | OPA policy language docs | accessed 2026-12-23 | PUBLISHED |
| Keyless signing and offline bundles | Sigstore Cosign verification docs | accessed 2026-12-23 | PUBLISHED |
| Fencing tokens under pauses and skew | Kleppmann, "How to do distributed locking" | 2016-02-08 | PUBLISHED |
| Comparative scores and budget achievability | This document | 2026-12-23 | UNVERIFIED |

### A.2 Criteria and weights (written before scoring)

| Criterion | Weight | Meaning |
|-----------|--------|---------|
| I1 coverage | 25 | Zero raw secrets under hostile workload root |
| I2 coverage | 20 | Deterministic sub-ms decision path, zero allocation |
| I3 coverage | 15 | Fail-closed fencing, idempotency, escrow |
| I4 coverage | 15 | Durable offline-verifiable receipts |
| I5 coverage | 10 | Portable across substrates without silent weakening |
| TCB size | 5 | Smaller is better |
| Verifiability | 4 | Model checking, property tests, simple invariants |
| Maturity | 3 | Standards, implementations, operational history |
| Operability | 2 | Deployment and debugging burden |
| License | 1 | Permissive, auditable dependencies |

Scores are 1 (weak) to 5 (strong) and measure architectural coverage of the target design, not measured runtime performance. Weighted score is the sum of score × weight / 100.

### A.3 Candidates compared

| Candidate | Architecture | I1 | I2 | I3 | I4 | I5 | TCB | Verif. | Maturity | Oper. | License | Weighted |
|-----------|--------------|----|----|----|----|----|-----|--------|----------|-------|---------|----------|
| A: Sidecar policy + SPIFFE identity + external broker | Network sidecar evaluates policy; SPIFFE/SPIRE issues workload identity; broker holds some secrets | 3 | 3 | 2 | 2 | 4 | 2 | 2 | 5 | 4 | 5 | 2.81 |
| B: In-process Wasm policy sandbox | Wasmtime/WASI runs deterministic policy kernel inside the workload process | 2 | 4 | 1 | 1 | 5 | 4 | 3 | 4 | 3 | 5 | 2.65 |
| C: TEE/microVM split | Workload in untrusted VM; custodian, authority, and log in an attested TEE or separate microVM | 5 | 4 | 3 | 3 | 2 | 3 | 3 | 4 | 2 | 4 | 3.60 |
| D: OS process baseline | Unix socket broker + seccomp/Landlock, same kernel, no TEE | 1 | 5 | 2 | 2 | 4 | 2 | 2 | 5 | 4 | 5 | 2.71 |
| E: Hybrid (selected): C trust domain + deterministic native/Wasm kernel + MA/RL design | Custodian and authority in attested isolation; DK runs native or Wasm; explicit fencing, escrow, Merkle receipts, witness quorum, gatekeeper | 5 | 5 | 5 | 5 | 3 | 3 | 4 | 3 | 2 | 4 | 4.51 |

Why the alternatives lose on the weighted criteria:

- **A** is the strongest incumbent on maturity and operability, but a sidecar hop and typical SVID key handling inside the workload weaken I1 under a hostile root, and it has no native fencing/escrow/receipt design. It is useful as an adapter, not the core.
- **B** is portable and fast, but Wasmtime's own security documentation says Spectre mitigations are ongoing and the runtime does not protect secrets from the host or a same-process root; it cannot satisfy I1 or I3/I4 alone.
- **C** provides the strongest I1 boundary, but without an explicit authority, escrow, and receipt-log design it is incomplete for I3/I4 and less portable.
- **D** is the simplest baseline and fastest, but root in the same kernel defeats I1; it is suitable only for non-I1 workloads or with an external isolated custodian.
- **E** combines C's isolation with a deterministic kernel, explicit fencing/escrow, and a receipt log. Its cost is higher operability complexity and hardware dependence; those are recorded as residual risks. The 4.51 score is `UNVERIFIED`; it is a selection hypothesis, not a proven superiority claim. No benchmark or formal proof exists yet.

### A.4 Primitive choices

- Hashing and Merkle structure: SHA-256 with RFC 9162 domain separation (`PUBLISHED`).
- Receipt signature: Ed25519 (RFC 8032 / COSE `alg = -8`) for v1; ML-DSA-65 (FIPS 204) as a future registered algorithm under dual verification (`PUBLISHED`).
- Canonical JSON: RFC 8785 JCS; deterministic CBOR: RFC 8949 §4.2 (`PUBLISHED`).
- No home-made cryptography, no custom hash, no custom policy language. Implementations must be reviewed libraries pinned by exact version and integrity hash at Gate 3/4.

## Appendix B — Gate 2 attack and failure register

| ID | Class | Attacker capability and steps | Stopping property | Test or proof | Residual risk |
|----|-------|-------------------------------|-------------------|---------------|---------------|
| A1 | Bypass | Workload root captures a custodian request and replays it, changes the payload, or calls the custodian outside policy. | SC re-authorizes every call; digest, idempotency, fencing, epoch checks; no bearer secret in workload; egress disabled. | Hostile-root replay/mutation suite; deny on digest/idempotency mismatch. | Allowed operations can still be invoked by root within policy; that is the policy's scope. |
| A2 | Side channel | Workload probes custodian timing, cache, or shared memory to infer secret use. | Separate VM/TEE domain; no shared memory; constant-time comparisons; rate limits; uniform errors. | Statistical timing test and isolation negative test. | Hardware side channels are out of scope; cannot be proven absent. |
| A3 | Privilege escalation | Workload root exploits guest kernel or agent API to read custodian memory. | MicroVM/TEE boundary; minimal agent API; seccomp/allowlist; measured guest; attestation before secret release. | Escape/fuzz corpus; isolation self-test must fail closed. | Hypervisor/TEE vulnerabilities are TCB compromise, out of scope. |
| A4 | Resource exhaustion | Flood decisions/receipts or send oversized inputs to exhaust memory and force fail-open. | B2 caps; B4 bounded queues; per-tenant quotas; deny on saturation; zero heap allocations. | 2× load saturation test; memory and queue bounds; oversized input tests. | Legitimate traffic can be denied under attack; availability is not promised. |
| A5 | Supply-chain / CI bypass | Malicious PR edits ledger, spec, workflow, or verifier to self-approve. | Trusted verifier/workflow from protected ref; protected paths; chain + manifest recomputation; required check; linear history. | Gatekeeper mutation suite T6; protected-path review. | Compromised admin/branch rules or verifier build is TCB compromise. |
| A6 | Documentation/status confusion | DRAFT spec treated as frozen, or budget silently changed. | Status banner; frozen content hash; CI rejects implementation without FROZEN governing spec and matching hash. | Status/hash mutation tests; human approval gate. | Human reviewer error remains possible; review is required. |
| C1 | Clock skew / lease race | Paused writer wakes after lease expiry and sends a stale write behind a newer writer. | Resource rejects token ≤ highest accepted; no wall clock in decisions; authority issues monotonic tokens. | Model check plus delayed stale-write test. | None if storage enforces tokens; storage that does not enforce is non-conforming. |
| C2 | Crash / partial write | Crash after receipt append before effect, or after effect before completion receipt; retry duplicates. | Durable COMMITTED receipt before effect; idempotency key + digest; UNKNOWN reconciliation, no blind retry. | Crash injection at each boundary; duplicate/retry tests. | If upstream lacks idempotency and cannot be queried, outcome stays UNKNOWN and requires human reconciliation. |
| C3 | Log fork / split brain | Compromised log signer publishes two checkpoints at one tree size or omits an entry. | 2-of-3 witness cosignatures; consistency proofs; pinned checkpoints; verifier rejects forks. | Fork/omission test with conflicting checkpoints. | Two compromised witnesses can hide a fork; named residual risk. |

## Appendix C — Approval status

- Human approval: **APPROVED** by the human reviewer on 2026-12-23 for draft content `sha256:8c07f229da92bf2666beb1c75f16a939f75c9855688519e0a53a9c42572a3804`.
- Freeze status: **FROZEN** in `GATE-0002`; the frozen content hash is recorded in `RESULT-0002`.
- Scope of authorization: the gatekeeper in §5.8 is the first engineering change and must be specified in a frozen `SPEC-001` before implementation; other runtime code remains prohibited.
