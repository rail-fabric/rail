# SPEC-007 — Production Hardening, Cryptographic Agility, Distributed Consistency, and Ecosystem Proxy Architecture

- **Spec ID:** SPEC-007
- **Status:** FROZEN
- **Version:** 1.0.1
- **Date:** 2026-12-24
- **Governing parent:** `specs/SPEC-000.md` — `sha256:e388747b0b1f079e2da9c5fe34d5586c896d75c505b640e17328f0bed7c07464`, FROZEN (v2.0.0)
- **Implementation dependencies:** `specs/SPEC-002.md` — `sha256:fa6006929c5e922c056b0c78f0d32ef35862bfb2dbd8ffa578a8905009e693a1`, FROZEN (v2.0.0); `specs/SPEC-003.md` — `sha256:803a1a538b25c7da6d75fb55bc00885ab331a1c907c914b3951b594728f4c949`, FROZEN (v2.0.0); `specs/SPEC-005.md` — `sha256:b2f34b3a4e25c710081ed0654a94d370bdb2dc4e045b7ac69f80957dccde24ac`, FROZEN (v2.0.0); `specs/SPEC-006.md` — `sha256:bc2b04bc925be1c04e6774070798ad3ac381aececaf8b70702b3dc20d6fa37bd`, FROZEN (v2.0.0)
- **Freeze rule:** Frozen on 2026-12-24 in `GATE-0011`; the frozen content hash is recorded in `RESULT-0011`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.
- **Implementation status vocabulary:** `ACTIVE` (implemented and tested in this change), `DEFERRED-REFUSED` (contract fixed; the running system MUST refuse the feature with a stable error rather than silently degrade).

## 1. Scope, non-goals, invariants

### 1.1 Scope

This specification closes the 2027 production gaps identified by the Phase 1
audit (`F1`–`F17`, `N1`–`N8`) of `SPEC-000`–`SPEC-006`:

1. A single boot-time monotonic tick domain (`§3.1`, `ACTIVE`).
2. Hardware-rooted attestation levels and production secret classes (`§3.2`, `ACTIVE` for level gating; provider backends `DEFERRED-REFUSED`).
3. Locked-arena secret lifecycle (`§3.3`, `ACTIVE`).
4. Hybrid Ed25519 + ML-DSA-65 clearing receipts and batch verification (`§3.4`, Go `ACTIVE`; Rust verify `ACTIVE`; Node ML-DSA `DEFERRED-REFUSED`).
5. Indexed `RAILPOL2` policy arena (`§3.5`, `DEFERRED-REFUSED`; `RAILPOL1` remains the active format).
6. Content-addressed streaming payloads (`§3.6`, `DEFERRED-REFUSED`; metadata remains ≤4 KiB).
7. Endpoint idempotency classification and `INDETERMINATE_HALT` recovery (`§3.7`, `ACTIVE`).
8. Non-blocking witness coordination and `EPOCH_CONFIG_CHANGE` rotation (`§3.8`, non-blocking `ACTIVE`; rotation event `DEFERRED-REFUSED`).
9. Multi-node fencing/idempotency replication (`§3.9`, `DEFERRED-REFUSED`).
10. Stateless MCP 2026-07-28 gateway and transparent HTTP(S) proxy (`§3.10`, `DEFERRED-REFUSED`).
11. Capability-bound secret leases (`§3.11`, `ACTIVE` for method/path/body limits; JSON-schema pinning `DEFERRED-REFUSED`).

### 1.2 Non-goals

- No new cryptographic primitive is invented. ML-DSA-65 uses a reviewed FIPS 204
  implementation (`github.com/cloudflare/circl v1.6.1` in Go; RustCrypto
  `ml-dsa =0.1.3` in Rust), pinned by version and integrity hash.
- No availability promise under partition or resource exhaustion; fail closed.
- No hardware TEE/TPM/SPIRE quote parser is shipped in this change; the
  provider interface and refusal semantics are frozen, and concrete providers
  are `DEFERRED-REFUSED` until a reviewed implementation is pinned.
- No live registry publication, no remote push, no deployment.

### 1.3 Invariants served

| ID | Mechanism |
|----|-----------|
| I1 | Locked-arena secrets; hardware attestation level gating; capability-pinned leases; strict path/header validation; TLS 1.3 without resumption/0-RTT. |
| I2 | Boot-time tick domain; zero-allocation decision kernel unchanged; deterministic header order; `RAILPOL1` hot path unchanged. |
| I3 | `INDETERMINATE_HALT` on ambiguous non-idempotent crashes; envelope-bound recovery; no in-flight idempotency eviction; non-blocking witness quorum; monotonic fencing preserved. |
| I4 | Hybrid `-19` + `-49` receipts with downgrade protection; batch verification; receipt log retention beyond 4,096; witness independence. |
| I5 | Six-target matrix; Rust audited crates; Go/Rust/Node batch verification; deferred features refuse with stable codes. |

## 2. Threat model delta

- **AM-WORKLOAD** (existing): may attempt to read secret bytes from heap,
  replay leases, or redirect egress to an attacker-controlled path on an
  allowed host. Capability pinning and locked arenas raise the cost; TLS
  record buffers inside `crypto/tls` remain a named residual risk.
- **AM-NET** (existing): may answer DNS with multiple records (one unreachable),
  stall witnesses, or return header-order variations. Happy Eyeballs, witness
  timeouts, and deterministic header ordering apply.
- **AM-ATTEST**: a compromised workload can present a software attestation
  signed by a development key. Production classes MUST require `Hardware`
  attestation and refuse `SoftwareDev`.
- **AM-REPLAY**: crash/restart replay of non-idempotent effects. Classification
  plus `INDETERMINATE_HALT` stops automatic duplicate effects.
- **AM-LOG**: a compromised log process that also holds witness keys can forge
  quorum. Production `ReceiptLog` MUST NOT sign with local witness keys unless
  `AllowLocalWitnesses` is explicitly enabled for development.

## 3. Exact contracts and layouts

### 3.1 Boot-time tick domain (`core.BootTick`) — ACTIVE

- Unit: one tick = one millisecond since boot, including suspend/hibernation.
- Linux (`linux/amd64`, `linux/arm64`): `clock_gettime(CLOCK_BOOTTIME)` where
  `CLOCK_BOOTTIME = 7`; result `(sec*1000 + nsec/1e6)`.
- Windows (`windows/amd64`, `windows/arm64`): `QueryInterruptTime` from
  `kernel32.dll`; value is 100 ns units; tick = `value / 10000`.
- Other platforms (darwin): `time.Since(processStart)` monotonic fallback;
  `Declaration.BootTimeClock` is `false` and production secret classes are
  refused.
- `BootTick` MUST be non-decreasing for the lifetime of the boot. Callers MUST
  reject regressions (`TICK_REGRESSION`).
- Secret registration, `AttestationVerifier` challenge/verify, `IssueLease`,
  `UseLease`, and `localipc.Handle(frame, nowTick)` MUST all use this domain.
- Witness skew bound: a checkpoint whose `LogTimestamp` is less than the
  witness's `BootTick() - WitnessSkewTicks` (default 5,000) MUST be rejected
  with `WITNESS_TIMEOUT` or `CHECKPOINT_INVALID`.

### 3.2 Attestation levels — ACTIVE (gating), provider backends DEFERRED-REFUSED

- `AttestationLevel` is `uint8`: `0 = SoftwareDev`, `1 = Hardware`.
- `AttestationVerifierConfig.Level` sets the level recorded in
  `AttestationResult.Level`. A verifier that only checks an Ed25519-signed
  software statement MUST declare `SoftwareDev`.
- `CustodianConfig.RequireHardwareAttestation bool`: when true, `IssueLease`
  MUST reject `SoftwareDev` results with `ATTESTATION_INVALID`.
- `SecretClass`: `Development` (default) and `Production`. Production secret
  registration/lease issuance requires `RequireHardwareAttestation=true` and a
  `Hardware` provider; otherwise `ATTESTATION_REQUIRED` / `UNSUPPORTED_SUBSTRATE`.
- Provider interface (frozen, no implementation in this change):
  ```go
  type AttestationProvider interface {
      Name() string
      Verify(evidence []byte, expectedWorkload [16]byte, nonce [16]byte, nowTick uint64) (*AttestationResult, *Error)
  }
  ```
  Required providers: AWS Nitro NSM, Intel TDX, AMD SEV-SNP, TPM 2.0, and
  SPIFFE/SPIRE SVID. Until a provider is registered, `rail selftest
  --require-i1` and production secret classes refuse.

### 3.3 Locked secret lifecycle — ACTIVE

- `LockedBuffer` owns a dedicated `allocLockedMemory` region (Linux: anonymous
  `mmap` + `mlock` + `MADV_DONTDUMP`; Windows: `VirtualAlloc` + `VirtualLock`;
  Darwin: `mmap` + `mlock`).
- Transient copies of secret material (lease scratch, prefix+secret credential,
  secret-file read) MUST be allocated through `LockedBuffer`; `Zeroize()` MUST
  use `clear()` plus `runtime.KeepAlive` and then unlock/free.
- `core.ReadLockedFile(path, max)` reads a secret file into a locked buffer;
  the caller MUST zeroize it after registration.
- `transport.Sender` MUST write the injected credential header from the locked
  value slice without copying it into a concatenated request buffer; any
  non-secret request assembly buffer MUST be zeroized after the write.
- Residual risk (named): Go `crypto/tls` copies plaintext into its own record
  buffers; those buffers are inside the trusted runtime and are not zeroizable
  by Rail.

### 3.4 Receipts, hybrid signatures, batch verification — Go ACTIVE, Rust ACTIVE, Node ML-DSA DEFERRED-REFUSED

**Algorithm identifiers:** Ed25519 `-19` (default emission), EdDSA `-8`
(historical decode only when `AllowAlg8`), ML-DSA-65 `-49`.

**Hybrid receipt layout (`HybridReceiptTag = 399`):**

```text
tag(399) [ bstr(EdCOSE_Sign1), bstr(MLDSACOSE_Sign1) ]
```

- `EdCOSE_Sign1` is a standard COSE_Sign1 (tag 18) with protected
  `{1: -19, 395: 1}`, unprotected `{396: {-1: [bstr(proof)]}}` (inclusion) or
  `{396: {-2: [bstr(proof)]}}` (consistency), detached payload `null`, and a
  64-byte signature.
- `MLDSACOSE_Sign1` has the same structure with protected `{1: -49, 395: 1}`
  and a 3,309-byte ML-DSA-65 signature.
- Both signatures sign the same `Sig_structure = ["Signature1", protected,
  h'', root]` where `root` is the recomputed inclusion root (or the new root
  for consistency). The proof content MUST be byte-identical in both.
- ML-DSA-65 public key encoding is the raw 1,952-byte FIPS 204 public key.
- `ReceiptHardCapBytes = 65536`.
- Downgrade protection: `SuitePolicy.RequireHybrid=true` MUST reject a
  single-signature receipt with `HYBRID_REQUIRED`. `VerifyHybridInclusionReceipt`
  MUST verify both signatures and MUST reject if either fails or the roots
  differ.

**Batch verification (`VerifyInclusionBatch`):**

- Input: an ordered list of `(entryCBOR, receiptBytes)` plus the log public key
  (and ML-DSA key when hybrid) and suite policy.
- Output: per-item `(root, error)` and the shared root.
- Algorithm: verify each proof with a memoized internal-node cache keyed by
  `(level, index)`; identical internal nodes MUST be hashed once across the
  batch. The cache is bounded by the number of distinct nodes touched and is
  cleared after the batch.
- Implementations: Go `core.VerifyInclusionBatch`, Rust
  `rail_verify::verify_inclusion_batch`, Node `verifyInclusionBatch`.

### 3.5 `RAILPOL2` indexed policy arena — DEFERRED-REFUSED

- Magic `RAILPOL2`, version 1, little-endian header with `rule_count` u32,
  `index_offset` u32, `rules_offset` u32, sorted `(resource_id, rule_offset)`
  index entries, and fixed-size rule records. Supports 1..100,000 rules.
- Lookup: radix/binary index over `resource_id`; the decision path MUST remain
  zero-allocation and `< 200 ns` for lookups.
- **Implementation status:** not implemented in this change. `ParsePolicy`
  MUST reject `RAILPOL2` input with `ALGORITHM_UNSUPPORTED`/`MALFORMED` and the
  policy compiler MUST reject sources exceeding 64 rules with
  `POLICY_TOO_MANY_RULES`. No silent fallback to linear scanning is allowed.

### 3.6 Streaming payloads — DEFERRED-REFUSED

- `ActionEnvelope` v1 stays ≤4,096 bytes. A future `BodyDigest` field (SHA-256
  of the body, 32 bytes) plus a streaming egress buffer is specified here for
  wire compatibility but not implemented; bodies remain ≤65,536 bytes in the
  active egress frame.
- **Implementation status:** `DecodeEgressRequest` rejects bodies >65,536
  bytes with `EGRESS_REQUEST_INVALID`. No partial streaming path is enabled.

### 3.7 Endpoint classification and crash recovery — ACTIVE

- `IdempotencyClass`: `1 = IDEMPOTENT_SAFE`, `2 = NON_IDEMPOTENT_UNKNOWN`.
- `PipelineRequest.IdempotencyClass` selects recovery behavior. A
  `NON_IDEMPOTENT_UNKNOWN` request whose WAL record is recovered as
  `recordDurable` (effect unknown) MUST return `INDETERMINATE_HALT` (153) and
  MUST NOT call the sender. An operator MUST reconcile manually.
- `PipelineRequest.Envelope []byte` (optional, required for recovered records in
  production): when present, the pipeline MUST recompute
  `ActionDigest(Envelope)` and the envelope's `RequestDigest` and reject
  mismatch with `IDEMPOTENCY_CONFLICT`. Recovered records bind through the
  envelope digest.
- Idempotency tables MUST NOT evict in-flight entries; only completed entries
  are FIFO-evicted.

### 3.8 Witness coordination and rotation — non-blocking ACTIVE; rotation DEFERRED-REFUSED

- `CheckpointCoordinator.MaybeCheckpoint` MUST NOT hold the state mutex across
  witness RPCs. Each witness call is bounded by `WitnessTimeoutTicks` and a
  `context.Context`; a witness implementing `ContextWitness` is called with
  that context, otherwise the call runs in a goroutine and is abandoned on
  timeout (logged as a timeout; the abandoned goroutine must not mutate state).
- `ReceiptLog.Checkpoint()` MUST return `CHECKPOINT_NO_QUORUM` unless
  `ReceiptLogConfig.AllowLocalWitnesses` is true (development only).
- `EPOCH_CONFIG_CHANGE` (witness set rotation committed inside the Merkle log)
  is specified for future work: a config-change entry records
  `(old_epoch, new_epoch, new_witness_keys_hash)`; historical checkpoints verify
  under the old epoch. **Implementation status:** `DEFERRED-REFUSED`; the
  current log does not emit or accept epoch-change entries.

### 3.9 Multi-node fencing and idempotency replication — DEFERRED-REFUSED

- Contract: tenant-sharded state is replicated with a consensus log; each
  shard owns a monotonic fencing counter; worker nodes hold leases bound to
  `(shard, tenant, fencing_token)`; an idempotency table entry is replicated
  before the effect is acknowledged; stale nodes fail closed.
- **Implementation status:** single-process only. `rail selftest --multi-node`
  is not implemented; any multi-node configuration MUST be refused with
  `UNSUPPORTED_SUBSTRATE`.

### 3.10 MCP gateway and HTTP(S) proxy — DEFERRED-REFUSED

- Contract: a stateless MCP 2026-07-28 Streamable HTTP adapter (`tools/call`
  mapped to `callTool` envelopes with capability-pinned leases) and a
  transparent `HTTP_PROXY`/`HTTPS_PROXY` forward proxy that routes upstream
  requests through the JIT egress injector and refuses CONNECT to non-allowed
  hosts.
- **Implementation status:** `DEFERRED-REFUSED`; no gateway/proxy listener is
  started. `rail` MUST NOT advertise MCP/proxy support until implemented.

### 3.11 Capability-bound secret leases — method/path/body ACTIVE; JSON schema DEFERRED-REFUSED

- `SecretCapability{Methods []uint8, PathPrefix string, MaxBodyBytes int}` is
  attached to a secret via `RegisterSecretWithCapability`. `UseLease` MUST
  reject a request whose method is not listed, whose path does not start with
  `PathPrefix` (when non-empty), or whose body exceeds `MaxBodyBytes` (when
  >0), with `CAPABILITY_DENIED` (155).
- JSON-schema body pinning is `DEFERRED-REFUSED`.
- The injected header name may be any valid RFC token of length 1..64 that is
  not a forbidden hop-by-hop/credential header.

### 3.12 CI benchmark determinism and merge-queue verification alignment — ACTIVE

- `core/cmd/rail-bench decision` MUST emit the deterministic counters
  `allocs_total` (heap allocations observed over the fixed `alloc_ops` loop,
  which MUST be `200000`) and `alloc_ops` alongside the existing report fields.
- `rail-release-check benchdiff` MUST require `allocs_total == 0` on every
  baseline and candidate run (`DETERMINISTIC_ALLOC_BASELINE` /
  `DETERMINISTIC_ALLOC_CANDIDATE`) and MUST require `alloc_ops` to match across
  all runs (`PARAMETER_MISMATCH`). Wall-clock tail-latency floors remain, but a
  nonzero allocation count can never pass regardless of timing jitter.
- `rail-gate-merge-group.yml` MUST verify the queued pull-request head
  (`HEAD^2`) against its own parent (`HEAD^2^`), after checking with
  `git merge-base --is-ancestor` that the pull-request base is reachable from
  the merge-group base (`HEAD^1`). It MUST NOT pass the merge-group base
  (`HEAD^1`) as the `--base` of the pull-request head, because a pull-request
  head is not a child of the merge-group base.

## 4. State machines

### 4.1 Pipeline recovery

```text
PENDING --WAL durable--> DURABLE --effect--> COMMITTED
DURABLE --crash/restart--> RECOVERED_DURABLE
RECOVERED_DURABLE --IDEMPOTENT_SAFE retry--> COMMITTED
RECOVERED_DURABLE --NON_IDEMPOTENT_UNKNOWN retry--> INDETERMINATE_HALT (terminal until operator)
```

Forbidden: replaying a non-idempotent recovered record; committing without a
durable receipt; evicting an in-flight idempotency entry.

### 4.2 Escrow lifecycle

Unchanged from SPEC-003 §4.3; model-checked in §5.

### 4.3 Witness checkpoint

`IDLE -> SNAPSHOT -> RPC (mutex released) -> COLLECT -> INSTALL -> IDLE`; any
timeout/quorum failure transitions to `BLOCKED`, and `BeforeMutation` denies
until a successful checkpoint. A state change (new entries) during RPC aborts
the attempt and retries on the next call.

## 5. Formal model checking (bounded, `PROVEN` within bounds)

A deterministic exhaustive state-space checker (`core/modelcheck_test.go`)
explores every reachable state of:

1. **Escrow** (`TestModelCheckEscrow`): states `NONE, PENDING, APPROVED,
   COMMITTED, EXPIRED, ABORTED`; actions `Submit, Approve, Release, Expire`.
   Bound: all 6 states × transitions; asserts release only from `APPROVED`
   before expiry, effect count exactly 1, expired never commits.
2. **WAL crash recovery** (`TestModelCheckWALRecovery`): states `PENDING,
   DURABLE, EFFECT, COMMITTED, CRASHED`; crash at every step; two endpoint
   classes. Bound: 5 × 2 × crash points. Asserts `IDEMPOTENT_SAFE` converges to
   exactly one effect; `NON_IDEMPOTENT_UNKNOWN` crash after effect reaches
   `INDETERMINATE_HALT` with zero replayed effects.
3. **Witness rotation** (`TestModelCheckWitnessRotation`): epochs with 2-of-3
   witness sets; bound: 2 epochs × 3 witnesses × all signer subsets. Asserts
   quorum ≥2 distinct keys, no fork, historical checkpoints verify under the
   old epoch.
4. **Multi-node fencing** (`TestModelCheckMultiNodeFencing`): 2 nodes × 2
   writers × token range 0..3; bound: exhaustive interleavings of acquire/write.
   Asserts monotonic tokens and no stale write after a newer token.

A bounded model check is not a universal proof; the bounds are recorded in the
RESULT entry.

## 6. Failure semantics

| Code | Condition | Result |
|------|-----------|--------|
| `INDETERMINATE_HALT` (153) | Non-idempotent recovered record, effect unknown | Deny; no sender call; operator reconciliation required |
| `ATTESTATION_REQUIRED` (154) | Production class without hardware attestation | Deny lease/registration |
| `CAPABILITY_DENIED` (155) | Method/path/body outside secret capability | Deny egress |
| `HYBRID_REQUIRED` (156) | Single-signature receipt under `RequireHybrid` | Deny verification |
| `TICK_REGRESSION` (existing) | Boot tick decreased | Deny |
| `UNSUPPORTED_SUBSTRATE` | Deferred feature requested | Refuse at startup/parse |

## 7. Concurrency model

- `BootTick` is lock-free and monotonic.
- `CheckpointCoordinator` serializes checkpoint attempts with a separate
  attempt mutex; state mutex is never held across RPCs.
- `EgressPipeline` remains single-writer per idempotency key under its mutex;
  recovered state is immutable until reconciliation.
- Batch verification is stateless per call; the node cache is local.

## 8. Substrate declarations

- `Declaration.BootTimeClock` is true on Linux and Windows, false on Darwin
  fallback.
- Production secret classes require `ExternalIsolation=true`, a hardware
  `AttestationProvider`, and `BootTimeClock=true`; otherwise
  `UNSUPPORTED_SUBSTRATE`.
- Deferred features (§3.5, §3.6, §3.9, §3.10, JSON-schema pinning) MUST refuse
  rather than degrade.

## 9. Budgets, acceptance, and compatibility

- B1/B2/B12 unchanged; decision kernel remains 0 allocs/decision.
- B7 verification p99 ≤10 ms for 1,000,000-leaf proofs; hybrid verification
  adds one ML-DSA-65 verify.
- Batch verification of 10,000 receipts MUST complete in ≤100 ms on R-CI class
  hardware (measured locally; Linux CI measurement pending).
- `RAILPOL1`, COSE `-8`/`-19`, WAL frame, envelope, and IPC layouts remain
  compatible. New reason codes 153–156 are appended.
- Go module `rail/core` gains `github.com/cloudflare/circl v1.6.1` (pinned;
  `go.sum` integrity) for ML-DSA-65; Rust crates `ed25519-dalek =3.0.0`,
  `sha2 =0.11.3`, `ml-dsa =0.1.3` are pinned in `Cargo.lock`.
- Toolchain: Go 1.26.3; Rust 1.90.0 (GNU toolchain on Windows with WinLibs
  linker); Node 22.23.4.

## Appendix A — Gate 1 research record (2026-12-24)

- `PUBLISHED`: RFC 9864 (Ed25519 COSE algorithm `-19`); RFC 9964 / IANA (ML-DSA
  COSE algorithms `-48/-49/-50`); FIPS 204 (ML-DSA, August 2024).
- `PUBLISHED`: Microsoft Learn `Interrupt Time` — `QueryUnbiasedInterruptTime`
  counts only working-state time and excludes sleep/hibernation;
  `QueryInterruptTime`/`GetTickCount64` account for sleep.
- `PUBLISHED`: Go `crypto/tls` documentation — a nil `ClientSessionCache`
  disables client session-ticket resumption; classic `Conn` exposes no 0-RTT
  (only QUIC integration types); `SessionTicketsDisabled` disables PSK.
- `PUBLISHED`: MCP 2026-07-28 specification (stateless core, Streamable HTTP).
- `PUBLISHED`: SLSA v1.2 is RC1, not a final standard.
- `MEASURED`: Go 1.26.3 has `crypto/mlkem` but no public ML-DSA package;
  `github.com/cloudflare/circl v1.6.1` provides `sign/mldsa/mldsa65` and is
  present in the local module cache. RustCrypto `ed25519-dalek 3.0.0`,
  `sha2 0.11.3`, `ml-dsa 0.1.3` are cached; Node 22.23.4 exposes no ML-DSA in
  `crypto.getHashes()`.
- `UNVERIFIED`: Linux runtime behavior of `CLOCK_BOOTTIME` and the eBPF/vsock
  paths on this Windows host; Ubuntu CI execution is required.

## Appendix B — Gate 2 attack register (delta)

| ID | Attack | Stopping property | Test |
|----|--------|-------------------|------|
| A1 | Replay a non-idempotent effect after crash | `INDETERMINATE_HALT`; no sender call | `TestPipelineIndeterminateHalt`, model check |
| A2 | Downgrade hybrid receipt to single `-19` | `RequireHybrid` rejects with `HYBRID_REQUIRED` | `TestHybridDowngradeRejected` |
| A3 | Forge software attestation for production class | `RequireHardwareAttestation` rejects `SoftwareDev` | `TestProductionRequiresHardwareAttestation` |
| A4 | Exfiltrate to a different path/method on allowed host | Capability pinning returns `CAPABILITY_DENIED` | `TestCapabilityPinning` |
| A5 | CRLF injection through `transport.Send` path | Strict path validator rejects <0x21/CR/LF | `TestSendRejectsControlPath` |
| A6 | Hang a witness to wedge mutations | Mutex released; per-witness timeout; `BeforeMutation` remains responsive | `TestCoordinatorHangingWitness` |
| A7 | Evict in-flight idempotency entry to duplicate effect | Eviction only for completed entries | `TestNoInFlightEviction` |
| A8 | Stale `QueryUnbiasedInterruptTime` expiry on suspend | `BootTick` uses `CLOCK_BOOTTIME`/`QueryInterruptTime` | platform tests + spec |
| C1 | Tick-domain mixing (`1000` vs wall clock) | Unified `BootTick`; regression test | `TestExecBootTickDomain` |
| C2 | Log holds witness keys and forges quorum | `AllowLocalWitnesses` false by default | `TestCheckpointRequiresExternalWitnesses` |

## Appendix C — Deferred features and refusal codes

`RAILPOL2` (`ALGORITHM_UNSUPPORTED`/`POLICY_TOO_MANY_RULES`), streaming bodies
(`EGRESS_REQUEST_INVALID`), epoch rotation (`UNSUPPORTED_SUBSTRATE`),
multi-node replication (`UNSUPPORTED_SUBSTRATE`), MCP/proxy
(`UNSUPPORTED_SUBSTRATE`), JSON-schema pinning (`UNSUPPORTED_SUBSTRATE`).
