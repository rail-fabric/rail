# SPEC-007 — Production Hardening, Cryptographic Agility, Distributed Consistency, and Ecosystem Proxy Architecture

- **Spec ID:** SPEC-007
- **Status:** FROZEN
- **Version:** 2.0.0
- **Date:** 2026-12-24
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-002.md` — `sha256:87c0284767813a228571a6179f73faf80530acbe57dde76a1b9fc92ad827c2e5`, FROZEN (v2.1.0); `specs/SPEC-003.md` — `sha256:a6cd9b0ff8499698b461ed950350fda49cebfc11e7b4e22ffc73d7e0ebbfcb95`, FROZEN (v2.0.1); `specs/SPEC-005.md` — `sha256:30765c9153042dc99d36c77ea5b9ec5e096357110d39620a2f6007f569b3170e`, FROZEN (v2.0.1); `specs/SPEC-006.md` — `sha256:4a42a468ff4f19738f8534b7db4deb0db3640af77ccf0d40f46bd68a56735b31`, FROZEN (v2.0.1)
- **Freeze rule:** Frozen on 2026-12-24 in `GATE-0011` (v1.0.1, `sha256:6cec0cf7ec022c4c1e912d97fcee8b58e44579f91834198f18557346d513b0af`). Amended and refrozen as v2.0.0 on 2026-12-24 in `GATE-0012`; the frozen content hash is recorded in `RESULT-0012`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.
- **Implementation status vocabulary:** `ACTIVE` (implemented and tested in this change), `DEFERRED-REFUSED` (contract fixed; the running system MUST refuse the feature with a stable error rather than silently degrade).

## 1. Scope, non-goals, invariants

### 1.1 Scope

This specification closes the 2027 production gaps identified by the Phase 1
audit (`F1`–`F17`, `N1`–`N8`) of `SPEC-000`–`SPEC-006`. Version 2.0.0 marks
every capability from the v1.0.1 `DEFERRED-REFUSED` set as `ACTIVE` except the
Intel TDX and AMD SEV-SNP attestation providers, which remain explicitly
refused:

1. A single boot-time monotonic tick domain (`§3.1`, `ACTIVE`).
2. Hardware-rooted attestation levels and production secret classes (`§3.2`,
   `ACTIVE`; concrete providers: AWS Nitro NSM, TPM 2.0 quote, SPIFFE
   X.509-SVID; Intel TDX and AMD SEV-SNP remain `DEFERRED-REFUSED` and refuse
   with `UNSUPPORTED_SUBSTRATE`).
3. Locked-arena secret lifecycle (`§3.3`, `ACTIVE`).
4. Hybrid Ed25519 + ML-DSA-65 clearing receipts and batch verification (`§3.4`,
   `ACTIVE` in Go, Rust, and Node.js, including pure-JS FIPS 204 verification).
5. Indexed `RAILPOL2` policy arena (`§3.5`, `ACTIVE`; 1..100,000 rules,
   zero-allocation lookup).
6. Content-addressed streaming payloads (`§3.6`, `ACTIVE`; `RAILSTR1` frames
   up to 16 MiB).
7. Endpoint idempotency classification and `INDETERMINATE_HALT` recovery
   (`§3.7`, `ACTIVE`).
8. Non-blocking witness coordination, live witness rotation, epoch
   checkpoints, quorum changes, and WAL corruption repair (`§3.8`, `ACTIVE`).
9. Multi-node fencing/idempotency/spend/rate replication (`§3.9`, `ACTIVE`).
10. Stateless MCP 2026-07-28 gateway and transparent HTTP(S) proxy (`§3.10`,
    `ACTIVE`).
11. Capability-bound secret leases including JSON-schema body pinning
    (`§3.11`, `ACTIVE`).
12. Python and TypeScript/Node.js agent adapters for zero-friction adoption
    (`§3.13`, `ACTIVE`).

### 1.2 Non-goals

- No new cryptographic primitive is invented. ML-DSA-65 uses a reviewed FIPS 204
  implementation (`github.com/cloudflare/circl v1.6.1` in Go; RustCrypto
  `ml-dsa =0.1.3` in Rust) and a pure-JavaScript FIPS 204 verifier in Node.js;
  all are pinned by version and integrity hash.
- No availability promise under partition or resource exhaustion; fail closed.
- Intel TDX and AMD SEV-SNP attestation providers are not shipped; their
  provider names remain reserved and MUST refuse with `UNSUPPORTED_SUBSTRATE`
  until a reviewed implementation is pinned.
- No live registry publication, no remote push, no deployment.

### 1.3 Invariants served

| ID | Mechanism |
|----|-----------|
| I1 | Locked-arena secrets; hardware attestation level gating with concrete providers; capability-pinned leases including structured body schemas; strict path/header validation; TLS 1.3 without resumption/0-RTT; allowlisted agent egress with no credential exposure. |
| I2 | Boot-time tick domain; zero-allocation decision kernel unchanged; deterministic header order; `RAILPOL2` zero-allocation lookups; bounded streaming buffers; no unbounded hot-path allocation. |
| I3 | `INDETERMINATE_HALT` on ambiguous non-idempotent crashes; envelope-bound recovery; no in-flight idempotency eviction; non-blocking witness quorum; live witness rotation with historical verification; WAL corruption quarantine; monotonic fencing across nodes. |
| I4 | Hybrid `-19` + `-49` receipts with downgrade protection in Go, Rust, and Node.js; batch verification; receipt log retention beyond 4,096; epoch-aware checkpoints; witness independence. |
| I5 | Six-target matrix; Rust audited crates; Go/Rust/Node batch and hybrid verification; stateless MCP gateway, HTTP(S) proxy, Python/Node agent adapters; only TDX/SEV-SNP refuse with stable codes. |

## 2. Threat model delta

- **AM-WORKLOAD** (existing): may attempt to read secret bytes from heap,
  replay leases, or redirect egress to an attacker-controlled path on an
  allowed host. Capability pinning, structured body schemas, and locked arenas
  raise the cost; TLS record buffers inside `crypto/tls` remain a named
  residual risk.
- **AM-NET** (existing): may answer DNS with multiple records (one unreachable),
  stall witnesses, or return header-order variations. Happy Eyeballs, witness
  timeouts, and deterministic header ordering apply.
- **AM-ATTEST**: a compromised workload can present a software attestation
  signed by a development key. Production classes MUST require `Hardware`
  attestation and refuse `SoftwareDev`; hardware providers verify vendor
  evidence (Nitro document, TPM quote, SPIFFE SVID) with nonce binding and
  replay rejection.
- **AM-REPLAY**: crash/restart replay of non-idempotent effects. Classification
  plus `INDETERMINATE_HALT` stops automatic duplicate effects.
- **AM-LOG**: a compromised log process that also holds witness keys can forge
  quorum. Production `ReceiptLog` MUST NOT sign with local witness keys unless
  `AllowLocalWitnesses` is explicitly enabled for development. Rotation
  records the new witness-key hash in the Merkle log before the new epoch
  signs checkpoints.
- **AM-AGENT**: an autonomous agent or prompt-injected tool loop that can
  choose tool names, arguments, hosts, or paths. The MCP gateway and forward
  proxy map every call to a capability-pinned, single-use lease, enforce
  RAILPOL2 destination constraints, strip caller credentials, and redact
  echoed secrets; the agent never receives raw credentials.
- **AM-NODE**: a stale or partitioned replica that still believes it is
  leader. Replication uses monotonic terms, majority quorum commits, and
  fencing tokens; a stale gate MUST fail with `FENCING_REGRESSION`.
- **AM-TENANT**: a tenant attempting to exhaust shared policy/state resources
  or collide with another tenant's rules. `RAILPOL2` rules are strictly sorted
  by `resource_id`, bounded to 100,000 rules and 16 MiB source, and reject
  duplicate or unsorted identifiers at compile time.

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

### 3.2 Attestation levels and hardware providers — ACTIVE

- `AttestationLevel` is `uint8`: `0 = SoftwareDev`, `1 = Hardware`.
- `AttestationVerifierConfig.Level` sets the level recorded in
  `AttestationResult.Level`. A verifier that only checks an Ed25519-signed
  software statement MUST declare `SoftwareDev`.
- `CustodianConfig.RequireHardwareAttestation bool`: when true, `IssueLease`
  MUST reject `SoftwareDev` results with `ATTESTATION_INVALID`.
- `SecretClass`: `Development` (default) and `Production`. Production secret
  registration/lease issuance requires `RequireHardwareAttestation=true` and a
  `Hardware` provider; otherwise `ATTESTATION_REQUIRED` / `UNSUPPORTED_SUBSTRATE`.
- Provider interface:
  ```go
  type AttestationProvider interface {
      Name() string
      Verify(evidence []byte, expectedWorkload [16]byte, nonce [16]byte, nowTick uint64) (*AttestationResult, *Error)
  }
  ```
  `NewAttestationVerifier(AttestationVerifierConfig{Providers: []AttestationProvider{...}, ...})`
  registers providers; `VerifyProvider(name, evidence, expectedWorkload, nonce, nowTick)`
  verifies through the named provider and rejects replayed evidence with
  `ATTESTATION_REPLAYED` (`ErrAttestationReplayed`). An empty provider list is
  rejected. The verifier exposes the registered names via `Providers()`.
- **AWS Nitro NSM** (`ProviderAWSNSM = "aws-nitro-nsm"`): evidence is a
  CBOR `COSE_Sign1` attestation document signed with ES384 (P-384 / SHA-384)
  over `Sig_structure = ["Signature1", protected, h'', payload]`, protected
  header `{1: -35}` (ES384). Document map keys: `1 module_id`, `2 digest`,
  `3 timestamp`, `4 pcrs`, `5 certificate`, `6 cabundle`, `8 public_key`,
  `9 user_data`. The verifier builds the certificate chain from the leaf
  certificate to a configured trusted root, verifies the ES384 signature,
  requires `pcrs` entries for PCR 0, 1, and 2 (each 32 or 48 bytes) and derives
  `Measurement = SHA-256(pcr0 || pcr1 || pcr2)`, and requires `user_data`
  (or `public_key`) to bind the expected 16-byte nonce. Any mismatch fails
  with `ATTESTATION_INVALID`.
- **TPM 2.0 quote** (`ProviderTPM20 = "tpm2-quote"`): evidence is
  `TPMS_ATTEST` (big-endian: magic `0xFF544347`, type `0x8018` TPM_ST_ATTEST_QUOTE,
  qualified signer, extraData = nonce binding, clockInfo, firmwareVersion,
  selected PCR count, PCR selection bitmap with SHA-256 `0x000B`, PCR digest
  length + digest) followed by `TPMT_SIGNATURE` (alg `0x0018` TPM_ALG_ECDSA,
  hash `0x000B`, signature `r`/`s` `TPM2B`). The verifier checks the magic,
  type, extraData nonce binding, verifies ECDSA P-256 over the attestation
  with a configured TPM public key, and sets `Measurement` to the PCR digest.
- **SPIFFE X.509-SVID** (`ProviderSPIFFE = "spiffe-x509-svid"`): evidence
  begins with magic `RAILSPF1`, header `(version, reserved, flags, workload_id,
  nonce, cert_len, sig_len, reserved)`, followed by the DER leaf certificate
  chain and a 64-byte Ed25519 proof over
  `"RAIL-SVID-PROOF-V1" || workload_id || nonce`. The verifier validates the
  chain against a configured bundle, requires exactly one URI SAN of the form
  `spiffe://<trust_domain>/...`, derives the workload identifier from the
  first 16 bytes of `SHA-256(uri)`, and requires it to match the expected
  workload and nonce.
- **Intel TDX** (`ProviderIntelTDX = "intel-tdx"`) and **AMD SEV-SNP**
  (`ProviderAMDSEVSNP = "amd-sev-snp"`) remain `DEFERRED-REFUSED`: the names
  are reserved constants, no provider is registered for them, and
  `VerifyProvider` MUST return `UNSUPPORTED_SUBSTRATE`.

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

### 3.4 Receipts, hybrid signatures, batch verification — Go/Rust/Node ACTIVE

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
- **Node.js implementation (`packages/npm/sdk/mldsa65.js`):** a pure
  JavaScript FIPS 204 ML-DSA-65 verifier using Node `crypto.createHash` SHAKE128
  and SHAKE256. Constants: `q = 8380417`, `n = 256`, `k = 6`, `l = 5`,
  `eta = 4`, `tau = 49`, `beta = 196`, `gamma1 = 2^19`, `gamma2 = 261888`,
  `omega = 55`, `ctilde = 48`, public key 1,952 bytes, signature 3,309 bytes.
  Domain separation is pure ML-DSA with empty context:
  `mu = SHAKE256(tr || 0x00 || 0x00 || msg, 64)`. `w1` is encoded as 4-bit
  simple bit-pack; verification accepts iff
  `SHAKE256(mu || w1Encode(w1'), 48) == ctilde` and all `z` coefficients satisfy
  `|z| < gamma1 - beta`. `verifyInclusionReceipt`, `verifyConsistencyReceipt`,
  and `verifyInclusionBatch` accept either a 32-byte Ed25519 key (classical
  only) or a `KeySet {ed25519, mldsa65}`; a hybrid receipt without an
  `mldsa65` key MUST fail with `ALGORITHM_UNSUPPORTED`. Exported symbols:
  `MLDSA65_PUBLIC_KEY_BYTES`, `MLDSA65_SIGNATURE_BYTES`, `mldsa65Verify`.

**Batch verification (`VerifyInclusionBatch`):**

- Input: an ordered list of `(entryCBOR, receiptBytes)` plus the log public key
  (and ML-DSA key when hybrid) and suite policy.
- Output: per-item `(root, error)` and the shared root.
- Algorithm: verify each proof with a memoized internal-node cache keyed by
  `(level, index)`; identical internal nodes MUST be hashed once across the
  batch. The cache is bounded by the number of distinct nodes touched and is
  cleared after the batch. Mixed classical and hybrid batches are supported.
- Implementations: Go `core.VerifyInclusionBatch`, Rust
  `rail_verify::verify_inclusion_batch`, Node `verifyInclusionBatch`.

### 3.5 `RAILPOL2` indexed policy arena — ACTIVE

- Magic `RAILPOL2`, version 1, kind 1, little-endian header (96 bytes):
  `rule_count` u32, `index_offset` u32, `rules_offset` u32, `total_length` u32,
  `policy_epoch`, `authority_epoch`, `min_policy_epoch`, `lease_ttl`,
  `max_escrow_ticks`, `default_allowed_ops`, reserved zero bytes. Sections:
  sorted `(resource_id, rule_offset, rule_length)` index entries (16 bytes
  each) followed by fixed 80-byte rule records. Supports 1..100,000 rules;
  `Policy2HardCapBytes = 96 + 100000*(16+80)`. Policy source text is bounded to
  16 MiB and 1,048,576 lines.
- `PolicyRule2` extends `PolicyRule` with `AllowedMethods uint32` (bits 1..5
  for GET/POST/PUT/PATCH/DELETE), `MaxBodyBytes uint32` (≤ 16 MiB), and
  `PathPrefix string` (≤ 28 bytes, leading `/`).
- Lookup: binary search over the sorted index; the decision path MUST remain
  zero-allocation and sub-microsecond for 100,000 rules. Measured on this
  host: `BenchmarkPolicy2Lookup100k` = 553.4 ns/op, 0 B/op, 0 allocs/op.
- `CheckRuleConstraints(snap, resourceID, method, path, bodyLen) ReasonCode`
  evaluates destination constraints for a `RAILPOL2` rule without allocating:
  returns `ReasonOK`, `ReasonResourceNotAllowed` when the resource has no rule,
  or `ReasonCapabilityDenied` when the method bit, path prefix, or body length
  is violated. Non-`RAILPOL2` snapshots return `ReasonOK`.
- `ParsePolicy` dispatches to `ParsePolicy2` when the input begins with
  `RAILPOL2`; `PolicyHash` uses the domain-separated
  `SHA-256("RAIL-POLICY-V2" || bytes)` hash.   `RAILPOL1` remains supported and
  the hot path is unchanged. The policy compiler (`policyfile`) emits
  `RAILPOL2` when a source has more than 64 rules, and rejects more than
  100,000 rules with `POLICY_TOO_MANY_RULES`.
- `BuildPolicy2(policyEpoch, authorityEpoch, minPolicyEpoch, leaseTTL, maxEscrowTicks, defaultAllowedOps, rules)`
  constructs canonical bytes; rules MUST be strictly ascending by `resource_id`.

### 3.6 Streaming payloads — ACTIVE

- `ActionEnvelope` v1 stays ≤4,096 bytes. Bodies above the 65,536-byte egress
  frame ceiling travel in a content-addressed `RAILSTR1` frame bound by
  `BodyDigest = SHA-256(body)` (32 bytes).
- `MaxStreamBodyBytes = 16 MiB` (`16 << 20`), covering 10 MiB+ tool payloads.
  `StreamChunkSize = 64 KiB`, `StreamRequestHeaderSize = 160`,
  `StreamRequestMagic = "RAILSTR1"`, version 1.
- Header layout (little-endian): magic `[0:8]`, version `[8]`, kind `[9]`,
  flags u16 `[10:12]` (zero), total length u32 `[12:16]`, method `[16]`,
  scheme `[17]`, host_len u16 `[18:20]`, port u16 `[20:22]`, path_len u16
  `[22:24]`, header_count u16 `[24:26]`, reserved u16 `[26:28]`, body_len u32
  `[28:32]`, chunk_size u32 `[32:36]` (= 65,536), reserved u32 `[36:40]` (zero),
  workload_id `[40:56]`, secret_id `[56:72]`, idempotency_key `[72:88]`,
  request_digest `[88:120]`, body_digest `[120:152]`, reserved zero
  `[152:160]`; then host, path, `(name_len u16, value_len u16, name, value)`
  headers, and body.
- `validateStreamRequest` requires `1 <= len(body) <= MaxStreamBodyBytes`,
  `BodyDigest == SHA-256(body)`, and a digest binding where
  `RequestDigest == BodyDigest` (direct stream construction) or
  `RequestDigest == SHA-256(BodyDigest)` (agent-gateway payload where the
  envelope carries the 32-byte `BodyDigest` as its payload). `DecodeStreamEgressRequest`
  revalidates magic, version, flags, total length, chunk size, reserved bytes,
  field bounds, and the content digest; any mismatch fails with
  `EGRESS_REQUEST_INVALID`.
- `StreamingSender.SendStream(req UpstreamRequest, body io.Reader, bodyLen int64)`
  is the streaming transport boundary; `Custodian.UseLeaseStream(token, req, sender, nowTick)`
  enforces lease binding, single-use replay, expiry, epoch freshness, host
  allowlist, and capability constraints (method/path/body/schema), injects the
  credential from a locked scratch buffer, and streams the body in bounded
  chunks. `EgressPipeline.Submit` routes `PipelineRequest.Stream` through
  `UseLeaseStream`; WAL durability and receipt semantics are identical to the
  non-stream path. `AgentEgressConfig.executeEgress` automatically routes
  bodies > 65,536 bytes through this path and refuses bodies > 16 MiB with
  `EGRESS_REQUEST_INVALID` before issuing a lease.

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

### 3.8 Witness coordination, live rotation, epoch checkpoints, and WAL repair — ACTIVE

- `CheckpointCoordinator.MaybeCheckpoint` MUST NOT hold the state mutex across
  witness RPCs. Each witness call is bounded by `WitnessTimeoutTicks` and a
  `context.Context`; a witness implementing `ContextWitness` is called with
  that context, otherwise the call runs in a goroutine and is abandoned on
  timeout (logged as a timeout; the abandoned goroutine must not mutate state).
- `ReceiptLog.Checkpoint()` MUST return `CHECKPOINT_NO_QUORUM` unless
  `ReceiptLogConfig.AllowLocalWitnesses` is true (development only).
- **Live rotation:** `ReceiptLog.RotateWitnesses(newPubs []ed25519.PublicKey, newSigners []ed25519.PrivateKey, quorum int, nowTick uint64) (uint64, *Error)`
  requires a non-empty log, 2..3 witness public keys of 32 bytes each, unique
  keys, and `2 <= quorum <= len(newPubs)`. When signers are supplied their
  count MUST equal the public-key count, each private key MUST match its
  public key, and local signers are required when `AllowLocalWitnesses` is
  true (refused otherwise). On success it appends one durable
  `EPOCH_CONFIG_CHANGE` receipt entry (`OutcomeCode = 5`) at sequence
  `treeSize + 1` with:
  - `newHash = SHA-256("RAIL-WITNESS-EPOCH-V1" || LE64(newEpoch) || LE32(len(pubs)) || pubs...)`
    and the analogous `oldHash` for the previous epoch; `newEpoch = oldEpoch + 1`;
  - `ActionDigest = SHA-256("RAIL-EPOCH-CONFIG-CHANGE-V1" || newHash)`;
  - `DecisionDigest = SHA-256(LE64(oldEpoch) || LE64(newEpoch) || oldHash || newHash)`;
  - `PolicyHash = newHash`, `FencingToken = newEpoch`, `AuthorityEpoch = oldEpoch`,
    `IdempotencyKey` = first 16 bytes of `newHash` (non-zero adjusted);
  - a `WitnessEpoch{Epoch, WitnessPubs, Quorum, ConfigHash, StartSeq}` record.
  The log then switches its witness set, quorum, and local signers to the new
  configuration and increments `currentEpoch`. Subsequent checkpoints are
  emitted at the new epoch. `Epochs()` returns a copy of the epoch table and
  `CurrentEpoch()` reports the active epoch.
- **Checkpoint bodies:** epoch 1 checkpoints are 5-element CBOR
  `[version=1, tree_size, root_hash, log_timestamp, prev_checkpoint_hash]`;
  epoch `>= 2` checkpoints are 6-element CBOR
  `[version=2, tree_size, root_hash, log_timestamp, prev_checkpoint_hash, epoch]`.
  `ReceiptLog.VerifyCheckpointBundleAt(bundle, body)` resolves the body's epoch
  to its recorded witness set and quorum and verifies the bundle; standalone
  `VerifyCheckpointBundle(bundle, body, logPub, witnesses, policy)` and
  `VerifyCheckpointBundleQuorum(bundle, body, logPub, witnesses, quorum, policy)`
  verify against an explicit key set (used for historical epochs).
  `InstallCheckpoint(body, bundle)` requires a non-empty log, a known epoch,
  a valid quorum bundle, a matching tree size and root, and monotonic
  checkpoint state; it then installs the checkpoint. Rotation does not
  invalidate historical checkpoints: old checkpoints verify under the old
  witness keys and old epoch body.
- `CheckpointCoordinator.UpdateWitnesses(witnesses []CheckpointWitness, pubs []ed25519.PublicKey, quorum int) *Error`
  atomically updates the coordinator's witness set and quorum after rotation;
  invalid updates (empty, duplicate keys, quorum out of range) are rejected
  and leave the coordinator unchanged.
- **WAL repair:** `RepairWAL(path, quarantinePath) (WALRepairReport, *Error)`
  scans the WAL frame by frame, stops at the first corrupt or torn frame, and
  rewrites the valid prefix atomically (temp file + fsync + rename). When a
  quarantine path is supplied, the corrupted suffix is written there and its
  SHA-256 and byte length are reported (`Repaired`, `ValidEntries`,
  `ValidBytes`, `RemovedBytes`, `TornTailBytes`, `CorruptOffset`,
  `QuarantinePath`, `QuarantineLen`, `QuarantineSHA`). Missing WAL returns
  `WAL_IO_ERROR`; an empty path returns `INVALID_ARGUMENT`; a clean WAL is a
  no-op (`Repaired = false`). Repair is idempotent and the repaired WAL
  reopens cleanly with the valid prefix only.

### 3.9 Multi-node fencing, idempotency, and budget replication — ACTIVE

- `Replica` is a deterministic Raft-style state machine with terms, votes,
  leader leases, append-only log, and majority commit (`quorum = n/2 + 1`).
  `NewCluster(ids, network, storages)` constructs an in-memory cluster attached
  to a `Network` that can drop, block, and partition links deterministically.
- `FrontierState` is the replicated tenant-sharded frontier:
  `FencingToken map[uint64]uint64`, `OwnerOfShard map[uint64]ReplicaID`,
  `FencingOwner map[ReplicaID]uint64`, idempotency records
  `Idem map[FrontierIdemKey]FrontierIdemRecord` (`Pending`/`Committed`, bound
  to digest and `IdempotencyClass`), `Spent map[uint64]int64`, and
  `Rate map[uint64]uint64`. `Apply(FrontierOp)` is deterministic and pure over
  the state; all replicas that commit the same log produce identical state.
- Operations (`FrontierOpKind`): `OpAcquireFencing` (strictly monotonic token
  per shard; token regression or duplicate ownership fails with
  `FENCING_REGRESSION`; handoff clears the previous owner), `OpReserveIdempotency`
  (same key+digest is idempotent; same key with a different digest fails with
  `IDEMPOTENCY_CONFLICT`), `OpCommitIdempotency` (requires a pending reservation),
  `OpSpend` (amount > 0, cumulative spend ≤ limit, else `RESOURCE_EXHAUSTED`),
  `OpRate` (amount > 0, cumulative rate ≤ limit).
-   `FrontierGate{Replica, Shard, NodeID, Token}` is the worker-side gate. It
  verifies leadership, term, fencing token ownership, and committed state
  before allowing `ReserveIdempotency`, `CommitIdempotency`, `Spend`, or
  `Rate`; a stale gate or non-leader replica fails closed with
  `FENCING_REGRESSION`, and a leader that loses leadership during a proposal
  fails with `STALE_EPOCH`; a partitioned leader that cannot commit to a
  majority returns `CHECKPOINT_NO_QUORUM`.
  Single-node usage requires no cluster and adds no allocation to the decision
  kernel read path; a single replica elects itself on its first tick.
- `ReplicaStorage` persists `ReplicaHardState` (term, vote, commit index) and
  log entries. `MemoryReplicaStorage` is for tests and self-test;
  `FileReplicaStorage` writes a checksummed binary image atomically and
  detects corruption (`WAL_CORRUPT`). Reloading from storage restores term and
  frontier state.
- Partitions: a partitioned leader MUST refuse new proposals with
  `CHECKPOINT_NO_QUORUM`; the majority elects a new leader in a higher term;
  after healing, the old leader converges to the new leader's log and its
  stale gate is rejected. `rail selftest --multi-node` exercises election,
  replication, and partition/fencing recovery and emits checks
  `multi_node_election`, `multi_node_replication`, and
  `multi_node_partition_fencing`.

### 3.10 Stateless MCP gateway and HTTP(S) forward proxy — ACTIVE

**MCP 2026-07-28 gateway (`core.MCPGateway`, `MCPProtocolVersion = "2026-07-28"`):**

- Serves `POST` requests (any path) with JSON-RPC 2.0 body
  `{"jsonrpc":"2.0","id":...,"method":"tools/call","params":{"name":...,"arguments":{...}}}`.
  Required headers: `Mcp-Method: tools/call` and `Mcp-Name: <tool>`; the body
  method and `params.name` MUST match the headers. `MCP-Protocol-Version` is
  optional but, when present, MUST equal `2026-07-28`.
- Stateless: a request carrying `Mcp-Session-Id` MUST fail with JSON-RPC error
  `-32600`; no session identifier is ever issued.
- Request bounds: default `MCPMaxRequestBytes = MaxStreamBodyBytes + 1 MiB`
  (17 MiB); `MaxRequest` must be in `[256, MCPMaxRequestBytes]`. Bodies are
  parsed with strict JSON (duplicate keys, depth/node bounds, trailing data
  rejected), numbers preserved as `json.Number`, arguments canonicalized with
  sorted keys and no whitespace.
- Errors: HTTP 405 with `Allow: POST` for non-POST; `-32600` for malformed
  requests/headers/oversized bodies; `-32602` for unknown tools (direct
  `ExecuteRequest`); `-32003` with `data` = `CAPABILITY_DENIED` when the tool's
  `ArgumentsSchema` rejects the arguments; `-32000` with `data` = Rail error
  code when the egress pipeline denies the call.
- `MCPToolBinding{Name, ResourceID, Host, Port, Method, Path, SecretID, IdempotencyClass, ArgumentsSchema}`
  maps a tool to one pinned destination and optional compiled JSON schema.
  Tool names are 1..128 bytes with no whitespace; duplicate names and invalid
  bindings are rejected at construction.
- Idempotency: the request may carry `Idempotency-Key` (32-hex or arbitrary
  token hashed with domain `RAIL-IDEM-HEADER-V1`); otherwise the key is
  `SHA-256("RAIL-MCP-IDEM-V1" || tool || canonical_args || request_id)`.
  Repeated calls with the same key replay the durable result without a second
  upstream effect; a reused key with different arguments fails with
  `IDEMPOTENCY_CONFLICT`.
- Every call runs through `AgentEgressConfig.executeEgress`: RAILPOL2 rule
  constraints (when `Policy` is set) are checked before any lease is issued;
  the envelope binds `RequestDigest`; a single-use lease is issued; the
  pipeline persists a receipt before JIT credential injection; responses are
  redacted. Bodies > 65,536 bytes are routed through the streaming path
  (§3.6) automatically; bodies > 16 MiB are refused before lease issuance.

**Forward proxy (`core.ProxyHandler`):**

- Plain HTTP absolute-form requests and `CONNECT`-intercepted TLS requests are
  mapped to egress frames. Methods: GET, POST, PUT, PATCH, DELETE; others fail
  with `EGRESS_REQUEST_INVALID` (HTTP 400).
- `ProxyConfig{Agent, AllowedHosts, SecretID, ResourceID, PathPrefix, MaxBodyBytes, TLSConfig}`:
  allowlist entries are validated with the same strict DNS rules as secret
  hosts (wildcard `"*"` allowed; IP literals, metadata names, invalid ports
  rejected), `MaxBodyBytes` defaults to 65,536 and is bounded by
  `MaxStreamBodyBytes`, and a non-nil `TLSConfig` MUST carry certificates.
  Host allowlist, path prefix, and body bound are enforced before lease
  issuance (in addition to the custodian's own host/capability checks).
- Caller headers `authorization`, `proxy-authorization`, `cookie`,
  `set-cookie`, hop-by-hop, `content-length`, and framing headers are stripped;
  the custodian injects the only credential header. Response headers
  `set-cookie`, `www-authenticate`, `proxy-authenticate`, hop-by-hop, and
  `content-length` are dropped; all others are forwarded. Echoed credentials
  are redacted.
- `CONNECT`: host outside the allowlist → 403 `EGRESS_HOST_DENIED`; allowed
  host without `TLSConfig` → 501 `UNSUPPORTED_SUBSTRATE`; invalid target → 400.
  With `TLSConfig`, the proxy hijacks the connection, returns
  `200 Connection Established`, terminates TLS with the configured
  certificate, parses HTTP/1.1 requests over the tunnel, and routes each
  request through the same egress path; denials inside the tunnel return 403
  with the Rail error code, oversized bodies return 413.
- Idempotency: `Idempotency-Key` header if present, otherwise
  `SHA-256("RAIL-PROXY-IDEM-V1" || method || host || path || body)`.
- Error mapping: host/capability denied → 403; invalid/malformed request →
  400; resource exhausted → 429; unsupported substrate → 501; custodian/lease/
  attestation failures → 502.

### 3.11 Capability-bound secret leases — ACTIVE

- `SecretCapability{Methods []uint8, PathPrefix string, MaxBodyBytes int, BodySchema *CapabilitySchema}`
  is attached to a secret via `RegisterSecretWithCapability`. `UseLease` and
  `UseLeaseStream` MUST reject a request whose method is not listed, whose
  path does not start with `PathPrefix` (when non-empty), whose body exceeds
  `MaxBodyBytes` (when >0), or whose body fails `BodySchema` validation (when
  non-nil), with `CAPABILITY_DENIED` (155).
- `CapabilitySchema` is a compiled JSON-schema subset pinned to a secret at
  registration: `type` (`object`, `string`, `integer`, `number`, `boolean`,
  `array`, `null`), `properties`, `required`, `additionalProperties: false`,
  `enum`, `minimum`/`maximum`, `minLength`/`maxLength`, `minItems`/`maxItems`,
  and array `items`. Schema compilation bounds depth (16), node count (4,096),
  properties (256), and enum size (256); unsupported keywords or malformed
  schemas fail with `INVALID_ARGUMENT`. `CompileCapabilitySchema` returns an
  immutable schema with a stable `Hash()`; `ValidateBody` rejects non-JSON,
  oversized bodies (16 MiB cap; JSON depth 32, node count 200,000), duplicate
  keys, wrong types, missing required properties, extra properties,
  out-of-range numbers/lengths/items, and enum mismatches.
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

### 3.13 Agent ecosystem adapters — ACTIVE

- **Python (`packages/python/rail_agent.py`, standard library only):**
  `RailMCPClient(endpoint, protocol_version="2026-07-28", timeout=30.0, headers=None)`
  with `call_tool(name, arguments=None, request_id=None, idempotency_key=None)`
  sending the stateless MCP headers and mapping JSON-RPC errors to
  `RailError(message, code, rpc_code, data)`; `proxy_environment(proxy_url, base=None)`
  and the `rail_proxy(proxy_url)` context manager set `HTTP_PROXY`,
  `HTTPS_PROXY`, `ALL_PROXY` (upper and lower case) and `NO_PROXY` for
  frameworks that honor environment proxies. Zero third-party dependencies.
- **Node.js/TypeScript (`packages/npm/sdk/agent.js`, exported as
  `@rail-fabric/sdk/agent`):** `RailMCPClient({endpoint, protocolVersion,
  timeoutMs, headers, fetchImpl})` with `callTool(name, args, {id, idempotencyKey})`
  returning the MCP `result` or throwing `RailMCPError` with `code`, `rpcCode`,
  `data`; `railProxyEnv(proxyUrl, base)` returns a proxy environment mapping.
  Uses global `fetch` (Node >= 20) and has no runtime dependencies.
- Existing agent frameworks adopt Rail either by pointing their MCP client at
  the gateway (tool names bound to `MCPToolBinding`s) or by setting the proxy
  environment to the forward proxy; no framework fork is required.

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

### 4.3 Witness checkpoint and rotation

`IDLE -> SNAPSHOT -> RPC (mutex released) -> COLLECT -> INSTALL -> IDLE`; any
timeout/quorum failure transitions to `BLOCKED`, and `BeforeMutation` denies
until a successful checkpoint. A state change (new entries) during RPC aborts
the attempt and retries on the next call. Rotation appends an
`EPOCH_CONFIG_CHANGE` entry at the current log sequence, increments the epoch,
and atomically swaps the active witness set and quorum; checkpoints at epoch
`e` are signed by the witnesses configured for epoch `e` and remain verifiable
after later rotations.

### 4.4 Replication

```text
FOLLOWER --election timeout--> CANDIDATE --majority votes--> LEADER
LEADER --higher term observed--> FOLLOWER
LEADER --partition/no quorum--> refuses Propose (CHECKPOINT_NO_QUORUM)
```

Log entries are committed only when replicated to a majority in the current
term; `FrontierState` advances only on commit. A leader that loses its term
or majority cannot mutate frontier state; stale `FrontierGate`s fail with
`FENCING_REGRESSION`.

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
5. **Frontier state determinism** (`TestFrontierStateDeterministicApply`):
   applies the same operation sequence to independent states and asserts
   byte-identical fencing/idempotency/spend/rate state, plus an exhaustive
   error table (16 cases) for regression, conflict, and exhaustion.

A bounded model check is not a universal proof; the bounds are recorded in the
RESULT entry.

## 6. Failure semantics

| Code | Condition | Result |
|------|-----------|--------|
| `INDETERMINATE_HALT` (153) | Non-idempotent recovered record, effect unknown | Deny; no sender call; operator reconciliation required |
| `ATTESTATION_REQUIRED` (154) | Production class without hardware attestation | Deny lease/registration |
| `CAPABILITY_DENIED` (155) | Method/path/body/schema outside secret capability or RAILPOL2 rule | Deny egress |
| `HYBRID_REQUIRED` (156) | Single-signature receipt under `RequireHybrid` | Deny verification |
| `FENCING_REGRESSION` | Stale fencing token or stale gate | Deny mutation |
| `IDEMPOTENCY_CONFLICT` | Reused idempotency key with different request digest | Deny |
| `CHECKPOINT_NO_QUORUM` | Leader cannot reach majority / witness quorum | Deny mutation |
| `TICK_REGRESSION` (existing) | Boot tick decreased | Deny |
| `UNSUPPORTED_SUBSTRATE` | Reserved provider (TDX/SEV-SNP), CONNECT without TLS config, or unsupported runtime feature | Refuse at startup/parse/request |

## 7. Concurrency model

- `BootTick` is lock-free and monotonic.
- `CheckpointCoordinator` serializes checkpoint attempts with a separate
  attempt mutex; state mutex is never held across RPCs.
- `EgressPipeline` remains single-writer per idempotency key under its mutex;
  recovered state is immutable until reconciliation.
- Batch verification is stateless per call; the node cache is local.
- `Custodian` holds its mutex only for lease/secret state transitions; JIT
  injection and streaming run outside the lock on locked scratch buffers.
- `Replica` serializes state transitions under its mutex and delivers network
  messages through the `ReplicaTransport` interface; `Network` delivery is
  deterministic and single-threaded in tests and self-test.
- `MCPGateway` and `ProxyHandler` keep no mutable per-request session state;
  concurrent requests share only the pipeline/custodian, which are internally
  synchronized.

## 8. Substrate declarations

- `Declaration.BootTimeClock` is true on Linux and Windows, false on Darwin
  fallback.
- Production secret classes require `ExternalIsolation=true`, a hardware
  `AttestationProvider`, and `BootTimeClock=true`; otherwise
  `UNSUPPORTED_SUBSTRATE`.
- Intel TDX and AMD SEV-SNP attestation providers MUST refuse with
  `UNSUPPORTED_SUBSTRATE` until implemented.

## 9. Budgets, acceptance, and compatibility

- B1/B2/B12 unchanged; decision kernel remains 0 allocs/decision.
- B7 verification p99 ≤10 ms for 1,000,000-leaf proofs; hybrid verification
  adds one ML-DSA-65 verify.
- Batch verification of 10,000 receipts MUST complete in ≤100 ms on R-CI class
  hardware (measured locally; Linux CI measurement pending).
- `RAILPOL2` lookup: 100,000 rules, 0 allocs/op, sub-microsecond lookup
  (measured 553.4 ns/op on this host).
- Streaming: atomic 10 MiB+ tool payloads verified end-to-end through
  `AgentEgressConfig` and the MCP gateway; bodies up to 16 MiB accepted;
  bodies above 16 MiB refused before lease issuance.
- Replication: single-node gate adds no allocation to read paths; 3-node
  in-memory cluster converges deterministically with zero drops when links are
  healthy.
- `RAILPOL1`, COSE `-8`/`-19`, WAL frame, envelope, and IPC layouts remain
  compatible. New reason codes 153–156 are appended. Receipt outcome codes
  0..5 are accepted; values > 5 are rejected.
- Go module `rail/core` uses `github.com/cloudflare/circl v1.6.1` (pinned;
  `go.sum` integrity) for ML-DSA-65; Rust crates `ed25519-dalek =3.0.0`,
  `sha2 =0.11.3`, `ml-dsa =0.1.3` are pinned in `Cargo.lock`; Node.js uses
  built-in `crypto.createHash` SHAKE and no third-party packages.
- Toolchain: Go 1.26.3; Rust 1.90.0 (GNU toolchain on Windows with WinLibs
  linker); Node 22.23.4; Python 3.13 standard library.

## Appendix A — Gate 1 research record (2026-12-24)

- `PUBLISHED`: RFC 9864 (Ed25519 COSE algorithm `-19`); RFC 9964 / IANA (ML-DSA
  COSE algorithms `-48/-49/-50`); FIPS 204 (ML-DSA, August 2024).
- `PUBLISHED`: Microsoft Learn `Interrupt Time` — `QueryUnbiasedInterruptTime`
  counts only working-state time and excludes sleep/hibernation;
  `QueryInterruptTime`/`GetTickCount64` account for sleep.
- `PUBLISHED`: Go `crypto/tls` documentation — a nil `ClientSessionCache`
  disables client session-ticket resumption; classic `Conn` exposes no 0-RTT
  (only QUIC integration types); `SessionTicketsDisabled` disables PSK.
- `PUBLISHED`: MCP 2026-07-28 specification (stateless core, Streamable HTTP,
  `Mcp-Method`/`Mcp-Name` request headers, no session affinity).
- `PUBLISHED`: TPM 2.0 Library Specification Part 2 — `TPMS_ATTEST` magic
  `0xFF544347`, `TPM_ST_ATTEST_QUOTE = 0x8018`, `TPM_ALG_ECDSA = 0x0018`,
  `TPM_ALG_SHA256 = 0x000B`; quote extraData binds a verifier nonce.
- `PUBLISHED`: AWS Nitro Enclaves NSM attestation document — CBOR `COSE_Sign1`
  with ES384 (COSE alg `-35`), document map keys `module_id`, `digest`,
  `timestamp`, `pcrs`, `certificate`, `cabundle`, `public_key`, `user_data`;
  the document is signed by the Nitro hypervisor and chained to the AWS Nitro
  root.
- `PUBLISHED`: SPIFFE X.509-SVID specification — a SPIFFE ID is a URI SAN of
  the form `spiffe://<trust_domain>/<path>`; SVIDs chain to a trust bundle.
- `PUBLISHED`: FIPS 204 ML-DSA — pure ML-DSA signing/verification with empty
  context uses `M' = 0x00 || 0x00 || M`; `c~` is 48 bytes for ML-DSA-65.
- `PUBLISHED`: SLSA v1.2 is RC1, not a final standard.
- `MEASURED`: Go 1.26.3 has `crypto/mlkem` but no public ML-DSA package;
  `github.com/cloudflare/circl v1.6.1` provides `sign/mldsa/mldsa65` and is
  present in the local module cache. RustCrypto `ed25519-dalek 3.0.0`,
  `sha2 0.11.3`, `ml-dsa 0.1.3` are cached; Node 22.23.4 exposes no native
  ML-DSA in `crypto.getHashes()` but supports `shake128`/`shake256` via
  `crypto.createHash`.
- `UNVERIFIED`: Linux runtime behavior of `CLOCK_BOOTTIME` and the eBPF/vsock
  paths on this Windows host; Ubuntu CI execution is required.

## Appendix B — Gate 2 attack register (delta)

| ID | Attack | Stopping property | Test |
|----|--------|-------------------|------|
| A1 | Replay a non-idempotent effect after crash | `INDETERMINATE_HALT`; no sender call | `TestPipelineIndeterminateHalt`, model check |
| A2 | Downgrade hybrid receipt to single `-19` | `RequireHybrid` rejects with `HYBRID_REQUIRED` | `TestHybridDowngradeRejected`, Node/Rust hybrid tests |
| A3 | Forge software attestation for production class | `RequireHardwareAttestation` rejects `SoftwareDev`; providers reject wrong nonce/root/signature | `TestProductionRequiresHardwareAttestation`, `TestNitroNSMProvider`, `TestTPMQuoteProvider`, `TestSPIFFESVIDProvider` |
| A4 | Exfiltrate to a different path/method on allowed host | Capability pinning and RAILPOL2 constraints return `CAPABILITY_DENIED` | `TestCapabilityPinning`, `TestCapabilitySchemaInLease`, `TestMCPGatewaySchemaAndPolicyEnforcement` |
| A5 | CRLF injection through `transport.Send` path | Strict path validator rejects <0x21/CR/LF | `TestSendRejectsControlPath` |
| A6 | Hang a witness to wedge mutations | Mutex released; per-witness timeout; `BeforeMutation` remains responsive | `TestCoordinatorHangingWitness` |
| A7 | Evict in-flight idempotency entry to duplicate effect | Eviction only for completed entries | `TestNoInFlightEviction` |
| A8 | Stale `QueryUnbiasedInterruptTime` expiry on suspend | `BootTick` uses `CLOCK_BOOTTIME`/`QueryInterruptTime` | platform tests + spec |
| A9 | Replay hardware attestation evidence | Nonce binding plus replay cache returns `ATTESTATION_REPLAYED` | `TestAttestationVerifierProviders` |
| A10 | Agent tool call redirects host/path or exceeds body bound | RAILPOL2 `CheckRuleConstraints` before lease; proxy allowlist/prefix/body checks; MCP tool binding pins destination | `TestMCPGatewaySchemaAndPolicyEnforcement`, `TestProxyForwardHTTPAndIdempotency` |
| A11 | Credential injection via caller headers / response leakage | Caller auth/cookie/hop-by-hop headers stripped; response `set-cookie`/`www-authenticate` dropped; echoed secret redacted | `TestProxyHeaderFiltering`, `TestProxyForwardHTTPAndIdempotency` |
| A12 | Stale leader commits after partition | Majority term election, `CHECKPOINT_NO_QUORUM`, stale `FrontierGate` rejected | `TestReplicationPartitionStaleLeaderFencing`, `rail selftest --multi-node` |
| A13 | Corrupted WAL silently truncates or loses evidence | `RepairWAL` quarantines suffix with SHA-256 and byte count; valid prefix preserved | `TestRepairWALCorruptedMidLog` |
| A14 | Witness rotation invalidates historical receipts | Epoch checkpoints verify under old keys; rotation recorded in-log | `TestWitnessRotationAndHistoricalVerification` |
| A15 | Oversized tool payload bypasses envelope or exhausts memory | Streaming path enforces 16 MiB cap and SHA-256 binding before lease; envelope stays ≤4,096 bytes | `TestStreamEgressRequestRoundtripAndTamper`, `TestMCPGatewayLargePayloadStreaming` |
| A16 | Unbounded JSON / schema / header input causes panic or exhaustion | Strict JSON depth/node/duplicate-key bounds; schema compile bounds; request size caps | `TestCapabilitySchemaCompileRejections`, `TestMCPGatewayHeaderAndBodyRejections` |
| C1 | Tick-domain mixing (`1000` vs wall clock) | Unified `BootTick`; regression test | `TestExecBootTickDomain` |
| C2 | Log holds witness keys and forges quorum | `AllowLocalWitnesses` false by default | `TestCheckpointRequiresExternalWitnesses` |

## Appendix C — Deferred features and refusal codes

Only the Intel TDX and AMD SEV-SNP attestation providers remain
`DEFERRED-REFUSED` and refuse with `UNSUPPORTED_SUBSTRATE`. All other features
from v1.0.1 (`RAILPOL2`, streaming payloads, witness rotation, WAL repair,
multi-node replication, MCP gateway, HTTP(S) proxy, JSON-schema pinning, Node
ML-DSA-65 verification) are `ACTIVE` as specified above.
