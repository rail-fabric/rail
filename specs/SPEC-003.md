# SPEC-003 — Out-of-Band Secret Custodian, Just-In-Time Egress Injector, Crash-Safe Durable Receipt WAL, and Witness Checkpoint Coordinator

- **Spec ID:** SPEC-003
- **Status:** FROZEN
- **Version:** 2.0.1
- **Date:** 2026-12-24
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependency:** `specs/SPEC-002.md` — `sha256:87c0284767813a228571a6179f73faf80530acbe57dde76a1b9fc92ad827c2e5`, FROZEN (v2.1.0)
- **Freeze rule:** v1.0.0 frozen on 2026-12-24 in `GATE-0007` (hash `sha256:430a0b9e85dedb994c13fe0995fd0bba32a3d3f4452a50eee4afe4c870abe3f5`). Amended and refrozen as v2.0.0 on 2026-12-24 in `GATE-0011`; the frozen content hash is recorded in `RESULT-0011`. Header dependency references were refreshed and refrozen on 2026-12-24 in `GATE-0012`; the frozen content hash is recorded in `RESULT-0012`. Any further change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.
- **Time unit:** one tick is one millisecond. Ticks are supplied by an injected `TickSource` and are never read from wall-clock APIs on decision or authorization paths.

## 1. Scope, non-goals, and invariants

### 1.1 Scope

This specification freezes the Rail trust-boundary components that sit between the deterministic decision core of SPEC-002 and the outside world:

1. **Out-of-band Secret Custodian (SC)** holding raw upstream credentials inside the custodian trust domain, with locked and explicitly zeroized memory, strict attestation-gated secret release, short-lived opaque secret leases, single-use replay protection, and rotation bounds. Raw secret bytes never appear in workload-accessible structures, IPC frames, logs, error strings, or response bodies.
2. **Just-In-Time (JIT) Egress Injector** that accepts a typed, canonical egress request from a workload, validates host/path/header policy, injects the credential into the upstream request inside the custodian trust domain immediately before transmission, refuses redirects and metadata/private destinations, and redacts any echoed secret from responses and errors.
3. **Crash-Safe Durable Receipt WAL** implementing SPEC-002's `DurableSink` contract with an exact bounded binary frame format, SHA-256 frame hash chain, torn-tail detection and recovery, corruption fail-closed behavior, coalescing bounded group commit, and deterministic crash-injection hooks.
4. **Egress Pipeline** composing admission control, durable receipt append and sync before any external effect, idempotent egress application, in-memory receipt commit, and deterministic retry-based recovery after crash at any step.
5. **2-of-3 Witness Checkpoint Coordinator** implementing the B8 schedule (checkpoint every <= 1 s or 64 entries, 2-of-3 witness cosignatures within <= 10 s, no live mutation without quorum checkpoint) over the SPEC-002 checkpoint body, COSE_Sign1 log signature, and witness bundle formats.
6. **Substrate I1/I4 Self-Test Contract** that proves the custodian boundary mechanics, negative lease/attestation cases, WAL torn/corrupt recovery, and witness quorum behavior at startup within <= 5 s, and refuses I1 workloads when the self-test fails or the substrate cannot declare external isolation.

### 1.2 Non-goals

- Hardware attestation root verification for a specific silicon vendor (SEV-SNP, TDX, SGX, CCA) is delegated to substrate adapters implementing the `AttestationRoot` interface. This spec defines the evidence envelope, appraisal rules, freshness, reference values, and fail-closed behavior.
- Kernel or hypervisor escape prevention is out of scope; the substrate adapter declares the isolation boundary in its `Declaration` per SPEC-002 section 7.
- A real network HTTP client is not embedded in the core. The core defines canonical request/response layouts and an `EgressSender` interface; a substrate adapter supplies the transport with connection-time IP pinning per the OWASP SSRF guidance.
- Key custody for the custodian HMAC lease key or log/witness signing keys beyond memory locking and zeroization is delegated to the substrate secret store or TEE sealing adapter.
- ML-DSA-65 remains deferred under the SPEC-002 residual risk. This spec uses Ed25519 and SHA-256 from the Go 1.26.3 standard library only.

### 1.3 Invariants served

| Invariant | Mechanism in this spec |
|---|---|
| I1 | Out-of-band custodian, locked/zeroized secret buffers, attestation-gated short-lived single-use leases, typed IPC with no secret bytes in responses, JIT injection inside the custodian, response redaction, self-test refusal. |
| I2 | Core WAL/lease/egress paths are deterministic functions of canonical bytes, ticks, and state; no wall clock, randomness, or floating point on decision paths. Randomness is limited to nonce/lease-ID generation at issuance. |
| I3 | Single-use lease tokens bound to request digest, idempotency key, fencing token, epochs, workload, secret version; monotonic WAL sequence; idempotent retry recovery; fail-closed on any mismatch, expiry, or corruption. |
| I4 | Durable WAL frame written and synced before any egress effect; SHA-256 frame hash chain; torn-tail truncation; corruption fail-closed; bounded receipt queue; 2-of-3 witness checkpoint schedule with no mutation past quorum gate. |
| I5 | No external modules, no `net` sockets in the core; typed interfaces for attestation root, egress sender, witnesses, tick source, and durable sink so native/Wasm/TEE/edge adapters share the same contract and declarations. |

## 2. Threat model delta, TCB, and assumptions

### 2.1 Assets added

| Asset | Description | Violation |
|---|---|---|
| AS-8 Raw credentials | Upstream API keys/tokens held only by the custodian. | Any raw secret byte observable by workload, in IPC bytes, errors, logs, redirects, or response bodies. |
| AS-9 Custodian lease key | HMAC-SHA256 key authenticating opaque secret lease tokens. | Forgery of leases or lease binding bypass. |
| AS-10 WAL file | Append-only durable receipt frames on disk. | Torn frame accepted as committed, corrupted frame silently skipped, reordered/truncated committed prefix. |
| AS-11 Attestation trust anchors and reference measurements | Ed25519 attestation root keys and allowed workload measurements. | Secret release to unknown/expired/mismatched workload. |

### 2.2 Attackers considered

- **AM-WORKLOAD** (from SPEC-000): full root inside the untrusted workload; can read its own memory, invoke every allowed IPC endpoint, send malformed frames, replay/forge lease tokens, redirect upstream responses, and attempt memory/FD scans. Cannot read custodian memory when the substrate provides the declared isolation boundary (separate process/VM/TEE), and cannot forge Ed25519/HMAC-SHA256.
- **AM-LOG**: compromised log signer attempting omission, reordering, rollback, or a split view. Cannot forge independent witness cosignatures or break SHA-256 binding.
- **AM-ATTESTER**: compromised workload attempting to obtain a valid attestation for an unauthorized measurement or replay an old attestation. Cannot forge the attestation root signature or reuse a consumed nonce.
- **AM-CRASH**: power loss or process kill between any two steps of `WAL_APPEND -> FSYNC -> EGRESS_APPLY -> RECEIPT_COMMIT`, or during a WAL frame write.

### 2.3 Trusted computing base and assumptions

- The substrate isolation boundary (separate microVM/TEE/process with OS memory protection) is in the TCB for I1. The in-process Go library alone does not isolate a hostile root that shares the same address space; the substrate adapter MUST declare `ExternalIsolation` in the self-test and refuse I1 when false.
- Go 1.26.3 standard library (`crypto/ed25519`, `crypto/hmac`, `crypto/sha256`, `crypto/rand`, `crypto/subtle`, `net/netip` for pure IP classification), the OS memory-locking syscall (`VirtualLock`/`mlock`), the filesystem and its `fsync`/`FlushFileBuffers` durability contract, and the log/witness/attestation private keys are in the TCB.
- `mlock`/`VirtualLock` and zeroization are best-effort mitigations against swap/core-dump/paging leakage, not a hardware proof. Core dumps and OS crash dumps remain a residual risk except where the substrate disables them (`PR_SET_DUMPABLE=0`, `MADV_DONTDUMP`, encrypted swap, TEE).
- At least two of three witnesses are honest for non-equivocation; compromise of two witnesses is a named residual risk (SPEC-000).
- A malicious upstream that echoes credentials is handled by response redaction; a compromised substrate transport that exfiltrates the injected header is out of scope (transport is in TCB).
- Clock skew does not affect safety: leases, attestations, checkpoints, and retention use injected ticks, and expiry checks deny on equality.

## 3. Exact wire and memory layouts

All multi-byte integers are little-endian unless stated otherwise. All structures are exact-length and reject trailing bytes, unknown versions, nonzero reserved fields, and out-of-range lengths.

### 3.1 WAL frame

Constants:

- `WALFrameMagic = "RAILWAL1"` (8 ASCII bytes)
- `WALFrameVersion = 1`
- `WALFrameKindReceipt = 1`
- `WALFrameHeaderSize = 64`
- `WALFrameTrailerSize = 32`
- `WALMaxPayload = 4096`
- `WALMaxFrame = 4192`
- `WALMaxBatch = 64`
- `WALFrameDomain = "RAIL-WAL-FRAME-V1"`

Frame layout (total `frame_len = 64 + payload_len + 32`):

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 8 | magic | `RAILWAL1` |
| 8 | 1 | version | `1` |
| 9 | 1 | kind | `1` (receipt entry) |
| 10 | 2 | flags | `0` |
| 12 | 4 | frame_len | `64 + payload_len + 32`, `<= 4192` |
| 16 | 8 | sequence | 1-based, strictly previous+1, genesis 1 |
| 24 | 32 | prev_hash | previous frame_hash; 32 zero bytes for sequence 1 |
| 56 | 4 | payload_len | `1..4096` |
| 60 | 4 | reserved | `0` |
| 64 | payload_len | payload | canonical `ReceiptEntry` CBOR bytes for kind 1 |
| 64+payload_len | 32 | frame_hash | `SHA-256("RAIL-WAL-FRAME-V1" || header[0:64] || payload)` |

A WAL file has no file header. An empty file is an empty log. Frames are contiguous from offset 0. A batch of at most 64 entries appends 64 frames with consecutive sequences and chained hashes and performs one sync.

Recovery rules:

1. Read sequentially from offset 0.
2. For each frame validate: magic, version, kind, flags, reserved, `frame_len == 64 + payload_len + 32`, `payload_len` in `1..4096`, `frame_len <= 4192`, sequence equals expected, `prev_hash` equals previous frame hash (zero for first), and `frame_hash` matches recomputation.
3. If fewer than 64 bytes remain, or a valid header declares a `frame_len` larger than the remaining bytes, the tail is a **torn tail**: recovery stops, records `torn_tail_bytes`, and (when `TruncateTornTail` is true, default) truncates the file to the last valid offset and syncs. Torn-tail truncation is not corruption and yields no error.
4. Any full-length region with invalid magic/version/kind/flags/reserved/length/sequence/prev_hash/frame_hash, or any invalid header with at least `frame_len` bytes present, is **corruption** (`WAL_CORRUPT`). The WAL enters failed state, performs no truncation, and rejects all appends. Recovery never skips an invalid frame to accept later frames.
5. Sequence 1 with a nonzero `prev_hash` is corruption. A valid frame after a corrupt frame is unreachable and recovery fails closed.

WAL API and durability:

- `OpenWAL(path, WALOptions)` opens `O_RDWR|O_CREATE` mode `0600`, runs recovery, and returns the WAL plus a recovery report.
- `Append(entryCBOR []byte) error` encodes one frame at the current end, writes all bytes, and calls the OS durable sync (`fsync`/`FlushFileBuffers`) before returning nil. In-memory sequence/prev hash/size advance only after sync succeeds. On write or sync failure the WAL attempts to truncate back to the pre-append offset, marks itself failed, and returns `WAL_IO_ERROR`; no caller may treat the entry as durable.
- `AppendBatch(entries [][]byte) (int, *Error)` accepts `1..64` entries (more returns `WAL_BATCH_TOO_LARGE` mapped to `INVALID_ARGUMENT` or a specific error), writes all frames, performs one sync, and advances state only after sync succeeds. A batch is all-or-nothing durable.
- `Close()` syncs and closes. `Stats()` returns entries, bytes, last hash, torn-tail bytes, failed flag.
- `WALOptions.FaultHook func(stage WALStage, offset int64) *Error` is a test-only deterministic fault-injection hook with stages `WALStageBeforeWrite`, `WALStageAfterWriteBeforeSync`, `WALStageAfterSyncBeforeCommit`. Production callers MUST pass nil. `WALOptions.SyncDelayTicks` is a benchmark/test instrumentation delay before sync; production MUST be 0.

### 3.2 Group commit sink and bounded admission

- `GroupCommitSink` implements `DurableSink` (`Append(entryCBOR []byte) error`). It owns a bounded queue: `MaxEntries` default 4096, `MaxBytes` default 8 MiB (8,388,608), `BatchMax` default 64, `LingerTicks` default 0 and maximum 1 ms (1 tick). `Append` copies the entry into the queue, rejects when queue entries or bytes would exceed the caps with `RESOURCE_EXHAUSTED` (reason 132), wakes the single committer, and waits for the batch result.
- The committer coalesces all currently queued entries up to 64 into one `AppendBatch` call (one sync). If `LingerTicks > 0`, it waits at most that many ticks for the batch to fill, never more than 1 tick. Every waiter receives success only after the batch sync returns nil; a batch error fails all waiters in that batch and fails the sink closed.
- `AdmissionController` bounds in-flight mutations: `MaxEntries` default 4096, `MaxBytes` default 1 MiB (1,048,576), `MaxPerTenant` default 1024. `TryAcquire(tenant, bytes)` returns `RESOURCE_EXHAUSTED` when any bound would be exceeded; `Release` returns capacity. Stats expose maxima and denial count.
- The SPEC-002 `ReceiptLog` entry/byte caps (4096 entries / 8 MiB) remain in force; the pipeline maps a `QUEUE_FULL` from the log to `RESOURCE_EXHAUSTED` (132) in its own responses while preserving the frozen `ReceiptLog` API.

### 3.3 Attestation evidence

`AttestationEvidence` is exactly 160 bytes:

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 8 | magic | `RAILATT1` |
| 8 | 1 | version | `1` |
| 9 | 1 | kind | `1` |
| 10 | 2 | flags | `0` |
| 12 | 4 | total_len | `160` |
| 16 | 16 | workload_id | nonzero attested identity digest |
| 32 | 32 | measurement | nonzero image/configuration measurement |
| 64 | 16 | nonce | verifier-issued challenge nonce |
| 80 | 8 | issued_tick | u64 |
| 88 | 8 | expires_tick | `issued_tick < expires_tick <= issued_tick + 300000` |
| 96 | 64 | signature | Ed25519 over `"RAIL-ATTEST-V1" || bytes[0:96]` |

Verifier rules:

- Signature MUST verify under at least one configured trusted attestation root key.
- Measurement MUST be in the configured reference measurement allowlist (exact 32-byte match).
- `workload_id` MUST match an outstanding challenge issued by this verifier and not yet consumed; challenge nonce MUST match the evidence nonce; `now_tick < challenge.expires_tick`; challenge TTL <= 300,000 ticks (300 s).
- `now_tick >= issued_tick`, `now_tick < expires_tick`, `expires_tick - issued_tick <= 300000`, `now_tick - issued_tick <= 300000`; otherwise `ATTESTATION_EXPIRED`.
- Replayed consumed nonce returns `ATTESTATION_REPLAYED`; unknown challenge/workload or mismatched measurement returns `ATTESTATION_INVALID`.
- On success the challenge is consumed and an `AttestationResult` is issued with `verified_tick`, `expires_tick = min(evidence.expires_tick, now_tick + 300000)`, evidence digest, and result digest `SHA-256("RAIL-ATTEST-RESULT-V1" || canonical result fields)`. A result is valid only while `now_tick < expires_tick` and `now_tick - verified_tick <= 300000`.

### 3.4 Secret lease token

`SecretLease` is exactly 192 bytes and contains no secret material:

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 8 | magic | `RAILCUL1` |
| 8 | 1 | version | `1` |
| 9 | 1 | kind | `1` |
| 10 | 2 | flags | `0` |
| 12 | 4 | total_len | `192` |
| 16 | 16 | lease_id | random 128-bit, nonzero |
| 32 | 16 | workload_id | bound workload |
| 48 | 16 | secret_id | bound secret |
| 64 | 8 | secret_version | bound secret version |
| 72 | 32 | request_digest | bound request digest |
| 104 | 16 | idempotency_key | bound idempotency key |
| 120 | 8 | fencing_token | bound fencing token |
| 128 | 8 | policy_epoch | bound policy epoch |
| 136 | 8 | authority_epoch | bound authority epoch |
| 144 | 8 | issued_tick | issuance tick |
| 152 | 8 | expires_tick | `issued_tick < expires_tick <= issued_tick + 900000` |
| 160 | 32 | mac | `HMAC-SHA256(lease_key, "RAIL-CUSTODIAN-LEASE-V1" || bytes[0:160])` |

Lease rules:

- Lease TTL is `1..900000` ticks (<= 900 s), default 900,000 ticks.
- Issuance requires a valid `AttestationResult` (`now_tick < result.expires_tick`, `now_tick - result.verified_tick <= 300000`), a registered secret whose rotation age `now_tick - rotated_tick <= 86400000` ticks (24 h), and all binding fields supplied by the request. Overdue rotation returns `SECRET_ROTATION_OVERDUE`; unknown secret returns `SECRET_NOT_FOUND`.
- Token parsing verifies exact length/magic/version/kind/flags/total_len/reserved and recomputes the MAC with `hmac.Equal`. Any mismatch returns `SECRET_LEASE_INVALID`.
- Use requires: token not previously used (single-use; replay returns `SECRET_LEASE_REPLAYED`), `now_tick < expires_tick` (else `SECRET_LEASE_EXPIRED`), secret exists with matching version, rotation not overdue, and all request binding fields presented by the caller equal the token fields (`workload_id`, `secret_id`, `request_digest`, `idempotency_key`). The MAC-authenticated `fencing_token`, `policy_epoch`, and `authority_epoch` fields are checked against the custodian's current epoch minima (`STALE_EPOCH` on regression); the pipeline additionally parses the token with `ParseLease` and requires `fencing_token`, `policy_epoch`, and `authority_epoch` to equal the submitted pipeline request before invoking `UseLease`. Any mismatch returns `SECRET_LEASE_INVALID`, `STALE_EPOCH`, or `SECRET_ROTATION_OVERDUE`.
- The lease is marked used atomically under the custodian lock before injection. A failed upstream call still consumes the lease; retry requires a fresh lease and uses the same idempotency key for upstream deduplication.
- Outstanding lease table cap is 4096; overflow returns `RESOURCE_EXHAUSTED`. Rotation invalidates all leases for prior secret versions.

### 3.5 Custodian IPC frame

`CustodianFrame` has a 64-byte header followed by `payload_len` bytes:

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 8 | magic | `RAILCIP1` |
| 8 | 1 | version | `1` |
| 9 | 1 | kind | `1` request, `2` response |
| 10 | 1 | op | `1` CHALLENGE, `2` ISSUE_LEASE, `3` JIT_CALL, `4` ROTATE_SECRET, `5` HEALTH |
| 11 | 1 | flags | `0` |
| 12 | 4 | total_len | `64 + payload_len <= 65536` |
| 16 | 8 | request_id | echoed in response |
| 24 | 2 | reason | request `0`; response reason code |
| 26 | 2 | status | request `0`; response `0` OK or `1` denied |
| 28 | 4 | payload_len | `0..65472` |
| 32 | 16 | workload_id | nonzero for workload ops |
| 48 | 16 | reserved | zero |
| 64 | payload_len | payload | op-specific canonical bytes |

Payloads:

- CHALLENGE request: empty; response payload 24 bytes: `nonce[16] || expires_tick u64`.
- ISSUE_LEASE request: `secret_id[16] || request_digest[32] || idempotency_key[16] || fencing_token u64 || policy_epoch u64 || authority_epoch u64 || evidence_len u32 || evidence[160]` (252 bytes); response payload 192-byte lease token.
- JIT_CALL request: `lease_token[192] || egress_request[<=65344]`; response payload encoded `EgressResponse` on success; on denial empty payload with reason code.
- ROTATE_SECRET request: `secret_id[16] || material_len u32 || material || header_name_len u8 || header_name || prefix_len u8 || prefix || host_count u8 || (host_len u8 || host)*`; allowed only when the server config sets `AllowRotateOverIPC`, otherwise `CUSTODIAN_DENIED`; response payload empty.
- HEALTH request: empty; response payload 8 bytes: `version u8 || memory_locked u8 || secret_count u16 || lease_count u16 || reserved u16`.
- Responses NEVER contain raw secret bytes, secret lengths, or header values. Error details are static ASCII codes only.

### 3.6 JIT egress request and response

`EgressRequest` has a 128-byte header followed by host, path, headers, and body:

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 8 | magic | `RAILJIT1` |
| 8 | 1 | version | `1` |
| 9 | 1 | kind | `1` |
| 10 | 2 | flags | `0` |
| 12 | 4 | total_len | exact total bytes, `<= 65536` |
| 16 | 1 | method | `1` GET, `2` POST, `3` PUT, `4` PATCH, `5` DELETE |
| 17 | 1 | scheme | `1` HTTPS only; `0`/others rejected |
| 18 | 2 | host_len | `1..253` |
| 20 | 2 | port | `1..65535` |
| 22 | 2 | path_len | `1..2048` |
| 24 | 2 | header_count | `0..64` |
| 26 | 2 | reserved0 | `0` |
| 28 | 4 | body_len | `0..65536` |
| 32 | 16 | workload_id | nonzero |
| 48 | 16 | secret_id | nonzero |
| 64 | 16 | idempotency_key | nonzero |
| 80 | 32 | request_digest | bound request digest |
| 112 | 16 | reserved1 | `0` |
| 128 | host_len | host | lowercase ASCII DNS name per RFC 1123 labels, no trailing dot, no IP literal |
| ... | path_len | path | starts `/`, bytes `0x21..0x7e` excluding `#`, `\`, `%`; no `..` segment |
| ... | variable | headers | `name_len u16 || value_len u16 || name || value` |
| ... | body_len | body | arbitrary bytes |

Header rules: names are lowercase ASCII `[a-z0-9-]`, length `1..64`, unique; values are bytes `0x20..0x7e` excluding CR/LF, length `0..1024`. Caller-supplied `host`, `authorization`, `proxy-authorization`, `cookie`, `set-cookie`, `content-length`, `transfer-encoding`, `connection`, `keep-alive`, `te`, `trailer`, `upgrade`, and `proxy-connection` are forbidden (`EGRESS_REQUEST_INVALID`). Duplicate header names are rejected. `total_len` must equal `128 + host_len + path_len + sum(4+name_len+value_len) + body_len`.

Host policy: host MUST be on the secret's configured allowlist (exact case-sensitive match after strict lowercase validation). IP literals, `localhost`, `*.localhost`, `metadata.google.internal`, and any literal loopback/private/link-local/unique-local/multicast/unspecified/reserved IPv4 or IPv6 address (parsed with `net/netip`, including IPv4-mapped and NAT64 forms) are rejected with `EGRESS_HOST_DENIED`. Parser disagreement (userinfo `@`, backslash, percent-encoding, uppercase, trailing dot, colon/port in host) is rejected rather than reconciled.

`EgressResponse` has a 32-byte header followed by headers and body:

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 8 | magic | `RAILRSP1` |
| 8 | 1 | version | `1` |
| 9 | 1 | kind | `1` |
| 10 | 2 | flags | `0` |
| 12 | 4 | total_len | exact total bytes, `<= 65536` |
| 16 | 2 | status | `100..599`, never 3xx (redirects are refused before response encoding) |
| 18 | 2 | header_count | `0..64` |
| 20 | 4 | body_len | `0..65536` |
| 24 | 8 | reserved | `0` |
| 32 | ... | headers | same framing as request; names lowercase; hop-by-hop headers removed |
| ... | body_len | body | filtered bytes |

JIT injection rules:

- The custodian validates the lease and request, constructs the upstream request with all caller headers plus exactly one injected credential header (`secret.header_name: secret.prefix + raw_secret`), inside a locked scratch buffer, and passes it to the substrate `EgressSender`. The scratch buffer is zeroized immediately after `Send` returns.
- `EgressSender` MUST NOT follow redirects. If the upstream returns status `300..399`, the custodian returns `EGRESS_REDIRECT_BLOCKED` without a second request and without echoing `Location`.
- Any occurrence of the raw secret bytes (and prefix+secret concatenation) in response header values or body is replaced with `[REDACTED]` before encoding. `www-authenticate`, `proxy-authenticate`, `set-cookie`, `content-length`, and hop-by-hop headers are dropped from responses. The `UpstreamRequest` passed to `EgressSender.Send` carries the request's `idempotency_key` so the substrate transport can deduplicate retried effects after crash recovery.
- Errors are static codes (`EGRESS_FAILED`, `EGRESS_REDIRECT_BLOCKED`, `EGRESS_HOST_DENIED`, `EGRESS_REQUEST_INVALID`, lease/attestation codes) and never contain upstream bodies, headers, locations, or secret bytes.

### 3.7 Checkpoint coordinator

Uses SPEC-002 checkpoint body, COSE_Sign1 log signature, witness COSE_Sign1 signatures, and `[log_sig, [witness_sig...]]` bundle. Constants: `MaxIntervalTicks = 1000`, `MaxEntries = 64`, `WitnessTimeoutTicks = 10000`, `Quorum = 2` of at most 3 witnesses. Witness public keys are registered and distinct. A witness client implements `Cosign(body []byte, deadlineTick uint64) ([]byte, *Error)` and returns a COSE_Sign1 over the exact body. The coordinator verifies each returned signature with the registered key and `VerifyCheckpointCOSESign1`; duplicate/invalid signatures do not count toward quorum. The log signature is produced with `EncodeCheckpointCOSESign1` using `EmitAlg`.

### 3.8 Pipeline state and recovery

`EgressPipeline` wraps `WAL`, `ReceiptLog`, `AdmissionController`, `Custodian`, `EgressInjector`, optional `CheckpointCoordinator`, and a `TickSource`. Request flow:

1. Validate request fields and idempotency table capacity (4096). Acquire admission (`RESOURCE_EXHAUSTED` when full).
2. Idempotency lookup by `idempotency_key`: different request digest/action digest returns `IDEMPOTENCY_CONFLICT`; committed record returns stored response; durable-but-uncommitted record triggers reconciliation (below).
3. Coordinator `MaybeCheckpoint(now_tick)` when a checkpoint is due, then `BeforeMutation(now_tick)` denies with `CHECKPOINT_NO_QUORUM` when a checkpoint is due or blocked.
4. Build canonical `ReceiptEntry` with next sequence, previous leaf hash, action/decision/policy digests, fencing token, idempotency key, authority epoch, and `OutcomeCode = OutcomeCommitted`.
5. `ReceiptLog.AppendDurable` invokes the pipeline sink:
   - `WAL_APPEND`: `WAL.Append(entryCBOR)` writes the frame and calls durable sync. Fault hook `WALStageAfterWriteBeforeSync` simulates crash before durability.
   - `FSYNC` completes; crash hook `StepAfterFSync` simulates crash after durable frame before effect.
   - `EGRESS_APPLY`: custodian validates the single-use lease and performs JIT egress through the idempotent sender; crash hook `StepAfterEgressApply` simulates crash after effect before in-memory commit.
   - crash hook `StepBeforeReceiptCommit` simulates crash immediately before `ReceiptLog` updates its tree; returning nil commits the receipt in memory.
6. On commit: mark record committed with receipt sequence and response; `Coordinator.NotifyAppend(now_tick)` and `Coordinator.MaybeCheckpoint(now_tick)`; return response. On any error before durability, record is aborted and admission released with zero effect. On a crash-hook or post-durability error, the pipeline enters failed state and rejects new work until reopened from the WAL.

Recovery: reopening opens and recovers the WAL (truncating a torn tail, failing on corruption), replays every valid receipt entry into a fresh `ReceiptLog` (recovery sink), and rebuilds idempotency records in `Durable` state keyed by idempotency key with their request/action digests and receipt sequence. A retry with the same idempotency key and digests reconciles: verifies the stored entry matches the request, calls the idempotent egress sender with the same idempotency key (which returns the prior result if the effect already happened, or applies once if it did not), commits the stored entry into the in-memory receipt log without appending a second WAL frame, and returns the stored/derived response. A retry with a different digest returns `IDEMPOTENCY_CONFLICT`. A crash before durability leaves no valid frame, so retry executes normally. Zero effects can occur without a preceding durable WAL frame; at most one upstream effect per idempotency key is applied when the sender honors the idempotency contract.

## 4. State machines

### 4.1 Secret lease state machine

States: `Issued`, `Used`, `Expired`, `Invalidated`.

| Transition | Guard | Forbidden |
|---|---|---|
| `Issue -> Issued` | attestation result valid and fresh; secret exists; rotation age <= 24 h; table not full | unknown secret, expired/mismatched attestation, overdue rotation |
| `Issued -> Used` | MAC valid; binding fields equal; now < expires; version current; rotation not overdue; request policy valid; host allowed | replay after used; stale epoch/fencing; secret version mismatch; forbidden header/host |
| `Issued -> Expired` | now >= expires | use after expiry |
| `Issued -> Invalidated` | secret rotation or zeroization | use after invalidation |
| `Used/Expired/Invalidated` | terminal | any reuse |

### 4.2 WAL recovery state machine

States: `Clean`, `TornTailTruncated`, `Corrupt`, `Failed`.

- `Clean`: every byte parses as valid chained frames; `Append` allowed.
- `TornTailTruncated`: valid prefix followed by a partial frame; file truncated to valid offset and synced; `Append` allowed from the new end.
- `Corrupt`: full frame validation failure or invalid header with full length present; no truncation; all appends rejected until operator repair.
- `Failed`: write/sync failure during append; append rejected; reopen and recover required.

### 4.3 Pipeline/crash state machine

Record states: `Pending` -> `Durable` -> `Applied` -> `Committed`; error paths `Aborted` (before durable) or `FailedClosed` (after durable until recovery). Allowed crash points: before write, after write before sync, after sync before effect, after effect before commit, before in-memory commit. Recovery maps any valid WAL entry to `Durable` and completes on retry.

### 4.4 Checkpoint coordinator state machine

States: `Idle` (no entries since checkpoint), `Open` (entries < 64 and window < 1000 ticks), `Due` (entries >= 64 or window >= 1000 ticks), `Blocked` (quorum attempt failed), `Checkpointed`.

- `Open -> Due` on entry count or tick window bound.
- `Due -> Checkpointed` only after >= 2 distinct valid witness signatures and `InstallCheckpoint` verification; resets entries/window.
- `Due/Blocked -> Blocked` on quorum failure, invalid/duplicate witness signatures, timeout, fork, or rollback; `BeforeMutation` denies `CHECKPOINT_NO_QUORUM`.
- `Blocked -> Checkpointed` on a later successful quorum checkpoint (witnesses may recover).
- `InstallCheckpoint` enforces strictly increasing tree size, matching previous checkpoint hash, zero genesis prev, and rejects same-size conflicting roots with `LOG_FORK`.

## 5. Failure semantics

Every failure is deterministic and fail-closed. New reason codes extend SPEC-002's table from 134:

| Reason | Code | Trigger | Result |
|---|---|---|---|
| `CUSTODIAN_DENIED` | 134 | Policy/admin denial, unconfigured op, invalid request | Deny; no secret use |
| `SECRET_NOT_FOUND` | 135 | Unknown secret ID | Deny |
| `SECRET_LEASE_EXPIRED` | 136 | now >= lease expires | Deny; no injection |
| `SECRET_LEASE_INVALID` | 137 | Bad magic/length/MAC or binding mismatch | Deny |
| `SECRET_LEASE_REPLAYED` | 138 | Lease already consumed | Deny |
| `ATTESTATION_INVALID` | 139 | Bad signature, unknown measurement/workload, unknown challenge | Deny |
| `ATTESTATION_EXPIRED` | 140 | Evidence/challenge freshness exceeded or issued in future | Deny |
| `ATTESTATION_REPLAYED` | 141 | Consumed nonce reused | Deny |
| `SECRET_ROTATION_OVERDUE` | 142 | Rotation age > 24 h | Deny |
| `EGRESS_REDIRECT_BLOCKED` | 143 | Upstream 3xx response | Deny; no redirect follow |
| `EGRESS_HOST_DENIED` | 144 | Host not allowlisted or private/metadata/IP literal | Deny |
| `EGRESS_REQUEST_INVALID` | 145 | Malformed request, forbidden header, parser ambiguity | Deny |
| `EGRESS_FAILED` | 146 | Sender error or invalid upstream status | Deny |
| `WAL_CORRUPT` | 147 | Full-frame validation failure | Fail closed; WAL failed |
| `WAL_TORN_TAIL` | 148 | Torn tail when truncation disabled | Fail closed |
| `WAL_IO_ERROR` | 149 | Write/sync/truncate error | Fail closed |
| `WITNESS_TIMEOUT` | 150 | Witness deadline exceeded | Quorum fails |
| `SELFTEST_FAILED` | 151 | Substrate self-test failure | Refuse I1 |
| `SECRET_LEAK_DETECTED` | 152 | Self-test or scan finds secret bytes in workload-visible data | Refuse/fail closed |

Existing SPEC-002 codes remain in force (`MALFORMED` 100, `QUEUE_FULL` 131, `RESOURCE_EXHAUSTED` 132, `CHECKPOINT_NO_QUORUM` 129, `CHECKPOINT_INVALID` 128, `LOG_FORK` 130, `UNSUPPORTED_SUBSTRATE` 133, `IDEMPOTENCY_CONFLICT` 120, etc.). Stable error string codes match the reason names.

## 6. Concurrency model

- **WAL:** single writer mutex; sequence and prev hash updated only after sync. `AppendBatch` is atomic to the log and to all waiters. Group committer is the only caller of `AppendBatch`; admission under its mutex bounds queue entries/bytes; waiters block on per-request channels; shutdown flushes pending work and fails closed on errors. No waiter returns success before the batch sync returns nil.
- **Custodian:** one mutex serializes secret table, lease table, used-lease set, and rotation/zeroization; secret bytes are copied into a locked scratch buffer under lock, the lease is marked used under lock, the lock is released for sender I/O, and the scratch buffer is zeroized after I/O. Rotation/zeroization and in-flight use are ordered by the mutex; a lease issued for an old version is rejected after rotation.
- **Receipt log/checkpoint coordinator:** `ReceiptLog` mutex guards tree/entries/checkpoint state; coordinator serializes checkpoint attempts; `InstallCheckpoint` verifies bundle/body and advances the chain under the log mutex. `BeforeMutation` and `NotifyAppend` are called under the pipeline execution mutex so the entry count/window cannot race with checkpoint reset.
- **Pipeline:** single execution mutex serializes mutation/receipt ordering; admission bounds concurrent callers before the mutex so saturation produces bounded in-flight state and deterministic `RESOURCE_EXHAUSTED` denials. Crash hooks and recovery are deterministic; no goroutines are spawned per mutation.
- **Linearization points:** WAL durability at successful sync return; lease consumption at used-set insertion under custodian lock; receipt commit at `ReceiptLog` state update after sink returns nil; checkpoint finality at `InstallCheckpoint` success.

## 7. Substrate interfaces, declarations, and self-test

- `AttestationRoot` interface (substrate adapter): `VerifyEvidence(evidence []byte) *Error` or key registry; core verifier supports Ed25519 trust anchors and reference measurement allowlists.
- `EgressSender` interface: `Send(req UpstreamRequest) (UpstreamResponse, *Error)`; `UpstreamRequest` carries `method`, `host`, `port`, `path`, caller headers, the injected credential header value as bytes, `body`, and `idempotency_key`; MUST NOT follow redirects, MUST bind connections to validated IPs, MUST preserve host/SNI, MUST deduplicate repeated requests with the same `idempotency_key`, and MUST NOT log secret header values.
- `CheckpointWitness` interface: `Cosign(body []byte, deadlineTick uint64) ([]byte, *Error)`; local Ed25519 witness implementation provided for tests/adapters.
- `TickSource` and `DurableSink` reused from SPEC-002.
- **Self-test contract:** `RunSubstrateSelfTest(cfg)` runs within 5000 ticks (5 s) and returns `SelfTestReport{Passed, Checks, DurationTicks, I1BoundaryVerified, I4Verified, MemoryLocked}`. Checks: custodian memory scan/redaction/zeroization; forged/replayed/expired lease denial; expired/mismatched/replayed attestation denial; WAL torn-tail recovery and corruption rejection; 2-of-3 checkpoint success and missing-quorum denial; OS memory locking status; startup duration bound. `EnforceI1(report, externalIsolation)` returns `SELFTEST_FAILED`/`UNSUPPORTED_SUBSTRATE` if the report is nil/failed, memory locking is unavailable, or the substrate did not declare external isolation. A failed self-test refuses I1 workloads and is logged in the report. An in-process library MUST NOT claim I1 enforcement without the external isolation declaration; native-host with only in-process custodian is refused for I1.
- **Per-substrate notes:** TEE/confidential VM and microVM+IOMMU adapters may declare `ExternalIsolation=true` and inherit I1 from the isolation boundary while enforcing this spec's custodian/WAL/checkpoint mechanics; native-host/Wasm/edge/embedded adapters must refuse I1 unless paired with an external isolated custodian, matching SPEC-002 declarations.

## 8. Budgets and acceptance tests

| Budget | Target | Acceptance evidence |
|---|---|---|
| B3 | Durable receipt commit at 1,000 mutations/s: p50 <= 2 ms, p99 <= 10 ms, p99.9 <= 50 ms; batch <= 64 entries or <= 1 ms linger; three consecutive 10 s windows with p99.9 > 50 ms stop mutation admission | `rail-bench wal` real-file append+sync latency windows, batch stats, stop-admission flag; crash injection tests prove effect after durable frame only |
| B4 | Receipt queue <= 4096 entries / 8 MiB; decision/mutation queue <= 4096 entries / 1 MiB; per-tenant in-flight <= 1024; full queue returns `RESOURCE_EXHAUSTED`; zero effects without durable receipt | Admission/group-sink unit tests at boundaries; 2x offered load saturation benchmark with bounded queue maxima and denial counts; effect counters equal durable frame counters |
| B8 | Checkpoint every <= 1 s or 64 entries; 2-of-3 witness cosignatures within <= 10 s; no live mutation without quorum checkpoint | Coordinator tests for schedule, quorum, timeout, missing witness, duplicate/unknown witness, fork/rollback, blocked mutations; `rail-bench checkpoint` latency and schedule metrics |
| B9 | Attestation freshness <= 300 s; secret lease TTL <= 900 s; rotation <= 24 h; no release for unknown/expired/mismatched measurement; memory scan finds no secret bytes | Attestation/custodian negative tests; lease expiry/replay/rotation tests; response/error/IPC/memory scans; `rail-bench custodian`; separate-process hostile-root test |
| B10 | Adapter startup self-test <= 5 s; hostile-root negative test cannot read custodian memory, file descriptors, or socket/IPC secret bytes; failure refuses I1 | Self-test tests including forced-failure refusal, separate-process IPC test scanning all received bytes and FDs, `rail-bench selftest` duration and `budget_b10` |

Additional acceptance tests: C1 property/fuzz over corrupted/truncated/torn WAL segments and malformed witness bundles/frames; C2 deterministic crash injection at `WAL_APPEND`, `FSYNC`, `EGRESS_APPLY`, `RECEIPT_COMMIT`; C3 adversarial redirect SSRF, header injection, response echo redaction, forged/replayed leases; C4 model checking of lease and crash-recovery states; C5 no secret bytes in any error string (`fmt.Sprintf`/`Error()`), response, or IPC frame.

## 9. Compatibility and migration

- Additive over SPEC-002: new files under `core/`, new reason codes 134-152, new methods `ReceiptLog.InstallCheckpoint` and additive `rail-bench` subcommands. Existing SPEC-002 decision/wire/receipt behavior and tests remain unchanged.
- `WAL` implements the existing `DurableSink` interface so `ReceiptLog` can use it directly; existing `MemorySink` remains for tests.
- Existing checkpoint bundle/body formats and COSE receipt formats are reused unchanged.
- No external Go modules are added; `net/netip` is used only for pure address classification and no socket or network I/O is performed by the core.
- Migration: deployments adopting SPEC-003 replace in-memory `MemorySink` with `WAL`/`GroupCommitSink`, route credentials through the custodian and JIT injector, and enable the checkpoint coordinator and self-test gate. A substrate without external isolation remains on SPEC-002's non-I1 declarations.

## 10. Version 2.0.0 amendment (2026-12-24)

Normative deltas; earlier sections govern where not superseded.

1. **Unified boot-time tick domain.** Secret registration, attestation, lease
   issuance, and IPC `Handle` calls MUST share one `BootTick` domain
   (SPEC-007 §3.1: Linux `CLOCK_BOOTTIME`, Windows `QueryInterruptTime`).
   `time.Now().UnixMilli()` MUST NOT be used on any custodian/lease path, and
   relative ticks such as `1000` MUST NOT be mixed with absolute ticks.
2. **Locked secret lifecycle.** Every transient secret copy (lease scratch,
   prefix+secret credential buffer, secret-file read) MUST live in a dedicated
   locked arena allocated by `allocLockedMemory` and MUST be zeroized with
   `clear()`/`runtime.KeepAlive` before release. Copies into GC-managed heap
   slices are forbidden; transport MUST write the credential from the locked
   buffer and zeroize any request assembly buffer it owns.
3. **Attestation levels.** `AttestationResult.Level` is `SoftwareDev=0` or
   `Hardware=1`. `CustodianConfig.RequireHardwareAttestation` MUST cause
   `IssueLease` to reject `SoftwareDev` evidence with `ATTESTATION_INVALID`.
   Production secret classes require a hardware-rooted `AttestationProvider`
   (SPEC-007 §3.2); absence fails closed.
4. **Capability pinning and header names.** A secret MAY carry
   `SecretCapability{Methods, PathPrefix, MaxBodyBytes}` (SPEC-007 §3.11)
   enforced in `UseLease`; violations return `CAPABILITY_DENIED`. The injected
   header name MUST accept any valid RFC token of length 1..64 that is not a
   forbidden hop-by-hop/credential header (not only `Authorization`/`X-API-Key`).
5. **Crash-safe deduplication.** `PipelineRequest` carries an `IdempotencyClass`
   (`IdempotentSafe=1`, `NonIdempotentUnknown=2`). After WAL recovery a
   `NonIdempotentUnknown` record whose effect is unknown MUST return
   `INDETERMINATE_HALT` and MUST NOT call the sender. When `Envelope` is
   supplied, the pipeline MUST recompute `ActionDigest` and `RequestDigest` and
   bind recovered records to them. In-flight idempotency entries MUST NOT be
   evicted.
6. **Non-blocking witness coordination.** `CheckpointCoordinator.MaybeCheckpoint`
   MUST NOT hold its state mutex across witness RPCs; each witness call is
   bounded by `WitnessTimeoutTicks` and `context.Context` (`ContextWitness`).
   `ReceiptLog.Checkpoint()` MUST refuse local witness private-key signing
   unless `AllowLocalWitnesses` is explicitly true. Production uses external
   witnesses; witness rotation follows `EPOCH_CONFIG_CHANGE` (SPEC-007 §3.8).
7. **Receipt log retention.** `ReceiptLogConfig.RetentionEntries` (default
   4,096) bounds in-memory entry retention; entries older than the window are
   pruned after their leaves are committed to the Merkle tree. `MaxEntries`
   default is 1,048,576. `Entry(seq)` for a pruned entry returns
   `INVALID_ARGUMENT`; proofs and root remain valid.
8. **Reason codes.** `INDETERMINATE_HALT=153`, `ATTESTATION_REQUIRED=154`,
   `CAPABILITY_DENIED=155`, `HYBRID_REQUIRED=156`.

## Appendix A — Gate 1 research record (2026-12-24)

Queries run live on 2026-12-24: out-of-band secret custodian/JIT credential injection architecture; RFC 9942/9943 witness checkpoint cosignatures; WAL crash safety, `O_DSYNC`/`fdatasync`, torn-write detection, group commit; Linux `PR_SET_DUMPABLE`/`mlock`/zeroization; transparency-log witness quorum/equivocation; Envoy `ext_authz` + Vault credential injection and redirect SSRF; Vault Agent Injector shared volume risk.

Sources (fetched 2026-12-24):

- RFC 9942 (June 2026, Standards Track) — COSE Receipts: protected `{alg, vds=1}`, unprotected `{vdp: {-1 inclusion / -2 consistency: [bstr]}}`, detached payload, inclusion proof-then-signature, consistency signature-then-proof. `PUBLISHED`.
- RFC 9943 — SCITT architecture: issuer/transparency service/relying party, COSE receipts, registration policies, consistency/non-equivocation. `PUBLISHED`.
- RFC 9334 (Jan 2023) — RATS architecture: attester/verifier/relying party, evidence, appraisal, freshness via nonces/timestamps/epoch IDs. `PUBLISHED`.
- C2SP `tlog-witness` v1.1.0 (2026-10-07) and `tlog-checkpoint` v1.1.0 (2026-10-07): witness cosignature protocol, checkpoint format, consistency checks, 409 Conflict on stale size, 422 on invalid proof/root; recommends ML-DSA-44 cosignatures while allowing ecosystem algorithms; no fixed quorum (verifier policy). `PUBLISHED`.
- SQLite WAL documentation (updated 2026-08-25): commit record, WAL sync at commit with `synchronous=FULL`, checkpointing, reader end-mark, WAL-reset race fixed in 3.51.3 (backports 3.44.6/3.50.7), reader starvation causes unbounded WAL growth. `PUBLISHED`.
- OWASP SSRF Prevention Cheat Sheet: disable redirects, strict allowlists, connection-time IP pinning, DNS rebinding, parser disagreement rejection, metadata/private range blocklists, IPv4-mapped/NAT64 normalization. `PUBLISHED`.
- Linux `prctl(2)` (man-pages 6.20, 2026-02-08): `PR_SET_DUMPABLE` controls ptrace/`/proc` access and core dumps. `PUBLISHED`.
- Linux `mlock(2)` (man-pages 6.20): lock pages in RAM, `RLIMIT_MEMLOCK`, fork/exec behavior, no swap; `memfd_secret(2)` (Linux 5.14+): secret memory removed from direct map, not accessible to kernel/other processes, hibernation inhibited, `RLIMIT_MEMLOCK` bounded. `PUBLISHED`.
- Confidential Containers overview: TEE-backed confidential VMs (SEV-SNP, TDX, SE, CCA), Trustee attestation/key-management engine, attestation and secret provisioning. `PUBLISHED`.
- HashiCorp Vault Agent Injector docs: renders secrets into a shared memory volume `/vault/secrets` mounted into workload containers; the workload can read raw secret bytes, so it does not satisfy I1 for hostile workload root. `PUBLISHED`.

Comparison criteria fixed before scoring: I1 no raw secret in workload; fail-closed deterministic behavior; B3/B4/B8-B10 headroom; TCB/dependency surface; verifiability/tamper evidence; portability across SPEC-000 substrates; maturity.

Architectures compared:

- **A: In-process Go library only with locked memory** — simplest, no IPC, but hostile workload root sharing the address space can read custodian memory; violates I1 unless paired with external isolation; rejected as standalone I1 architecture (retained as the core primitive inside the custodian trust domain).
- **B: External sidecar secret injector + shared volume (Vault Agent Injector style)** — mature, but renders raw secrets into a shared volume readable by workload root; also standard HTTP sidecars commonly follow redirects unless explicitly disabled and may log headers; fails I1 and redirect/leak boundary.
- **C: TEE/KMS-sealed custodian with typed JIT egress (selected)** — custodian runs in an isolated substrate trust domain (separate microVM/TEE/process), holds locked/zeroized secrets, authenticates workload via RATS-style attestation, issues short-lived single-use opaque leases over typed IPC, performs JIT egress injection with redirect refusal and response redaction, writes durable receipt WAL before effects, and coordinates 2-of-3 witness checkpoints. Matches I1-I5 and SPEC-000 budgets; Go stdlib-only core keeps TCB small and portable.

Local head-to-head prototype benchmarks (MEASURED 2026-12-24, Windows 11 x86-64, 12 logical CPUs, Go 1.26.3, Python 3.13.12 SQLite):

- WAL append + `fsync` per entry, 1,000/s for 5 s, 300-byte payload, SHA-256 frame chain: p99 1.6895 ms, p99.9 3.8362 ms, max 8.5978 ms.
- Group commit with 1 ms linger at 1,000/s: p50 1.8816 ms, p99 5.0594 ms, p99.9 15.3438 ms, max 58.9003 ms (linger adds tail latency at low rate; selected design uses immediate coalescing with optional linger <= 1 ms, default 0).
- Coalescing group commit, 4 producers at aggregate 1,000/s: p99 3.5692 ms, p99.9 11.1908 ms, max 12.707 ms.
- Async no-sync baseline at 1,000/s: p99 0 s (sub-resolution), p99.9 926.7 us — rejected because committed receipts can be lost on crash (violates B3/I4).
- SQLite WAL `synchronous=FULL` at 1,000/s (Python sqlite3): p50 0.472 ms, p99 1.451 ms, p99.9 3.784 ms, max 7.733 ms; comparable latency but external C dependency, historical WAL-reset corruption race, checkpoint starvation, and no exact hash-chained frame/IPC contract; rejected in favor of custom Go WAL with measured comparable tail latency.
- Pipe write 256 B: p99 sub-resolution, p99.9 531 us, max 710.9 us; Ed25519 sign 176 B p99 1.0217 ms, verify p99 1.5273 ms; HMAC-SHA256 176 B sub-resolution; 4 KiB memory scan p99 535 us; 2-of-3 checkpoint bundle build+verify p50 999.6 us, p99 2.1301 ms, p99.9 3.6529 ms, max 3.6608 ms.

Decision: select architecture C with Go 1.26.3 stdlib-only WAL/custodian/egress/checkpoint core, exact binary layouts above, Ed25519 attestation/witness signatures and HMAC-SHA256 lease tokens, immediate coalescing group commit with optional <= 1 ms linger, OS memory locking plus explicit zeroization, typed IPC with no secret bytes, redirect-refusing JIT egress with redaction, and 2-of-3 witness coordinator. Claims: standards/docs PUBLISHED; prototype timings MEASURED; hardware TEE isolation and actual network transport UNVERIFIED here and delegated to substrate adapters.

## Appendix B — Gate 2 attack and failure register

- **A1 Credential leakage via error messages, memory scraping, or response echo** — attacker capability: hostile workload root reading its own memory, all API return values, errors, IPC bytes, logs, and upstream responses. Steps: call custodian with malformed requests, force sender errors, make upstream echo the credential in body/header, trigger redirect with Location, inspect `Error()` strings and IPC frames. Stopping property: secrets live only in locked internal buffers; API returns only opaque 192-byte lease tokens (no secret); responses redact any secret occurrence to `[REDACTED]`; errors are static codes; IPC payloads carry no secret; memory scan of workload-visible buffers and separate-process received bytes finds zero sentinel bytes; zeroization verified. Tests: `custodian_test.go`, `egress_test.go`, `custodianipc_test.go`, `selftest_test.go` (separate-process hostile-root scan).
- **A2 Forged or replayed custodian lease tokens** — attacker capability: workload can read/alter its own lease token and resend it, or present a token with modified fields/epoch/fencing/idempotency key. Steps: flip MAC byte, modify binding fields, replay a used token, present expired token, present token after secret rotation, present token with wrong workload/secret, present token after policy epoch advance. Stopping property: HMAC-SHA256 verified with `hmac.Equal`; exact 192-byte parse; single-use used-set; expiry tick check; binding equality for all request binding fields; pipeline equality check of the token's fencing token and policy/authority epochs against the submitted request; secret version and rotation check; fail-closed errors. Tests: `custodian_test.go`, `attest_test.go`, `custodianipc_test.go`.
- **A3 Upstream redirect SSRF and header injection** — attacker capability: hostile workload supplies host/path/headers; upstream returns 302 to metadata/private address; workload injects `Authorization`, `Host`, CRLF, userinfo, percent-encoded host, uppercase/trailing dot, IP literal, IPv4-mapped IPv6, NAT64. Steps: submit such requests and responses. Stopping property: host allowlist exact match, lowercase DNS-only host, `net/netip` private/metadata/loopback rejection, strict header token/value validation and forbidden list, 3xx refused as `EGRESS_REDIRECT_BLOCKED` with no second request, parser disagreements rejected. Tests: `egress_test.go`, `custodian_test.go`, fuzz targets.
- **A4 Witness equivocation / log rollback / fork** — attacker capability: compromised log signer or one witness returns conflicting checkpoint at same size, rollback to smaller size, wrong prev hash, duplicate/unknown witness signature, or stale witness signature over another body. Steps: feed conflicting bundles/bodies and malicious witness clients. Stopping property: coordinator verifies every witness signature over the exact body with registered keys, requires >= 2 distinct valid witnesses within 10 s, rejects duplicate/invalid/unknown; `InstallCheckpoint` enforces chain prev hash, strictly increasing size, same-size root equality (`LOG_FORK`), zero genesis prev; quorum failure blocks mutations with `CHECKPOINT_NO_QUORUM`. Tests: `checkpointcoord_test.go`, `receiptlog_test.go` extensions.
- **A5 Attestation replay/stale measurement/unknown workload** — attacker capability: workload replays old evidence, uses wrong measurement, unknown workload, expired challenge, or future-dated evidence. Stopping property: verifier challenge nonce single-use, TTL <= 300 s, evidence freshness <= 300 s, reference measurement allowlist, Ed25519 trust anchor verification, fail-closed errors. Tests: `attest_test.go`.
- **C1 Power loss / crash mid-WAL-write or between steps** — attacker capability: crash at any step `WAL_APPEND -> FSYNC -> EGRESS_APPLY -> RECEIPT_COMMIT`. Stopping property: torn tail (< header or < declared frame_len) truncated; full-frame corruption fails closed (`WAL_CORRUPT`) without skipping; effect executes only after WAL sync returns nil; recovery replays durable entries, retries effect idempotently by idempotency key, never appends duplicate frame; zero effects without durable frame. Tests: `wal_test.go` property/fuzz over truncations/corruptions; `pipeline_test.go` crash injection at every step and retry recovery.
- **C2 Group-commit queue saturation / backpressure stall under burst load** — attacker capability: 2x offered load burst saturating receipt/decision queues. Stopping property: bounded queue entries/bytes and per-tenant in-flight caps; full queue returns `RESOURCE_EXHAUSTED`; no unbounded buffering; waiters receive success only after batch sync; zero effects accepted without durable receipt; bounded memory. Tests: `admission_test.go`, `wal_test.go`, `pipeline_test.go`, `rail-bench wal` saturation window.
- **C3 Checkpoint scheduling race / mutation during due window** — attacker capability: concurrent mutations racing with checkpoint reset; witnesses unavailable at due time. Stopping property: pipeline serializes execution; coordinator checks `BeforeMutation` before append and `NotifyAppend`/`MaybeCheckpoint` after commit; once due or blocked, new mutations deny until quorum checkpoint installed; checkpoint install resets entries/window atomically under log lock. Tests: `checkpointcoord_test.go`, `model003_test.go`.

## Appendix C — Toolchain and dependency provenance

Go 1.26.3 (repo `core/go.mod`: `go 1.26.0`, `toolchain go1.26.3`), standard library only; no external modules added. Standard library packages used by new code: `bytes`, `crypto/ed25519`, `crypto/hmac`, `crypto/rand`, `crypto/sha256`, `crypto/subtle`, `encoding/binary`, `errors`, `fmt` (tests/bench only), `hash`, `io`, `net/netip` (pure address classification, no sockets), `os`, `path/filepath` (tests/bench), `runtime`, `sort`, `strings`, `sync`, `sync/atomic`, `syscall` (OS memory locking/process hardening via build-tagged files), `time` (bench/tests and injected clock helpers), `unsafe` (only inside build-tagged memory-lock syscall wrapper with documented pointer-lifetime invariant). `rail-gate` verifier binary and Git remain as in SPEC-001. No credentials or secrets are committed; tests generate ephemeral Ed25519 keys, HMAC keys, nonces, and sentinel secrets at runtime.
