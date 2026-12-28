# SPEC-025 — Time-Delayed Autonomous Escrow Tickets and Sub-Microsecond Velocity Kill-Switches

- **Spec ID:** SPEC-025
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-27
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1); `specs/SPEC-009.md` — `sha256:d7cf627c2ece808ed86c85047946ebbebcdeab170930a9d2f55bd8d27822459d`, FROZEN (v1.0.0); `specs/SPEC-024.md` — `sha256:5532a20fa5ca4e0ffadf07b39695b6998a4167007223eb516874ec4a94735b73`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-27 in `GATE-0031`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope.**

1. Backward-compatible policy rule extension for autonomous escrow and
   sliding-window velocity rules:
   - `auto_release_after_ms` on escrow rules, bounded `[100, 86400000]`.
   - `max_calls_per_window`, `max_spend_micros_per_window`, `window_ms`
     bounded velocity rules (at most 64 velocity rules per policy).
   - RAILPOL2 arena version 2 (128-byte extended rules) is parsed alongside
     version 1 (80-byte rules); version 1 bytes and hashes are unchanged.
2. Deterministic autonomous escrow tickets:
   - `escrow_id = hex(SHA-256("RAIL-ESCROW-ID-V1" || request_digest || idempotency_key)[0:16])`.
   - Persisted ticket record: `escrow_id`, `request_digest`,
     `created_mono_ns`, `release_at_unix_ms`, `status` (`PENDING`,
     `APPROVED`, `VETOED`, `AUTO_RELEASED`, `FROZEN`, `EXPIRED`), plus the
     clearing statement template fields required to mint the release receipt.
   - `rail escrow list|poll <id>|approve <id>|veto <id> --reason TEXT`.
   - After `auto_release_after_ms` elapses without veto, freeze, or active
     velocity trip, the serve worker commits the escrow and mints a standard
     signed clearing receipt with signed extension metadata `decision=ALLOW`
     and `escrow_resolution=AUTO_RELEASED` (or `APPROVED` for explicit
     approve) written to `.rail/escrow-receipts/<escrow_id>.receipt`.
3. Deterministic sliding-window velocity circuit breakers:
   - Fixed-size 64-slot rule table and 64-bucket rings; `Evaluate` performs
     zero heap allocations and completes in under 1 microsecond on the
     reference host (`MEASURED` in RESULT-031).
   - Exceeding `max_calls_per_window` or `max_spend_micros_per_window` trips
     the breaker to `TRIPPED` / reason `VELOCITY_TRIPPED`, appends a signed
     `OutcomeFailed` denial receipt, blocks later mutating requests, freezes
     pending escrow tickets for that workload scope, and emits a
     `VELOCITY_TRIPPED` webhook when configured.
   - `rail circuit status` and `rail circuit reset --lease <id>` (plus a
     control-file handshake consumed by the running serve worker).
4. Clearing statement extension map (27-item CBOR array; 26-item legacy form
   remains accepted and byte-identical) carrying signed `decision`,
   `escrow_resolution`, `parent_lease_id`, `delegation_depth`, `lease_id`.
5. Shared golden vectors in `specs/vectors/phase3.json` for velocity,
   escrow ticket id, and webhook signatures.

**Non-goals.** No change to the decision kernel semantics for existing
policies; no new receipt wire version; no change to RAILPOL1; no push, tag,
hosted CI, or package publication; no probabilistic or adaptive rate limiting.

## 2. Decisions and alternatives

| Decision | Alternatives considered | Why selected |
|----------|-------------------------|--------------|
| RAILPOL2 version 2 with 128-byte extended rules | Reuse reserved bytes; separate sidecar file; new magic | Preserves version 1 bytes/hashes and index validation; explicit version bound; old arenas parse unchanged. |
| File-backed checksummed escrow ticket store with lock file | In-memory map only; database; IPC-only | Survives serve restart and allows CLI list/veto/approve/poll without a privileged client; cross-process updates are atomic. |
| Deterministic escrow id from request digest + idempotency key | Random id; idempotency key alone | Stable across retries and crash recovery; prevents id collision with different requests. |
| Fixed ring buckets (64) per rule slot | Token bucket with heap queues; sorted timestamps | Allocation-free, bounded work, deterministic sliding-window approximation with <=1/64 window granularity error. |
| Signed clearing statement extension map | Unprotected COSE header; new receipt version | Extension is covered by the existing signature; 26-item legacy receipts remain verifiable. |
| Control-file reset handshake | Unauthenticated HTTP admin endpoint; process restart | Keeps the serve control plane local-file scoped and avoids adding a network admin surface. |

## 3. Requirements

### 3.1 Policy schema and RAILPOL2 v2

- `auto_release_after_ms` MUST be 0 or in `[100, 86400000]`; when non-zero the
  rule MUST require escrow (`require_escrow` or `escrow_threshold_minor > 0`).
- Velocity fields: if either threshold is zero, `window_ms` MUST be 0;
  otherwise `window_ms` MUST be in `[1, 86400000]`.
- At most `VelocityMaxSlots` (64) rules may carry velocity thresholds.
- RAILPOL2 v1 parsing and building MUST remain byte-identical. Version 2 uses
  128-byte rules with extended fields at offsets 80..112 and zero reserved
  bytes 112..128.
- Both JSON and TOML policy sources MUST accept and validate the new keys.

### 3.2 Escrow tickets

- Ticket creation MUST be idempotent by `escrow_id`; a differing request
  digest for an existing id MUST fail closed.
- `veto` MUST require a non-empty printable-ASCII reason and transition
  `PENDING`/`APPROVED`/`FROZEN` to terminal `VETOED` with `decision=DENY`;
  `VETOED` tickets MUST never auto-release.
- `approve` MUST transition `PENDING`/`FROZEN` to `APPROVED` for immediate
  release; it MUST NOT revive `VETOED` or `AUTO_RELEASED` tickets.
- A velocity trip MUST freeze `PENDING`/`APPROVED` tickets for the scope with
  reason `VELOCITY_TRIPPED`; frozen tickets MUST NOT be due for release.
- Auto-release MUST commit the authority escrow at most once (idempotent
  replay returns the same receipt sequence), append a durable committed
  receipt, update spend/rate accounting, and emit a signed clearing receipt
  whose statement extension carries `decision=ALLOW` and
  `escrow_resolution=AUTO_RELEASED` (or `APPROVED`).
- Vetoed tickets MUST NOT produce a release receipt.

### 3.3 Velocity circuit breaker

- `VelocityCircuit.Evaluate(scope, resource_id, now_ms, amount_micros)` MUST
  be deterministic for identical inputs/state and MUST allocate 0 heap bytes
  per call (`PROVEN` by `testing.AllocsPerRun` in tests).
- Thresholds trip only when exceeded (`calls > max_calls` or
  `spend > max_spend`). Once tripped, the rule slot and scope remain tripped
  until an explicit reset.
- Tripped mutations MUST be denied with reason `VELOCITY_TRIPPED`, append a
  signed `OutcomeFailed` receipt, freeze matching escrow tickets, invoke the
  configured hook, and persist circuit status in `serve-auth.state`.
- `rail circuit status` MUST report persisted trips; `rail circuit reset
  --lease <id>` MUST reset the named 32-hex scope (or `all`) and the running
  serve worker MUST apply the reset.
- Performance gate: benchmark `BenchmarkVelocityEvaluate` MUST report
  `< 1000 ns/op` and `0 allocs/op` (`MEASURED`).

### 3.4 Clearing statement extension

- Statements with no extension MUST encode as the legacy 26-item array and
  verify identically to before.
- Statements with extension MUST encode as a 27-item array whose last item is
  a deterministic map of at most 8 sorted text keys from `{decision,
  escrow_resolution, parent_lease_id, delegation_depth, lease_id}` with
  validated ASCII values.
- Go, Node, and Rust decoders MUST accept both lengths and reject unknown
  keys, non-sorted keys, and invalid values.

## 4. Adversarial analysis

- **A1 — Veto race with auto-release.** Stopping property: veto updates the
  ticket to terminal `VETOED` under the store lock; the worker only releases
  `PENDING` (release time elapsed) or `APPROVED` tickets; a test vetoes and
  asserts no receipt is produced after the delay.
- **A2 — Velocity trip with pending escrow.** Stopping property: trip hook and
  worker both freeze pending tickets for the scope; frozen tickets are not due
  and never auto-release.
- **A3 — Budget/spend bypass via release path.** Stopping property: auto
  release commits the escrow through the authority with fencing check and
  single receipt sequence; replay returns the same response.
- **A4 — Malformed/oversized policy extension.** Stopping property: parser
  rejects out-of-range fields, non-escrow auto-release, missing window, and
  >64 velocity rules; fuzz target exercises version 1/2 arenas.
- **A5 — Hot-path slowdown or allocation under velocity rules.** Stopping
  property: fixed arrays and zero-allocation test/benchmark; no maps or
  interface dispatch in `Evaluate`.
- **A6 — Forged or downgraded receipt extension.** Stopping property: the
  extension map is inside the signed COSE payload; mutating receipt bytes
  fails verification; legacy 26-item receipts still verify.
- **A7 — Ticket file tampering.** Stopping property: checksummed envelope
  with magic/version/length checks fails closed on truncation, corruption, or
  unknown fields.

## 5. Acceptance evidence

- Go unit/property tests for policy compile/parse, velocity vectors and zero
  allocations, authority trip/denial receipt/reset, escrow ticket golden id,
  veto/freeze/auto-release, receipt extension verification, and CLI commands.
- Benchmark `BenchmarkVelocityEvaluate` with `-benchmem`.
- Fuzz target runs for policy parsers (`FuzzPolicy2Parse`/`FuzzParsePolicy`)
  and escrow ticket decode.
- `go test -race` across `core`, `cmd/rail`, `tools/rail-gate`, and
  `tools/release-check`; SDK tests for Node/Rust decoder parity.
- `tools/blackbox/gateway_seal.sh`, `release-check license`, and
  `release-check package`.
