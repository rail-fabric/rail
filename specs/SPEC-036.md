# SPEC-036 — Circuit Reset Window Baseline, Reset Epoch, and Daemon/File Sync

- **Spec ID:** SPEC-036
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-28
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1); `specs/SPEC-009.md` — `sha256:d7cf627c2ece808ed86c85047946ebbebcdeab170930a9d2f55bd8d27822459d`, FROZEN (v1.0.0); `specs/SPEC-025.md` — `sha256:cab6d4f9fb85cbcc82d9a7883295881f24764ce144974444fe85942868013612`, FROZEN (v1.0.0); `specs/SPEC-035.md` — `sha256:dd096c140e9b286a7b333756eef1a3049ee7a69a650cc95655fd4cd1cd797004`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-28 in `GATE-0042`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope.**

1. Velocity circuit reset semantics (`core/velocity.go`,
   `core/authority.go`, `core/authority_state.go`):
   - `VelocityCircuit` MUST carry a monotonically increasing `resetEpoch`
     (atomic) advanced by `ResetScope` and `ResetAll`; every `Evaluate` MUST
     observe the epoch under the slot lock and discard any pre-reset buckets
     if a reset raced with it.
   - `ResetScope` MUST clear the scope trip entry AND, for every used rule
     slot, clear `tripped`, `trippedAt`, bucket `calls`/`spend`, and slot
     scope attribution, setting the slot epoch to the new reset epoch.
     `ResetAll` MUST do the same for all scopes and slots.
   - A tripped rule slot MUST record the lease/workload `scope` that tripped
     it; `Status()` MUST include that `Scope` on both the scope entry and the
     rule-slot entry so persisted state can be attributed to a lease.
   - `RestoreStatus` MUST restore scope trip, rule-slot trip, and slot scope
     attribution for entries carrying both `Scope` and `ResourceID` (and keep
     handling scope-only and legacy resource-only entries).
   - `ResetAuthorityStateCircuit` MUST remove entries whose `Scope` matches
     the requested lease (or all entries for `all`/empty), plus legacy
     unscoped resource-slot entries, matching in-memory reset semantics.
2. CLI/daemon reset synchronization (`cmd/rail/circuit.go`,
   `cmd/rail/serve_autonomy.go`):
   - `rail circuit reset --lease <id|all>` MUST write the control request,
     then wait (bounded, 250 ms) for a live serve worker to consume it and
     persist the cleared state before falling back to an offline state-file
     edit; it MUST NOT race a worker persist with a stale read-modify-write
     that resurrects a trip entry.
   - `rail circuit reset` MUST remain an explicit operator action; no
     automatic reset of a tripped kill-switch is permitted.
   - Immediately after `rail circuit reset` returns, `rail circuit status`
     MUST report zero entries for the reset scope even within the same
     `window_ms`; a single new call after reset MUST succeed; a new burst
     exceeding the threshold MUST still trip `VELOCITY_TRIPPED`
     deterministically.
3. Test: `TestCircuitResetClearsWindowImmediatelyWithinSameWindowMs` in
   `core/` MUST trip the circuit, call reset with zero sleep (0 ms elapsed),
   assert immediate `Status()` and persisted state are empty, assert one new
   call succeeds at the same timestamp/window, and assert a fresh burst trips.
4. Blackbox harness determinism (`tools/blackbox/gateway_seal.sh`): the
   Ed25519-only serve workspace copy MUST snapshot only immutable config/key
   files (never live `.rail` WAL/state/lock files written by the running
   worker) so the copy cannot race on fast or Windows filesystems.
5. Verification and ledger seal: `gofmt -l .`, `go vet ./...`, Go `-race` on
   `./core/...` and `./cmd/rail/...`, `e2e_v020_drill.ps1`,
   `gateway_seal.sh`, Rust `cargo fmt --all -- --check` / `clippy` / `test`,
   Node `npm test`, Python `pytest`, `release-check
   workflows/license/package/ruleset`, `rail-gate verify`/`verify-range`, and
   one SSH-signed DCO commit on `release/v0.2.0`.

**Non-goals / hard stops.** No weakening of the kill-switch or automatic
reset; no changes to frozen `SPEC-000`–`SPEC-035` or prior ledger entries; no
push, tag, hosted CI trigger, merge to `main`, or package publication; `main`
MUST remain `89021f0`.

## 2. Decisions and alternatives

| Decision | Alternatives considered | Why selected |
|----------|-------------------------|--------------|
| Atomic reset epoch + full bucket clear under slot lock | Clear only tripped slot buckets; rely on window expiry | Guarantees 0 ms reset works within the same `window_ms`, including concurrent `Evaluate` races, with zero allocations (atomic load only). |
| Attribute rule-slot trip entries to the lease scope | Keep resource-only entries; reset by resource id | Makes persisted status and `rail circuit reset --lease` remove both scope and slot entries cleanly without clearing unrelated leases' state. |
| CLI waits for worker control-file consumption before offline fallback | Keep best-effort concurrent file edit; remove offline path | Eliminates the fast-CPU Linux race where a stale CLI read-modify-write overwrites the worker's cleared state and resurrects the resource entry; offline mode still works when no worker runs. |
| Keep explicit `rail circuit reset` only | Auto-reset on window expiry | Preserves fail-closed operator control required by SPEC-025. |
| No version bump | Bump to 0.2.1 | Targeted bug fix with no wire/API change; `0.2.0` remains the release target. |

## 3. Requirements

- `TestCircuitResetClearsWindowImmediatelyWithinSameWindowMs` MUST pass under
  `go test -race`.
- `VelocityCircuit.Evaluate` MUST remain allocation-free (`0 allocs/op`) with
  the epoch check implemented via `atomic.Uint64.Load`.
- Persisted circuit entries written after a trip MUST carry `scope` for both
  the scope entry and the rule-slot entry; authority state validation MUST
  accept entries with both fields.
- `rail circuit reset` MUST NOT return before the persisted state is clear
  (worker-consumed or offline fallback).
- The `GATE-0042` commit MUST be SSH-signed, DCO-signed, include
  `Rail-Change`, `Rail-Gate`, and `Rail-CLA` trailers, and leave `main` at
  `89021f0`.

## 4. Adversarial analysis

- **A1 — Reset within same window still trips next call.** Stopping property:
  `ResetScope`/`ResetAll` zero all buckets and advance epoch; `Evaluate`
  discards stale-epoch buckets; unit test resets with 0 ms elapsed at the
  same timestamp and asserts the next single call succeeds.
- **A2 — Fast reset resurrects a stale persisted entry.** Stopping property:
  slot entries carry scope; offline reset removes scope entries and legacy
  unscoped resource entries; CLI waits for worker consumption/persist before
  offline fallback; both writers converge to an empty state.
- **A3 — Reset disables the kill-switch.** Stopping property: unit test
  asserts a new burst after reset still trips `VELOCITY_TRIPPED`; reset remains
  explicit CLI/control-file action only.
- **A4 — Concurrent Evaluate/Reset data race or allocation.** Stopping
  property: epoch is `atomic.Uint64`, slot state guarded by `slot.mu`,
  benchmark/allocation test (`TestPhase3VelocityVectorsAndZeroAllocs`) and
  `-race` suite pass.
- **A5 — Frozen history or release boundary violated.** Stopping property:
  `git diff eec2f23` over `SPEC-000`–`SPEC-035` and prior ledger entries is
  empty; `main` stays `89021f0`; no push/tag/publish executed.

## 5. Acceptance evidence and release checklist

- `SPEC-036` frozen, `GATE-0042`/`RESULT-042` sealed with manifest hash and
  SSH-signed DCO commit on `release/v0.2.0`; SPDX count recorded in
  `RESULT-042`.
- Evidence: Go `gofmt`/`vet`/`-race` (`core/...`, `cmd/rail/...`),
  `TestCircuitResetClearsWindowImmediatelyWithinSameWindowMs`, velocity
  benchmark 0 allocs, `e2e_v020_drill.ps1` 11/11, `gateway_seal.sh`, Rust
  fmt/clippy/test, Node, Python, `release-check`
  license/workflows/package/ruleset, `rail-gate verify`/`verify-range`.
- Human-approved next step (not executed here): push `release/v0.2.0` and
  confirm `ubuntu-24.04` `ci-verify` green including Stage 7
  `velocity_trip_reset`.
