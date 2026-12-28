# SPEC-035 — Rust Formatting Conformance Across All Crates

- **Spec ID:** SPEC-035
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-28
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1); `specs/SPEC-009.md` — `sha256:d7cf627c2ece808ed86c85047946ebbebcdeab170930a9d2f55bd8d27822459d`, FROZEN (v1.0.0); `specs/SPEC-034.md` — `sha256:95f940fc9b3f34a60969c79a7987a010453f3a2792d042d4da59cad1dc0cd547`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-28 in `GATE-0041`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope.**

1. Apply `cargo fmt --all` to every Rust crate (`packages/rust/rail-wire`,
   `rail-verify`, `rail-sdk`), resolving the `ubuntu-24.04` CI `cargo fmt
   --check` diff in `rail-verify/src/clearing.rs` and any other non-conforming
   files.
2. Keep the vendored `rail-sdk/src/verify/clearing.rs` and `receipt.rs` copies
   byte-identical to `rail-verify` sources after formatting.
3. Verify at the final tree:
   - `cargo fmt --all -- --check` exits `0` for all three crates;
   - `cargo clippy --workspace --all-targets -- -D warnings` exits `0`;
   - `cargo test --workspace --locked` passes 100%;
   - `npm test` passes for `@rail-fabric/rail-wire` and `@rail-fabric/sdk`;
   - Python `pytest` and `unittest` pass;
   - `gofmt -l .` empty and `go vet ./...` zero issues;
   - `release-check license`, `package`, `workflows`, and `ruleset` PASS.
4. Freeze `SPEC-035`, seal `GATE-0041` and `RESULT-041`, pass `rail-gate
   verify` and `verify-range`, and create one SSH-signed DCO commit on
   `release/v0.2.0`.

**Non-goals / hard stops.** Formatting-only change: no Rust behavior, wire
format, dependency, or version change. No changes to frozen `SPEC-000`–
`SPEC-034` or prior ledger entries; no push, tag, hosted CI trigger, merge to
`main`, or package publication; `main` MUST remain `89021f0`.

## 2. Decisions and alternatives

| Decision | Alternatives considered | Why selected |
|----------|-------------------------|--------------|
| Run `cargo fmt --all` per crate (each crate has its own manifest) | Hand-edit only `clearing.rs:226`; add a top-level Rust workspace | `cargo fmt --all` removes every rustfmt divergence deterministically, including test files, and keeps the existing per-crate layout/CI loop unchanged. |
| Format vendored `rail-sdk/src/verify/*` with the same rustfmt pass | Edit only `rail-verify` | Both copies must stay byte-identical; formatting both preserves parity while changing whitespace only. |
| Keep CI's existing `cargo fmt --check` loop | Add a new workflow step | CI already runs `cargo fmt --check` for each crate; no workflow change needed. |
| No version bump | Bump to 0.2.1 | Whitespace-only fix; `0.2.0` remains the release target. |

## 3. Requirements

- All `.rs` files in `packages/rust/{rail-wire,rail-verify,rail-sdk}` MUST
  pass `cargo fmt --all -- --check`.
- `packages/rust/rail-verify/src/clearing.rs` and
  `packages/rust/rail-sdk/src/verify/clearing.rs` MUST remain byte-identical;
  same for `receipt.rs` copies.
- No behavior or test-count change; all Rust, Node, Python, Go static checks
  and `release-check` commands MUST pass at the final tree.
- The `GATE-0041` commit MUST be SSH-signed, DCO-signed, include
  `Rail-Change`, `Rail-Gate`, and `Rail-CLA` trailers, and leave `main` at
  `89021f0`.

## 4. Adversarial analysis

- **A1 — Formatting drift remains in another file.** Stopping property:
  `cargo fmt --all -- --check` runs for all three crates and exits `0`; the
  working tree diff is whitespace-only in the four affected files.
- **A2 — Vendored copy diverges.** Stopping property: `diff -q` on
  `clearing.rs` and `receipt.rs` copies reports identical.
- **A3 — Formatting changes semantics or tests.** Stopping property: `cargo
  clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace
  --locked` pass with unchanged test counts; golden-vector tests still pass.
- **A4 — Downstream regressions.** Stopping property: Node 6/6 + 53/53,
  Python pytest/unittest 10/10, `gofmt`/`go vet`, and `release-check`
  license/package/workflows/ruleset all pass at the final tree.
- **A5 — Frozen history or release boundary violated.** Stopping property:
  `git diff 7d7d1ca` over `SPEC-000`–`SPEC-034` and prior ledger entries is
  empty; `main` stays `89021f0`; no push/tag/publish executed.

## 5. Acceptance evidence and release checklist

- `SPEC-035` frozen, `GATE-0041`/`RESULT-041` sealed with manifest hash and
  SSH-signed DCO commit on `release/v0.2.0`; SPDX count recorded in
  `RESULT-041`.
- Evidence: `cargo fmt --all -- --check` exit 0 (all crates), `cargo clippy
  --workspace --all-targets -- -D warnings` exit 0, `cargo test --workspace
  --locked` PASS, Node tests PASS, Python tests PASS, Go `gofmt`/`go vet`
  PASS, `release-check license/package/workflows/ruleset` PASS,
  `rail-gate verify`/`verify-range` PASS.
- Human-approved next step (not executed here): push `release/v0.2.0` to
  GitHub and confirm `ci-verify` green (including `cargo fmt --check` and
  `linux_sandbox_isolation`).
