# SPEC-018 — Rustfmt Baseline Normalization for Rust Crates

- **Spec ID:** SPEC-018
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-26
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-001.md` — `sha256:c513e5894a4ea9b573a8630dcf106a9b546cd18b5975b30e38ddd499c1691773`, FROZEN (v1.0.1); `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1); `specs/SPEC-012.md` — `sha256:c1e2957e7f4bcc1b1317cc0937fa3ca0fd64363da68d05bfa8b0d8898937b215`, FROZEN (v1.0.0); `specs/SPEC-017.md` — `sha256:f0ed9255d42593530b154db45749202cf372e940668722f8135047b3495f298c`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-26 in `GATE-0024`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope.**

1. Normalize Rust formatting with `cargo fmt --all` in
   `packages/rust/rail-wire`, `packages/rust/rail-verify`, and
   `packages/rust/rail-sdk` using the repository's pinned GNU Rust toolchain.
2. Make `cargo fmt --all -- --check` exit `0` in all three crates, closing the
   CI `Rust format and tests` failure at
   `packages/rust/rail-sdk/tests/middleware.rs` (around line 154).
3. Leave all runtime code, wire formats, tests, dependencies, versions, and
   public behavior unchanged.

**Non-goals.**

- No logic, test expectation, dependency, lockfile, version, README, or
  workflow change.
- No change to frozen `SPEC-000` through `SPEC-017` bytes.
- No rustfmt configuration change or new formatting policy beyond the default
  `cargo fmt --all` behavior of the pinned toolchain.

**Invariants served.** I2 (deterministic canonical source layout),
I4 (CI verification pipeline remains trustworthy and fails closed on format
drift), I5 (portable Rust crates across supported toolchains).

## 2. Failure observed

CI step `Rust format and tests` failed at `cargo fmt --check` with formatting
diffs in `packages/rust/rail-sdk/tests/middleware.rs` around line 154. The
formatting drift came from adding long `verify_parts(...)` calls during
`GATE-0023` without running rustfmt. `rail-wire` and `rail-verify` are already
format-clean.

## 3. Contract

- `cargo fmt --all` MUST be run in each of the three Rust crate directories.
- `cargo fmt --all -- --check` MUST exit `0` in all three crates.
- Only whitespace and line-wrapping changes are permitted. `git diff` MUST NOT
  change Rust tokens other than formatting; `cargo test --locked` MUST remain
  green.
- No generated or build artifact is staged. `git status --porcelain` MUST be
  clean after commit.
- The commit MUST carry `Rail-Change: RAIL-FMTFIX-0024`,
  `Rail-Gate: GATE-0024`, `Rail-CLA: v1`, and a matching DCO
  `Signed-off-by`, and MUST be SSH-signed.

## 4. Gate 1 research (2026-12-26)

- Rust release notes index (https://doc.rust-lang.org/beta/releases.html,
  `PUBLISHED`): no rustfmt formatting-breaking change affecting the pinned
  Rust 1.90.0 GNU toolchain is listed; formatting remains deterministic for the
  repository's edition 2024 crates.
- Rustfmt documentation / Cargo formatting behavior
  (https://doc.rust-lang.org/cargo/commands/cargo-fmt.html and RustRover
  rustfmt documentation, `PUBLISHED`): `cargo fmt --all` invokes the pinned
  toolchain's rustfmt across all workspace targets; `--check` fails closed on
  any diff.
- Options evaluated: (a) manual line wrapping of the failing calls — rejected
  as brittle and not guaranteed to satisfy rustfmt across edits; (b) canonical
  `cargo fmt --all` in all three crates — selected; (c) disabling or weakening
  the CI format step — rejected because it removes a deterministic verification
  gate. Labels: `PUBLISHED` for cited docs; `MEASURED` for local checks in
  RESULT-0024.

## 5. Gate 2 attack register

- **A1 — Formatting hides a semantic change.** Attacker: careless automated
  rewrite. Steps: run formatter with non-default config or edit tokens while
  wrapping. Stopping property: default `cargo fmt --all` only; review diff is
  whitespace-only; `cargo test --locked` and the existing vector suite pass.
- **A2 — Only one crate formatted, CI still fails.** Stopping property:
  `cargo fmt --all -- --check` run explicitly in all three crate directories;
  each MUST exit `0`.
- **A3 — Toolchain/format drift or CRLF normalization corrupts files.**
  Stopping property: use the pinned GNU toolchain, normalize LF, check
  `git diff --check`, and verify only the expected test file changes.
- **C1 — Build artifacts or target files staged.** Stopping property:
  `.gitignore` excludes targets; `git status --porcelain` clean after commit.
- **C2 — Gate ledger or manifest mismatch.** Stopping property: append
  `GATE-0024` before file changes, recompute the change manifest from the final
  tree, append `RESULT-0024`, and run `rail-gate verify-staged` and
  `rail-gate verify`.

## 6. Acceptance tests

- `cargo fmt --all -- --check` exits `0` in `rail-wire`, `rail-verify`, and
  `rail-sdk`.
- `cargo test --locked` in all three crates (at minimum `rail-sdk` formatting
  target) exits `0`.
- `rail-gate verify-staged`, `rail-gate verify`, `release-check license`, and
  `release-check dco` exit `0`.
- `git diff --check` and `git status --porcelain` are clean.

## 7. Residual risks

- Formatting is toolchain-version sensitive; future rustfmt upgrades may
  require a new baseline gate.
- This change is formatting-only and does not add runtime behavior; bounded
  formatting checks are not a substitute for the existing race/vector suites
  already recorded in `RESULT-0023`.
