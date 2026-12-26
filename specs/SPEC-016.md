# SPEC-016 — Release Workflow Working-Directory Hardening and 0.1.2 Version Bump

- **Spec ID:** SPEC-016
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-26
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-001.md` — `sha256:c513e5894a4ea9b573a8630dcf106a9b546cd18b5975b30e38ddd499c1691773`, FROZEN (v1.0.1); `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1); `specs/SPEC-012.md` — `sha256:c1e2957e7f4bcc1b1317cc0937fa3ca0fd64363da68d05bfa8b0d8898937b215`, FROZEN (v1.0.0); `specs/SPEC-015.md` — `sha256:0d4d92c2ca9a730d53f4235a6e6d4f92ec853d5a49bb1e945e2c96330483adc5`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-26 in `GATE-0022`. Any change requires a new gate, an explicit amendment, and a new frozen hash.

## 1. Scope and non-goals

**Scope.**

1. Fix `.github/workflows/release-publish.yml` so every directory change runs
   in an explicit subshell from the repository root. The `publish-crate`
   governance step previously ran `cd tools/release-check` and then looped
   `(cd "$crate" ...)` with `$crate` relative to the repository root, failing
   on `v0.1.1` with `cd: packages/rust/rail-wire: No such file or directory`.
2. Audit all seven workflows in `.github/workflows/` and convert every
   remaining directory-changing step to explicit subshells
   (`(cd <dir> && ...)`) or keep only self-contained `cd` usage
   (`rail-gate-merge-group.yml` `cd candidate` followed exclusively by
   candidate-relative Git operations):
   - `release-publish.yml`: governance build in `(cd tools/release-check && ...)`;
     npm test/pack and publish steps in per-package subshells; artifact paths
     and publish commands at `0.1.2`.
   - `ci.yml`: static checks per module in subshells; Linux runtime build in
     `(cd cmd/rail && ...)`; Python tests in `(cd packages/python && ...)`.
   - `release-dry-run.yml`: release-check test/build in a subshell.
   - `benchmark-diff.yml`: release-check build in a subshell.
3. Harden `rail-release-check workflows` with
   `WORKFLOW_LOOP_CWD_INVALID`: a `for crate in packages/rust/...` loop must
   start with the shell working directory at the repository root (after
   resolving `working-directory`, `cd`, and subshells). Add a mutation test
   that reintroduces the exact `v0.1.1` bug pattern and expects rejection.
4. Bump all five packages from `0.1.1` to `0.1.2`:
   `@rail-fabric/rail-wire`, `@rail-fabric/sdk`, `rail-wire`, `rail-verify`,
   `rail-sdk` manifests and `Cargo.lock` entries, `release-publish.yml`
   artifact paths and npm publish commands, root README and Rust SDK vendored
   version comments, and release-check test fixtures.

**Non-goals.**

- No change to frozen `SPEC-000` through `SPEC-015` bytes.
- No change to Go/Rust/Node runtime code or tests beyond version fixtures and
  the workflow validator rule.
- No dynamic version derivation; versions remain explicit and reviewable in
  manifests, lockfiles, and workflow artifact paths.
- No change to OIDC trusted-publisher bindings on npm/crates.io (external
  account configuration for 0.1.2 remains an operator step).

**Invariants served.** I3 (release pipeline fails closed on wrong working
directory rather than publishing from an ambiguous path), I5 (reproducible
multi-registry release across crates.io and npm).

## 2. Failure observed on `v0.1.1`

`publish-crate` ran:

```text
cd tools/release-check
go build ... -o "$RUNNER_TEMP/rail-release-check" .
"$RUNNER_TEMP/rail-release-check" license --repo "$GITHUB_WORKSPACE"
...
for crate in packages/rust/rail-wire packages/rust/rail-verify packages/rust/rail-sdk; do
  (cd "$crate" && cargo test --locked && cargo publish --dry-run --locked && cargo package --locked)
done
```

After `cd tools/release-check`, `$crate` resolved to
`tools/release-check/packages/rust/rail-wire`, which does not exist:
`line 8: cd: packages/rust/rail-wire: No such file or directory`. The
`release-check workflows` validator did not catch it because the loop special
case accepted `cwd == "$crate"` without checking the pre-loop directory.

## 3. Contracts

### 3.1 Workflow working-directory rule

Every command that changes directory MUST either:

- run inside a subshell `(cd <dir> && <commands>)` so the parent shell stays at
  `$GITHUB_WORKSPACE`, or
- be followed only by operations that intentionally resolve relative to the
  new directory (as in `rail-gate-merge-group.yml` `cd candidate`).

`for crate in packages/rust/...` loops MUST be invoked with the shell at the
repository root; each iteration wraps its own `cd "$crate"` in a subshell.

### 3.2 Validator rule

`rail-release-check workflows` rejects
`WORKFLOW_LOOP_CWD_INVALID <workflow> <cwd>` when a
`for crate in packages/rust/...` line is encountered while the resolved shell
working directory (after `working-directory`, `cd`, and subshell tracking) is
not the repository root. Existing rules remain unchanged.

### 3.3 Version 0.1.2

- `packages/npm/rail-wire/package.json`, `packages/npm/sdk/package.json`: `0.1.2`.
- `packages/rust/rail-wire/Cargo.toml`, `rail-verify/Cargo.toml`,
  `rail-sdk/Cargo.toml`: `0.1.2`; matching `Cargo.lock` entries `0.1.2`
  (unrelated `curve25519-dalek-derive 0.1.1` stays unchanged).
- `.github/workflows/release-publish.yml`: crate attestation paths
  `rail-{wire,verify,sdk}-0.1.2.crate`; npm attestation paths
  `rail-fabric-rail-wire-0.1.2.tgz` and `rail-fabric-sdk-0.1.2.tgz`; npm
  publish commands use the same `0.1.2` tarballs.
- Root `README.md`, Rust SDK README/comments, and release-check fixtures
  reference `0.1.2`.

## 4. Gate 1 decision records

**D1 — Working-directory fix.**

- *Option A: add `cd "$GITHUB_WORKSPACE"` after the release-check build.*
  Works for the immediate bug but leaves future `cd` sequences fragile.
- *Option B: wrap every directory-changing command in an explicit subshell.*
  Selected: parent shell always remains at the repository root; matches the
  existing style in `ci.yml` GATE-0015/Node/Rust steps; validator-friendly.
- *Option C: `working-directory:` per step.* Rejected: requires splitting
  multi-package steps into many steps and still leaves in-step `cd` hazards.

**D2 — Validator hardening.**

- *Option A: no validator change.* Rejected: the same bug could recur in any
  workflow.
- *Option B: reject loops when the resolved pre-loop cwd is not the repository
  root (`WORKFLOW_LOOP_CWD_INVALID`).* Selected: small deterministic rule,
  mutation-tested with the exact regression pattern.
- *Option C: full shell/YAML parser.* Rejected: new dependency and complexity
  beyond the bounded static-validator contract.

**D3 — Version bump scope.**

- *Option A: bump only the five manifests.* Rejected: `Cargo.lock` and
  `release-publish.yml` artifact paths would still point at `0.1.1`.
- *Option B: bump manifests, lockfiles, workflow artifact paths/commands,
  README/comments, and test fixtures together.* Selected: one atomic gated
  commit, verifiable by grep and `release-check package`.
- *Option C: derive versions dynamically in the workflow.* Rejected: hides
  drift and complicates provenance/attestation review.

**D4 — Release verification.**

- *Option A: rely on CI only.* Rejected: the bug reached a tag push.
- *Option B: simulate exact `publish-crate` and `publish-npm` verification
  commands locally from the repository root.* Selected: proves zero
  `No such file or directory` errors before pushing `v0.1.2`.

**Sources (live, 2026-12-26).** GitHub Docs, "Workflow commands for GitHub
Actions" / shell behavior in `run` steps
(https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands,
PUBLISHED: each `run` step uses a fresh shell; subshells isolate `cd`); GitHub
Docs, "Managing a merge queue"
(https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue,
PUBLISHED); npm CLI `npm pack` documentation
(https://docs.npmjs.com/cli/v11/commands/npm-pack, PUBLISHED: scoped tarball
naming); crates.io publishing documentation
(https://doc.rust-lang.org/cargo/reference/publishing.html, PUBLISHED: crate
artifact naming). Labels: `PUBLISHED` for cited docs; `MEASURED` for local
simulations and checks in RESULT-0022; bounded checks are not universal
proofs.

## 5. Gate 2 attack register

- **A1 — Release publish `cd` escapes repository root.** Attacker: none
  (workflow defect). Steps: run `publish-crate` governance step from the
  repository root. Stopping property: `(cd tools/release-check && ...)`
  subshell keeps parent at root; loop resolves `packages/rust/*`; local
  simulation passes. Test: mutation `loop_cwd` reintroduces the old pattern and
  is rejected.
- **A2 — Latent `cd` hazards in other workflows.** Stopping property: all
  directory changes in `ci.yml`, `release-dry-run.yml`, `benchmark-diff.yml`,
  and `release-publish.yml` converted to subshells; audited by grep and
  `bash -n`.
- **A3 — Validator misses non-root loop cwd.** Stopping property:
  `WORKFLOW_LOOP_CWD_INVALID` rejects loops after a non-root `cd`;
  `releasecheck_test.go` case `loop_cwd` covers the exact v0.1.1 pattern.
- **A4 — Version drift across manifests, lockfiles, workflow, and docs.**
  Stopping property: grep audit shows no `0.1.1` package pins outside
  unrelated `curve25519-dalek-derive`; `release-check package` dry-runs all
  five packages at `0.1.2`.
- **A5 — npm tarball name mismatch.** Stopping property: `npm pack` produces
  `rail-fabric-rail-wire-0.1.2.tgz` and `rail-fabric-sdk-0.1.2.tgz`; workflow
  publish commands reference exactly those names.
- **C1 — Subshell hides failure exit code.** Stopping property: `set -euo
  pipefail` plus subshell exit status propagates; `&&` chains fail closed.
- **C2 — Cargo lockfile inconsistency.** Stopping property: `cargo test
  --locked` and `cargo publish --dry-run --locked` succeed for all three
  crates at `0.1.2`.
- **C3 — Validator fixture drift.** Stopping property: release-check tests
  updated and passing; workflow validator PASS on all seven workflows.

## 6. Acceptance tests

- `release-check workflows`, `package`, `license`, `dco`; `rail-gate
  verify-staged` and `verify`.
- `tools/release-check` `go test` (including new `loop_cwd` mutation) and
  `tools/rail-gate` `go test` (model/fuzz/bench evidence classes).
- Local exact simulation of `publish-crate` governance/loop and `publish-npm`
  test/pack/publish-preview commands from the repository root.
- Grep audit for `0.1.1` package pins and `0.1.2` presence in all five
  manifests, lockfiles, and workflow artifact paths.

## 7. Residual risks

- Local simulation runs on Windows Git Bash; GitHub-hosted Ubuntu behavior is
  verified by the next live tag workflow.
- Publishing `v0.1.2` still requires OIDC trusted-publisher configuration on
  npmjs.com and crates.io for the five package names in the protected
  `release` environment.
- The workflow validator remains a bounded static analyzer of shell lines, not
  a full shell parser.
- Version strings remain manually synchronized; the grep audit and package
  dry-runs reduce but do not eliminate drift risk.
