# SPEC-012 — Whole-Ecosystem CI Workflow Hardening and Multi-Commit Range Verification

- **Spec ID:** SPEC-012
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-25
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-001.md` — `sha256:c513e5894a4ea9b573a8630dcf106a9b546cd18b5975b30e38ddd499c1691773`, FROZEN (v1.0.1); `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1)
- **Freeze rule:** Frozen on 2026-12-25 in `GATE-0018`. Any change requires a new gate, an explicit amendment, and a new frozen hash.

## 1. Scope and non-goals

**Scope.**

1. A multi-commit verification mode in the gatekeeper
   (`rail-gate verify-range`) that verifies every non-merge commit in
   `base..head` with the same single-commit rules as `rail-gate verify`.
2. Repair and hardening of every workflow in `.github/workflows/` so that
   every Go, Rust, Node.js, and Python command runs inside its actual
   module, crate, or package directory, and so PRs, multi-commit PRs, merge
   queues, and release tags use consistent checkout and commit-range
   topology.
3. Static validation in `rail-release-check workflows` that rejects
   module-directory, package-path, `go-version-file`, and gate-range
   regressions before CI runs.
4. A bootstrap note for `workflow_run` workflows, which GitHub always loads
   from the default branch.

**Non-goals.**

- No change to frozen `SPEC-000` through `SPEC-011`.
- No change to the single-commit semantics of `rail-gate verify`; it still
  rejects a range that is not exactly one commit whose parent is base.
- No change to `SPEC-001` ledger grammar, manifest hashing, or protected-path
  rules.
- No change to package versions, package manifests, publish commands, or
  licensing.
- No new runtime dependency in any language; the workflow validator stays in
  the standard-library-only `tools/release-check` module.

**Invariants served.** I3 (fail-closed, replay-immune mutation: every commit
in a PR or merge group is still individually gated), I4 (the trusted verifier
and ledger remain the sole authority; candidate code is data), I5 (portable
workflows across module, crate, package, and OS boundaries).

## 2. Threat model delta and assumptions

The threat model is unchanged from `SPEC-000` for the runtime. The delta is
supply-chain and CI integrity:

- **Candidate code is data.** Privileged workflows (`workflow_run`,
  `merge_group` status writers) build the verifier only from the trusted
  default branch and never execute candidate Go, Rust, Node.js, or Python
  code. Candidate commits are fetched into an isolated Git repository or
  checked out as data for path-based checks only.
- **Every commit is gated.** A PR may contain multiple commits; each commit
  in the PR range must independently carry its own GATE/RESULT ledger pair,
  trailers, frozen spec hashes, and change manifest. A merge queue may stack
  multiple PRs; every non-merge commit in the merge-group range must be
  individually gated.
- **Merge commits are synthetic in the queue and forbidden in PR branches.**
  PR verification rejects any merge commit in the PR range. Merge-group
  verification skips merge commits (GitHub's temporary queue merges) and
  verifies every non-merge commit.
- **The default branch is the trust root for `workflow_run`.** GitHub loads
  the `workflow_run` workflow definition from the default branch. A change
  to `rail-gate-authoritative.yml` on a PR branch takes effect only after it
  reaches the default branch; this is recorded as an operational bootstrap
  step, not a code defect.
- **Assumption:** `gh` and `jq` are available on `ubuntu-24.04` GitHub-hosted
  runners (both are preinstalled), and `actions/checkout` v7 defaults to the
  event's ref/SHA when `ref` is omitted.

## 3. Gatekeeper range verification contract

### 3.1 CLI

```text
rail-gate verify-range --repo <dir> --base <commit> --head <commit>
                       [--allow-merge-commits] [--json]
```

`--base` and `--head` are required and MUST be full 40- or 64-character
lowercase hexadecimal commit ids. Missing flags exit `2`. Ref syntax such as
`HEAD`, branch names, or abbreviated ids is rejected with `RANGE_REF_INVALID`.

### 3.2 Algorithm

1. Resolve `base` and `head` commits in `repo`.
2. If `base == head`, reject `NO_COMMITS_IN_RANGE`.
3. Verify `base` is an ancestor of `head`; otherwise reject
   `RANGE_NOT_ANCESTOR`.
4. List `base..head` with `git rev-list --reverse --topo-order`.
5. For each commit, classify with `rangeCommitAction(parentCount,
   allowMergeCommits)`:
   - `parentCount > 1` and `allowMergeCommits == false`: reject
     `MERGE_COMMIT`.
   - `parentCount > 1` and `allowMergeCommits == true`: skip the commit.
   - otherwise: run `VerifyCommit(repo, firstParent, commit)`; the first
     failure returns that commit's verdict unchanged.
6. If zero commits were verified, reject `NO_COMMITS_IN_RANGE`.
7. Return the last verified commit's verdict with `base`/`head` set to the
   range endpoints and `commits_checked` set to the verified count.

`rail-gate verify` is unchanged: it still requires exactly one commit whose
parent is base (`RANGE_NOT_SINGLE_COMMIT` otherwise).

### 3.3 Verdict JSON

`Verdict` adds the optional field `"commits_checked": <int>` (omitted by
single-commit `verify` and `verify-staged`). Existing fields keep their
meaning; `change_id`, `gate`, `manifest_sha256`, and `specs` describe the
last verified commit in the range.

### 3.4 Failure semantics

| Condition | Code | Exit |
|-----------|------|------|
| base or head missing | `verify-range requires --base and --head` | `2` |
| non-hex/abbreviated ref | `RANGE_REF_INVALID` | `1` |
| base not ancestor of head | `RANGE_NOT_ANCESTOR` | `1` |
| base equals head or no verifiable commits | `NO_COMMITS_IN_RANGE` | `1` |
| merge commit present without flag | `MERGE_COMMIT` | `1` |
| any commit fails single-commit gate | that commit's verdict | `1` |
| all verified commits pass | `PASS` | `0` |

## 4. Workflow contracts

Every workflow MUST keep `permissions` least-privilege, pin every action to
an allowlisted full commit SHA, set `persist-credentials: false`, disable Go
and Node package-manager caches, and avoid `pull_request_target`.

| Workflow | Trigger | Checkout topology | Gate/verification contract |
|----------|---------|-------------------|----------------------------|
| `rail-gate-pr.yml` | `pull_request` | `ref: github.event.pull_request.head.sha`, `fetch-depth: 0`; advisory verifier built from PR `tools/rail-gate` | `verify-range --base base.sha --head head.sha` (no merge commits allowed) |
| `rail-gate-authoritative.yml` | `workflow_run` on `Rail Gate PR` | Trusted checkout `ref: github.event.repository.default_branch`, `path: trusted`; candidate fetched as Git data into fresh `candidate` repo (`refs/rail/head`, `refs/rail/base`) | Trusted verifier built from `trusted/tools/rail-gate`; `verify-range --repo candidate --base base --head head`; posts `rail-gate/authoritative` status on head SHA |
| `rail-gate-merge-group.yml` | `merge_group` | Trusted checkout default branch `path: trusted`; candidate checkout default merge-group SHA `path: candidate` | Trusted verifier built from `trusted/tools/rail-gate`; asserts `HEAD == github.sha` and `base_sha` is ancestor; `verify-range --base merge_group.base_sha --head github.sha --allow-merge-commits`; posts `rail-gate/authoritative` status on merge SHA |
| `ci.yml` | `pull_request`, `push` main, `merge_group` | Default event ref | Go static/race tests per module; clearing suites; package dry-runs; Linux selftest and multi-node; Rust/Node/Python suites; DCO/CLA on `pull_request` and `merge_group` source commits only |
| `benchmark-diff.yml` | `pull_request`, `merge_group` | Default event ref; detached base worktree at `pull_request.base.sha` or `merge_group.base_sha` | Builds `core/cmd/rail-bench` from base worktree and candidate `core`, compares 3 paired runs |
| `release-dry-run.yml` | `pull_request`, `push` main, `merge_group` | Default event ref | Runs release-check tests, builds verifier, runs package dry-runs |
| `release-publish.yml` | `push` tags `v*` | Default tag ref; `environment: release` | Builds release-check, validates license/workflows/ruleset, tests and dry-runs package, attests provenance, OIDC publishes |

**Authoritative PR resolution.** `workflow_run.pull_requests` may be empty
(for example for fork pull requests). The authoritative fetch step MUST fall
back to `GET /repos/{owner}/{repo}/commits/{head_sha}/pulls`, select the PR
whose `head.sha` exactly equals the validated `head_sha`, and use that PR's
`base.sha` and `base.ref`. It then fetches `refs/pull/<number>/head` and
`refs/heads/<base_ref>` and asserts exact SHA equality before verification.

**DCO/CLA on push to main.** The merge queue squashes verified PR commits
into a new GitHub-generated commit on `main` that does not carry contributor
trailers. `ci.yml` therefore runs DCO/CLA only for `pull_request` and
`merge_group` events; direct pushes to `main` are blocked by the ruleset, and
the source commits were already verified in the PR and merge group.

## 5. Workflow validator contract

`rail-release-check workflows` MUST reject:

| Code | Condition |
|------|-----------|
| `WORKFLOW_GO_VERSION_FILE_MISSING` | `go-version-file` path (after stripping a leading `trusted/`) does not exist or is not named `go.mod` |
| `WORKFLOW_GO_PACKAGE_PATH` | a Go build/test/vet/run/install/list command references `./tools/` as a package path (no root Go module exists) |
| `WORKFLOW_GO_MODULE_DIR_INVALID` | a Go command runs from a directory (after resolving `cd`, subshell `(cd ... && ...)`, and `working-directory`, mapping `trusted/` and `$RUNNER_TEMP/base/` to repository paths) that has no `go.mod` |
| `WORKFLOW_CARGO_DIR_INVALID` | a `cargo test/build/check/fmt/clippy/package/publish/run/metadata` command runs outside `packages/rust/` (loop variable `$crate` is accepted only in a loop over `packages/rust/`) |
| `WORKFLOW_NPM_DIR_INVALID` | an `npm test/pack/publish/install/ci/run` command runs outside `packages/npm/` |
| `WORKFLOW_PYTHON_DIR_INVALID` | a `python -m unittest` command runs outside `packages/python` |
| `WORKFLOW_GATE_RANGE_MISSING` | `rail-gate-pr.yml` or `rail-gate-authoritative.yml` lacks `verify-range` |
| `WORKFLOW_MERGE_RANGE_MISSING` | `rail-gate-merge-group.yml` lacks `verify-range` or `--allow-merge-commits` |

The validator keeps every existing rule (no `pull_request_target`, no
secrets references, SHA pins, read-only PR permissions, required triggers,
release environment/OIDC/attestation, trusted workflows do not run candidate
toolchains).

## 6. Concurrency and distribution model

- Each workflow run starts from a clean runner and derives its range from
  event SHAs only; no cross-run cache or artifact state influences the
  verdict.
- The authoritative candidate repository is initialized empty and fetches
  only `refs/rail/head` and `refs/rail/base`; `verify-range` reads Git
  objects only, so a candidate working tree is never executed.
- Merge queue rebranching/reordering produces a new `base_sha`/`head_sha`
  pair and a fresh `merge_group` run; no stale range is reused.
- Multiple PRs in one cumulative merge group appear as non-merge PR commits
  plus one or more synthetic merge commits in `base_sha..head_sha`;
  `--allow-merge-commits` skips the synthetic merges and verifies every PR
  commit against its own parent.

## 7. Budgets and acceptance tests

- `go test ./...` in `tools/rail-gate` covers single-commit, multi-commit,
  merge rejection, merge-queue allow, bad middle commit, empty range,
  non-ancestor, and invalid-ref cases.
- `TestModelCheckRangeKinds` checks all 126 commit-kind sequences of length
  0..5 for PR and merge-queue modes.
- `FuzzNormalizeRangeRefs` runs bounded fuzzing; `BenchmarkNormalizeRangeRefs`
  records allocation cost.
- `go test ./...` in `tools/release-check` covers every new workflow
  validator code through mutated fixtures.
- Local simulation executes the exact workflow commands in a `trusted`/
  `candidate` layout and a multi-commit PR/merge-group topology.
- `release-check workflows`, `ruleset`, `license`, `dco`, `rail-gate
  verify-staged`, and `rail-gate verify` pass on the GATE-0018 commit.

## 8. Compatibility and migration

`rail-gate verify` and `verify-staged` are unchanged. `verify-range` is
additive. PR workflows switch from `verify` to `verify-range`; single-commit
PRs produce the same pass/fail decision, while multi-commit PRs now verify
each commit instead of failing with `RANGE_NOT_SINGLE_COMMIT`. Existing
GATE-0001 through GATE-0017 commits remain verifiable.

**Bootstrap note.** Because GitHub executes `workflow_run` workflows from the
default branch, the repaired `rail-gate-authoritative.yml` takes effect for
PRs only after it is present on `main`. Until then the default-branch copy
still fails at `go build ... ./tools/rail-gate`. A maintainer must land or
apply the workflow fix to `main` (using the repository's documented bypass
procedure if required) and re-run the authoritative check; no code change on
a PR branch can alter the default-branch workflow definition.

## 9. Gate 1 decision record

Criteria fixed before comparison: invariants and fail-closed behavior first;
every commit gated; no candidate execution in privileged workflows; minimal
trusted-code change; testability; no new dependencies.

**D1 — Multi-commit PR verification.**

- *Option A: keep `verify` single-commit and require single-commit PRs.*
  Rejected: GATE-0018 adds a second commit to PR #1, and multi-commit PRs
  would be rejected even when every commit is gated.
- *Option B: shell loop in each workflow calling `verify` per commit.*
  Rejected: duplicates range logic across three workflows, hard to unit test,
  and vulnerable to shell parsing mistakes.
- *Option C: add `rail-gate verify-range`.* Selected: one tested, bounded,
  fail-closed implementation in the trusted verifier; single-commit `verify`
  remains unchanged.

**D2 — Merge-group range topology.**

- *Option A: keep `HEAD^2` / `PR_HEAD^` extraction.* Rejected: wrong for
  multi-commit PRs and fails for cumulative multi-PR merge groups.
- *Option B: enumerate PRs in the merge group via API.* Rejected: no public
  merge-group membership API and additional trust assumptions.
- *Option C: verify all non-merge commits in `merge_group.base_sha..github.sha`
  with `--allow-merge-commits`.* Selected: covers single PR, multi-commit
  PRs, and cumulative stacks; PR workflow independently rejects merge commits
  in PR branches.

**D3 — Authoritative PR resolution.**

- *Option A: rely on `workflow_run.pull_requests[0]`.* Rejected: can be
  empty for fork PRs.
- *Option B: reject fork PRs.* Rejected: blocks public contribution.
- *Option C: fall back to commit-to-PR API lookup with exact head SHA match
  and SHA-checked fetches.* Selected.

**D4 — Workflow path hardening.**

- *Option A: rely on CI runs to catch path errors.* Rejected: the observed
  failure happened after merge request; static feedback is faster and
  deterministic.
- *Option B: add module-directory and package-path rules to
  `rail-release-check workflows`.* Selected: no new dependency, unit-tested,
  runs in CI and release publish.
- *Option C: parse YAML with an external library.* Rejected: adds a
  dependency to a zero-dependency security tool.

**D5 — DCO on push to main.**

- *Option A: keep DCO on every push.* Rejected: merge-queue squash commits
  are GitHub-generated and do not carry contributor trailers.
- *Option B: run DCO/CLA on `pull_request` and `merge_group` source commits
  only.* Selected: source commits remain enforced; direct pushes to main are
  blocked by the ruleset.
- *Option C: require contributors to add sign-off to PR bodies.* Rejected:
  not reliably mapped to commit author email and not machine-verifiable.

**Sources (live, 2026-12-25).** GitHub Docs, "Events that trigger workflows"
(https://docs.github.com/en/actions/reference/events-that-trigger-workflows,
PUBLISHED, accessed 2026-12-25): `workflow_run` runs the workflow file from
the default branch and `GITHUB_SHA` is the last commit on the default branch;
`merge_group` `GITHUB_SHA` is the SHA of the merge group. GitHub Docs,
"Merging a pull request with a merge queue"
(https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue,
PUBLISHED, accessed 2026-12-25): temporary `gh-readonly-queue/{base}` branches
contain the target branch plus queued PRs cumulatively. `actions/checkout`
README (https://github.com/actions/checkout, PUBLISHED, accessed 2026-12-25):
`fetch-depth: 0` fetches all history for all branches and tags, and
`ref: github.event.pull_request.head.sha` checks out PR head instead of the
merge commit. GitHub Security Lab, "Preventing pwn requests"
(https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/,
PUBLISHED, accessed 2026-12-25): `workflow_run` has write privileges and lacks
the PR number; recover the PR via API by `head_sha` and treat PR contents as
passive data. Labels: `PUBLISHED` for the cited docs; `MEASURED` for local
simulation and test results in RESULT-0018.

## 10. Gate 2 attack register

- **A1 — Wrong module directory breaks trusted build.** Capability: none
  (configuration error). Steps: `cd trusted && go build ./tools/rail-gate`.
  Stopping property: `working-directory: trusted/tools/rail-gate` with
  `go build ... .`; validator rejects `WORKFLOW_GO_PACKAGE_PATH` and
  `WORKFLOW_GO_MODULE_DIR_INVALID`; local simulation runs the exact commands.
- **A2 — Candidate code execution in privileged workflow.** Capability:
  malicious PR content. Steps: PR modifies `tools/rail-gate` or adds a
  `go:generate`/build hook; privileged workflow checks out candidate. Stopping
  property: privileged workflows build only `trusted/tools/rail-gate` from
  the default branch, fetch candidate as Git data, and the validator forbids
  `go test`, `go run`, `cargo`, `npm`, `make`, `python`, and `bash` in those
  workflows.
- **A3 — Multi-commit PR rejected or partially verified.** Capability:
  contributor with a multi-commit branch. Steps: open PR with two gated
  commits. Stopping property: `verify-range` verifies every commit; a test
  with an ungated middle commit fails; the model check enumerates range
  commit-kind sequences.
- **A4 — Merge commit or multi-PR merge group bypass.** Capability: PR with a
  merge commit or a queue stacking multiple PRs. Steps: merge branch into PR
  or queue two PRs. Stopping property: PR mode rejects `MERGE_COMMIT`;
  merge-group mode verifies every non-merge commit in
  `base_sha..github.sha`; `--allow-merge-commits` is rejected by the
  validator on PR and authoritative workflows.
- **A5 — Fork PR has empty `workflow_run.pull_requests`.** Capability:
  external contributor opening a fork PR. Steps: trigger Rail Gate PR; the
  authoritative workflow receives an empty `pull_requests` array. Stopping
  property: API fallback selects the PR by exact head SHA, validates
  `base.ref` with `git check-ref-format`, fetches by PR number/base ref, and
  asserts exact SHA equality.
- **A6 — Tag publish path or validator mismatch.** Capability: maintainer
  tagging a release. Steps: `release-publish.yml` builds release-check and
  packages from module directories. Stopping property: validator checks
  `go-version-file` and every Go/cargo/npm/python working directory; publish
  workflow runs `release-check workflows` before publishing.
- **A7 — Stale base or wrong merge-group range.** Capability: queue
  rebranch/reorder. Steps: merge group created after base advanced. Stopping
  property: range uses event `merge_group.base_sha` and `github.sha`, asserts
  `HEAD == github.sha` and base ancestry, and recomputes on every run.
- **A8 — DCO false failure on GitHub squash commit.** Capability: none
  (workflow mismatch). Steps: merge queue squashes PR to main. Stopping
  property: DCO/CLA runs on PR and merge-group source commits only; direct
  pushes to main remain blocked by the ruleset.

## 11. Concurrency failures and residual risks

- **C1 — Checkout path collision between trusted and candidate.** Stopping
  property: distinct `path: trusted` and `path: candidate` directories; the
  authoritative workflow initializes an empty candidate repo and fetches only
  two refs; local simulation uses the same layout.
- **C2 — Candidate branch history containing a merge commit in the queue.**
  Residual: merge-group mode skips merge commits by design; the PR workflow
  rejects merge commits before queueing. If the PR check is bypassed, a PR
  branch merge commit could be skipped in the queue. Mitigation: ruleset
  requires `rail-gate/authoritative` from the PR workflow before queueing.
- **Residual:** `workflow_run` authoritative workflow is default-branch-bound;
  the bootstrap note in §8 applies to the first merge after this change.
- **Residual:** the workflow validator is a bounded static analyzer of shell
  lines, not a full shell parser; it covers the repository's current command
  patterns and fails closed on the known module-path hazards.
- **Residual:** local simulation cannot execute GitHub's hosted runner,
  OIDC token exchange, or status API; those remain `UNVERIFIED` until the next
  live run.
