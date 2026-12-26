# SPEC-015 — Merge-Queue Gate Verification: Non-Merge Range Mode and Squash-Queue PR Head Resolution

- **Spec ID:** SPEC-015
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-26
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-001.md` — `sha256:c513e5894a4ea9b573a8630dcf106a9b546cd18b5975b30e38ddd499c1691773`, FROZEN (v1.0.1); `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1); `specs/SPEC-009.md` — `sha256:d7cf627c2ece808ed86c85047946ebbebcdeab170930a9d2f55bd8d27822459d`, FROZEN (v1.0.0); `specs/SPEC-012.md` — `sha256:c1e2957e7f4bcc1b1317cc0937fa3ca0fd64363da68d05bfa8b0d8898937b215`, FROZEN (v1.0.0); `specs/SPEC-013.md` — `sha256:7974df5bc53581a27cb3dcde025177a005c3f2d7aa0c82761dc4106d6e43d805`, FROZEN (v1.0.0); `specs/SPEC-014.md` — `sha256:8f93d49d57c0dcb1d379cd5c38d8b91f8edab5ae19a7f79222d517d9ea7c301f`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-26 in `GATE-0021`. Any change requires a new gate, an explicit amendment, and a new frozen hash.

## 1. Scope and non-goals

**Scope.** Amendment to the `merge_group` verification contract in SPEC-012 so
GitHub Merge Queue runs pass for both merge-commit and squash-merge queue
topologies while still rejecting every un-gated non-merge commit and every
un-gated change introduced by a synthetic merge-group commit.

1. Add `rail-gate verify-range --merge-group` backed by
   `VerifyMergeGroupRange`, which enumerates non-merge commits with
   `git rev-list --no-merges --reverse "$BASE..$HEAD"`, verifies each commit
   with the full single-commit gate, and rejects any cumulative `base..head`
   change whose path or resulting blob id is not covered by a verified
   non-merge commit (`CUMULATIVE_MANIFEST_MISMATCH`).
2. Keep `rail-gate verify-range --allow-merge-commits` unchanged for
   compatibility; `--merge-group` and `--allow-merge-commits` are mutually
   exclusive.
3. Update `.github/workflows/rail-gate-merge-group.yml`:
   - When the merge-group range contains merge commits, run
     `verify-range --merge-group --base "$BASE_SHA" --head "$MERGE_SHA"`.
   - When the range is linear (GitHub squash queue, including this
     repository's squash-only merge method), synthetic single-parent commits
     whose subjects end with `(#N)` are resolved through the GitHub API to the
     PR head SHA; the PR head is fetched as data, its SHA is asserted, and the
     PR commit range `merge-base(BASE_SHA, PR_HEAD)..PR_HEAD` is verified with
     `verify-range --merge-group`. The queue diff `BASE_SHA..MERGE_SHA` must be
     covered by the union of the verified PR diff paths.
   - Any other non-merge commit shape falls back to direct
     `verify-range --merge-group` and fails closed.
4. Update `rail-release-check workflows` to require `verify-range`,
   `--merge-group`, and `git rev-list --no-merges` in
   `rail-gate-merge-group.yml`; update mutation tests.
5. Add rail-gate unit tests for gated commits plus a synthetic merge commit,
   un-gated queued commits, evil merges that add or modify files, and
   fail-closed single-parent squash commits; add a 63-case merge-group model
   check, a fuzz target for `rangeCommitAction`, and a benchmark.

**Non-goals.**

- No change to frozen `SPEC-000` through `SPEC-014` bytes; SPEC-012's
  `--allow-merge-commits` contract remains valid for merge-commit queues.
- No change to single-commit `rail-gate verify`, `verify-staged`, or PR-mode
  `verify-range`.
- No change to package versions, dependencies, or runtime behavior.

**Invariants served.** I3 (every queued mutation commit remains individually
gated; synthetic queue commits cannot smuggle ungated changes), I4 (ledger and
trusted verifier remain the sole authority; candidate code is data), I5
(portable across merge and squash queue topologies).

## 2. Observed failure and root cause

PR #3 (`fix/audit-0019`) entered the merge queue. The repository is configured
with squash merging, so GitHub created merge-group head commit `42df085…`
with a single parent `97166b2…` and subject `Fix/audit 0019 (#3)`; its message
body embeds both original commit messages (two `Rail-Change`/`Rail-Gate`
trailer pairs). `rail-gate verify-range --allow-merge-commits` skipped commits
only when `len(parents) > 1`; the single-parent synthetic squash commit was
therefore verified as a normal commit and `ParseTrailers` rejected it with
`TRAILER_MISSING` ("exactly one Rail-Change and one Rail-Gate trailer are
required"). The merge-commit preview `e456a5e…` (two parents) already passed.

## 3. Contracts

### 3.1 `rail-gate verify-range --merge-group`

```text
rail-gate verify-range --repo <dir> --base <commit> --head <commit>
                       --merge-group [--json]
```

1. Validate full-hex `base`/`head`, resolve commits, reject `base == head`
   (`NO_COMMITS_IN_RANGE`), require `base` ancestor of `head`
   (`RANGE_NOT_ANCESTOR`).
2. Enumerate `git rev-list --no-merges --reverse --topo-order base..head`.
   Empty list → `NO_COMMITS_IN_RANGE`.
3. For each non-merge commit: require exactly one parent, run the full
   single-commit gate against that parent, and record `path -> NewOID` for
   every changed file.
4. Compute the cumulative `base..head` diff. Every cumulative changed path
   must exist in the recorded map with the same `NewOID`; otherwise reject
   `CUMULATIVE_MANIFEST_MISMATCH`.
5. Return the last verified commit's verdict with `commits_checked` set to the
   verified non-merge count.

`--allow-merge-commits` retains the SPEC-012 parent-count skip semantics.
Passing both flags is a usage error (exit `2`).

### 3.2 Merge-group workflow

| Range shape | Action |
|-------------|--------|
| Contains merge commits (`git rev-list --merges` non-empty) | `verify-range --merge-group --base "$BASE_SHA" --head "$MERGE_SHA"`; synthetic merge commits are excluded by `--no-merges`; cumulative diff coverage rejects evil merges |
| Linear range where every non-merge commit subject ends `(#N)` (squash queue) | For each PR `N`: `gh api repos/$GITHUB_REPOSITORY/pulls/N --jq .head.sha`; validate hex; fetch `refs/pull/N/head` into `refs/rail/pr/N/head` with token header; assert fetched SHA equals API head; compute `MB = merge-base(BASE_SHA, PR_HEAD)`; run `verify-range --merge-group --base "$MB" --head "$PR_HEAD"`; append `git diff --name-only -z "$MB" "$PR_HEAD"` paths; finally require `git diff --name-only -z "$BASE_SHA" "$MERGE_SHA"` paths to be a subset of the PR path union |
| Any other linear shape | Direct `verify-range --merge-group --base "$BASE_SHA" --head "$MERGE_SHA"` (fails closed) |

The workflow asserts `HEAD == github.sha`, `BASE_SHA` is an ancestor of
`MERGE_SHA`, and posts `rail-gate/authoritative` on `MERGE_SHA`.

### 3.3 Workflow validator

`rail-release-check workflows` rejects `WORKFLOW_MERGE_RANGE_MISSING` when
`rail-gate-merge-group.yml` lacks `verify-range`, `--merge-group`, or
`git rev-list --no-merges`. Existing checks (trusted build directory, no
candidate toolchain execution, SHA pins, permissions) remain unchanged.

## 4. Gate 1 decision records

**D1 — Merge-group verification mode.**

- *Option A: keep `--allow-merge-commits` and rely on parent count.* Rejected:
  single-parent squash commits are treated as PR commits and fail
  `TRAILER_MISSING`; no cumulative diff coverage check.
- *Option B: add `--merge-group` using `git rev-list --no-merges --reverse`
  plus cumulative path/NewOID coverage.* Selected: directly matches GitHub's
  non-merge enumeration, ignores synthetic merge commits, rejects evil merges,
  and keeps the old flag for compatibility.
- *Option C: shell loop in the workflow calling `rail-gate verify` per
  commit.* Rejected: duplicates range/trailer/manifest logic in shell and
  weakens testability.

**D2 — Squash/rebase queue handling.**

- *Option A: accept the synthetic squash commit by parsing all trailers in its
  message.* Rejected: its tree cannot be matched to per-commit manifests
  without original commits; would weaken per-commit verification.
- *Option B: resolve PR numbers from synthetic commit subjects `(#N)`, fetch
  PR heads as data, verify each PR commit range, and require queue diff path
  coverage.* Selected: restores full per-commit gate verification; works for
  single and multiple queued squash commits; fails closed on unexpected shapes.
- *Option C: change repository merge method to merge commits.* Rejected:
  configuration outside the repository and not portable for forks/other repos.

**D3 — Cumulative manifest check.**

- *Option A: no cumulative check.* Rejected: an evil merge commit could add or
  alter files without any verified commit manifest.
- *Option B: compare changed path sets only.* Rejected: a merge could modify
  an already-covered path.
- *Option C: compare path -> NewOID map from verified commits against the
  cumulative base..head diff.* Selected: catches both added paths and modified
  content while allowing multiple gated commits to touch the same path.

**D4 — Validator contract.**

- *Option A: leave validator requiring `--allow-merge-commits`.* Rejected:
  workflow would be rejected if it switches to `--merge-group`.
- *Option B: require `verify-range`, `--merge-group`, and
  `git rev-list --no-merges`.* Selected: enforces the new mode and mutation
  tests cover both removal cases.
- *Option C: parse YAML fully.* Rejected: no new dependency; bounded static
  checks are the established contract.

**Sources (live, 2026-12-26).** GitHub Docs, "Managing a merge queue"
(https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue,
PUBLISHED: temporary `gh-readonly-queue/...` branches; merge method merge,
rebase, or squash); GitHub Docs, "Events that trigger workflows — merge_group"
(https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#merge_group,
PUBLISHED: `merge_group.base_sha`, `head_sha`, and merge-group SHA); GitHub
commit `42df085…` and `e456a5e…` observed via github.com
(PUBLISHED: single-parent squash commit `Fix/audit 0019 (#3)` and two-parent
merge preview respectively); `git rev-list` documentation
(https://git-scm.com/docs/git-rev-list, PUBLISHED: `--no-merges`, `--reverse`,
`--topo-order`). Labels: `PUBLISHED` for cited docs/commits; `MEASURED` for
local tests and workflow simulations in RESULT-0021; bounded checks are not
universal proofs.

## 5. Gate 2 attack register

- **A1 — Synthetic merge commit without trailers is verified and fails.**
  Stopping property: `--no-merges` excludes synthetic merge commits; workflow
  merge branch uses `--merge-group`; unit test "gated commits plus synthetic
  merge commit" passes with `commits_checked=2`.
- **A2 — Un-gated non-merge commit in queue.** Stopping property: each
  non-merge commit runs full `VerifyCommit`; unit test "ungated non-merge
  commit rejected" fails.
- **A3 — Evil merge adds a file.** Stopping property: cumulative path map
  rejects missing path `CUMULATIVE_MANIFEST_MISMATCH`; unit test.
- **A4 — Evil merge modifies a covered file.** Stopping property: cumulative
  `NewOID` mismatch rejects; unit test.
- **A5 — Squash queue head is a single-parent synthetic commit.** Stopping
  property: direct `--merge-group` fails closed (unit test); workflow detects
  `(#N)` synthetic subjects, resolves PR head via API, asserts fetched SHA,
  verifies PR commit range, and requires queue path coverage; simulated on the
  actual `42df085…` commit (PASS, `commits_checked=2`).
- **A6 — Forged PR head or API/SHA mismatch.** Stopping property: API head SHA
  must be full lowercase hex; fetched `refs/pull/N/head` SHA must equal it;
  merge-base must be ancestor of PR head.
- **A7 — Wrong range endpoints.** Stopping property: full-hex validation,
  `HEAD == MERGE_SHA`, base ancestry, and `merge-base` checks.
- **A8 — Un-gated commit in PR branch under squash queue.** Stopping property:
  PR head range is verified with `verify-range --merge-group`; any un-gated
  commit rejects the job.
- **A9 — Validator/workflow drift.** Stopping property:
  `release-check workflows` requires `--merge-group` and
  `git rev-list --no-merges`; mutation tests `merge_range` and
  `merge_no_merges` reject removals.
- **A10 — Multi-PR queue.** Stopping property: PR numbers are collected across
  all synthetic commits; every PR range is verified; union of PR diff paths
  must cover the queue diff.

- **C1 — Squash commit message edited without `(#N)`.** Workflow falls back to
  direct `--merge-group`, which fails closed; no un-gated change passes.
- **C2 — Multi-PR squash topology differs from assumption.** Union path check
  and per-PR verification still run; if GitHub emits a different shape, the
  workflow fails closed rather than accepting an unverified range.

## 6. Acceptance tests

- `tools/rail-gate`: `TestVerifyMergeGroupRange` (merge topology, un-gated
  commit, evil merge add, evil merge modify, squash fail-closed, same base),
  `TestModelCheckMergeGroupKinds` (63 cases), `FuzzRangeCommitAction`,
  `BenchmarkRangeCommitAction`, updated `TestWorkflowRangeAndModulePaths`.
- `tools/release-check`: workflow validator mutation tests including
  `merge_range` and `merge_no_merges`.
- Local workflow simulation on actual commits `42df085…` (squash) and
  `e456a5e…` (merge) with the trusted `rail-gate` binary.
- Gate 4: `go test -race ./...` in `tools/rail-gate` and
  `tools/release-check`, `release-check workflows`, `rail-gate verify-staged`,
  `rail-gate verify`, `release-check license`, `release-check dco`.

## 7. Residual risks

- Multi-PR squash queue topology was not observed live; the workflow collects
  all `(#N)` synthetic subjects and verifies each PR range, but GitHub may
  change synthetic commit message formatting.
- Squash subject parsing assumes GitHub's default `(#N)` suffix; an edited
  squash message without it causes a fail-closed rejection, not a bypass.
- PR head fetch requires `pull-requests: read` and a valid `GITHUB_TOKEN`
  (`GH_TOKEN`); rate limits or API outages fail the job closed.
- Rebase-merge queues that rewrite commit parents without `(#N)` subjects
  cannot be matched to PRs offline and fail closed.
- Local simulations used a pre-fetched PR ref and a stub `gh` status/API
  response; live `merge_group` execution on GitHub is observed separately.
