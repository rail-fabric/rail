# SPEC-004 — Dual-License IP Armor, Fork-Safe CI Governance, Differential Benchmark Gate, and Offline Registry Dry-Run

- **Spec ID:** SPEC-004
- **Status:** FROZEN
- **Version:** 1.0.1
- **Date:** 2026-12-24
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN
- **Implementation dependencies:** `specs/SPEC-001.md` — `sha256:c513e5894a4ea9b573a8630dcf106a9b546cd18b5975b30e38ddd499c1691773`, FROZEN; `specs/SPEC-003.md` — `sha256:a6cd9b0ff8499698b461ed950350fda49cebfc11e7b4e22ffc73d7e0ebbfcb95`, FROZEN
- **Freeze rule:** Frozen on 2026-12-24 in `GATE-0008`; the frozen content hash is recorded in `RESULT-0008`. Header dependency references were refreshed and refrozen on 2026-12-24 in `GATE-0012`; the frozen content hash is recorded in `RESULT-0012`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Legal review notice:** The license matrix, `CLA.md`, `DCO.txt`, `NOTICE`, and contribution terms in this specification are engineering-enforced policy, not legal advice. A qualified open-source counsel MUST review the legal texts before any public release, repository publication, or commercial licensing offer. No live registry publication or external push is performed by this change.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope, non-goals, and invariants

### 1.1 Scope

This specification freezes Rail's legal boundary, contributor terms, GitHub governance, fork-safe CI, differential performance regression gate, and offline package dry-run pipeline:

1. **Dual-license matrix** across the Go execution core, specifications, gatekeeper, release tooling, and Rust/JavaScript wire-format packages, with exact canonical license texts and per-file SPDX headers.
2. **Contributor IP terms** combining Developer Certificate of Origin 1.1 sign-off on every commit with a Contributor License Agreement for AGPL-covered core paths, recorded by an automatable trailer.
3. **Declarative GitHub repository protection** (`CODEOWNERS`, ruleset JSON for `main`, required human review, linear history, merge queue, and required status checks) plus a merge-group authoritative `rail-gate` workflow.
4. **Fork-safe CI workflows** split into unprivileged `pull_request`/`merge_group` verification and benchmark jobs with read-only tokens and no secrets, an authoritative `workflow_run` verifier from the default branch, and a tag-only OIDC trusted-publishing release workflow.
5. **Differential benchmark regression gate** that compares candidate `rail-bench decision` reports against the `main` baseline and SPEC-000 budgets B1, B2, and B12 using median-of-runs statistics and explicit relative plus absolute noise floors.
6. **Offline registry dry-run pipeline** for a Rust crate and an npm package, including content allowlist assertions, local consumer smoke tests, exact dependency pinning, and SLSA/OIDC publishing workflows that are never executed by this change.
7. **`rail-release-check`** deterministic local tool implementing the license, workflow, ruleset, DCO/CLA, benchmark-diff, and package dry-run checks with stable JSON verdicts and exit codes.

### 1.2 Non-goals

- No legal advice, patent claim analysis, trademark registration, or commercial contract drafting. Legal texts are flagged for human counsel review.
- No live publication to crates.io or npm, no push to any Git remote, no repository settings mutation, no secret creation, and no GitHub API calls from this change.
- No replacement of GitHub's server-side enforcement; ruleset JSON is declarative input to be applied by a human repository administrator through the GitHub UI or API.
- No implementation of a Rust or JavaScript execution core. The packages are Apache-2.0 wire-format libraries implementing the frozen SPEC-003 WAL frame format for portable verification.
- No weakening or change to the single-commit `rail-gate` verification contract in SPEC-001. Merge-group verification extracts the queued pull request head and verifies it against the merge-group base; multi-commit pull requests fail closed.

### 1.3 Invariants served

| Invariant | Mechanism in this spec |
|---|---|
| I1 | Fork-safe workflows never expose repository secrets to untrusted code; release credentials are short-lived OIDC tokens in a protected environment; no long-lived registry tokens exist in workflow files. |
| I2 | Differential benchmark gate fails closed on allocation increases and latency/throughput regressions against B1, B2, and B12 before merge. |
| I3 | Required status checks on the current head, linear history, no bypass actors, merge queue, and tag-only release environment prevent unreviewed or stale mutations from reaching `main` or a registry. |
| I4 | Release artifacts are built only after license/SPDX/workflow/dry-run verification, attested with SLSA provenance, and published from a protected environment with OIDC identity. |
| I5 | Apache-2.0 wire-format packages and specifications allow frictionless Rust, JavaScript/TypeScript, and Go ecosystem adoption while the AGPL-3.0-only core prevents closed SaaS wrapping without reciprocal source obligations. |

## 2. Threat model delta, TCB, and assumptions

### 2.1 Assets added

| Asset | Description | Violation |
|---|---|---|
| AS-12 License integrity | Canonical license texts, SPDX headers, package license metadata, and contributor terms. | Tainted or incompatible license enters the tree; canonical text altered; SaaS loophole in core boundary. |
| AS-13 CI workflow definitions | Workflows, ruleset JSON, CODEOWNERS, and required status contexts. | Fork PR executes with secrets or write token; unpinned action; workflow poisoning; stale status satisfies protection. |
| AS-14 Benchmark baseline | `rail-bench decision` reports from `main` and candidate. | Silent hot-path latency or allocation regression merges. |
| AS-15 Release artifacts and registry identity | `.crate`, npm tarball, attestations, OIDC tokens, protected environment. | Unreviewed package contents, omitted LICENSE/NOTICE, dependency confusion, token theft. |

### 2.2 Attackers considered

- **AM-CONTRIB:** external contributor who can open pull requests from a fork, modify any candidate file including workflows, tests, benchmarks, package manifests, and commit messages, and push follow-up commits. Cannot modify the default branch, ruleset, protected environment, or trusted workflow definition.
- **AM-DEP:** attacker controlling or typosquatting a package dependency, or contributing a third-party file with an incompatible or missing license.
- **AM-REGISTRY:** attacker who compromises a long-lived registry token or attempts dependency confusion against an internal package name.
- **AM-NOISE:** non-adversarial shared-runner jitter, timer granularity, or noisy-neighbor scheduling that could cause false benchmark rejections.

### 2.3 Trusted computing base and assumptions

- GitHub branch protection/rulesets, CODEOWNERS enforcement, protected environments with required reviewers, GitHub OIDC issuer, and the repository administrators who apply the ruleset are in the TCB.
- The trusted `workflow_run` and merge-group workflows build `rail-gate` from the default branch; candidate trees are read as Git data only.
- The GitHub-hosted runner image, pinned action commits, Go 1.26.3, Rust 1.90.0, Node 22.23.4 or later, npm 10.9.9 locally and npm 11.5.1 or later for trusted publishing, and Git 2.55.0 are in the build TCB.
- The canonical AGPL-3.0 and Apache-2.0 texts are fetched from their primary publishers and pinned by SHA-256 in section 3.2.
- A legal boundary cannot be enforced by code alone: human counsel review and human maintainers approving CLA acceptance remain required.

## 3. License architecture

### 3.1 Per-directory license matrix

The matrix is normative. A path not matched by an explicit row inherits the nearest ancestor row; unmatched root files default to Apache-2.0 unless listed in section 3.3 exemptions.

| Path pattern | SPDX identifier | License file | Rationale |
|---|---|---|---|
| `core/**` | `AGPL-3.0-only` | root `LICENSE`, `LICENSES/AGPL-3.0-only.txt` | Secret custodian, decision kernel, WAL, egress pipeline, witness coordinator, and benchmarks are the network-service core. Network use of modified versions triggers source disclosure, preventing closed SaaS wrapping without a commercial license. |
| `specs/**` | `Apache-2.0` | `LICENSES/Apache-2.0.txt` | Wire formats and specifications are interface definitions intended for frictionless independent implementation. Frozen spec bytes are not modified by this change. |
| `tools/**` | `Apache-2.0` | `LICENSES/Apache-2.0.txt` | Gatekeeper and release-check tools are verification utilities adopted by third parties. |
| `packages/rust/**` | `Apache-2.0` | `packages/rust/rail-wire/LICENSE` | Portable wire-format library for Rust ecosystems. |
| `packages/npm/**` | `Apache-2.0` | `packages/npm/rail-wire/LICENSE` | Portable wire-format library for JavaScript/TypeScript ecosystems. |
| `.github/**`, root governance docs, `AGENTS.md`, `SKILL.md`, `.agents/**` | `Apache-2.0` | `LICENSES/Apache-2.0.txt` | Governance, CI, and documentation are permissive to encourage review and contribution. |

Boundary rules:

1. **Process, IPC, and network boundary.** Independent programs that communicate with the AGPL core only through the canonical wire formats in `specs/` are separate works; the specification and permissive client packages do not become AGPL by implementing those formats.
2. **Linking, embedding, and FFI boundary.** Linking the Go core into a combined program, embedding its packages via FFI/Wasm, or distributing a modified core inside a network service requires compliance with AGPL-3.0-only for the combined work unless a separate commercial license is obtained.
3. **No sublicensing or additional restrictions.** Permissive files remain Apache-2.0; AGPL files remain AGPL-3.0-only. A distributor MUST NOT relicense Apache-2.0 files under AGPL or remove their notices.
4. **Commercial license.** The copyright holder MAY offer the AGPL-covered core under separate commercial terms. The CLA in section 3.5 grants the rights required for that dual offering.
5. **Notices.** Redistributions of Apache-2.0 files MUST retain the license and `NOTICE`; modified files MUST carry prominent change notices as required by Apache-2.0 section 4.

### 3.2 Canonical license texts and pinned hashes

| File | Content | Bytes | SHA-256 |
|---|---|---|---|
| `LICENSE` | GNU Affero General Public License v3.0, 19 November 2007, verbatim from `https://www.gnu.org/licenses/agpl-3.0.txt` | 34,523 | `0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0` |
| `LICENSE-APACHE-2.0` | Apache License 2.0, January 2004, verbatim from `https://www.apache.org/licenses/LICENSE-2.0.txt` | 11,358 | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |
| `LICENSES/AGPL-3.0-only.txt` | byte-identical copy of `LICENSE` | 34,523 | `0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0` |
| `LICENSES/Apache-2.0.txt` | byte-identical copy of `LICENSE-APACHE-2.0` | 11,358 | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |
| `packages/rust/rail-wire/LICENSE` | byte-identical copy of Apache-2.0 text | 11,358 | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |
| `packages/npm/rail-wire/LICENSE` | byte-identical copy of Apache-2.0 text | 11,358 | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |

All license files MUST use LF line endings and MUST NOT be altered except by a new gate and spec amendment. `NOTICE` MUST contain the Rail copyright line, the dual-license map, and the Apache-2.0 attribution notice.

### 3.3 SPDX header contract

Every tracked file with extension `.go`, `.py`, `.rs`, `.js`, `.mjs`, `.cjs`, `.ts`, `.sh`, `.yml`, or `.yaml` MUST carry, before any code or non-comment content, exactly these two lines in the language's comment syntax:

```
SPDX-FileCopyrightText: 2026 Rail Contributors
SPDX-License-Identifier: <expected identifier from matrix>
```

Canonical comment forms:

- Go, Rust, JavaScript, TypeScript: `// SPDX-...`
- Python, shell, YAML: `# SPDX-...`
- A Python shebang, if present, MUST remain line 1; the two SPDX lines follow it.
- A Go `//go:build` constraint MUST follow the SPDX lines and a blank line; the existing blank-line rule before `package` is preserved.
- The identifier MUST be a single SPDX ID, not an expression, and MUST equal the matrix expectation for that path. `AGPL-3.0-only` and `Apache-2.0` are the only accepted identifiers.

Exemptions (must not carry an SPDX header because their bytes are frozen or their format cannot safely carry comments): `specs/**`, `specs/gates/LEDGER.md`, `AGENTS.md`, `SKILL.md`, `.agents/**`, `LICENSE`, `LICENSE-*`, `LICENSES/**`, `NOTICE`, `DCO.txt`, `CLA.md`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `LICENSING.md`, `.gitignore`, `.gitattributes`, `.github/ISSUE_TEMPLATE/**`, `.github/PULL_REQUEST_TEMPLATE.md`, `.github/CODEOWNERS`, `.github/rulesets/**`, `**/package.json`, `**/package-lock.json`, `**/Cargo.lock`, `**/go.mod`, `**/go.sum`, and binary files.

Package metadata MUST agree with the matrix: `Cargo.toml` MUST set `license = "Apache-2.0"` and `license-file` is not used; `package.json` MUST set `"license": "Apache-2.0"`; Go files under `core/` MUST be AGPL and Go files under `tools/` MUST be Apache.

### 3.4 Contributor terms

1. **DCO.** Every non-merge commit in a pull request MUST contain a `Signed-off-by: Name <email>` trailer whose email matches the commit author email case-insensitively. `DCO.txt` contains the verbatim Developer Certificate of Origin 1.1 text from `https://developercertificate.org/`.
2. **CLA for core paths.** Any commit whose diff touches `core/**` MUST also contain the trailer `Rail-CLA: v1`, meaning the contributor has read and accepts `CLA.md` version 1.0. The CLA grants the project a perpetual, worldwide, non-exclusive, royalty-free copyright and patent license, and the right to distribute the contribution under AGPL-3.0-only and under separate commercial terms.
3. **Automation.** `rail-release-check dco --repo <path> --base <sha> --head <sha>` verifies both rules over `git rev-list --no-merges base..head`. CI runs it for `pull_request`, `push`, and `merge_group` ranges. Missing sign-off or missing `Rail-CLA: v1` on a core-touching commit fails closed.
4. **CLA record.** The commit trailer is the auditable acceptance record. Maintainers MAY additionally record acceptance in the pull request. The CLA text is flagged for human legal review before public release.

## 4. GitHub governance as code

### 4.1 CODEOWNERS

`.github/CODEOWNERS` MUST protect at least:

- `*` — `@rail-fabric/maintainers`
- `/core/` — `@rail-fabric/core-maintainers`
- `/specs/` — `@rail-fabric/governance-maintainers`
- `/tools/` — `@rail-fabric/tooling-maintainers`
- `/packages/` — `@rail-fabric/sdk-maintainers`
- `/.github/` — `@rail-fabric/security-maintainers`
- `/LICENSE`, `/LICENSE-APACHE-2.0`, `/NOTICE`, `/CLA.md`, `/DCO.txt` — `@rail-fabric/governance-maintainers`

Organization/team handles are declarative identities to be confirmed by a human repository administrator before the repository is published; the ruleset MUST require code-owner review.

### 4.2 Declarative ruleset for `main`

`.github/rulesets/main.json` MUST be valid JSON with `name`, `target` = `branch`, `enforcement` = `active`, `conditions.ref_name.include` = `["~DEFAULT_BRANCH"]`, `bypass_actors` = `[]`, and these rules:

| Rule type | Required parameters |
|---|---|
| `deletion` | none |
| `non_fast_forward` | none |
| `required_linear_history` | none |
| `pull_request` | `required_approving_review_count` ≥ 1, `require_code_owner_review` = true, `dismiss_stale_reviews_on_push` = true, `require_last_push_approval` = true, `required_review_thread_resolution` = true, `allowed_merge_methods` = `["squash"]` |
| `required_status_checks` | `strict_required_status_checks_policy` = true, `do_not_enforce_on_create` = false, contexts: `rail-gate/authoritative`, `ci-verify`, `ci-benchmark-diff`, `ci-release-dry-run` |
| `merge_queue` | `merge_method` = `SQUASH`, `grouping_strategy` = `ALLGREEN`, `min_entries_to_merge` = 1, `max_entries_to_merge` = 5, `max_entries_to_build` = 5, `check_response_timeout_minutes` = 60, `min_entries_to_merge_wait_minutes` = 5 |

No bypass actors are allowed. A human administrator applies the ruleset; `rail-release-check ruleset` validates the JSON structure and required values without contacting GitHub.

### 4.3 Merge queue and merge-group verification

`main` uses the merge queue. Required checks MUST be produced on both pull request heads and merge-group SHAs:

- `rail-gate/authoritative`: posted by `Rail Gate Authoritative` (`workflow_run` from the default branch) on the PR head, and by `Rail Gate Merge Group` on the merge-group SHA.
- `ci-verify`, `ci-benchmark-diff`, `ci-release-dry-run`: jobs triggered by `pull_request`, `merge_group`, and (where applicable) `push` to `main`.

`Rail Gate Merge Group` triggers on `merge_group`, has `contents: read`, `statuses: write`, `pull-requests: read`, checks out the default branch as trusted, builds `rail-gate` from the trusted checkout, checks out the merge-group tree as data only, extracts base `HEAD^1` and queued PR head `HEAD^2`, runs the trusted verifier on that single-commit range, and posts `rail-gate/authoritative` on `github.sha`. It MUST NOT execute candidate code. A merge group with more than one queued PR or a multi-commit PR fails closed with `RANGE_NOT_SINGLE_COMMIT`; maintainers must merge such changes as single atomic commits.

## 5. Fork-safe CI workflows

### 5.1 Workflow inventory

| Workflow | Trigger | Permissions | Secrets | Purpose |
|---|---|---|---|---|
| `rail-gate-pr.yml` (existing) | `pull_request` | `contents: read` | none | Advisory gatekeeper from PR merge commit. |
| `rail-gate-authoritative.yml` (existing) | `workflow_run` of `Rail Gate PR` | `contents: read`, `statuses: write`, `pull-requests: read` | none | Trusted verifier from default branch; posts `rail-gate/authoritative` on PR head. |
| `rail-gate-merge-group.yml` (new) | `merge_group` | `contents: read`, `statuses: write`, `pull-requests: read` | none | Trusted verifier for queued PR head; posts `rail-gate/authoritative` on merge-group SHA. |
| `ci.yml` (new) | `pull_request`, `push` (`main`), `merge_group` | `contents: read` | none | Format, vet, tests, license/SPDX, workflow/ruleset static checks, DCO/CLA. |
| `benchmark-diff.yml` (new) | `pull_request`, `merge_group` | `contents: read` | none | Differential benchmark gate against `main` and B1/B2/B12. |
| `release-dry-run.yml` (new) | `pull_request`, `push` (`main`), `merge_group` | `contents: read` | none | Rust/npm package dry-run, content assertions, consumer smoke test. |
| `release-publish.yml` (new) | `push` tags `v*` | `contents: read`, `id-token: write`, `attestations: write`; environment `release` | none | OIDC trusted publishing and SLSA provenance; never runs on PRs. |

All new workflows MUST use GitHub-hosted `ubuntu-24.04` runners, set explicit least-privilege top-level `permissions`, and disable all caches.

### 5.2 Workflow static safety rules

`rail-release-check workflows` MUST enforce on every `.github/workflows/*.yml`:

1. No `pull_request_target`, no `allow-unsafe-pr-checkout`, no `self-hosted` runners.
2. Every `uses:` reference is an external action pinned to a full 40-character lowercase commit SHA; no tag or branch refs.
3. Every `actions/checkout` step sets `persist-credentials: false`.
4. Every `actions/setup-go` step sets `cache: false`; every `actions/setup-node` step sets `package-manager-cache: false`.
5. Workflows triggered by `pull_request` MUST NOT reference `secrets.` and MUST NOT grant any `: write` permission.
6. `release-publish.yml` MUST be triggered only by tag push, MUST declare `environment: release`, MUST NOT reference `secrets.`, MUST grant `id-token: write` and `attestations: write`, MUST use `actions/attest-build-provenance`, and MUST NOT contain `NPM_TOKEN` or `CARGO_REGISTRY_TOKEN` secrets.
7. Any workflow containing required check jobs MUST include `merge_group` in its triggers; `ci.yml`, `benchmark-diff.yml`, and `release-dry-run.yml` MUST include it.
8. No `run:` block may contain a `${{ ... }}` expression referencing `github.event.`, `github.head_ref`, `github.ref_name`, or `github.actor`; such values MUST pass through `env:` and be validated as shell variables.
9. Every workflow file MUST contain `permissions:` and a pinned `actions/checkout`.
10. Action pins are fixed for this change: `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` (v7.0.1), `actions/setup-go@924ae3a1cded613372ab5595356fb5720e22ba16` (v6.5.0), `actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce` (v7.2.0), `dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31` (v1), `rust-lang/crates-io-auth-action@3268eb413133e2960fa4ae0e963ca76380c54cd9` (v1.0.6), `actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8` (v4.2.2). Updates require a new gate and SPEC-001/SPEC-004 amendment.

### 5.3 Workflow state machine

States: `PR_OPEN` → `PR_CHECKS` → `PR_APPROVED` → `QUEUED` → `MERGE_GROUP_CHECKS` → `MERGED`; any failed check or missing approval transitions to `BLOCKED`, and `BLOCKED` never transitions to `MERGED`. Release states: `TAG` → `ENV_APPROVAL` → `DRY_RUN_PASS` → `ATTEST` → `PUBLISH_CRATE` → `PUBLISH_NPM` → `RELEASED`; failure after the first registry publish yields `PARTIAL_RELEASE`, a named residual risk requiring human action (a published crate version cannot be overwritten).

## 6. Differential benchmark regression gate

### 6.1 Benchmark command and sampling

CI builds `rail-bench` from the base commit (`main`) and from the candidate tree, then runs, in separate directories with clean build caches:

```
rail-bench decision -rate 5000 -duration 3 -burst-rate 10000 -burst-duration 1 -tight-ops 2000000
```

The command MUST exit 0 and emit the `decisionReport` JSON defined by `core/cmd/rail-bench`. Each side runs three independent invocations; `rail-release-check benchdiff` accepts one or more `--baseline` and `--candidate` JSON files, uses the per-metric median across runs, and rejects if any run has a false budget flag or malformed/missing required fields.

### 6.2 Comparison policy

For each metric below, `base` and `cand` are medians. `allowed = base + max(base * rel, floor)`. Reject if `cand > allowed`.

| Metric | rel | floor (ns) |
|---|---|---|
| `p50_ns` | 0.25 | 2,000 |
| `p99_ns` | 0.30 | 5,000 |
| `p999_ns` | 0.40 | 10,000 |
| `batch_p50_ns` | 0.25 | 2,000 |
| `batch_p99_ns` | 0.30 | 5,000 |
| `batch_p999_ns` | 0.40 | 10,000 |
| `burst_p50_ns` | 0.25 | 2,000 |
| `burst_p99_ns` | 0.30 | 5,000 |
| `burst_p999_ns` | 0.40 | 10,000 |
| `tight_ns_per_op` | 0.25 | 50 |

Additional hard conditions:

1. Baseline and candidate MUST report `budget_b1`, `budget_b2`, and `budget_b12` true; candidate MUST satisfy `allocs_per_decision == 0` and `allocs_per_decision <= base`.
2. Candidate `tight_ops_per_sec` MUST be ≥ 80% of baseline median and ≥ 5,000 (B12).
3. Candidate `cpu_percent` MUST be ≤ `max(base_cpu * 1.25, base_cpu + 2.0)` and ≤ 25.0 (B12).
4. Candidate `host`, `go_version`, and `cpus` MUST be non-empty; a mismatch in `host` or `cpus` between baseline and candidate rejects as `ENVIRONMENT_MISMATCH` because cross-environment comparison is invalid.
5. `rate`, `duration_sec`, `burst_rate`, `burst_duration_sec`, and `tight_ops` MUST match between baseline and candidate, else reject `PARAMETER_MISMATCH`.

The median plus relative-and-absolute floors intentionally tolerate shared-runner jitter while catching a real regression: a 2x p99 increase exceeds the 30% relative bound for any base above the floor.

### 6.3 Verdict schema

`rail-release-check benchdiff --json` emits:

```
{"schema_version":1,"verdict":"PASS|REJECT","reasons":["..."],"metrics":{"p50_ns":{"baseline":<int>,"candidate":<int>,"allowed":<int>,"pass":<bool>},...},"runs":{"baseline":<n>,"candidate":<n>}}
```

Exit codes: 0 PASS, 1 REJECT, 2 usage/IO/parse error. JSON object order is deterministic.

## 7. Packaging and offline registry dry-run

### 7.1 Rust crate contract

`packages/rust/rail-wire/Cargo.toml`:

- `name = "rail-wire"`, `version = "0.1.0"`, `edition = "2024"`, `license = "Apache-2.0"`, `repository = "https://github.com/rail-fabric/rail"`, `description`, `readme = "README.md"`, `keywords`, `categories`.
- Dependency: `sha2 = "=0.11.3"` with crates.io checksum `820083d430c52864bf834423fc988cbcf61685d6f9d22a765a64e3f6cfe3521c` recorded in `Cargo.lock`; no other dependencies.
- `include = ["src/**", "tests/**", "Cargo.toml", "Cargo.lock", "README.md", "LICENSE", "NOTICE"]`.
- Library implements SPEC-003 WAL frame encoding and strict decoding: magic `RAILWAL1`, version 1, kind 1, 64-byte header, payload 1..4096 bytes, 32-byte trailer `SHA-256("RAIL-WAL-FRAME-V1" || header || payload)`, 1-based sequence, previous-frame hash chain, and rejection of torn or corrupted frames. No unsafe code (`#![forbid(unsafe_code)]`).
- Tests cover canonical round-trip, every field tamper, torn-tail rejection, sequence/previous-hash mismatch, payload bounds, and non-zero reserved fields.

### 7.2 npm package contract

`packages/npm/rail-wire/package.json`:

- `name = "@rail-fabric/rail-wire"`, `version = "0.1.0"`, `license = "Apache-2.0"`, `type = "module"`, `repository.url = "https://github.com/rail-fabric/rail"`, `engines.node = ">=20"`.
- `files = ["index.js", "index.d.ts", "LICENSE", "NOTICE", "README.md"]`; no dependencies; `publishConfig = {"access":"public","provenance":true}`.
- Exports `encodeWalFrame` and `decodeWalFrame` implementing the same SPEC-003 WAL frame layout with `node:crypto` SHA-256; strict bounds and tamper rejection; no dynamic evaluation, no network, no filesystem access.
- `node --test` tests cover round-trip, tamper, torn tail, sequence/chain mismatch, reserved fields, and bounds. A packed-tarball consumer smoke test installs the tarball offline into a temporary directory and imports the package.

### 7.3 Dry-run harness

`rail-release-check package --repo <path> --json` MUST:

1. Run `cargo package --list --locked` in `packages/rust/rail-wire` and require the list to contain `Cargo.toml`, `Cargo.lock`, `README.md`, `LICENSE`, `NOTICE`, `src/lib.rs`, and at least one test file; reject `target/`, `.git/`, `*.env`, `*.pem`, or `*.key`.
2. Run `cargo publish --dry-run --locked` (with `--allow-dirty` only when the harness itself is run on a dirty working tree and `--allow-dirty` is explicitly passed); reject any non-zero exit or warning about missing license/readme/metadata.
3. Run `npm pack --dry-run --json` in `packages/npm/rail-wire`; require `package.json`, `index.js`, `index.d.ts`, `LICENSE`, `NOTICE`, `README.md`; reject `.env`, `.npmrc`, `node_modules/`, `*.pem`, `*.key`, or any file outside the allowlist.
4. Run `npm test` and `cargo test --locked`.
5. Run `npm pack --pack-destination <temp>`, create a temporary consumer directory with `package.json` depending on the tarball, run `npm install --offline --ignore-scripts`, and run a Node ESM smoke script that imports the package, round-trips a WAL frame, and confirms tampered bytes are rejected.
6. Assert crate archive size ≤ 10 MiB (crates.io limit) and npm tarball size ≤ 1 MiB.
7. Emit deterministic JSON with `verdict`, `crate_files`, `npm_files`, `checks`, and `reasons`; exit 0 PASS, 1 REJECT, 2 usage/tool missing.

`cargo publish --dry-run` performs packaging and clean rebuild verification but never uploads. `npm pack` and `npm install --offline` never contact the registry. No workflow in this change invokes a live `cargo publish` or `npm publish`.

### 7.4 Trusted publishing and provenance workflows

`release-publish.yml` is tag-only and uses environment `release` with required human reviewers. It has two independent jobs:

- `publish-crate`: checkout, Go setup, Rust toolchain 1.90.0, `cargo test --locked`, `cargo publish --dry-run --locked`, `cargo package --locked`, `actions/attest-build-provenance` on the `.crate`, `rust-lang/crates-io-auth-action` to exchange the GitHub OIDC token, then `cargo publish --locked` with the short-lived token from the auth action step output. No `CARGO_REGISTRY_TOKEN` repository secret exists.
- `publish-npm`: checkout, Node 24.x setup with `registry-url: https://registry.npmjs.org` and `package-manager-cache: false`, assert Node ≥ 22.14.0 and npm ≥ 11.5.1, `npm test`, `npm pack`, `actions/attest-build-provenance` on the tarball, then `npm publish <tarball> --provenance --access public` using OIDC trusted publishing. No `NODE_AUTH_TOKEN` or `NPM_TOKEN` secret exists.

Both jobs run license/workflow/ruleset checks before building. SLSA provenance is produced through GitHub's build-provenance attestation action (`PUBLISHED` capability of the pinned action); this specification does not claim a verified SLSA level until an external verifier validates a produced attestation (`UNVERIFIED` until then).

## 8. `rail-release-check` tool contract

Module `rail/tools/release-check`, Go 1.26.3 standard library only, Apache-2.0. Commands:

| Command | Checks | Exit codes |
|---|---|---|
| `license --repo <path> [--json]` | Canonical license hashes, SPDX headers for all matrix-covered source/config files, package metadata license fields, no disallowed identifiers. | 0 PASS, 1 REJECT, 2 usage/IO |
| `workflows --repo <path> [--json]` | All rules in section 5.2 over `.github/workflows/*.yml`; pinned action allowlist. | same |
| `ruleset --repo <path> [--json]` | `.github/rulesets/main.json` structure and required rule parameters in section 4.2; CODEOWNERS coverage. | same |
| `dco --repo <path> --base <sha> --head <sha> [--json]` | DCO sign-off on every non-merge commit; `Rail-CLA: v1` on commits touching `core/**`. | same |
| `benchdiff --baseline <file>... --candidate <file>... [--json]` | Section 6 policy over `rail-bench decision` reports. | same |
| `package --repo <path> [--allow-dirty] [--json]` | Section 7.3 dry-run harness. | same |

All commands are offline except `cargo` dependency resolution and `npm install --offline`; none contacts GitHub. JSON output uses `schema_version: 1`, `verdict`, and deterministic sorted `reasons`. A malformed, missing, or unreadable input is a REJECT or usage error, never a pass.

## 9. Failure semantics

| Condition | Result |
|---|---|
| Missing/incorrect SPDX header | `REJECT` with `SPDX_MISSING` or `SPDX_MISMATCH`; CI fails. |
| Canonical license text hash mismatch | `REJECT` `LICENSE_HASH_MISMATCH`; CI fails. |
| Disallowed or unknown license identifier | `REJECT` `LICENSE_DISALLOWED`; CI fails. |
| `pull_request_target`, unpinned action, write permission on PR workflow, secret reference, unsafe checkout, inline untrusted expression | `REJECT` with specific code; CI fails. |
| Ruleset missing required rule, bypass actor, or required context | `REJECT` `RULESET_INVALID`; CI fails. |
| Missing DCO sign-off or CLA trailer on core change | `REJECT` `DCO_MISSING` / `CLA_MISSING`; CI fails. |
| Baseline/candidate budget false, alloc increase, latency/throughput regression | `REJECT` with metric reasons; merge blocked. |
| Baseline/candidate environment or parameter mismatch | `REJECT` `ENVIRONMENT_MISMATCH` / `PARAMETER_MISMATCH`; merge blocked. |
| Missing package license/notice/source or forbidden file | `REJECT` `PACKAGE_CONTENT_INVALID`; CI fails. |
| Cargo/npm dry-run failure or missing toolchain | `REJECT` `DRY_RUN_FAILED` / `TOOL_UNAVAILABLE`; fail closed. |
| Merge group with multi-commit PR or multiple queued PRs | `rail-gate` `RANGE_NOT_SINGLE_COMMIT`; merge blocked. |
| Release job without environment approval or OIDC | GitHub job cannot start; fail closed. |

## 10. Concurrency and ordering model

- CI checks for a pull request are advisory on the PR workflow and authoritative only when posted by a workflow built from the default branch or by the merge-group trusted verifier. The required status is keyed to the current head SHA; a newer commit requires a new run.
- Benchmark baseline and candidate runs are sequential per side to avoid CPU contention; three runs per side are reduced by median. The comparison is deterministic given the JSON inputs.
- Package dry-run jobs are read-only and do not share caches (`cache: false`, `package-manager-cache: false`).
- Release jobs serialize on the GitHub environment `release` with required reviewers; crate and npm jobs are independent, so a failure after one registry accepts creates `PARTIAL_RELEASE` (residual risk).
- Merge queue checks run on the combined merge-group SHA; only single-PR, single-commit merge groups can satisfy the trusted `rail-gate` check.

## 11. Budgets and acceptance tests

| ID | Invariant | Budget / pass condition | Evidence |
|---|---|---|---|
| B11-RC | I4, I5 | `rail-release-check license` + `workflows` + `ruleset` over the repository p99 ≤ 2 s and peak RSS ≤ 256 MiB on the CI profile; deterministic output across repeated runs. | CLI timing, memory measurement, repeated-output test. |
| B1/B2/B12-GATE | I2 | Candidate `rail-bench decision` reports pass B1, B2, B12; differential gate rejects synthetic 2x p99 slowdown, any allocation increase, and throughput drop > 20%; accepts ≤10% jitter. | Unit tests plus CLI runs on baseline/synthetic candidate JSON. |
| B11-GATE | I4 | `rail-gate verify` still passes on the change commit; no network imports in release-check runtime. | `rail-gate verify`, dependency check. |
| T-SPDX | I5 | Tamper fixtures (missing header, wrong ID, modified license text, wrong package metadata) rejected; repository passes. | Go tests and CLI audit. |
| T-WF | I1, I3 | Tamper fixtures (`pull_request_target`, unpinned action, `persist-credentials: true`, PR secrets, write permissions on PR workflow, inline event interpolation, missing `merge_group`, missing attestation) rejected; repository passes. | Go tests and CLI audit. |
| T-DCO | I5 | Unsigned commit, mismatched sign-off email, and core commit without `Rail-CLA: v1` rejected; signed fixture passes. | Go tests with temporary Git repository. |
| T-PKG | I4, I5 | Cargo and npm dry-runs pass locally; required files present; synthetic missing `LICENSE`/`NOTICE` rejected; consumer smoke test imports packed tarball offline. | CLI run, `cargo package --list`, `npm pack --dry-run --json`. |
| T-RULESET | I3 | Ruleset fixture missing merge queue, code-owner review, or required context rejected; repository ruleset passes. | Go tests and CLI audit. |

Bounded checks are not universal proofs: workflow/ruleset checks validate repository files and JSON structure, not GitHub server state; the legal boundary requires counsel review.

## 12. Compatibility, migration, and residual risks

- Existing frozen specs, ledger bytes, and `AGENTS.md`/`SKILL.md` are not modified. SPDX headers are added only to source and config files; frozen artifacts are exempt.
- Adding SPDX headers to existing Go files changes their bytes but not behavior; all existing tests must still pass and `rail-gate verify` must pass on the single new commit.
- The repository has no Git remote; the package `repository` URL and CODEOWNERS team handles are declared distribution identities pending human confirmation before any public push.
- Residual risks: legal text requires counsel review; GitHub ruleset application and environment protection are manual server-side steps; npm trusted publishing requires npm ≥ 11.5.1 while the local toolchain is npm 10.9.9 (dry-run does not require trusted publishing); crates.io initial publication requires an API token by registry policy; partial release across two registries cannot be atomically rolled back; shared-runner jitter is mitigated statistically but cannot be eliminated; SLSA level is unverified until an attestation is externally verified; the Rust crate depends on `sha2 = 0.11.3` and its transitive dependencies whose provenance is pinned only by Cargo.lock checksums.

## Appendix A — Gate 1 live research and architecture comparison (2026-12-24)

Queries run live: dual-license AGPL/Apache FFI/Wasm/IPC boundaries; GitHub Actions pwn request and full-SHA pinning; crates.io trusted publishing OIDC; npm trusted publishing and provenance; SLSA v1.2; GitHub rulesets and merge queue; SPDX/REUSE headers; DCO; cargo package/publish dry-run; npm pack dry-run.

Primary sources (`PUBLISHED` unless noted):

- GNU AGPL-3.0 text, `https://www.gnu.org/licenses/agpl-3.0.txt` (fetched 2026-12-24; SHA-256 measured `0d96a4ff...abcb0`).
- Apache License 2.0, `https://www.apache.org/licenses/LICENSE-2.0` and `.txt` (fetched 2026-12-24; SHA-256 measured `cfc7749b...3d30`).
- SPDX, Handling License Info, `https://spdx.dev/learn/handling-license-info/` (fetched 2026-12-24).
- REUSE Specification 3.3, `https://reuse.software/spec-3.3/` (fetched 2026-12-24).
- Developer Certificate of Origin 1.1, `https://developercertificate.org/` (fetched 2026-12-24).
- GitHub Docs, Securely using `pull_request_target`, `https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target` (fetched 2026-12-24; documents pwn requests and `actions/checkout` v7 protections).
- GitHub Docs, Secure use reference, `https://docs.github.com/en/actions/reference/security/secure-use` (fetched 2026-12-24; full-SHA pinning, least privilege, untrusted input).
- GitHub Security Lab, Preventing pwn requests, `https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/` (fetched 2026-12-24).
- GitHub Docs, About rulesets and Available rules for rulesets, `https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets` and `.../available-rules-for-rulesets` (fetched 2026-12-24).
- GitHub REST API, Repository rules, `https://docs.github.com/en/rest/repos/rules?apiVersion=2022-11-28` (fetched 2026-12-24; exact rule type and parameter names).
- GitHub Docs, Managing a merge queue, `https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue` (fetched 2026-12-24; `merge_group` trigger requirement).
- npm Docs, Trusted publishing for npm packages, `https://docs.npmjs.com/trusted-publishers` (fetched 2026-12-24; npm 11.5.1+, Node 22.14.0+, GitHub-hosted runners, `id-token: write`, automatic provenance).
- npm Docs, Generating provenance statements, `https://docs.npmjs.com/generating-provenance-statements` (last edited 2026-05-04; fetched 2026-12-24).
- crates.io, Trusted Publishing, `https://crates.io/docs/trusted-publishing` (fetched 2026-12-24; OIDC, 30-minute token, `rust-lang/crates-io-auth-action`).
- Cargo Book, Publishing on crates.io and cargo package, `https://doc.rust-lang.org/cargo/reference/publishing.html` and `https://doc.rust-lang.org/cargo/commands/cargo-package.html` (fetched 2026-12-24; dry-run, `--list`, 10 MB limit, lockfile inclusion).
- npm Docs, npm-pack, `https://docs.npmjs.com/cli/v10/commands/npm-pack` (fetched 2026-12-24; `--dry-run`, `--json`).
- SLSA v1.2 RC1, `https://slsa.dev/spec/v1.2-rc1/` (fetched 2026-12-24; status retired RC, not a final standard — recorded `PUBLISHED` status only).
- GitHub Action pins resolved by `git ls-remote` on 2026-12-24 (`MEASURED`): checkout v7.0.1 `3d3c42e5...`, setup-go v6.5.0 `924ae3a1...`, setup-node v7.2.0 `8fccf151...`, dtolnay/rust-toolchain v1 `d915a31d...`, crates-io-auth-action v1.0.6 `3268eb41...`, attest-build-provenance v4.2.2 `4d101475...`.
- `sha2` crate 0.11.3, crates.io API fetched 2026-12-24, checksum `820083d430c52864bf834423fc988cbcf61685d6f9d22a765a64e3f6cfe3521c`, license `MIT OR Apache-2.0` (`PUBLISHED`).

Architectures compared against criteria fixed before comparison (legal boundary strength, fork safety, benchmark regression detection, release integrity, portability, TCB/operability):

1. **Single permissive license (Apache-2.0 everywhere) + classic branch protection.** Simplest, but allows hyperscalers to wrap the custodian/execution core in closed SaaS without reciprocal obligations; classic branch protection is less declarative and lacks ruleset merge-queue semantics. Rejected on legal-boundary strength.
2. **BSL/SSPL for the core + custom CLA, with `pull_request_target` privileged CI and threshold-only benchmark checks.** Stronger SaaS restriction but BSL/SSPL are not OSI-approved open source and create adoption friction; `pull_request_target` with checkout is the documented pwn-request pattern; threshold-only benchmark checks miss subtle relative regressions and are noisy. Rejected on invariants I1/I2 and license adoption.
3. **Selected: AGPL-3.0-only core + Apache-2.0 specs/tools/packages, DCO+CLA trailer, unprivileged PR/merge_group CI + trusted default-branch verifier, ruleset with merge queue, median differential benchmark gate, OIDC trusted publishing + provenance, offline dry-run harness.** Satisfies the legal boundary with an OSI-approved copyleft license, gives permissive wire-format/SDK adoption, and enforces fork safety, regression detection, and release integrity with a small Go stdlib tool. Chosen.

No claim is made that this architecture is superior to unpublished hyperscaler internal systems (unknown).

## Appendix B — Gate 2 adversarial attack register

| ID | Class | Attacker capability and steps | Stopping property | Test or proof | Residual risk |
|---|---|---|---|---|---|
| A1 | CI secret exfiltration / workflow poisoning | AM-CONTRIB opens a fork PR that edits a workflow to use `pull_request_target`, checks out the PR head, prints secrets, unpins an action, or injects `github.event.pull_request.title` into a `run:` block. | No `pull_request_target`; PR/merge_group workflows have read-only tokens and no secrets; trusted verifier runs from default branch; full SHA pins; `persist-credentials: false`; no caches; static checker rejects each pattern; CODEOWNERS and ruleset require review. | `rail-release-check workflows` tamper tests; existing `TestWorkflowStaticSafety`; workflow fixture suite. | Compromised maintainer, GitHub server, or runner is TCB compromise; human review can still miss a subtle script. |
| A2 | License laundering / tainted contribution | AM-CONTRIB adds a file with a disallowed license, removes an SPDX header, changes `core/` to Apache-2.0, or alters `LICENSE`/`NOTICE`. | Per-path matrix allowlist; canonical license SHA-256 pins; exact SPDX header check; package metadata check; `license` command fails closed. | `rail-release-check license` tamper tests and repository audit. | Legal interpretation of FFI/Wasm boundaries remains a counsel question; license scanning cannot detect copied code with a false header. |
| A3 | Silent hot-path regression | AM-CONTRIB adds an allocation or slow path to `Decide`, or edits benchmark inputs to mask it. | Candidate must pass B1/B2/B12 flags; zero-allocation hard check; median-of-3 comparison with relative+absolute bounds; parameter/environment match; CI runs base and candidate binaries from the same workflow. | `benchdiff` tests with synthetic 2x slowdown rejected, +10% jitter accepted, +1 alloc rejected, throughput drop rejected; CLI evidence. | Shared-runner noise can still cause rare false rejects (fail-closed availability cost); a regression below the noise floor is not detected. |
| A4 | Dependency confusion / stolen registry token | AM-REGISTRY publishes a typosquatted crate/npm package or uses a leaked long-lived token. | Exact dependency pin and checksum; no long-lived registry tokens in workflows; OIDC trusted publishing bound to repository/workflow/environment; protected `release` environment with required reviewers; provenance attestations; tag-only trigger. | Workflow static checks reject secret references; package content allowlist; ruleset validation. | crates.io initial publish needs an API token by registry policy; compromised GitHub OIDC/environment is TCB compromise; transitive Rust dependencies are only checksum-pinned. |
| A5 | Package omission / forbidden content | AM-CONTRIB removes `LICENSE`/`NOTICE` from package `include`/`files` or adds `.env`/key material. | `rail-release-check package` asserts required and forbidden file lists from actual `cargo package --list` and `npm pack --dry-run --json`; consumer smoke test; size caps. | Dry-run harness tests plus synthetic missing-license fixture rejection. | A malicious maintainer with release approval can still alter manifests; human review remains required. |

| ID | Failure | Scenario | Stopping property | Test or proof |
|---|---|---|---|---|
| C1 | Noisy runner jitter vs real regression | Shared runner adds 10–20% p99 jitter; alternatively a PR adds a real 2x slowdown. | Median of three runs; relative plus absolute noise floors; budget flags; environment/parameter equality; synthetic tests prove jitter accepted and slowdown rejected. | `benchdiff` unit tests and CLI evidence. |
| C2 | Stale status / merge-queue race / cache poisoning | Status posted on an old SHA, new commit pushed, merge group combines multiple PRs, or PR poisons a cache consumed by a privileged job. | Required checks keyed to current head; `strict_required_status_checks_policy`; merge-group trusted verifier rejects multi-commit/multi-PR groups; caches disabled; no `workflow_run` artifact execution; `merge_group` triggers required checks. | Workflow static tests, ruleset validation, merge-group workflow contract; no server-side execution test (UNVERIFIED). |
| C3 | Partial registry release | Crate publishes, npm publish fails, leaving versions out of sync. | Independent jobs with protected environment; dry-run and attestation before publish; failure surfaces `PARTIAL_RELEASE` for human remediation. | Workflow structure check; residual risk accepted because crates.io versions are immutable. |

## Appendix C — Toolchain and provenance

- Go 1.26.3 (`go1.26.3 windows/amd64` measured); modules `rail/core`, `rail/tools/rail-gate`, `rail/tools/release-check` use the standard library only.
- Rust 1.90.0 (`rustc 1.90.0`, `cargo 1.90.0` measured); crate dependency `sha2 = "=0.11.3"` only, checksum recorded in `Cargo.lock`.
- Node v22.23.4, npm 10.9.9 locally (measured); trusted publishing workflow requires npm ≥ 11.5.1 and Node ≥ 22.14.0 and runs Node 24.x on GitHub-hosted Ubuntu.
- Python 3.13.14 used only for local repository scripting, not shipped in packages.
- Git 2.55.0.windows.3 measured.
