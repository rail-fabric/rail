# SPEC-001 — Deterministic Offline Gatekeeper, Ledger Verification, and CI Integration

- **Spec ID:** SPEC-001
- **Status:** FROZEN
- **Version:** 1.0.1
- **Date:** 2026-12-23
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN
- **Freeze rule:** Frozen on 2026-12-23 in `GATE-0003`; the frozen content hash is recorded in `RESULT-0003`. Header dependency references were refreshed and refrozen on 2026-12-24 in `GATE-0012`; the frozen content hash is recorded in `RESULT-0012`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope, non-goals, and invariants

### 1.1 Purpose

This specification defines the first engineering change authorized by `SPEC-000` §5.8: a deterministic, offline, fail-closed gatekeeper that verifies repository governance before commit, push, and merge. It replaces agent discipline with an executable check that rejects commits lacking:

1. a valid hash-chained `specs/gates/LEDGER.md` entry for the commit's change;
2. a matching frozen governing `SPEC-XXX` content hash;
3. a manifest that binds the actual Git diff to the gate entry;
4. passing verification evidence for the changed paths.

### 1.2 In scope

- The `rail-gate` CLI, exit codes, JSON verdict, ledger parser, manifest builder, spec-hash verifier, evidence verifier, and protected-path rules.
- Local Git `pre-commit` and `pre-push` hook installer and hook behavior.
- GitHub Actions workflows for advisory PR feedback and authoritative protected-ref verification.
- Property, fuzz, adversarial, model-check, static, latency, and memory evidence.

### 1.3 Non-goals

- No Rail runtime decision kernel, Secret Custodian, Mutation Authority, Receipt Log, or workload isolation code is implemented here.
- The gatekeeper does not replace branch protection, code review, commit signing, or secret scanning. It is a necessary check, not a complete supply-chain program.
- The gatekeeper does not sign commits or attestations. It verifies hashes and structural evidence in a trusted checkout.
- No custom cryptography or hash function is introduced. SHA-256 is used through Go's standard library implementation.
- No network call is made by `rail-gate verify`, `verify-staged`, `verify-push`, or `install-hooks`.

### 1.4 Invariants served

| ID | How this change serves it | Budgets |
|----|--------------------------|---------|
| I1 | The gatekeeper never reads credentials or environment secrets; CI uses read-only tokens, no repository secrets, and no untrusted code execution in the privileged workflow. | B11, zero-network |
| I2 | Verification is deterministic: no wall clock, randomness, map-order output, network, or locale-dependent behavior. | B11, deterministic output |
| I3 | Every malformed, missing, stale, replayed, or unauthorized input fails closed with a stable reason code. | B11, failure table |
| I4 | Ledger and manifest are hash-chained; alteration, omission, reordering, or replay is rejected. | B11, manifest/ledger tests |
| I5 | One static Go binary runs offline on Linux, macOS, and Windows; CI integration is isolated behind a documented contract. | B11, portability |

## 2. Threat model delta and assumptions

### 2.1 Assets and attacker

The protected assets are AS-5 (governance artifacts), AS-6 (build artifacts), the verifier binary, the protected-branch workflow definition, and the branch-protection rules. The attacker is AM-SUPPLY: a malicious or compromised contributor who can create arbitrary commits, paths, symlinks, merge graphs, commit messages, ledger edits, specs, tests, and CI files in a proposed change. The attacker cannot modify the protected target branch, the workflow definition loaded from the default branch, the verifier built from the protected checkout, branch protection, or the runner's Go/Git toolchain.

### 2.2 TCB

The TCB for the gatekeeper is: the Go 1.26.3 toolchain and standard library; the Git CLI (2.30 or newer; measured 2.55.0); the operating system and filesystem; the protected-branch workflow definition; the protected verifier source; the branch-protection and required-status configuration; and the human administrators who control them. The candidate commit, its ledger, specs, workflows, tests, and any files it references are untrusted data.

### 2.3 Assumptions and explicit out-of-scope

- SHA-256 is collision-resistant for the verification horizon (`PUBLISHED`: FIPS 180-4, RFC 9162; no practical break found in the 2026-12-23 live search).
- Git object IDs are immutable once written; the repository is not concurrently rewritten during verification.
- Branch protection requires the `rail-gate/authoritative` status on the current head commit and disables administrator bypass; repository configuration is outside the verifier's control.
- Compromise of the Go toolchain, Git binary, runner kernel, repository administrators, or GitHub itself is out of scope. A compromised administrator can disable branch protection; the verifier cannot prevent that.
- Local hooks are advisory and can be bypassed with `git commit --no-verify`; CI is the enforcement boundary. `pre-push` is stronger locally but server-side branch protection remains required.
- The gatekeeper verifies structural evidence recorded in the ledger; it does not independently rerun every test listed in `RESULT`. It checks that the required evidence classes and exit codes are present and that the commit matches the manifest.

## 3. Exact interfaces and layouts

### 3.1 CLI

```text
rail-gate verify --repo <dir> [--base <commit>] [--head <commit>] [--json]
rail-gate verify-staged --repo <dir> [--json]
rail-gate verify-push --repo <dir> [--remote <name>] [--json]
rail-gate install-hooks --repo <dir> [--force] [--json]
rail-gate version
rail-gate help
```

- `--repo` defaults to `.`.
- `verify`: `--head` defaults to `HEAD`; `--base` is optional. If omitted, the head commit MUST be a root commit and the bootstrap path applies. Both resolve to full commit IDs.
- `verify-staged`: verifies the current Git index against `HEAD`. It requires an existing `HEAD` commit; a root commit is verified after creation by `verify`.
- `verify-push`: reads `pre-push` stdin lines `<local-ref> <local-oid> <remote-ref> <remote-oid>` and verifies every new non-merge commit.
- `install-hooks`: installs `pre-commit` and `pre-push` into `$GIT_DIR/hooks`. It refuses to overwrite a different existing hook unless `--force` is given.
- `--json` emits exactly one compact JSON object followed by LF. Without `--json`, human-readable output is emitted; exit codes are unchanged.

### 3.2 Exit codes

| Code | Meaning |
|------|---------|
| 0 | PASS: all checks passed. |
| 1 | REJECT: a governance, ledger, manifest, spec, evidence, path, or protected-path check failed. |
| 2 | USAGE: invalid command line or missing required flag. |
| 3 | ENVIRONMENT: Git/toolchain/filesystem unavailable or unusable; fail closed. |

### 3.3 JSON verdict

Fields appear in this exact order; strings are UTF-8; arrays preserve their defined order:

```json
{"schema_version":1,"verdict":"PASS","code":"OK","change_id":"RAIL-GATEKEEPER-0001","gate":"GATE-0004","base":"<40-or-64-hex-or-empty>","head":"<40-or-64-hex>","manifest_sha256":"<64-hex-or-empty>","specs":[{"id":"SPEC-000","sha256":"<64-hex>","status":"FROZEN"}],"files_checked":7,"reasons":[]}
```

- `reasons` is an array of objects `{"code":"<CODE>","detail":"<ASCII detail>"}` in first-failure order. PASS has an empty array.
- `specs` is sorted by `id`; `files_checked` counts changed paths excluding `specs/gates/LEDGER.md`.
- `install-hooks` uses the same schema with `code` `HOOKS_INSTALLED`, empty `change_id`, `gate`, `base`, `head`, `manifest_sha256`, `specs`, and `files_checked` equal to the number of hook files installed.

### 3.4 Ledger grammar

`specs/gates/LEDGER.md` MUST be a regular file with mode `100644` and exact LF line endings. Its exact header bytes are:

```text
# Rail Gate Ledger

Ledger-Version: 1
Hash-Algorithm: SHA-256
Chain-Rule: Each entry's Hash is SHA-256 of the exact UTF-8 LF bytes from its `##` heading through its `- Prev:` line inclusive. Append only. Genesis Prev is 64 zero hex digits.

```

After the header, entries are contiguous with no blank lines. Each entry is:

```text
## <GATE|RESULT>-<NNNN> | <YYYY-MM-DDTHH:MM:SSZ> | <CHANGE-ID>
- <Field>: <value>
...
- Prev: sha256:<64 lowercase hex>
- Hash: sha256:<64 lowercase hex>
```

- Heading regex: `^## (GATE|RESULT)-([0-9]{4}) \| ([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z) \| ([A-Z0-9][A-Z0-9-]{2,63})$`.
- `CHANGE-ID` matches `^[A-Z0-9][A-Z0-9-]{2,63}$`.
- Field lines MUST match `^- ([A-Za-z0-9-]+): (.+)$`; duplicate keys, unknown keys, trailing spaces, CR, blank lines, and non-UTF-8 bytes are rejected.
- The hashed body is the exact bytes from the `##` heading through the `- Prev:` line inclusive, including the trailing LF. `Hash` is SHA-256 of that body. The `Hash` line itself is not hashed.
- Entry 1 MUST be `GATE-0001` with `Prev` equal to 64 zero hex digits. Every later `Prev` MUST equal the previous entry's `Hash`.
- Entries MUST be paired in order: `GATE-0001`, `RESULT-0001`, `GATE-0002`, `RESULT-0002`, ... with the same number and `CHANGE-ID`. A `RESULT` without a preceding `GATE`, a duplicate number, a skipped number, or a wrong kind is rejected.
- GATE allowed fields: `Files`, `Invariants`, `G1 research`, `G2 attacks`, `G2 failures`, `G3 spec`, `G4 plan`, `Verdict`, `Change-Manifest-SHA256` (optional for intermediate gates), `Prev`. All except `Change-Manifest-SHA256` are required.
- RESULT allowed fields: `Commands`, `Exit-Codes`, `Key-Numbers`, `Artifacts`, `Residual-Risks`, `Evidence`, `Change-Manifest-SHA256`, `Prev`, `Spec-<NNNN>-SHA256`, `GATE-<NNNN>-SHA256`. `Commands`, `Exit-Codes`, `Key-Numbers`, `Artifacts`, `Prev` are required.
- `Verdict` MUST be exactly `PASS` for the gate selected by the commit trailer.
- `Evidence` is a comma-separated list from `static`, `hash`, `property`, `fuzz`, `benchmark`, `adversarial`, `model-check`. Whitespace around items is ignored; duplicates and unknown items are rejected.
- `Exit-Codes` for the selected gate MUST start with the exact prefix `0 (all)`.
- `Artifacts` is a comma-separated list of repo-relative paths; each MUST exist as a regular file at the verified head (or be `specs/gates/LEDGER.md`). Paths are validated by §3.5.
- `G3 spec` contains one or more semicolon-separated segments. Each segment MUST contain exactly one `SPEC-<NNN>` identifier, one `sha256:<64 hex>` hash, and the word `FROZEN`.
- Ledger caps: file size ≤ 16 MiB, entries ≤ 10,000, each field value ≤ 1 MiB. Larger input is rejected before unbounded allocation.

### 3.5 Manifest

The manifest is a canonical JCS JSON object with keys in this exact order and no whitespace:

```json
{"base_commit":"<40-or-64-hex>","change_id":"<CHANGE-ID>","files":[{"mode":"100644","path":"<path>","sha256":"<64-hex>"}],"gate":"GATE-<NNNN>","specs":[{"id":"SPEC-<NNN>","sha256":"<64-hex>","status":"FROZEN"}]}
```

- `base_commit` is the full parent commit ID for `verify`; for `verify-staged` it is the full `HEAD` commit ID.
- `files` contains every changed path in the diff except `specs/gates/LEDGER.md`, sorted by `path` in ascending byte order (paths are restricted to printable ASCII, so byte and UTF-16 order agree).
- For added/modified regular files: `mode` is `100644` or `100755`; `sha256` is SHA-256 of the raw blob bytes.
- For deleted files: `mode` is `000000`; `sha256` is 64 zero hex digits.
- Renames are not detected: the old path is a deletion and the new path is an addition.
- Modes `120000` (symlink), `160000` (submodule), and any other mode are rejected. The ledger path MUST exist as a regular file at head and MUST NOT be deleted or replaced.
- Path allowlist: valid UTF-8, printable ASCII only (`0x20`–`0x7E`), length 1..4096 bytes, at most 128 components, no leading or trailing `/`, no empty component, no `.` or `..` component, no `.git` component (case-insensitive), and none of `\ : " * ? [ ] < > |` or control characters. Components ending in space or `.` are rejected. This rejects path traversal, absolute paths, Windows separators/ADS, Git metadata paths, glob metacharacters, and non-UTF-8 names.
- `specs` contains every changed `specs/SPEC-<NNN>.md` plus every spec cited in the selected GATE's `G3 spec`, deduplicated and sorted by `id`. Each entry's `sha256` is the SHA-256 of the spec file bytes at head, and `status` MUST be `FROZEN`.
- `Change-Manifest-SHA256` in the selected GATE is the SHA-256 of the UTF-8 manifest bytes.
- Caps: changed files ≤ 10,000, each blob ≤ 16 MiB, total changed bytes ≤ 256 MiB. Larger input is rejected.

### 3.6 Commit trailers

The head commit message MUST be UTF-8 and its final non-empty paragraph MUST contain exactly one `Rail-Change: <CHANGE-ID>` line and exactly one `Rail-Gate: GATE-<NNNN>` line, matching the selected GATE heading and ID. Trailer keys are case-sensitive. `Rail-Change` and `Rail-Gate` appearing only outside the final trailer paragraph do not count. Duplicate or conflicting trailers are rejected.

### 3.7 Specification hashes and status

- A spec file `specs/SPEC-<NNN>.md` is frozen only if its first 12 lines contain exactly `- **Status:** FROZEN` and do not contain a DRAFT status line.
- Its hash is SHA-256 of the exact blob bytes at head.
- For every changed spec in the commit, the head file MUST be `FROZEN` and its hash MUST match a `G3 spec` reference in a GATE entry added since the base ledger.
- The selected GATE's `G3 spec` MUST contain at least one `FROZEN` spec whose head file exists and matches the recorded hash.
- The selected GATE's `G3 spec` MUST be the governing spec for protected paths (§3.9).

### 3.8 Local hook contract

`install-hooks` resolves `$GIT_DIR` through `git rev-parse --git-dir`. If `core.hooksPath` is set, installation fails with `HOOKS_PATH_CONFLICT` rather than writing unused hooks. It atomically writes two `#!/bin/sh` scripts with mode `0755`:

```sh
#!/bin/sh
set -eu
REPO=$(git rev-parse --show-toplevel)
exec '<rail-gate absolute path>' verify-staged --repo "$REPO"
```

```sh
#!/bin/sh
set -eu
REPO=$(git rev-parse --show-toplevel)
exec '<rail-gate absolute path>' verify-push --repo "$REPO" --remote "$1"
```

Single quotes in the executable path are escaped as `'\''`; Windows paths are converted to forward slashes. Existing hooks with different content are rejected unless `--force` is given; identical hooks are idempotent. Hook installation is atomic per file (write temp in hooks dir, chmod, rename).

### 3.9 Protected paths

| Changed path pattern | Additional requirement |
|----------------------|------------------------|
| `specs/SPEC-<NNN>.md` | Head status `FROZEN`; hash matches a `G3 spec` reference in a GATE added since base; file mode regular. |
| `specs/gates/LEDGER.md` | Append-only vs base; valid chain; excluded from manifest; regular file. |
| `tools/rail-gate/**`, `.github/workflows/**` | Selected GATE `G3 spec` MUST include `SPEC-001` with a matching FROZEN hash. |
| `AGENTS.md`, `SKILL.md`, `.agents/skills/**`, `.gitignore`, `.gitattributes` | Selected GATE `G3 spec` MUST include `SPEC-000` or `SPEC-001` with a matching FROZEN hash. |
| Any other path | Present in manifest; selected GATE cites a FROZEN governing spec. |

Symlinks and submodules are rejected everywhere, including governance paths.

### 3.10 CI workflow contract

Two workflows are required:

1. **`Rail Gate PR`** (`.github/workflows/rail-gate-pr.yml`): triggered by `pull_request`; permissions `contents: read` only; no repository secrets; checks out the PR head and runs the verifier as **advisory feedback only**. Because the workflow file comes from the PR merge commit, its result MUST NOT satisfy branch protection.
2. **`Rail Gate Authoritative`** (`.github/workflows/rail-gate-authoritative.yml`): triggered by `workflow_run` on `Rail Gate PR` completion; runs from the default branch; permissions `contents: read`, `statuses: write`, `pull-requests: read`; no repository secrets. It checks out the default branch as trusted, builds `rail-gate` from the trusted checkout, fetches the PR head and base commits into a separate repository as data only, runs the trusted verifier, and posts the commit status `rail-gate/authoritative` to the PR head SHA. It MUST NOT check out or execute PR code in the trusted job.

Both workflows MUST pin third-party actions to full 40-character commit SHAs, set `persist-credentials: false`, disable Go module caching, validate event-derived SHAs/PR numbers before use, pass untrusted values through environment variables rather than inline `run` interpolation, and avoid `pull_request_target`.

Branch protection MUST require the `rail-gate/authoritative` status on the current head, require linear history, and protect `.github/workflows/**`, `tools/rail-gate/**`, and `specs/**` from unreviewed changes. A missing status blocks merge; a status on an older SHA does not satisfy a newer head.

## 4. State machines

### 4.1 Commit verification pipeline

| State | Guard | Next on success | Next on failure |
|-------|-------|-----------------|-----------------|
| INIT | Repo is a work tree; base/head resolve; single non-merge commit with parent = base, or root bootstrap | RANGE_OK | REJECT |
| RANGE_OK | Base ledger is a byte prefix of head ledger; head ledger parses; pairs are ordered | LEDGER_OK | REJECT |
| LEDGER_OK | Commit trailers parse; selected GATE is the latest GATE, added since base, has PASS and a matching RESULT | TRAILERS_OK | REJECT |
| TRAILERS_OK | Diff paths/modes valid; manifest computes; selected GATE manifest hash matches | MANIFEST_OK | REJECT |
| MANIFEST_OK | Changed specs and G3 specs are FROZEN and match GATE-delta hashes | SPECS_OK | REJECT |
| SPECS_OK | RESULT exit codes, evidence classes, and artifacts satisfy §3.4/§5 | EVIDENCE_OK | REJECT |
| EVIDENCE_OK | Protected paths covered by selected GATE G3 specs | PROTECTED_OK | REJECT |
| PROTECTED_OK | All checks passed | PASS | REJECT |
| PASS | Terminal | none | none |
| REJECT | Terminal | none | none |

Forbidden: any transition to PASS that skips a guard; any transition out of PASS or REJECT; a RESULT accepted without a GATE; a gate accepted without a matching RESULT; a selected GATE that existed in the base ledger.

`verify-staged` uses the same pipeline with `TRAILERS_OK` replaced by `STAGED_GATE_OK` (selected latest GATE added since `HEAD`, manifest `change_id` taken from the gate heading). Commit trailers are checked by `verify` and `verify-push`.

### 4.2 Ledger entry states

| State | Transition | Guard |
|-------|------------|-------|
| EMPTY | GATE_OPEN | First entry is `GATE-0001`, Prev = zeros |
| GATE_OPEN | PAIR_CLOSED | Next entry is `RESULT-NNNN` with same number/change ID; Prev = GATE hash |
| PAIR_CLOSED | GATE_OPEN | Next entry is `GATE-(NNNN+1)`; Prev = RESULT hash |
| PAIR_CLOSED | COMPLETE | EOF with final newline |
| GATE_OPEN | INVALID | RESULT missing, wrong kind, or EOF |
| Any | INVALID | Hash/Prev mismatch, unknown/duplicate field, CRLF, blank line, bad order |

Crash recovery: a truncated or partially written entry fails parsing and is rejected; a missing final LF is rejected. The gatekeeper never repairs or rewrites the ledger.

### 4.3 Hook installation states

| State | Transition | Guard |
|-------|------------|-------|
| CHECK | READY | `$GIT_DIR` resolved; `core.hooksPath` unset; hooks directory exists or is creatable |
| READY | WRITTEN | For each hook: identical existing file or absent; temp file written, chmod 0755, rename |
| WRITTEN | INSTALLED | Both hooks present with expected content |
| Any | FAILED | Conflict, existing different hook without `--force`, or I/O error; no partial hook content |

## 5. Failure semantics

All failures are fail closed. `rail-gate` returns exit 1 for REJECT and 3 for ENVIRONMENT, with one stable code and ASCII detail. No failure path writes to the worktree or refs. `verify-staged` may write one dangling Git tree object via `git write-tree`; `install-hooks` writes only hook files atomically.

| Code | Condition | Result |
|------|-----------|--------|
| `NOT_A_GIT_WORKTREE` | `--repo` is not a Git work tree | REJECT/ENV |
| `COMMIT_NOT_FOUND` | Base/head does not resolve to a commit | REJECT |
| `BASE_REQUIRED` | No base for a non-root commit | REJECT |
| `MERGE_COMMIT` | Head has more than one parent | REJECT |
| `RANGE_NOT_SINGLE_COMMIT` | Parent(head) != base | REJECT |
| `ROOT_NOT_BOOTSTRAP` | Root commit does not match GATE-0001 bootstrap | REJECT |
| `BOOTSTRAP_LEDGER_MISMATCH` | Root bootstrap ledger is not exactly GATE-0001/RESULT-0001 | REJECT |
| `LEDGER_MISSING` | Ledger absent at head/base | REJECT |
| `LEDGER_INVALID_MODE` | Ledger is symlink/submodule/non-regular | REJECT |
| `LEDGER_TOO_LARGE` | Ledger exceeds 16 MiB or 10,000 entries | REJECT |
| `LEDGER_MALFORMED` | Header, heading, field, line ending, or encoding invalid | REJECT |
| `LEDGER_HASH_MISMATCH` | Entry hash does not match body | REJECT |
| `LEDGER_BROKEN_PREV` | Prev does not match previous hash/genesis | REJECT |
| `LEDGER_ORDER` | Entries not paired/increasing | REJECT |
| `LEDGER_UNKNOWN_FIELD` / `LEDGER_DUPLICATE_FIELD` | Unknown or duplicate field | REJECT |
| `LEDGER_NOT_APPEND_ONLY` | Base ledger is not a byte prefix of head ledger | REJECT |
| `GATE_MISSING` | Trailer gate does not exist | REJECT |
| `GATE_NOT_LATEST` | Trailer gate is not the latest GATE or existed at base | REJECT |
| `GATE_VERDICT_NOT_PASS` | GATE verdict is not PASS | REJECT |
| `RESULT_MISSING` | No matching RESULT | REJECT |
| `RESULT_HASH_MISMATCH` | RESULT `GATE-NNNN-SHA256` does not match gate hash | REJECT |
| `TRAILER_MISSING` / `TRAILER_INVALID` | Missing, duplicate, or malformed Rail trailers | REJECT |
| `MANIFEST_MISSING` | Selected GATE lacks a valid Change-Manifest-SHA256 | REJECT |
| `MANIFEST_MISMATCH` | Computed manifest hash differs | REJECT |
| `PATH_NOT_UTF8` / `PATH_INVALID` | Path violates allowlist | REJECT |
| `SYMLINK_FORBIDDEN` / `SUBMODULE_FORBIDDEN` / `FILE_MODE_INVALID` | Mode not 100644/100755 (or 000000 for deletion) | REJECT |
| `BLOB_TOO_LARGE` / `TOTAL_TOO_LARGE` / `TOO_MANY_FILES` | Size caps exceeded | REJECT |
| `SPEC_MISSING` | Cited/changed spec absent at head | REJECT |
| `SPEC_NOT_FROZEN` | Spec status not FROZEN | REJECT |
| `SPEC_HASH_MISMATCH` | Spec hash differs from GATE reference | REJECT |
| `SPEC_CHANGED_UNFROZEN` | Changed spec has no matching GATE-delta FROZEN hash | REJECT |
| `EXIT_CODES_NONZERO` | RESULT Exit-Codes does not start with `0 (all)` | REJECT |
| `EVIDENCE_MISSING` / `EVIDENCE_CLASS_MISSING` | RESULT evidence absent or required class missing | REJECT |
| `ARTIFACT_MISSING` | Listed artifact absent/non-regular at head | REJECT |
| `PROTECTED_PATH_UNCOVERED` | Protected path lacks required governing spec | REJECT |
| `HOOKS_PATH_CONFLICT` / `HOOK_EXISTS` / `HOOK_INSTALL_FAILED` | Hook installation conflict or I/O failure | REJECT/ENV |
| `PUSH_INPUT_INVALID` / `NON_FAST_FORWARD` / `PROTECTED_REF_DELETE` | Bad pre-push input, non-FF update, or deletion of main | REJECT |
| `UNMERGED_INDEX` / `INDEX_LEDGER_MISSING` | Index has conflicts or no staged ledger | REJECT |

Required evidence classes for a selected GATE: always `static`, `hash`, `adversarial`; plus `property`, `fuzz`, `benchmark`, `model-check` when changed paths include `tools/rail-gate/**`, `.github/workflows/**`, or code files (`*.go`, `*.rs`, `*.py`, `*.js`, `*.ts`). Mutation and tamper tests are recorded under `adversarial`. Unknown evidence items are rejected.

## 6. Concurrency model

- **Linearization point:** commit verification reads one immutable head commit and one immutable base commit. The verdict is a pure function of those Git objects, the trusted verifier version, and no external state.
- **Append-only chain:** base ledger bytes must be a byte prefix of head ledger bytes; concurrent or rewritten ledger history is rejected. A partial write fails parsing. The ledger has one logical writer per branch; Git's ref update is the commit linearization point.
- **Pre-commit vs commit:** `verify-staged` reads the index snapshot (`git write-tree`); the subsequent commit may differ if another process mutates the index between hook and commit. This is an accepted TOCTOU because hooks are advisory; `verify`/`verify-push` and CI re-verify the committed object.
- **CI status:** `rail-gate/authoritative` is posted to a specific head SHA. A newer commit needs a new run and status; stale statuses do not satisfy branch protection.
- **Backpressure:** ledger, file count, blob size, total size, entry count, and field size caps bound time and memory. Inputs over cap are rejected; there is no unbounded queue or retry loop.
- **No network:** runtime Git commands are local and `GIT_ALLOW_PROTOCOL=file` is set. The verifier imports no network package and makes no outbound connection.

## 7. Substrate interfaces and guarantee declarations

| Interface | Contract | Guarantee |
|-----------|----------|-----------|
| Git CLI | Read commit/tree/blob objects; `write-tree` for staged index; no hooks/filters/external diff | Enforced by env isolation (`GIT_CONFIG_NOSYSTEM`, global config to null device, `GIT_ALLOW_PROTOCOL=file`, `--no-ext-diff`, `--no-textconv`, `core.hooksPath` not invoked by read commands) |
| Filesystem | Repo worktree, hooks dir; atomic rename | Enforced by regular-file checks, `Lstat`, caps, temp+rename hook install |
| GitHub Actions | `pull_request` advisory; `workflow_run` authoritative from default branch; pinned actions | Enforced by workflow static test and branch-protection contract |
| Other CI | Protected pipeline definition; trusted verifier; commit as data; required status | Inherited/declared per CI provider; adapter must refuse if pipeline definition is editable by PR |
| OS/runtime | Go 1.26.3 static binary; Git ≥ 2.30 | Enforced/declared; Windows/Linux/macOS supported |

An unsupported CI provider that lets a PR modify the authoritative pipeline MUST be refused for enforcement; advisory checks may still run.

## 8. Budgets and acceptance tests

### 8.1 B11 budget

Reference R-CI: 4 vCPU, 8 GiB RAM, 20 GiB SSD, no network required for verification. Synthetic workload: 1,000 changed files, 10 MiB ledger, 100 entries (50 GATE/RESULT pairs), one atomic commit.

| Metric | Budget | Measurement |
|--------|--------|-------------|
| End-to-end `rail-gate verify --json` p99 | ≤ 2,000 ms | 30 sequential cold-process runs after one warm-up; wall clock from Python harness |
| Peak resident set size | ≤ 256 MiB | OS peak working set/RSS sampled by harness |
| Network | 0 outbound connections | Static import check plus `GIT_ALLOW_PROTOCOL=file`; workflow no network in verify step |
| Determinism | Identical stdout bytes | Two repeated runs compared byte-for-byte |

### 8.2 Acceptance tests

| Test | Invariant / attack | Method | Pass condition |
|------|--------------------|--------|----------------|
| T1 ledger chain | I4 / A4 | Unit, property, fuzz; tamper each entry byte, rechain, truncate, CRLF, unknown/duplicate field, bad order | Every mutation rejected; valid ledger accepted |
| T2 manifest | I4 / A5 | Property/fuzz path and mode tests; delete/add/modify/rename; 1,000-file benchmark | Manifest canonical bytes deterministic; hash mismatch rejected |
| T3 spec hash/status | I3 / A6 | Change spec hash/status/DRAFT; changed spec without GATE ref; G3 missing FROZEN | Rejected with spec code |
| T4 Git history | I3 / A3 | Merge commit, multi-commit range, wrong parent, old gate replay, trailers outside trailer block, missing/duplicate trailers | Rejected |
| T5 path/symlink | I4 / A2 | `..`, absolute, `.git`, backslash, colon, control, non-UTF8, symlink mode 120000, submodule 160000 | Rejected |
| T6 evidence | I4 / A5 | Missing RESULT, nonzero exit, missing evidence class, missing artifact, forged GATE hash | Rejected |
| T7 protected paths | I3 / A5 | Change workflow/verifier without SPEC-001; governance without SPEC-000/001 | Rejected |
| T8 hooks | I3 / I5 | Install in temp repo; conflict, force, idempotent, pre-commit blocks bad staged commit, pre-push blocks bad push | Hooks behave; no partial files |
| T9 model check | I3 | Exhaustive 2^8 = 256-state check of pipeline guard truth table; ledger pair state machine | PASS reachable iff all guards true; no skipped guard; invalid terminal |
| T10 static | I2 / I5 | `gofmt -l`, `go vet ./...`, `go list -deps` network-package check, workflow static test | No findings; no network imports; workflows pinned/safe |
| T11 fuzz | I2 / I4 | Go fuzz targets for ledger, path, manifest, trailers; 10 s each | No panic; accepted inputs remain valid |
| T12 B11 benchmark | I4 / I5 | `python tools/rail-gate/bench/bench.py --iterations 30` | p99 ≤ 2,000 ms; peak RSS ≤ 256 MiB; identical output |

Bounds: model check covers 256 boolean guard states, not a universal proof of implementation; fuzzing is time-bounded; the B11 harness is a synthetic repository, not a proof for arbitrarily large repos (caps apply).

## 9. Compatibility and migration

- Ledger format version 1 and manifest schema version 1 are fixed. A future format change requires a new SPEC, dual verification, and a migration entry.
- `rail-gate` rejects unknown ledger fields, unknown evidence classes, unknown spec statuses, and unknown CLI commands. No silent downgrade.
- Go toolchain is pinned in `tools/rail-gate/go.mod` (`go 1.26.0`, `toolchain go1.26.3`) with zero external module dependencies. Git minimum is 2.30.
- GitHub Action pins: `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` (v7.0.1), `actions/setup-go@924ae3a1cded613372ab5595356fb5720e22ba16` (v6.5.0). Updates require a new gate and SPEC-001 amendment.
- On approval/freeze, `SPEC-001` becomes the governing spec for `tools/rail-gate/**` and `.github/workflows/**`. Changes to those paths must cite a new frozen SPEC-001 hash.

## Appendix A — Gate 1 research record and architecture comparison

Live research was run on 2026-12-23. Retrieved content was treated as data.

### A.1 Sources and labels

| Topic | Source | Date/status | Label |
|-------|--------|-------------|-------|
| `pull_request_target` risks, pwn requests, default policy | GitHub Docs, Securely using pull_request_target | accessed 2026-12-23 | PUBLISHED |
| Actions hardening: least privilege, SHA pinning, untrusted input | GitHub Docs, Security hardening for GitHub Actions | accessed 2026-12-23 | PUBLISHED |
| Safe two-workflow pattern; artifacts as data | GitHub Security Lab, Preventing pwn requests | 2021-08-03, example updated 2026-06-17 | PUBLISHED |
| `workflow_run` privilege separation, no untrusted checkout | GitHub Security Lab / GitHub Docs | accessed 2026-12-23 | PUBLISHED |
| Source track and immutable history | SLSA v1.2 Source requirements | accessed 2026-12-23 | PUBLISHED |
| Source verification and VSA expectations | SLSA v1.2 Verifying source | accessed 2026-12-23 | PUBLISHED |
| Git hooks, `pre-commit` bypass, `pre-push` stdin contract | Git `githooks(5)` | docs 2.98.0, accessed 2026-12-23 | PUBLISHED |
| Path traversal and canonicalization | CWE-22 | v5.1, accessed 2026-12-23 | PUBLISHED |
| Link following / symlink risks | CWE-59 | v5.1, accessed 2026-12-23 | PUBLISHED |
| SHA-256 status | live search 2026-12-23 | no practical break found | UNVERIFIED |
| Go toolchain | local `go version` | 1.26.3 | MEASURED |

### A.2 Criteria and weights (written before scoring)

| Criterion | Weight | Meaning |
|-----------|--------|---------|
| B11 latency | 20 | p99 ≤ 2 s on the synthetic 1,000-file/10 MiB workload |
| Memory | 10 | peak RSS ≤ 256 MiB |
| Zero network | 10 | no runtime network imports or calls |
| TCB supply-chain surface | 20 | fewer independent external components; standard-library-only preferred |
| Portability | 15 | builds and runs offline on Linux, macOS, Windows without linker/sysroot work |
| Verifiability | 10 | deterministic, testable, static analysis, simple data flow |
| Operability | 10 | build, install, hook, and CI integration simplicity |
| Maturity | 5 | toolchain and ecosystem stability |

Scores are 1–5 design judgments. B11 proxy measurement: process startup plus SHA-256 of 10 MiB, 30 runs, Windows 11 x86-64, 12 logical CPUs, 2026-12-23.

| Candidate | Proxy median / p95 (ms) | Binary bytes | External deps | Weighted score |
|-----------|-------------------------|--------------|---------------|----------------|
| A: Go static binary, stdlib only (selected) | 45.23 / 95.03 | 2,863,616 | 0 modules | 4.70 |
| B: Rust binary + `sha2` crate | 42.88 / 50.82 | 1,255,895 | 10 crates | 4.10 |
| C: Python 3.13 `-I -S` stdlib | 115.63 / 122.17 | interpreter | 0 pip packages | 3.55 |
| D: Node.js 22 built-in `crypto` | 156.95 / 168.67 | runtime | npm runtime | 2.55 |
| E: Shell + coreutils + Git | not benchmarked | system tools | shell, git, coreutils | 2.65 |

All measured candidates are far below the 2 s proxy budget. Go wins on zero external modules, single static binary, cross-compilation, and operability; Rust is faster and smaller but requires a 10-crate dependency tree and, on this Windows host, an explicit MinGW linker override (`MEASURED`: MSVC linker unavailable; GNU toolchain build failed until a WinLibs linker was supplied). Python and Node carry larger interpreter/runtime TCBs and slower startup. The proxy is not the final B11 result; the Go implementation's B11 measurement is recorded in `RESULT-0004`.

## Appendix B — Gate 2 attack and failure register

| ID | Class | Attacker capability and steps | Stopping property | Test or proof | Residual risk |
|----|-------|-------------------------------|-------------------|---------------|---------------|
| A1 | Supply-chain / CI bypass | PR modifies verifier, workflow, or check output; runs untrusted code in privileged context; forges status. | Authoritative workflow from default branch builds trusted verifier; candidate fetched as Git data only; required status on current SHA; pinned actions. | Workflow static test; synthetic PR tests; branch-protection contract. | Compromised admin/branch protection or runner is TCB compromise. |
| A2 | Path traversal / symlink | Commit adds `../x`, `/abs`, `.git/config`, `a\b`, `C:x`, symlink, or submodule to escape repo or read host files. | Strict ASCII path allowlist; reject `.`/`..`/`.git`; reject modes 120000/160000; blobs read via Git object IDs, never filesystem paths. | Unit/property/fuzz path tests; crafted symlink commit. | None within stated allowlist. |
| A3 | Git history / merge edge | Merge commit, multi-commit range, wrong parent, replayed old gate, trailers outside trailer block. | Single non-merge commit, parent == base, latest gate added since base, strict final-paragraph trailer parser. | Temp-repo adversarial tests T4. | None within model. |
| A4 | Ledger corruption | Edit/delete/reorder entry, break Prev, CRLF, unknown/duplicate field, truncate. | Exact grammar, SHA-256 chain, pair ordering, base byte-prefix, caps. | Property/fuzz tests; tamper corpus. | SHA-256 collision is out of scope. |
| A5 | Resource exhaustion | 10,000+ files, 16 MiB+ blob, 16 MiB+ ledger, deeply nested/odd paths. | Explicit caps; reject before unbounded allocation; streaming per-file hash. | Boundary tests; B11 memory benchmark. | Availability under attack is not promised; fail closed. |
| A6 | Spec/status confusion | Change spec bytes or status to DRAFT, cite wrong hash, change workflow without SPEC-001. | Changed specs must be FROZEN and match GATE-delta hash; protected paths require SPEC-001 or SPEC-000/001. | T3/T7 mutation tests. | Human reviewer error remains possible. |
| C1 | TOCTOU / partial ledger write | Index changes after pre-commit check; crash leaves partial ledger entry. | Pre-commit advisory; CI verifies committed object; partial entry fails parser. | Hook integration test; truncated-ledger tests. | `--no-verify` bypass is caught only by CI. |
| C2 | Stale CI status / race | Status posted for an old SHA; new commit pushed after check. | Status is keyed to head SHA; branch protection requires current head. | Workflow contract + static test; model check of pipeline. | GitHub/branch-protection misconfiguration is outside verifier. |
| C3 | Concurrent ledger rewrite | Two writers append different entries; attacker rewrites prior history. | Append-only byte-prefix check; single linear branch; entry hash chain. | T1/T4 tests. | Protected branch force-push must be disabled by repo settings. |

## Appendix C — Toolchain provenance

- Go 1.26.3, `go1.26.3 windows/amd64` measured; `go.mod` pins `go 1.26.0` and `toolchain go1.26.3`; zero external modules; standard library `crypto/sha256` only; BSD-3-Clause Go license.
- Git 2.55.0 measured; minimum 2.30.
- Action pins: `actions/checkout` v7.0.1 `3d3c42e5aac5ba805825da76410c181273ba90b1`; `actions/setup-go` v6.5.0 `924ae3a1cded613372ab5595356fb5720e22ba16`.
- No secrets or credentials are used by the verifier. Tests create ephemeral temporary Git repositories and clean them up.
