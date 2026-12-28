# SPEC-030 — Final Pre-Push Cleanup and Brutal Enterprise Verification

- **Spec ID:** SPEC-030
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-28
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1); `specs/SPEC-009.md` — `sha256:d7cf627c2ece808ed86c85047946ebbebcdeab170930a9d2f55bd8d27822459d`, FROZEN (v1.0.0); `specs/SPEC-025.md` — `sha256:cab6d4f9fb85cbcc82d9a7883295881f24764ce144974444fe85942868013612`, FROZEN (v1.0.0); `specs/SPEC-026.md` — `sha256:c57e2d0b15191d932bc14b4ef995b26d8b651b60d006f0b5ebd899cdacf6fd61`, FROZEN (v1.0.0); `specs/SPEC-027.md` — `sha256:62662c312e5110634ca3269a7154487f6a2659a4df044173873f0ecac4828506`, FROZEN (v1.0.0); `specs/SPEC-028.md` — `sha256:cc8785cbc57d4b216785eb390098e5895a658680d04fb1de677ee58b6a6c34a7`, FROZEN (v1.0.0); `specs/SPEC-029.md` — `sha256:43d0746c2ad3ec2d0d76665f3a4a7962d6646815f4d12aad44866dfc2273e69d`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-28 in `GATE-0036`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope.**

1. Clean branch rename and active documentation hygiene:
   - The local active branch MUST be named `release/v0.2.0` (renamed from
     `feat/frontier-2027-v2` without history rewrite).
   - `SECURITY.md` MUST state the supported row exactly as:
     `| 0.2.x | **Supported** — active release line (v0.2.0 on release/v0.2.0, targeting main). |`
   - Zero active user-facing files (`README.md`, `SECURITY.md`,
     `CONTRIBUTING.md`, `CHANGELOG.md`, `ROADMAP.md`, `LICENSING.md`,
     `SKILL.md`, `docs/*.md`, `deploy/**`, `scripts/**`, `core/**`,
     `cmd/**`, `packages/**`) MUST contain the superseded branch token
     `frontier-2027`; frozen historical specs (`specs/SPEC-000.md` through
     `specs/SPEC-029.md`) and existing `specs/gates/LEDGER.md` entries MUST NOT
     be modified.
   - Zero untracked files, zero stray `.exe`/temporary artifacts, zero CRLF
     tracked text files (`git ls-files --eol`), and zero broken relative links
     across all Markdown files.
2. Brutal multi-layer enterprise verification at the final commit:
   - Go: `gofmt -l` empty; `go vet ./...` zero issues; `go test -race -count=1
     ./...` passing for `core`, `cmd/rail`, `tools/rail-gate`, and
     `tools/release-check`; benchmarks `BenchmarkVelocityEvaluate` (< 1 us/op,
     0 allocs), `BenchmarkEgressGuardPatterns` (< 2 us/op, 0 allocs), and
     `BenchmarkVerifyReceiptCLI` recorded.
   - Rust: `cargo clippy --all-targets -- -D warnings` zero warnings and
     `cargo test --locked` passing for `rail-wire`, `rail-verify`, `rail-sdk`.
   - Node.js: `npm test` passing for `@rail-fabric/rail-wire` and
     `@rail-fabric/sdk`.
   - Python: `pytest` and `unittest` passing for `packages/python`.
   - Conformance: `scripts/conformance.ps1` passing for `phase1.json` through
     `phase4.json` across Go, Rust, Node.js, and Python.
   - E2E: `tools/blackbox/e2e_v020_drill.ps1` (and `.sh`) passing all 11
     lifecycle stages.
   - Blackbox: `tools/blackbox/gateway_seal.sh` passing (Linux sandbox probe
     remains host-dependent on Windows).
   - Supply chain: `release-check license` 100% SPDX and Apache-2.0 vs
     AGPL-3.0-only boundary; `release-check package`, `release-check
     workflows`, and `release-check ruleset` passing.
3. Ledger seal: freeze `SPEC-030`, seal `GATE-0036` and `RESULT-036` with
   manifest SHA-256, pass `rail-gate verify` and `rail-gate verify-range`, and
   create one SSH-signed DCO commit (`git commit -S -s`) on `release/v0.2.0`.

**Non-goals / hard stops.** No push, tag, hosted CI trigger, merge to `main`,
or package registry publication. `main` MUST remain untouched at `89021f0`
(`0.1.4`). Frozen specs `SPEC-000`–`SPEC-029` and past ledger entries MUST
remain byte-identical. Live Linux sandbox probe remains a CI/host-dependent
verification step documented for the human-approved release.

## 2. Decisions and alternatives

| Decision | Alternatives considered | Why selected |
|----------|-------------------------|--------------|
| Rename branch in place (`git branch -m`) | Create new branch from HEAD; leave old name | Preserves the complete gate history and SSH-signed commits while removing the superseded branch token from active context. |
| Exact SECURITY.md row text from contract | Keep descriptive parenthetical; add footnote | Contract requires exact row text; exact text keeps docs deterministic and auditable. |
| Leave frozen specs/ledger untouched | Rewrite historical branch mentions | Immutable ledger discipline forbids editing frozen specs or past entries; historical mentions are evidence, not active guidance. |
| Add automated hygiene regression test | Manual grep only | A test prevents reintroduction of the superseded token or stale SECURITY row without relying on one-off commands. |
| Re-run all verification layers at the final commit | Reuse GATE-0035 results | Final gate must bind evidence to the exact commit being pushed. |
| No version bump | Bump to 0.2.1 | Cleanup changes no shipped behavior or API; `0.2.0` remains the release target. |

## 3. Requirements

- Active branch MUST be `release/v0.2.0` at the `GATE-0036` commit.
- `SECURITY.md` 0.2.x row MUST match the contract text exactly.
- No active file outside frozen `specs/SPEC-000.md`–`specs/SPEC-029.md` and
  `specs/gates/LEDGER.md` history may contain `frontier-2027`.
- Working tree MUST be clean; no untracked files; no CRLF in tracked files;
  no broken relative Markdown links.
- Every verification layer in section 1 MUST pass at the final commit; any
  failure MUST be fixed and re-run before sealing `GATE-0036`.
- The `GATE-0036` commit MUST be SSH-signed, DCO-signed, include
  `Rail-Change`, `Rail-Gate`, and `Rail-CLA` trailers, and leave `main` at
  `89021f0`.

## 4. Adversarial analysis

- **A1 — Active doc still references superseded branch.** Stopping property:
  repository-wide scan over active paths returns zero matches, and
  `TestReleaseHygieneV020` fails if the token or a stale SECURITY row
  reappears.
- **A2 — Frozen history accidentally rewritten.** Stopping property:
  `SPEC-000`–`SPEC-029` hashes unchanged in `G3 spec`; `git diff` against
  `a02cbab` shows no changes under `specs/SPEC-0*.md` or prior ledger entries;
  `rail-gate verify-range` over the full range passes.
- **A3 — Verification reused from a prior commit.** Stopping property: every
  layer re-executed after the cleanup edits at the exact staged tree;
  timings/exit codes recorded in `RESULT-036`.
- **A4 — Hidden race or flaky cross-language failure masked by parallel load.**
  Stopping property: Go race suites run sequentially; Node/Python/Rust tests
  run without concurrent race load; conformance and E2E re-run cleanly after.
- **A5 — Stray artifacts or CRLF drift.** Stopping property: `git status`
  clean, `git ls-files --eol` no CRLF, artifact scan empty, Markdown link
  checker over all `.md` files returns empty.
- **A6 — Release boundary violation.** Stopping property: no push/tag/publish
  command executed; `git rev-parse main` equals `89021f0`; commit only on
  `release/v0.2.0`.

## 5. Acceptance evidence and release checklist

- `SPEC-030` frozen, `GATE-0036`/`RESULT-036` sealed with manifest hash and
  SSH-signed DCO commit on `release/v0.2.0`; SPDX count recorded in
  `RESULT-036`.
- Go race suites, Rust clippy/tests, Node tests, Python pytest/unittest,
  `scripts/conformance.ps1`, `e2e_v020_drill.ps1`, `gateway_seal.sh`,
  `release-check license/package/workflows/ruleset`, `rail-gate verify` and
  `verify-range` PASS.
- Human-approved release steps (not executed here):
  1. `git push -u origin release/v0.2.0`
  2. Open PR `release/v0.2.0` -> `main` and wait for live `ubuntu-24.04` CI,
     including the Linux namespace/seccomp sandbox probe in
     `gateway_seal.sh`, to pass.
  3. After protected review/merge, tag signed `v0.2.0` and let the protected
     release workflow publish binaries, SBOM, provenance, crates, and npm
     packages.
