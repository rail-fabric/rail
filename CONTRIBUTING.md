# Contributing to Rail

## Ground rules

- Read `specs/SPEC-000.md`, `specs/SPEC-001.md`, and `specs/gates/LEDGER.md`
  before proposing changes. Rail uses a four-gate protocol: live research,
  adversarial falsification, spec-first freeze, and zero-stub proof.
- Work on a branch and open a pull request against `main`. `main` is protected
  by code-owner review, linear history, a merge queue, and required checks.
- Keep changes small and atomic. Each commit must be a single commit whose
  parent is the base for `rail-gate` verification; multi-commit pull requests
  fail the merge-group gate.
- Do not create standalone audit report markdown files. Deliver audit reports
  in the pull request or chat; specifications and the gate ledger are durable
  artifacts.

## Contributor terms

1. **DCO:** every commit must be signed off:
   `git commit -s -m "..."` adds `Signed-off-by: Name <email>` matching the
   commit author email. The full text is in `DCO.txt`.
2. **CLA for core:** any commit that changes `core/**` must also contain the
   trailer `Rail-CLA: v1`, accepting `CLA.md` version 1.0. Example:

   ```
   fix(core): correct receipt frame validation

   Signed-off-by: Your Name <you@example.com>
   Rail-CLA: v1
   Rail-Change: RAIL-EXAMPLE-0001
   Rail-Gate: GATE-0009
   ```

3. **Gate trailers:** non-bootstrap commits need `Rail-Change` and `Rail-Gate`
   trailers matching `specs/gates/LEDGER.md`. Run `rail-gate verify-staged`
   before committing and `rail-gate verify` after.
4. **Signed commits:** maintainers use SSH-signed commits
   (`git commit -S -s`). Never commit unsigned.

## License headers and open-core boundary

Source and configuration files require the exact two-line SPDX header from
`specs/SPEC-004.md` section 3.3 (checked by `rail-release-check license`):

- `core/**`: `AGPL-3.0-only`
- everything else in the matrix (`cmd/**`, `tools/**`, `packages/**`,
  `scripts/**`, `deploy/**`): `Apache-2.0`

**Apache-2.0 vs AGPL-3.0-only import boundary:** `Apache-2.0` components
(`packages/**`, `tools/**`, SDKs, wire codecs, specs) MUST NOT import, depend
on, link, or copy `AGPL-3.0-only` core code. `cmd/rail` is the combined
binary and may import `rail/core` because the binary is distributed under
`AGPL-3.0-only`. Any cross-boundary change that would require an Apache
component to depend on AGPL code is rejected; keep shared wire logic in the
frozen specs and permissive SDK modules.

Do not modify canonical license texts, frozen specs, or the gate ledger except
through a new gate and explicit amendment. Every new `.go`, `.rs`, `.js`,
`.ts`, `.py`, `.sh`, `.yml`, or `.yaml` file needs the SPDX header on its
first two lines (after any shebang).

## Local checks and conformance tests

```sh
# Go static checks and race tests
for mod in core cmd/rail tools/rail-gate tools/release-check; do
  (cd "$mod" && test -z "$(gofmt -l .)" && go vet ./... && go test -race ./... -count=1)
done

# Rust, Node.js, Python, and cross-language golden vectors
(cd packages/rust/rail-wire && cargo test --locked && cargo clippy --all-targets -- -D warnings)
(cd packages/rust/rail-verify && cargo test --locked && cargo clippy --all-targets -- -D warnings)
(cd packages/rust/rail-sdk && cargo test --locked && cargo clippy --all-targets -- -D warnings)
(cd packages/npm/rail-wire && npm test)
(cd packages/npm/sdk && npm test)
(cd packages/python && python -m pytest -q && python -m unittest test_conformance_vectors test_rail_agent)

# Unified conformance suite over specs/vectors/phase1..phase4.json
bash scripts/conformance.sh          # Linux/macOS/Git Bash
scripts/conformance.ps1              # Windows PowerShell

# License/SPDX boundary, workflow hardening, ruleset, package dry-runs
(cd tools/release-check && go run . license --repo ../.. && go run . workflows --repo ../.. && go run . ruleset --repo ../.. && go run . package --repo ../..)

# Enterprise end-to-end lifecycle drill
bash tools/blackbox/e2e_v020_drill.sh
```

## Pull requests

Use `.github/PULL_REQUEST_TEMPLATE.md`. Describe what changed, what was proven
or measured, what remains unverified, and residual risks. Never include
credentials or private data. Security issues go through `SECURITY.md`, not a
public pull request.
