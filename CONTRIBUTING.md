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

## License headers

Source and configuration files require the two-line SPDX header from
`specs/SPEC-004.md` section 3.3:

- `core/**`: `AGPL-3.0-only`
- everything else in the matrix: `Apache-2.0`

Do not modify canonical license texts, frozen specs, or the gate ledger except
through a new gate and explicit amendment.

## Local checks

```sh
(cd core && gofmt -l . && go vet ./... && go test ./...)
(cd tools/rail-gate && go test ./...)
(cd tools/release-check && go test ./... && go run . license --repo ../.. && go run . workflows --repo ../.. && go run . ruleset --repo ../..)
(cd packages/rust/rail-wire && cargo test --locked && cargo publish --dry-run --locked)
(cd packages/npm/rail-wire && npm test && npm pack --dry-run)
```

Differential performance: run `rail-bench decision` for the base and your
change with identical flags and compare with
`rail-release-check benchdiff --baseline <files> --candidate <files>`.
Allocation increases and latency or throughput regressions fail the gate.

## Pull requests

Use `.github/PULL_REQUEST_TEMPLATE.md`. Describe what changed, what was proven
or measured, what remains unverified, and residual risks. Never include
credentials or private data. Security issues go through `SECURITY.md`, not a
public pull request.
