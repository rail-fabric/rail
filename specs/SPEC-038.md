# SPEC-038 — Atomic GitHub Immutable Release Publishing and `0.2.1` Version Alignment

- **Spec ID:** SPEC-038
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-28
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-001.md` — `sha256:c513e5894a4ea9b573a8630dcf106a9b546cd18b5975b30e38ddd499c1691773`, FROZEN (v1.0.0); `specs/SPEC-029.md` — `sha256:43d0746c2ad3ec2d0d76665f3a4a7962d6646815f4d12aad44866dfc2273e69d`, FROZEN (v1.0.0); `specs/SPEC-030.md` — `sha256:e90b41ca50f7cb506fd34fce2cb4cedb1de0a3c501da6600fb08de7d4e134f99`, FROZEN (v1.0.0); `specs/SPEC-037.md` — `sha256:8e1322b251c5d8adc443bf982edc30ac435f761892da26bbe2a1a488b913eaf1`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-28 in `GATE-0044`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope.**

1. Atomic release publication for GitHub Immutable Releases
   (`.github/workflows/release-publish.yml`, `release-binaries` job):
   - The job MUST create the GitHub Release in draft state with
     `gh release create "$GITHUB_REF_NAME" --draft --verify-tag --title "Rail $GITHUB_REF_NAME" --notes ...`.
   - It MUST refuse to modify an already existing release (immutable releases
     cannot accept new assets after publication).
   - It MUST upload all six OS/arch archives (`linux/amd64`, `linux/arm64`,
     `darwin/amd64`, `darwin/arm64`, `windows/amd64`, `windows/arm64`),
     `SHA256SUMS.txt`, and CycloneDX `bom.json` while the release is still a
     draft, after build-provenance attestation succeeds.
   - Only after all uploads and provenance attestations succeed MUST it publish
     with `gh release edit "$GITHUB_REF_NAME" --draft=false`, locking the
     immutable release as the final step.
2. Version bump from `0.2.0` to `0.2.1` across all manifests and active
   references: Go `core.Version` and CLI usage banner; Rust `Cargo.toml` and
   `Cargo.lock` for `rail-wire`, `rail-verify`, `rail-sdk`; Node
   `packages/npm/rail-wire/package.json` and `packages/npm/sdk/package.json`;
   Python `pyproject.toml` and `__version__`; Helm `Chart.yaml`
   (`version`/`appVersion`), `values.yaml`, and Kustomize image; installer
   default; workflow artifact names and CI drill label; active docs
   (`README.md`, `SECURITY.md`, `SKILL.md`, `docs/ARCHITECTURE.md`,
   `docs/DEPLOYMENT.md`); E2E drill version assertion; and a `## [0.2.1]`
   entry in `CHANGELOG.md` noting atomic Immutable Release publishing.
   Version-alignment test assertions MUST expect `0.2.1`; frozen historical
   specs/ledger entries and historical `0.2.0` changelog text MUST NOT change.
3. Governance guard (`tools/release-check/workflows.go` and tests):
   `release-check workflows` MUST reject a `release-publish.yml` that lacks a
   `gh release create ... --draft` step or a `gh release edit ... --draft=false`
   publish step.
4. Verification and ledger seal: `gofmt -l .`, `go vet ./...`, Go `-race` tests
   on `./cmd/rail/...` and `./tools/release-check/...`, Rust `cargo fmt --all
   -- --check` / `clippy` / `test`, Node `npm test`, Python `pytest`,
   `release-check workflows/license/package/ruleset`, `rail-gate
   verify`/`verify-range`, and one SSH-signed DCO commit on `release/v0.2.1`
   branched from `main` (`9f8e546`).

**Non-goals / hard stops.** No changes to frozen `SPEC-000`–`SPEC-037` or prior
ledger entries; no push, tag, hosted CI trigger, merge to `main`, or package
publication; `main` MUST remain `9f8e546`; `v0.2.0` tag is retired by GitHub
Immutable Releases and MUST NOT be reused.

## 2. Decisions and alternatives

| Decision | Alternatives considered | Why selected |
|----------|-------------------------|--------------|
| Draft release → upload assets → `gh release edit --draft=false` | Publish immediately then upload; disable immutability; attach assets at create time | GitHub Immutable Releases reject asset uploads after publication; creating in draft allows all uploads/attestations before the release is locked. |
| Refuse to modify an existing release | Reuse existing release with `--clobber` | An existing release may already be immutable; failing fast avoids a confusing 422 and prevents partial asset replacement. |
| Bump all manifests to `0.2.1` | Re-tag `v0.2.0`; keep `0.2.0` manifests | The `v0.2.0` tag is permanently retired and cannot be reused; a new patch version keeps artifact names, SBOM, and package manifests aligned. |
| Enforce draft/publish steps in `release-check workflows` | Rely on review only | A workflow regression would silently reintroduce the immutable-release 422 failure at tag time; regex checks plus mutation tests make it deterministic. |
| Keep historical `0.2.0` changelog/spec text | Rewrite history to `0.2.1` | Frozen specs, prior ledger entries, and historical release notes are immutable audit evidence. |

## 3. Requirements

- `release-publish.yml` MUST contain a `gh release create` invocation with
  `--draft` and a final `gh release edit ... --draft=false` invocation after
  `gh release upload` of all six archives, `SHA256SUMS.txt`, and `bom.json`.
- Artifact names in `release-publish.yml` (`rail-wire-0.2.1.crate`,
  `rail-verify-0.2.1.crate`, `rail-sdk-0.2.1.crate`,
  `rail-fabric-rail-wire-0.2.1.tgz`, `rail-fabric-sdk-0.2.1.tgz`) MUST match
  the bumped package manifests.
- `TestVersionAlignmentV020` and E2E drill assertions MUST expect `0.2.1`;
  `TestReleaseHygieneV020` MUST expect the updated `SECURITY.md` support row.
- `release-check workflows` MUST reject mutations that remove `--draft` from
  release creation or `--draft=false` from release publication.
- The `GATE-0044` commit MUST be SSH-signed, DCO-signed, include
  `Rail-Change`, `Rail-Gate`, and `Rail-CLA` trailers, and leave `main` at
  `9f8e546`.

## 4. Adversarial analysis

- **A1 — Immutable release rejects asset upload.** Stopping property: release
  is created with `--draft`; all uploads and attestations precede
  `gh release edit --draft=false`; an existing release causes an immediate
  failure instead of mutation.
- **A2 — Version drift across languages/packages.** Stopping property:
  `TestVersionAlignmentV020` checks Go, Rust manifests+locks, Node, Python,
  Helm, installer, README/SKILL links; `release-check package` dry-run and
  `cmd/rail` tests pass with `0.2.1`; E2E drill asserts `rail version=0.2.1`.
- **A3 — Workflow regression removes draft/publish ordering.** Stopping
  property: `release-check workflows` enforces the draft-create and
  `--draft=false` publish regexes, and mutation tests for `draft`/`publish`
  are rejected with `WORKFLOW_RELEASE_DRAFT_MISSING` and
  `WORKFLOW_RELEASE_IMMUTABLE_PUBLISH_MISSING`.
- **A4 — Frozen history or ledger rewritten.** Stopping property:
  `git diff 9f8e546` over `SPEC-000`–`SPEC-037` and prior ledger entries is
  empty; `rail-gate verify`/`verify-range` PASS; `main` stays `9f8e546`.
- **A5 — Release boundary violated.** Stopping property: no push/tag/CI/publish
  executed; single SSH-signed DCO commit on `release/v0.2.1`; clean tree.

## 5. Acceptance evidence and release checklist

- `SPEC-038` frozen, `GATE-0044`/`RESULT-044` sealed with manifest hash and
  SSH-signed DCO commit on `release/v0.2.1`; SPDX count recorded in
  `RESULT-044`.
- Evidence: Go `gofmt`/`vet`/`-race` (`cmd/rail`, `tools/release-check`),
  Rust fmt/clippy/test, Node `npm test`, Python `pytest`, `release-check`
  workflows/license/package/ruleset, `rail-gate verify`/`verify-range`.
- Human-approved next step (not executed here): push `release/v0.2.1`, tag
  `v0.2.1` after CI, and verify the draft-then-publish immutable release flow.
