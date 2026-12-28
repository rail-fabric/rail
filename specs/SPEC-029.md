# SPEC-029 — Final Enterprise Audit and `v0.2.0` Release Readiness

- **Spec ID:** SPEC-029
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-27
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1); `specs/SPEC-009.md` — `sha256:d7cf627c2ece808ed86c85047946ebbebcdeab170930a9d2f55bd8d27822459d`, FROZEN (v1.0.0); `specs/SPEC-025.md` — `sha256:cab6d4f9fb85cbcc82d9a7883295881f24764ce144974444fe85942868013612`, FROZEN (v1.0.0); `specs/SPEC-026.md` — `sha256:c57e2d0b15191d932bc14b4ef995b26d8b651b60d006f0b5ebd899cdacf6fd61`, FROZEN (v1.0.0); `specs/SPEC-027.md` — `sha256:62662c312e5110634ca3269a7154487f6a2659a4df044173873f0ecac4828506`, FROZEN (v1.0.0); `specs/SPEC-028.md` — `sha256:cc8785cbc57d4b216785eb390098e5895a658680d04fb1de677ee58b6a6c34a7`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-27 in `GATE-0035`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope.**

1. Repository structure, governance docs, and agent skill audit:
   - `SECURITY.md` MUST state supported versions `0.2.x` (0.1.x unsupported),
     GitHub private vulnerability reporting, and cryptographic disclosure
     expectations (no early exploit disclosure, no real secrets/signatures,
     hybrid downgrade reports in scope, fail-closed expectations).
   - `CONTRIBUTING.md` MUST state DCO `Signed-off-by`, SPDX header rules,
     the Apache-2.0 vs AGPL-3.0-only import boundary, conformance test
     instructions, and gate trailers.
   - Both MUST be linked from `README.md`.
   - `SKILL.md` at the repository root MUST document every `v0.2.0` command
     (`rail version`, `rail doctor`, `rail exec --sandbox`, `rail policy
     test`/`diff`, `rail escrow list|poll|approve|veto`, `rail circuit
     status|reset`, `rail lease delegate`, `rail recover`, `rail audit query`,
     `rail serve --webhook-url --metrics-addr`, verification and selftest
     commands), exit codes `0/1/2/3`, and fail-closed rules exactly matching
     the compiled CLI and `docs/CLI.md`.
   - No stray temporary files, build artifacts in tracked paths, dead links in
     `README.md`/`docs/*.md`, or CRLF line endings in tracked text files.
2. Canonical `0.2.0` version alignment:
   - Go CLI/core (`core.Version`, `rail version` outputs `0.2.0`).
   - Rust crates `rail-sdk`, `rail-verify`, `rail-wire` (`Cargo.toml` and
     `Cargo.lock` own entries).
   - Node packages `@rail-fabric/rail-wire` and `@rail-fabric/sdk`
     (`package.json`).
   - Python `packages/python/pyproject.toml` and `rail_agent.__version__`.
   - Helm `Chart.yaml` `version: 0.2.0`, `appVersion: "0.2.0"`, values image
     tag `0.2.0`; installer default `0.2.0`; release workflow artifact names;
     `CHANGELOG.md` finalized `## [0.2.0]`; README/architecture current
     package versions; historical `0.1.4`/`GATE-0026` references preserved.
   - `rail-release-check package` MUST pass with zero version mismatches.
3. Static analysis, linter, and supply-chain hygiene:
   - `gofmt -l` empty, `go vet ./...` zero issues across all Go modules.
   - `cargo clippy --all-targets -- -D warnings` zero warnings and
     `cargo test --locked` passing for all three crates.
   - Node `npm test` and Python `pytest` passing.
   - All `.github/workflows/*.yml` and `deploy/**/*.yaml` syntax validated;
     workflows pinned actions/least permissions via `release-check workflows`;
     deploy manifests non-root/read-only/drop-ALL/`failure_mode_allow: false`.
   - `release-check license` 100% SPDX coverage and Apache/AGPL boundary.
4. Automated enterprise lifecycle drill `tools/blackbox/e2e_v020_drill.sh` and
   `.ps1` wired into CI, covering all 11 stages in one pipeline:
   1. `rail init` + `rail doctor --json` healthy (substrate/clock/keys/config).
   2. `rail policy test` passes and `rail policy diff` detects a rule change.
   3. `rail lease delegate` root + attenuated child; over-budget fails exit 2.
   4. Authorized `rail exec` exit 0; hybrid receipt verified offline by Go,
      Rust, Node.js, and Python with identical root; streaming RFC 9530
      `Content-Digest` verified on a >64 KiB egress body.
   5. Compact `Rail-Receipt-Ref` <=256 bytes, `/.well-known/rail-receipt/<id>`
      fetch digest/id match, private-IP pointer origin denied.
   6. Escrow CLI exit 2, serve ticket `rail escrow veto` blocks release, and
      second ticket auto-releases to signed `AUTO_RELEASED` clearing receipt.
   7. Velocity window trip (`VELOCITY_TRIPPED`), `rail circuit status`, reset,
      and post-reset allow; metrics expose `rail_velocity_trips_total`.
   8. Egress guard blocks deny-pattern and oversize bodies (`EGRESS_GUARD_BLOCKED`,
      zero upstream calls) and scrubs canary from upstream error response.
   9. Webhook receiver captures `ESCROW_REQUIRED`, `ESCROW_VETOED`,
      `ESCROW_AUTO_RELEASED`, `VELOCITY_TRIPPED`, `EGRESS_GUARD_BLOCKED`,
      `LEASE_DELEGATED` with valid `v1` HMAC-SHA256 + Ed25519 signatures.
   10. `rail audit query --json` returns structured ALLOW/DENY records.
   11. Truncated WAL tail detected by `rail recover --dry-run` (exit 1),
       repaired by `--repair-tail` (exit 0), intact receipt verifies, 1-byte
       tampered receipt fails closed (exit 2).
5. Final verification suite: `scripts/conformance.ps1`, Go `-race` suites for
   `cmd/rail`, `core/...`, `rail-gate`, `release-check`,
   `tools/blackbox/gateway_seal.sh`, `release-check package`, `release-check
   license`, and `rail-gate verify-range`.

**Non-goals / hard stops.** No push, tag, hosted CI trigger, merge to `main`,
or package registry publication. `main` MUST remain untouched at `89021f0`
(`0.1.4`). Live Linux sandbox probe remains a CI/host-dependent verification
step documented in the release checklist.

## 2. Decisions and alternatives

| Decision | Alternatives considered | Why selected |
|----------|-------------------------|--------------|
| Root `SKILL.md` with `.gitignore` negation | Leave ignored/absent; put under `docs/` | Task requires canonical `SKILL.md`; root placement is discoverable by agents and tracked explicitly via `!SKILL.md`. |
| `rail version` prints bare `0.2.0` | `rail version 0.2.0`; JSON only | Matches the contract literally while remaining script-friendly. |
| Python `pyproject.toml` with setuptools module | No packaging manifest; setup.py | Provides canonical `0.2.0` manifest with zero runtime dependencies and stdlib-only module. |
| Separate tailored serve workspaces per drill stage | One shared serve workspace | Isolates escrow/velocity/guard policies so stages cannot interfere; still one continuous script/process lifecycle. |
| Python offline verifier implements Ed25519 + CBOR + RFC 9162 root | Shell out to `rail verify`; skip Python | Proves independent cross-language Ed25519/Merkle parity in stdlib Python; ML-DSA remains verified by Go/Rust/Node. |
| PowerShell drill delegates to Git Bash harness | Duplicate 11 stages in PowerShell | Guarantees identical behavior across Windows and Linux while providing the required `.ps1` entry point. |
| Version bump without package publication | Publish 0.2.0 | Hard stop forbids push/tag/CI/publish; manifests are release-ready for the human-approved cut. |

## 3. Requirements

- Version manifests MUST all report `0.2.0` and `rail version` MUST print
  exactly `0.2.0`.
- Governance docs MUST be concise, accurate, linked from README, and free of
  dead links; `SKILL.md` flags/commands MUST match the compiled CLI.
- No new clippy/go vet/gofmt/test failures; no new unpinned GitHub actions or
  elevated workflow permissions.
- E2E drill MUST exit non-zero on any stage failure, clean up child processes
  and temporary workspaces, and leave the repository tree clean.
- The `GATE-0035` commit MUST be SSH-signed, DCO-signed, include
  `Rail-Change`, `Rail-Gate`, and `Rail-CLA` trailers, and leave `main` at
  `89021f0`.

## 4. Adversarial analysis

- **A1 — Version drift between manifests.** Stopping property:
  `TestVersionAlignmentV020` checks Go, Rust manifests/locks, Node package.json,
  Python pyproject, Helm, installer, README/SKILL links; `release-check
  package` dry-runs all packages.
- **A2 — Stale CLI/SKILL flags.** Stopping property: CLI `usage()` and each
  subcommand help were regenerated from the compiled binary; `SKILL.md` lists
  the same commands/flags; `TestVersionAlignmentV020` asserts required
  commands.
- **A3 — Hidden lint/type/supply-chain defects.** Stopping property:
  `gofmt`, `go vet`, `cargo clippy --all-targets -- -D warnings`, `cargo test
  --locked`, Node/Python tests, YAML syntax validation, workflow/ruleset/
  license checks all run and pass.
- **A4 — E2E stage false positive (e.g., veto race, no auto-release).**
  Stopping property: veto workspace uses a 5s release delay so veto wins
  deterministically; auto-release workspace uses 150ms with polling; tests
  assert ticket states, receipts, upstream call counts, and signatures.
- **A5 — Cross-language verifier disagreement.** Stopping property: Go, Rust,
  Node, and Python receipt roots must be byte-identical; conformance suite
  checks phase1-phase4 vectors across all four languages.
- **A6 — Stray build artifacts or CRLF drift.** Stopping property: scan for
  tracked CRLF (0), ignored stray `.exe`/root `node_modules` removed, dead link
  checker returns empty, `git status` clean.
- **A7 — Release boundary violation.** Stopping property: no push/tag/publish
  commands executed; `main` verified at `89021f0`; commit only on
  `feat/frontier-2027-v2`.

## 5. Acceptance evidence and release checklist

- `SPEC-029` frozen, `GATE-0035`/`RESULT-035` sealed with manifest hash and
  SSH-signed DCO commit; SPDX count recorded in RESULT-035.
- `scripts/conformance.ps1` PASS across Go/Rust/Node/Python.
- E2E drill 11/11 stages PASS on the compiled binary.
- Go race suites, `gateway_seal.sh`, `release-check package/license`,
  `rail-gate verify-range` PASS.
- Human-approved release steps (not executed here):
  1. Review and push `feat/frontier-2027-v2` to GitHub.
  2. Open/merge PR to `main` through protected review and merge queue.
  3. Confirm live `ubuntu-24.04` CI green, including the Linux
     namespace/seccomp sandbox probe in `gateway_seal.sh`.
  4. Tag signed `v0.2.0` and let the protected release workflow publish
     binaries, SBOM, provenance, crates, and npm packages.
