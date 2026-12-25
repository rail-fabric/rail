# SPEC-011 — Pre-Publish Documentation Seal and Starter Guidance

- **Spec ID:** SPEC-011
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-25
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-001.md` — `sha256:c513e5894a4ea9b573a8630dcf106a9b546cd18b5975b30e38ddd499c1691773`, FROZEN (v1.0.1); `specs/SPEC-006.md` — `sha256:4a42a468ff4f19738f8534b7db4deb0db3640af77ccf0d40f46bd68a56735b31`, FROZEN (v2.0.1); `specs/SPEC-009.md` — `sha256:d7cf627c2ece808ed86c85047946ebbebcdeab170930a9d2f55bd8d27822459d`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-25 in `GATE-0017`. Any change requires a new gate, an explicit amendment, and a new frozen hash.

## 1. Scope and non-goals

**Scope.** This specification governs the pre-publish documentation seal for the
`0.1.0` package cut and public release:

1. The public `README.md` structure, accuracy requirements, and claim
   boundaries.
2. The `rail init` starter `next` command list, which must produce a verify
   command that succeeds on the workspace `rail init` just created.
3. The exit-code behavior of `rail verify bundle` when `--json` and `--pretty`
   are supplied together.
4. The documentation validator and CLI regression tests that falsify stale or
   misleading documentation.

**Non-goals.**

- No change to frozen `SPEC-000` through `SPEC-010`.
- No change to any wire format, cryptographic construction, policy format,
  receipt format, trust bundle format, proof bundle format, or runtime
  enforcement path.
- No change to workflow files, `.github/rulesets/main.json`, package manifests,
  package versions, or license terms.
- No new runtime dependency in any language.

**Invariants served.** I1 (the quickstart proves zero secret leakage and the
starter guidance never asks a user to expose a secret), I3 (escrow and
approval guidance remains fail-closed), I4 (every quickstart verification step
verifies the hybrid receipt the workspace actually emits), I5 (the public
documentation is accurate across Go, Rust, Node.js, and Python surfaces).

## 2. Threat model delta and assumptions

The threat model is unchanged from `SPEC-000`. The delta is documentation and
starter-guidance integrity:

- **Misleading documentation is a defect.** A reader who follows the README or
  the `rail init` `next` list must obtain the documented result on the
  documented platform. A command that fails on a freshly initialized workspace
  is a defect, not a user error.
- **Overclaiming is a defect.** The README must not claim a certification,
  conformance, benchmark, or CI result that was not observed. Claims are
  labeled `PROVEN`, `MEASURED`, `PUBLISHED`, or `UNVERIFIED`.
- **Discovery naming is factual.** `rail serve` exposes
  `/.well-known/rail-trust-bundle.json` as the signed trust-bundle endpoint
  and `/.well-known/agent-plugin.json` as a Rail discovery metadata document.
  The latter is not a claim of Agent Plugins specification conformance; the
  published Agent Plugins 1.x specification uses `plugin.json` at the plugin
  root, and Rail does not ship a plugin manifest.
- **Assumption:** the reader's shell expands `$(cat FILE)` in the documented
  quickstart. Windows `cmd.exe` users are expected to substitute the file
  contents or use Git Bash/WSL; this matches the existing starter guidance
  style and is stated in the README.

## 3. README accuracy contract

`README.md` MUST contain the following sections in this order:

1. **Overview** — two paragraphs: what Rail is, why untrusted autonomous
   agents need deterministic secretless execution plus cryptographic clearing,
   and the scope of "un-bypassable" relative to the `SPEC-000` threat model.
2. **What Rail Solves and Core Invariants** — a table for `I1`–`I5` with the
   falsification condition summarized and the enforcing component named.
3. **5-Minute Agent and Downstream API Integration** — `rail serve` startup,
   endpoint table (`/mcp`, proxy URL, `/healthz`,
   `/.well-known/rail-trust-bundle.json`, `/.well-known/agent-plugin.json`,
   `/rail/proof/<sequence>`), Python and TypeScript agent client examples, and
   downstream verifier middleware examples for Go, Node.js, and Rust.
4. **60-Second Local Quickstart and CLI Reference** — a runnable quickstart
   using the corrected hybrid verify commands (`--mldsa-pub`), expected
   results, exit codes, and the full CLI command reference.
5. **Architecture and Cross-OS / Hardware Attestation Matrix** — a fenced
   `text` architecture diagram, egress lifecycle, attestation providers, the
   six-target cross-compile matrix, and substrate availability.
6. **Measured Benchmarks and Verification Evidence** — `MEASURED` results with
   environment and date, the GATE-0016 evidence, and the live GitHub CI status
   for the current commit with the observation method and timestamp.
7. **Repository Layout, Dual-Licensing, Security and Contributing** — layout,
   `AGPL-3.0-only` + `Apache-2.0` matrix, `SECURITY.md`, `CONTRIBUTING.md`,
   and the gate ledger.

**Formatting rules.**

- Every command block, code sample, diagram, and output sample uses a fenced
  Markdown code block with a language tag (`bash`, `sh`, `text`, `python`,
  `typescript`, `rust`, `go`, `json`, `toml`, `markdown`).
- No inline backtick command is presented as a multi-line runnable block.
- Every CLI command and flag shown in the README must exist in the built
  binary. The quickstart commands must be executed verbatim in a temporary
  workspace during Gate 4.
- The README MUST NOT contain: SLSA level claims, SOC 2 or ISO 42001
  certification claims, insurance-acceptance claims, "unbreakable" or
  "100% secure" claims, Agent Plugins `.well-known` conformance claims, or
  benchmark numbers without a `MEASURED`/`PUBLISHED` label and environment.
- The README MUST state that the Agent Plugins discovery document is Rail
  discovery metadata and not a claim of Agent Plugins specification
  conformance.

## 4. Starter guidance contract

`rail init` creates `.rail/mldsa.key` and `.rail/mldsa.pub`, so `rail exec`
and `rail approve` emit a hybrid tag-399 receipt and `.rail/receipts/mldsa.pub`
(SPEC-006 §11 item 4). The starter `next` list therefore MUST include
`--mldsa-pub` in the `rail verify receipt` command:

```text
rail verify receipt --receipt .rail/receipts/receipt.bin --entry .rail/receipts/entry.bin --pub $(cat .rail/receipts/log.pub) --mldsa-pub $(cat .rail/receipts/mldsa.pub) --pretty
```

This matches the guidance `rail exec` already prints on stderr. No other
`next` command changes.

## 5. CLI exit-code contract for conflicting output flags

`rail verify receipt`, `rail verify consistency`, `rail verify checkpoint`,
`rail verify entry`, and `rail policy explain` return exit `1`
(`INVALID_ARGUMENT: --json and --pretty are mutually exclusive`) without
writing JSON when both output flags are supplied. `rail verify bundle` MUST
match this contract:

- On `--json` and `--pretty` together, print
  `INVALID_ARGUMENT: --json and --pretty are mutually exclusive` to stderr,
  write nothing to stdout, and return exit `1`.
- This check precedes missing-input and file-read checks.
- Other failures of `rail verify bundle` retain exit `2`.

## 6. State machines

**Quickstart path.**

```text
init -> policy compile/check/explain -> exec (ALLOW) -> verify receipt (exit 0)
                                      -> exec --amount 600 (ESCROW, exit 2)
                                      -> approve (ALLOW, single use)
                                      -> approve (exit 2, no pending escrow)
                                      -> selftest (passed true)
                                      -> selftest --require-i1 (exit 3)
```

**Verify-bundle flag path.**

```text
parse flags
  -> json && pretty -> stderr INVALID_ARGUMENT, exit 1 (no stdout)
  -> missing bundle -> exit 2
  -> read/parse/verify -> exit 0 or exit 2
```

Forbidden transitions: emitting a JSON result on a usage error; returning exit
`0` when a hybrid receipt is verified without the ML-DSA public key; accepting
a starter `next` verify command that fails on the freshly initialized
workspace.

## 7. Failure semantics

| Condition | Deterministic result |
|-----------|----------------------|
| `rail verify bundle --json --pretty` | stderr `INVALID_ARGUMENT: --json and --pretty are mutually exclusive`; empty stdout; exit `1` |
| `rail verify receipt` on hybrid receipt without `--mldsa-pub` | `RECEIPT_MALFORMED: receipt tag`; exit `2` |
| `rail verify receipt` on tampered hybrid receipt with `--mldsa-pub` | `RECEIPT_SIGNATURE_INVALID`; exit `2` |
| `rail verify receipt` on tampered entry | `RECEIPT_SIGNATURE_INVALID`; exit `2` |
| `rail exec --amount 600` (starter threshold 500) | `ESCROW_REQUIRED`; child not started; pending envelope written; exit `2` |
| second `rail approve` | `FILE_NOT_FOUND: no pending escrow`; exit `2` |
| `rail exec --require-i1` without external isolation | `UNSUPPORTED_SUBSTRATE`; exit `3` |
| `rail verify bundle --require-hardware` on software attestation | `ATTESTATION_REQUIRED`; exit `2` |
| README command with an unknown flag or subcommand | documentation validator fails; gate blocked |

## 8. Concurrency model

No runtime concurrency path changes. Documentation is immutable static text.
`rail init` and `rail verify bundle` are single-goroutine CLI paths. The
existing test suites exercise concurrent runtime paths under `-race` on
`ubuntu-24.04` CI.

## 9. Substrate interfaces

None changed. The README describes existing substrate declarations from
`core/hostiso` without adding or removing capabilities. The documentation
validator is a local, offline script (not shipped in the repository) that
reads `README.md` and the built CLI.

## 10. Budgets and acceptance tests

- README fenced code blocks are balanced and every block has a language tag.
- Every `rail` subcommand referenced in README exists in `rail help` output.
- Quickstart commands executed verbatim on a fresh workspace exit as
  documented.
- `go test ./cmd/rail -run 'TestInitCreatesStarterWorkspace|TestVerifyBundleFlagConflict' -count=1` passes.
- `go test ./... -count=1` passes in `core`, `cmd/rail`, `tools/rail-gate`,
  `tools/release-check`; Rust, Node.js, and Python suites pass.
- `release-check license` reports 215/215 SPDX headers (plus the new
  SPEC-011 spec file, which is under the exempt `specs/` prefix).
- `release-check package` remains 15/15.
- `rail-gate verify` passes for the GATE-0017 commit.
- Live CI status for the base commit is recorded with its observation time;
  the README must not claim a CI result that was not observed.

## 11. Compatibility and migration

No wire, API, or package compatibility impact. Existing GATE-0016 commits
remain verifiable. The `rail init` guidance change is backward-compatible: the
printed verify command is strictly more complete. The `rail verify bundle`
exit-code fix aligns the command with the documented CLI contract and other
`verify` subcommands.

## 12. Gate 1 decision record

Criteria, fixed before comparison: invariants and honesty first; user success
on first run; minimal diff; no weakening of cryptographic defaults; no frozen
spec edits; verifiability.

**D1 — Hybrid quickstart guidance.**

- *Option A: docs-only fix.* Change README to add `--mldsa-pub` but leave
  `rail init` printing the failing command. Rejected: the first command a user
  runs still misleads.
- *Option B: fix `rail init` `next` and README together.* Selected. One-line
  change to `cmd/rail/init.go` plus README; matches `rail exec` guidance and
  SPEC-006 §11 item 4; adds a regression assertion.
- *Option C: stop creating `.rail/mldsa.key` in `rail init`.* Rejected: it
  would weaken the post-quantum default and change receipt behavior; hybrid
  receipts are a core differentiator.

**D2 — README structure.**

- *Option A: incremental patch of existing README.* Rejected: current file is
  feature-history ordered (GATE-0012/0013/0014/0015 sections) and buries the
  5-minute integration path.
- *Option B: enterprise/developer dual-flow rewrite with fixed section
  order.* Selected: overview, invariants, 5-minute integration, 60-second
  quickstart/CLI, architecture/matrix, evidence, repository/license/security.
- *Option C: split into `docs/` site.* Rejected: adds files and a build step
  beyond the pre-publish window; README must stand alone on GitHub and in
  package registries.

**D3 — Discovery endpoint naming.**

- *Option A: keep "Agent Plugins 1.0 discovery (`/.well-known/agent-plugin.json`)".*
  Rejected: overclaims spec conformance; live Agent Plugins 1.x uses
  `plugin.json` at the plugin root.
- *Option B: describe the endpoint as Rail discovery metadata and list the
  signed trust-bundle endpoint separately.* Selected.
- *Option C: remove the discovery endpoint from README.* Rejected: the
  endpoint exists and is useful to agents.

**D4 — Conflicting output flags on `rail verify bundle`.**

- *Option A: leave exit `2`.* Rejected: contradicts the documented exit-code
  contract and the other `verify` subcommands.
- *Option B: return exit `1` before any output or file read.* Selected.
- *Option C: remove `--pretty` from `verify bundle`.* Rejected: breaks a
  documented user-facing feature.

**Sources (live, 2026-12-25).** Google developer documentation style guide,
"Document command-line syntax" (https://developers.google.com/style/code-syntax,
PUBLISHED; updated 2026-10-09) for fenced code blocks, placeholders, and
runnable examples; GitHub Docs, "Best practices for repositories"
(https://docs.github.com/en/repositories/creating-and-managing-repositories/best-practices-for-repositories,
PUBLISHED, accessed 2026-12-25) for README/security/license expectations;
`SPEC-006` §11 item 4 (local frozen spec) for hybrid receipt verification
requirements. Labels: `PUBLISHED` for the cited docs; `MEASURED` for the CLI
runs in RESULT-0017; bounded checks are not universal proofs.

## 13. Gate 2 attack register

- **A1 — Reader follows a broken quickstart.** Attacker capability: none
  (accidental failure). Steps: run README step 5 verbatim on a fresh `rail
  init` workspace. Stopping property: hybrid receipt requires `--mldsa-pub`;
  corrected README and `rail init` guidance include it; quickstart executed in
  Gate 4. Test: verbatim quickstart run plus `TestInitCreatesStarterWorkspace`
  assertion.
- **A2 — Documentation overclaims conformance or certification.** Attacker
  capability: none (marketing drift). Steps: grep README for forbidden claims
  (SLSA level, SOC 2/ISO certification, insurance acceptance, "unbreakable",
  Agent Plugins `.well-known` conformance). Stopping property: documentation
  validator rejects forbidden phrases and requires the discovery disclaimer.
- **A3 — Scripted flag-conflict contract bypass.** Attacker capability: local
  CLI caller. Steps: `rail verify bundle --bundle F --json --pretty` and parse
  stdout as JSON. Stopping property: conflict check returns exit `1` with
  empty stdout before file reads. Test:
  `TestVerifyBundleFlagConflictExitUsage`.
- **A4 — Stale or fabricated evidence in README.** Attacker capability: none
  (author error). Steps: compare every claimed CI result and benchmark with
  observed API output or recorded gate results. Stopping property: live CI
  status queried via GitHub API on 2026-12-25 for commit `3a9d04f`; README
  records observation time and method.
- **C1 — `rail init` guidance drifts from `rail exec` guidance.** Concurrent
  or independent edits to two code paths can diverge. Stopping property:
  regression test asserts the `next` list contains the hybrid verify command;
  Gate 4 runs the printed command.
- **C2 — README and CLI drift after a flag change.** Stopping property:
  documentation validator extracts CLI commands and checks them against the
  built binary's help/flag sets; quickstart executed verbatim.

## 14. Residual risks

- Documentation validation is a bounded static check, not a proof of prose
  correctness.
- The README records live CI status as observed at a timestamp; later commits
  require re-observation.
- Shell examples use POSIX `$(cat FILE)` substitution; `cmd.exe` users must
  adapt.
- The `rail serve` positive MCP egress path in the real binary requires a
  reachable public upstream; offline tests exercise it with an in-memory
  sender.
