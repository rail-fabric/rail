# SPEC-039 — Self-Sufficient SKILL.md Workspace, Policy, Cases, and Verification Schemas

- **Spec ID:** SPEC-039
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-29
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-006.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1); `specs/SPEC-025.md` — `sha256:cab6d4f9fb85cbcc82d9a7883295881f24764ce144974444fe85942868013612`, FROZEN (v1.0.0); `specs/SPEC-038.md` — `sha256:2957384771097e832eaea5a9e781c7284b741446a9ce6e3f4fe88ce1f669b157`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-29 in `GATE-0045`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope.**

1. `SKILL.md` MUST contain a section titled
   **"Complete Self-Contained Workspace & Policy Schemas (`v0.2.1`)"** so an
   external agent with only `SKILL.md` can configure and verify `rail v0.2.1`
   without fetching `SPEC-006`, `SPEC-025`, or `docs/CLI.md`, containing:
   - Exact `rail.workspace.json` outbound host allowlist snippet using the
     real v0.2.1 key `hosts` (and per-tool `serve_tools[].host` for
     `rail serve`), with an explicit note that host allowlisting lives in
     `rail.workspace.json`, not `rail.toml`, and that no `allowed_hosts` key
     exists in v0.2.1 (unknown JSON members are ignored; missing/empty `hosts`
     fails closed).
   - Exact `rail.toml` snippet showing required `default_allowed_ops`, the
     `[[rules]]` keys `resource_id`, `ops`, `max_amount_minor`,
     `spend_limit_minor`, `rate_limit`, `escrow_threshold_minor`,
     `require_escrow`, and the SPEC-025 fields `auto_release_after_ms`,
     `max_calls_per_window`, `max_spend_micros_per_window`, and `window_ms`
     in the same `[[rules]]` table, with the explicit fail-closed warning
     that `default_allowed_ops = []` denies every op even when a rule lists
     them (the two op masks are ANDed), and that there is no `[[velocity]]`
     table or `resource`/`max_amount`/`escrow_threshold`/`allowed_ops` alias.
   - Exact `policy-cases.json` schema for
     `rail policy test --file .rail/policy.bin --cases policy-cases.json --json`
     (`cases[]` with `name`, `resource`, `op`, `amount`, `expect`, `reason`),
     noting strict JSON rejects unknown fields including `host`, because host
     allowlisting is enforced at the workspace/transport level.
   - Exact end-to-end command sequence for `rail init`, `rail policy
     compile`/`test`, `rail exec`, `rail verify receipt --alg both --pretty`,
     the escrow exit-2 flow, and
     `rail approve --workspace . --escrow-id <id> --json`.
2. `cmd/rail/phase5_test.go` (`TestVersionAlignmentV020`) MUST assert the
   presence of the self-contained schema section and its key markers so
   doc drift fails the test suite.
3. No production Go/Rust/Node/Python behavior change: `core/` and
   `cmd/rail/` non-test code MUST remain untouched; `v0.2.1` remains valid.
4. Verification and ledger seal: `go test -race ./cmd/rail/... -run TestPhase5`
   and the actual doc-alignment tests (`TestVersionAlignmentV020`,
   `TestReleaseHygieneV020`), `release-check license`, `workflows`, `package`,
   and `ruleset`, `rail-gate verify`/`verify-range`, and one SSH-signed DCO
   commit on `docs/skill-self-sufficient` branched from `main` (`68a6c94`).

**Non-goals / hard stops.** No changes to frozen `SPEC-000`–`SPEC-038` or prior
ledger entries; no code/binary behavior change; no push, tag, hosted CI
trigger, merge to `main`, or package publication; `main` MUST remain `68a6c94`.

## 2. Decisions and alternatives

| Decision | Alternatives considered | Why selected |
|----------|-------------------------|--------------|
| Document exact v0.2.1 keys (`hosts`, `resource_id`, `ops`, `max_amount_minor`, `escrow_threshold_minor`, velocity fields in `[[rules]]`) | Repeat shorthand aliases (`allowed_hosts`, `resource`, `max_amount`, `[[velocity]]`) from the external report | Code and frozen SPEC-006/SPEC-025 are authoritative; aliases are rejected or silently ignored, so documenting them would break zero-shot configuration. |
| Add one concise self-contained schema section after Commands | Link to SPEC-006/SPEC-025/docs/CLI.md; duplicate the full CLI reference | Keeps SKILL.md readable and copy-pasteable while removing the external fetch dependency. |
| Guard with `TestVersionAlignmentV020` string assertions | Docs-only change with no test | Prevents silent removal of required schema markers; existing doc-alignment test remains the single guard. |
| Validate snippets against a built `rail v0.2.1` binary | Static review only | Proves the published `rail.toml`, `policy-cases.json`, `rail exec`, `rail verify receipt --alg both --pretty`, and `rail approve --escrow-id` snippets actually parse and succeed. |
| No code or version change | Add aliases in parser; bump version | Behavior and `0.2.1` release artifacts are unchanged; docs-only fix avoids re-gating runtime code. |

## 3. Requirements

- `SKILL.md` MUST state that outbound host allowlisting is `rail.workspace.json`
  `hosts` (not `rail.toml`) and warn that `default_allowed_ops = []` denies
  all ops even when `[[rules]]` lists them.
- `SKILL.md` MUST include the exact `policy-cases.json` schema and note that
  `host` is not a policy-case field.
- `SKILL.md` MUST include the exact `rail verify receipt --alg both --pretty`
  flags and `rail approve --workspace . --escrow-id <id> --json`.
- `TestVersionAlignmentV020` MUST fail if the schema section or key markers
  are removed.
- The `GATE-0045` commit MUST be SSH-signed, DCO-signed, include
  `Rail-Change`, `Rail-Gate`, and `Rail-CLA` trailers, and leave `main` at
  `68a6c94`.

## 4. Adversarial analysis

- **A1 — External agent configures wrong keys.** Stopping property: SKILL.md
  documents only exact v0.2.1 keys and explicitly flags `allowed_hosts`,
  `[[velocity]]`, `resource`, `max_amount`, `escrow_threshold`, and
  `allowed_ops` as non-existent aliases; the published snippets compiled and
  executed against a built v0.2.1 binary (5/5 policy cases, ALLOW exec,
  hybrid verify, escrow exit 2, approve exit 0).
- **A2 — Empty `default_allowed_ops` silently denies all traffic.** Stopping
  property: the snippet sets `default_allowed_ops = ["read",
  "authorize_mutation", "escrow_release"]` and carries an explicit fail-closed
  warning that the global mask is ANDed with rule ops.
- **A3 — Policy cases schema drift (`host` field).** Stopping property: the
  schema lists only `name`, `resource`, `op`, `amount`, `expect`, `reason`,
  notes strict JSON rejects unknown fields including `host`, and the snippet
  passes `rail policy test --json`.
- **A4 — Future docs edit drops schemas.** Stopping property:
  `TestVersionAlignmentV020` asserts the section heading, `hosts` snippet,
  `default_allowed_ops`, rule/escrow/velocity keys, cases schema, verify
  flags, and approve command; missing markers fail the test.
- **A5 — Frozen history or release boundary violated.** Stopping property:
  `git diff 68a6c94` over `SPEC-000`–`SPEC-038` and prior ledger entries is
  empty; `core/` and non-test `cmd/rail/` code unchanged; `main` stays
  `68a6c94`; no push/tag/publish.

## 5. Acceptance evidence and release checklist

- `SPEC-039` frozen, `GATE-0045`/`RESULT-045` sealed with manifest hash and
  SSH-signed DCO commit on `docs/skill-self-sufficient`; SPDX count recorded
  in `RESULT-045`.
- Evidence: `go test -race ./cmd/rail/... -run TestPhase5` plus actual
  alignment tests, built-binary snippet validation, `release-check`
  license/workflows/package/ruleset, `rail-gate verify`/`verify-range`.
- Human-approved next step (not executed here): push `docs/skill-self-sufficient`
  and merge into `main`.
