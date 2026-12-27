# SPEC-021 — Engineering Front Door, Deep-Docs Split, Spec-ID Governance, and Licensing Clarity

- **Spec ID:** SPEC-021
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-27
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-001.md` — `sha256:c513e5894a4ea9b573a8630dcf106a9b546cd18b5975b30e38ddd499c1691773`, FROZEN (v1.0.1); `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1)
- **Freeze rule:** Frozen on 2026-12-27 in `GATE-0027`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope.**

1. `README.md` becomes a high-signal 30-second engineering front door: a
   concise problem/substrate hook, a clean ASCII architecture diagram, a
   runnable 20-second quickstart, a verified benchmark table (including
   `193.96 ns/op` decision tight loop and `553.4 ns/op` 100k-rule `RAILPOL2`
   lookup), and a prominent `I1` same-UID OS-isolation warning.
2. Deep architectural detail, the full CLI/gateway reference, and the threat
   model move to `docs/ARCHITECTURE.md`, `docs/CLI.md`, and
   `docs/THREAT-MODEL.md`, each with an `Apache-2.0` SPDX header and valid
   relative cross-links.
3. `ROADMAP.md` records that `SPEC-000`–`SPEC-020` are frozen and that
   post-MVP specifications use sequential, non-colliding identifiers from
   `SPEC-021` onward. No roadmap item may reuse a frozen identifier.
4. `LICENSING.md` opens with a plain-English paragraph stating what triggers
   `AGPL-3.0-only` and what is permissive `Apache-2.0`, without changing the
   canonical license matrix or license texts.

**Non-goals.** No code, wire format, protocol, policy, package version, or
frozen `SPEC-000`–`SPEC-020` content changes. No new CLI commands in this
checkpoint (those are `SPEC-022`). No license text or legal conclusion is
modified; the summary is explanatory and not legal advice.

## 2. Decisions and alternatives

| Decision | Alternatives considered | Why selected |
|----------|-------------------------|--------------|
| Concise README + three deep docs under `docs/` | Keep monolithic README; split into many pages | Keeps a 30-second path to first verified receipt while preserving all detailed evidence and keeping link depth to one hop. |
| Verified benchmark table on the front door | Omit numbers; publish unverified estimates | Primary numbers are already `MEASURED` in the ledger; a table with command names lets readers reproduce them. |
| Sequential post-MVP IDs from `SPEC-021` | Reuse `SPEC-014` for the autonomy track; use dates as IDs | Frozen IDs are immutable; sequential IDs preserve the gate ledger and prevent collisions. |
| Plain-English summary above the license matrix | Replace matrix; add FAQ page | The matrix remains canonical for `release-check license`; a short summary reduces misreading without moving legal text. |

## 3. Requirements and invariants

- **R1 (front door).** `README.md` MUST contain the problem/substrate hook, an
  ASCII architecture diagram, a quickstart whose commands execute offline, the
  verified benchmark table with `193.96 ns/op` and `553.4 ns/op`, and an
  explicit warning that without external isolation a same-UID child can read
  `rail.secret`, parent env, run `rail approve`, and delete `.rail` state.
- **R2 (docs split).** `docs/ARCHITECTURE.md`, `docs/CLI.md`, and
  `docs/THREAT-MODEL.md` MUST exist, carry `SPDX-License-Identifier:
  Apache-2.0`, and every relative Markdown link in them and in `README.md`
  MUST resolve to an existing file/anchor.
- **R3 (spec IDs).** `ROADMAP.md` MUST state that `SPEC-000`–`SPEC-020` are
  frozen, MUST allocate post-MVP work from `SPEC-021` onward, and MUST NOT
  assign a frozen ID to new work.
- **R4 (licensing clarity).** `LICENSING.md` MUST contain a plain-English
  paragraph distinguishing `AGPL-3.0-only` triggers (modify + network
  interaction; linking/embedding/distribution; combined `rail` binary) from
  `Apache-2.0` permissions (specs, CLI source, tools, SDKs, docs; independent
  wire-format implementations; no AGPL import/link into Apache components).
- **R5 (no regression).** `release-check license`, `workflows`, `ruleset`,
  `dco`; `rail-gate verify-staged`; `rail-gate verify` MUST pass. Frozen specs
  `SPEC-000`–`SPEC-020` MUST remain byte-identical.

## 4. Adversarial analysis

- **A1 — Stale or fabricated benchmark number.** A front-door edit could
  copy an unverified metric or drop the command. Stopping property: table rows
  carry command names and values matching `docs/ARCHITECTURE.md` and the gate
  ledger; a mutation removing or altering `193.96` / `553.4` fails the docs
  validator.
- **A2 — Broken cross-link after split.** Moving sections can leave dangling
  links. Stopping property: a link checker resolves every relative Markdown
  link/anchor; deleting a target file or renaming a heading makes the check
  fail.
- **A3 — Spec-ID collision.** Roadmap could keep assigning `SPEC-014` to new
  autonomy work. Stopping property: a validator rejects any roadmap
  assignment of `SPEC-000`–`SPEC-020` to new work; reintroducing the old
  heading fails.
- **A4 — License-boundary misstatement.** Summary could imply Apache-2.0
  covers `core/**` or that running `rail` relicenses a user's code. Stopping
  property: required trigger/permission phrases are asserted; removing them or
  flipping an SPDX matrix row fails `release-check license`.
- **A5 — I1 warning downgraded or hidden.** Front-door compression could bury
  the same-UID warning. Stopping property: README MUST contain the warning in
  a blockquote before the quickstart; mutation test removes it and fails.
- **C1 — Concurrent docs edits / merge conflict.** Two branches editing the
  same README can drop a section; the gate verifier requires one atomic commit
  with a matching manifest over every changed file.
- **C2 — Partial split.** A section copied into `docs/` but deleted from
  README before the new file is staged would lose content; the manifest lists
  every added and modified file and the commit fails if files are missing.

## 5. Acceptance tests

- Offline link checker over `README.md`, `docs/*.md`, and `LICENSING.md`;
  anchor validation for in-page and cross-file anchors.
- Assertions for required README strings (`193.96 ns/op`, `553.4 ns/op`,
  `same-UID`, `rail.secret`, `docs/ARCHITECTURE.md`, `docs/CLI.md`,
  `docs/THREAT-MODEL.md`), SPDX headers in `docs/*.md`, roadmap frozen-ID
  policy, and licensing summary phrases.
- Mutation demonstrations: remove the I1 warning, break a link, change a
  benchmark number, reassign `SPEC-014` in `ROADMAP.md`, and remove a license
  phrase; each MUST make the checker fail, then pass when restored.
- `rail-release-check license --repo . --json`, `workflows`, `ruleset`;
  `rail-gate verify-staged`; SSH-signed commit; `rail-gate verify --base
  <parent> --head HEAD`; `rail-release-check dco`.

## 6. Residual risks

- Documentation can drift from behavior if future code changes do not update
  docs; the checkers assert required phrases and links, not semantic
  completeness.
- The plain-English licensing paragraph is explanatory and not legal advice;
  qualified counsel review remains required before public release or
  commercial licensing as stated in `SPEC-004`.
- Anchors are validated by normalized heading slugs; renderers with different
  slug rules could still differ.
