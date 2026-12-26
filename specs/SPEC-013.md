# SPEC-013 — Audit Remediation: Durable CLI State, Cross-Language RAILPOL2, Honest I1 Reporting, Development Proxy Opt-In, and 0.1.1 Release

- **Spec ID:** SPEC-013
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-26
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-001.md` — `sha256:c513e5894a4ea9b573a8630dcf106a9b546cd18b5975b30e38ddd499c1691773`, FROZEN (v1.0.1); `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1); `specs/SPEC-009.md` — `sha256:d7cf627c2ece808ed86c85047946ebbebcdeab170930a9d2f55bd8d27822459d`, FROZEN (v1.0.0); `specs/SPEC-012.md` — `sha256:c1e2957e7f4bcc1b1317cc0937fa3ca0fd64363da68d05bfa8b0d8898937b215`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-26 in `GATE-0019`. Any change requires a new gate, an explicit amendment, and a new frozen hash.

## 1. Scope and non-goals

**Scope.** Remediation of the operational gaps identified by the external
adversarial black-box audit of 2026-12-25 while preserving the cryptographic
and clearing behavior that audit verified as correct.

1. Durable, crash-safe CLI state: `.rail/cli.wal` (receipt WAL) and
   `.rail/cli.ops` (operation journal) make `rail exec` and `rail approve`
   stateful across separate processes, enforcing replay prevention, monotonic
   per-workload envelope sequences, cumulative `spend_limit_minor`, and
   single-use escrow release. `rail approve` executes the held child command
   once; `--no-exec` writes only the approval receipt.
2. `RAILPOL2` end-to-end support: `cmd/rail` policy commands decode and
   evaluate `RAILPOL2` arenas up to 100,000 rules without indexing the fixed
   `[64]` `RAILPOL1` array; `@rail-fabric/rail-wire` (Node.js) and `rail-wire`
   (Rust) implement matching strict `RAILPOL2` encode/decode/hash codecs with a
   shared 65-rule reference fixture.
3. Honest I1 substrate reporting: a bare `--external-isolation` flag without
   verifiable hardware or sandbox evidence is reported as
   `i1_self_declared: true`, `external_isolation_verified: false`, and
   `i1_enforced: false`; `--require-i1` refuses with exit `3` before any
   durable launch authorization is written.
4. Explicit development proxy opt-in: `rail serve --allow-private-hosts`
   permits loopback and RFC 1918/ULA literal hosts (and `localhost`) only in
   `rail serve`, while link-local, metadata, unspecified, and multicast
   destinations remain denied and `rail exec` never enables the opt-in.
5. MCP JSON-RPC compliance: validation and unknown-method errors echo the
   incoming request `id` when the body is a strict JSON object with a string,
   number, or null id.
6. Version `0.1.1` across all five packages (`rail-wire`, `rail-verify`,
   `rail-sdk`, `@rail-fabric/rail-wire`, `@rail-fabric/sdk`), their lockfiles,
   and `release-publish.yml`, which now tests, dry-runs, attests, and publishes
   all five packages via GitHub OIDC trusted publishing.
7. Documentation: `README.md` is executable verbatim from top to bottom and
   states cross-OS IPC limits, dependency counts, version `0.1.1`, and the
   audit-remediation behaviors accurately.

**Non-goals.**

- No change to frozen `SPEC-000` through `SPEC-012` bytes.
- No change to hybrid Ed25519 + ML-DSA-65 receipt construction, proof bundle
  format, trust bundle format, or clearing statement wire layout.
- No new runtime dependency in Go, Rust, Node.js, or Python.
- No claim that local bounded checks or self-declared isolation constitute a
  hardware proof.

**Invariants served.** I1 (honest reporting; no fabricated isolation), I2 (no
hot-path change), I3 (durable replay-immune CLI state, cumulative spend limits,
single-use escrow), I4 (receipts and proof verification unchanged; durable WAL
is the CLI receipt sink), I5 (wire parity for `RAILPOL2` across Go, Rust, and
Node.js; portable release automation).

## 2. Threat model delta and assumptions

The audit's black-box attacker is a local CLI caller with filesystem access to
a workspace, plus a downstream HTTP verifier and an MCP client.

- **Separate CLI processes share one workspace.** The attacker can replay a
  previous `rail exec` invocation, reuse an approved escrow id, or run a new
  invocation that pushes cumulative spend past `spend_limit_minor`. Stopping
  property: every accepted mutation is journaled with a domain-separated hash
  and replayed through `MutationAuthority` before any new operation; the
  receipt WAL must match the replayed entries exactly.
- **Torn writes.** A crash between journal append and WAL append, or a partial
  journal line, must not silently accept state. The journal truncates a torn
  trailing line and recovers a missing trailing WAL record deterministically;
  any mismatch reports `CLI_STATE_CORRUPT` and fails closed.
- **Development opt-in must not weaken production.** `--allow-private-hosts`
  is a CLI flag only for `rail serve`; it never alters default `rail exec`,
  custodian registration, transport validation, or clearing verification.
- **Self-declared isolation is not evidence.** `ExternalIsolationEvidence`
  returns `false` for the local Unix-socket adapter; future TEE providers may
  extend it with attestation-backed checks.
- **Assumption:** the CLI workspace has a single writer at a time (the CLI does
  not take an OS advisory lock across processes; concurrent writers are out of
  scope and documented as a residual risk).

## 3. CLI durable state contract

### 3.1 Files

| Path | Format | Purpose |
|------|--------|---------|
| `.rail/cli.wal` | `RAILWAL1` frames (SPEC-003) | Durable receipt entries; opened with `core.OpenWAL`; sink for `ReceiptLog` |
| `.rail/cli.ops` | Lines `RAILOP1 <kind> <hex-envelope-or-approval> <sha256>` | Operation journal: `submit` and `approve` records; `sha256 = SHA-256("RAIL-CLI-OP-V1" || kind || ":" || hex(data))` |

Both files are mode `0600` inside `.rail/` (mode `0700`). The journal line is
appended and `fsync`ed before the authority operation is evaluated; a denial
truncates the appended line back to its previous size. A successful operation
records the new size. A torn trailing journal line is truncated to the last
complete line; malformed lines, hash mismatches, or unknown kinds report
`CLI_STATE_CORRUPT`.

### 3.2 Replay algorithm

1. Open the WAL and read existing frames.
2. Load journal operations; replay each `submit`/`approve` through a fresh
   `MutationAuthority` bound to a replay sink that compares regenerated
   receipt payloads byte-for-byte with the WAL records.
3. A missing trailing WAL record (crash between journal and WAL append) is
   appended during replay; any other mismatch fails with `CLI_STATE_CORRUPT`.
4. After replay, the sink switches to live WAL appends.
5. Track `seenIdem` (decision per idempotency key), `usedEscrows` (released
   escrow keys), `holdSeq` (sequence of each hold envelope), and `nextSeq`
   (next per-workload envelope sequence, strictly increasing).
6. Replaying a seen idempotency key:
   - escrow decision not yet released and pending envelope still present:
     reprint guidance without re-submitting;
   - otherwise: `REPLAY_DETECTED`, exit `2`, child not started.
7. `rail approve`: if the escrow key is already in `usedEscrows`, refuse with
   `ESCROW_ALREADY_RELEASED` (exit `2`); otherwise approve, release with
   `nextSequence()`, write the approval receipt, remove pending files, and
   execute the held child unless `--no-exec`.

### 3.3 Pending escrow record

`pending/<escrow-id>.json` includes `escrow_id`, `workload_id`, `resource_id`,
`amount_minor`, `policy_hash`, `fencing_token`, `command` (argv array), and
`namespace` (bool). `pending/<escrow-id>.env` holds the hex envelope.

## 4. RAILPOL2 cross-language contract

`RAILPOL2` layout is unchanged from SPEC-007 §3.5: 96-byte header
(`"RAILPOL2"`, version 1, kind 1, rule count, index offset 96, rules offset
`96 + 16*n`, epochs, lease TTL, max escrow, default ops, total length,
reserved zero bytes), `n` 16-byte index entries, `n` 80-byte rule records, and
`hash = SHA-256("RAIL-POLICY-V2" || bytes)`.

- Go: `cmd/rail` `loadCompiledPolicy` accepts `RAILPOL1` and `RAILPOL2`;
  `policy check`, `policy explain`, and `describeRule` use a bounds-checked
  accessor that never indexes the fixed `[64]` array when `V2 != nil`.
- Node.js: `@rail-fabric/rail-wire` exports `encodePolicy2`, `decodePolicy2`,
  `policy2Hash`, `lookupPolicy2Rule`, and constants; strict validation matches
  Go (`MALFORMED`, `RESOURCE_EXHAUSTED`, `INVALID_ARGUMENT` codes).
- Rust: `rail-wire` exports `encode_policy2`, `decode_policy2`, `policy2_hash`,
  `lookup_policy2_rule`, `CompiledPolicy2`, `PolicyRule2`, and constants;
  `WireError` adds `Malformed` and `ResourceExhausted`.
- Shared fixture: 65 rules (resource ids 1..65, allowed ops 7, even ids require
  escrow, `max = 1000+i`, `spend = 100000`, `rate = 100+i`, `escrow = 500`,
  methods `0x3e`, `maxBody = 1024*i`, path `/v1/resource/<i>`), epochs
  `(7, 3, 2)`, lease TTL `5000`, max escrow `900000`, default ops `0`.
  Expected length `6336` bytes; expected hash
  `51b3ae78cdc6c333d1aeb8d40b42b6005d86d3e614763a2e2a02322745725f6e`.

## 5. I1 reporting, proxy opt-in, and MCP contract

- `hostiso.ExternalIsolationEvidence(name)` returns `(false, detail)` for the
  local adapters. `rail selftest` adds `external_isolation_verified` and
  `i1_self_declared`; `i1_enforced` is true only when `--require-i1` is set
  and isolation is verified. `rail exec --require-i1 --external-isolation`
  refuses before launch authorization with `UNSUPPORTED_SUBSTRATE` (exit `3`).
- `rail serve --allow-private-hosts` (or `allow_private_hosts: true` in
  `rail.workspace.json`) threads `AllowPrivateHosts` through the custodian,
  pipeline, agent egress, MCP gateway, proxy, transport sender, and clearing
  statement/receipt codecs. Allowed: IPv4/IPv6 loopback and RFC 1918/ULA
  private literals, `localhost`, `*.localhost`. Always denied: link-local
  (including `169.254.169.254`), unspecified (`0.0.0.0`, `::`), multicast,
  zones, and metadata hostnames.
- MCP `ServeHTTP` extracts the JSON-RPC request `id` from a strict JSON object
  (string, number, or null) and echoes it on session, protocol-version,
  size, parse, and validation errors; malformed JSON or non-object bodies use
  `null` per JSON-RPC 2.0.

## 6. Release 0.1.1 contract

- Versions: `packages/npm/rail-wire/package.json`,
  `packages/npm/sdk/package.json`, `packages/rust/rail-wire/Cargo.toml`,
  `packages/rust/rail-verify/Cargo.toml`, `packages/rust/rail-sdk/Cargo.toml`
  and the matching `Cargo.lock` entries are `0.1.1`.
- `.github/workflows/release-publish.yml`:
  - `publish-crate` tests, dry-runs, and packages `rail-wire`, `rail-verify`,
    and `rail-sdk`, attests all three `.crate` files, exchanges the OIDC token,
    and publishes all three.
  - `publish-npm` tests and packs `@rail-fabric/rail-wire` and
    `@rail-fabric/sdk`, attests both tarballs, and publishes both with
    `--provenance`.
  - Both jobs run in the protected `release` environment with `id-token: write`
    and `attestations: write`, no long-lived tokens, and governance validation
    before publishing.
- `release-check package` allowlists `policy2.js` and `policy2.d.ts` and its
  consumer smoke imports the `RAILPOL2` codec.

## 7. Gate 1 decision records

**D1 — Durable CLI state.**

- *Option A: keep `MemorySink` per invocation.* Rejected: every process
  forgets spend, escrow, and replay state; audit bypasses.
- *Option B: durable WAL + operation journal replayed through the authority.*
  Selected: deterministic, crash-safe, reuses existing authority semantics,
  no new dependency, no daemon.
- *Option C: background custodian daemon holding state.* Rejected: new
  operational surface and lifecycle complexity for a CLI demo.
- *Option D: SQLite or external database.* Rejected: new dependency and
  platform packaging burden; violates the standard-library-only core.

**D2 — `rail approve` execution.**

- *Option A: approve writes only a receipt.* Rejected: held work never runs;
  audit expects approval to release the held workload.
- *Option B: approve executes the held child once with `--no-exec` opt-out.*
  Selected: matches user expectation and keeps receipt-only workflows possible.
- *Option C: add a separate `rail resume` command.* Rejected: breaks the
  documented `rail approve` flow and adds a command surface.

**D3 — `RAILPOL2` cross-language parity.**

- *Option A: fix only `cmd/rail`.* Rejected: Node/Rust consumers cannot verify
  compiled policies, breaking wire parity claims.
- *Option B: native strict codecs in Node and Rust plus a shared fixture.*
  Selected: no runtime dependency, same validation rules, cross-language hash
  proof.
- *Option C: shell out to the Go CLI.* Rejected: not a library codec and
  unusable in browsers/embedded consumers.
- *Option D: only decode, no encode.* Rejected: encode is needed for tests and
  fixtures and is symmetric with Go `BuildPolicy2`.

**D4 — I1 external isolation reporting.**

- *Option A: trust the `--external-isolation` flag.* Rejected: false
  `i1_enforced: true` on unisolated hosts; audit finding.
- *Option B: require hardware attestation always.* Rejected: blocks local
  development and the documented software-level demo.
- *Option C: split self-declared vs verified and refuse `--require-i1` without
  evidence.* Selected: honest reporting, preserves development flows.

**D5 — Local development private hosts.**

- *Option A: relax `IsPublicIP` globally.* Rejected: destroys SSRF protection.
- *Option B: workspace config override only.* Rejected: easy to leave enabled
  in production and less explicit than a CLI flag.
- *Option C: explicit `rail serve --allow-private-hosts` flag (plus config
  field) scoped to `serve`.* Selected: opt-in, visible in command history,
  scoped, and covered by the same host validation rules.

**D6 — MCP error ids.**

- *Option A: keep `"id": null` for every error.* Rejected: JSON-RPC clients
  cannot correlate failures; audit finding.
- *Option B: echo id from strict JSON when present.* Selected: matches
  JSON-RPC 2.0 and keeps malformed bodies at `null`.
- *Option C: parse lenient JSON.* Rejected: conflicts with the strict parser
  contract.

**D7 — 0.1.1 publishing.**

- *Option A: bump only `rail-wire` (existing jobs).* Rejected: the other three
  packages would remain unpublished and stale.
- *Option B: five explicit jobs.* Rejected: excessive duplication.
- *Option C: two jobs with loops over crates and explicit npm steps.* Selected:
  publishes all five, keeps the validator-friendly directory resolution, and
  preserves one OIDC exchange for crates.

**Sources (live, 2026-12-25/26).** JSON-RPC 2.0 specification
(https://www.jsonrpc.org/specification, PUBLISHED) for response id rules; Go
`os.File.Sync` documentation (https://pkg.go.dev/os#File.Sync, PUBLISHED) for
durability semantics; OWASP SSRF Prevention Cheat Sheet
(https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html,
PUBLISHED) for allowlist/private-address blocking; npm CLI `npm pack` docs
(https://docs.npmjs.com/cli/v11/commands/npm-pack, PUBLISHED) for scoped
tarball names. Labels: `PUBLISHED` for cited docs; `MEASURED` for local test,
CLI, and black-box re-audit results in RESULT-0019; bounded checks are not
universal proofs.

## 8. Gate 2 attack register

- **A1 — Escrow replay or spend-limit bypass across processes.** Attacker:
  local CLI caller. Steps: repeat `rail exec --amount 100` in a workspace with
  `spend_limit_minor = 150`; approve an escrow twice; replay the launch after
  release. Stopping property: durable journal replay, `REPLAY_DETECTED`,
  `ESCROW_ALREADY_RELEASED`, cumulative authority accounting. Tests:
  `TestAudit0019DurableSpendLimitAndReplayAcrossInvocations`,
  `TestAudit0019EscrowApproveExecutesHeldChildOnce`, black-box 9x replay loop.
- **A2 — Torn journal or WAL mismatch.** Attacker: crash or edit
  `.rail/cli.ops`/`.rail/cli.wal`. Stopping property: per-line hash, WAL
  payload comparison, `CLI_STATE_CORRUPT`, fail closed. Test: replay sink
  mismatch path and torn-line truncation covered by durable tests.
- **A3 — Held child never runs or runs twice.** Stopping property: command
  persisted in pending metadata; approve executes once; second approve fails;
  `--no-exec` never executes. Test: `TestAudit0019EscrowApproveExecutesHeldChildOnce`.
- **A4 — 65+ rule `RAILPOL2` panic or wrong evaluation.** Stopping property:
  bounds-checked accessor in `cmd/rail`; native strict codecs in Node/Rust;
  shared 65-rule fixture hash. Tests: `TestAudit0019Policy2CompileCheckExplain`,
  Node `policy2.test.js`, Rust `tests/policy2.rs`.
- **A5 — Malformed `RAILPOL2` accepted or hash mismatch.** Stopping property:
  strict magic/version/flags/offsets/ascending index/amounts/path validation in
  all three languages; tamper sweeps. Tests: fixture tamper positions.
- **A6 — False `i1_enforced: true`.** Stopping property:
  `ExternalIsolationEvidence` returns false for local adapters;
  `--require-i1` refuses before durable authorization. Test:
  `TestAudit0019ExternalIsolationIsHonest`.
- **A7 — Private host opt-in weakens production SSRF defenses.** Stopping
  property: flag scoped to `rail serve`; metadata/link-local/unspecified
  denied even with opt-in; `rail exec` never enables it. Tests:
  `TestAudit0019PrivateHostOptInIsScoped`, `TestAudit0019ClearingAllowPrivateMode`.
- **A8 — MCP error loses request id.** Stopping property: id extraction from
  strict JSON; echo on all validation errors. Test:
  `TestMCPGatewayHeaderAndBodyRejections`.
- **A9 — Publish tag omits packages or uses long-lived tokens.** Stopping
  property: two release jobs cover all five packages; no `secrets.*` token
  references; OIDC + attestations; `release-check workflows` and `package`
  validate. Test: workflow validator and release-publish simulation.
- **A10 — README not executable or overclaims.** Stopping property: quickstart
  executed verbatim; README validator; no certification claims; accurate IPC
  and dependency statements.

- **C1 — Journal/WAL divergence under crash.** Stopping property: single
  deterministic replay sink; missing trailing WAL frame recovered; any other
  mismatch fails closed.
- **C2 — Sequence reuse across invocations.** Stopping property: `nextSeq`
  advances from replayed envelope sequences; hold sequences stored for pending
  reprint. Test: second escrow after first release succeeds.
- **C3 — Node/Rust and Go `RAILPOL2` drift.** Stopping property: shared
  65-rule fixture with a pinned hash in all three test suites.
- **C4 — Release workflow version drift.** Stopping property: manifests,
  lockfiles, workflow artifact paths, and package allowlist bumped together and
  verified by `release-check package` and dry-run simulations.

## 9. Acceptance tests

- Go: `TestAudit0019DurableSpendLimitAndReplayAcrossInvocations`,
  `TestAudit0019EscrowApproveExecutesHeldChildOnce`,
  `TestAudit0019Policy2CompileCheckExplain`,
  `TestAudit0019ExternalIsolationIsHonest`,
  `TestAudit0019EscrowKeyHexIsStable`,
  `TestAudit0019ClearingAllowPrivateMode`,
  `TestAudit0019PrivateHostOptInIsScoped`, plus all existing suites under
  `go test -race ./...`.
- Node.js: `@rail-fabric/rail-wire` `policy2.test.js` (6/6 total);
  `@rail-fabric/sdk` 43/43.
- Rust: `rail-wire` `tests/policy2.rs` (6/6 total); `rail-verify` 16/16;
  `rail-sdk` 16/16.
- Release: `release-check package` 15/15, `license` 221/221 SPDX, `workflows`
  7, `ruleset` 6, `dco` PASS; `rail-gate verify` PASS.
- Black-box re-audit in an isolated temporary workspace: verbatim README
  commands, 9x escrow replay and spend-limit attempts, 65-rule `RAILPOL2` in
  Go/Node/Rust, live `rail serve --allow-private-hosts` to a local Node
  clearing middleware including unsigned/tampered/replay rejection.

## 10. Residual risks

- CLI durable state assumes a single writer per workspace; there is no
  cross-process file lock. Concurrent CLI invocations against one workspace can
  race the journal append and fail closed or corrupt state.
- `ExternalIsolationEvidence` is a conservative stub returning false for every
  substrate; hardware-backed providers must add attestation-backed evidence in
  a future gate.
- `--allow-private-hosts` is an explicit development opt-in and must not be
  used in production; the flag and config field are visible and documented.
- Node.js ML-DSA-65 remains pure JavaScript and slower than native code.
- Local black-box re-audit and bounded fuzz/model checks are not universal
  proofs; live `ubuntu-24.04` CI remains the authoritative Linux runtime check.
