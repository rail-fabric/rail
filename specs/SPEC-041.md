<!-- SPDX-FileCopyrightText: 2026 Rail Contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# SPEC-041 — Standard JSON-RPC MCP Discovery, Windows ACL Remediation, `rail exec --json` Child Output, and macOS 26 Intel CI

- **Spec ID:** SPEC-041
- **Status:** FROZEN
- **Version:** 1.1.0
- **Date:** 2026-12-30
- **Amended:** 2026-12-30 (`GATE-0049`) — `dx-smoke-cross-os` macOS runner label updated to `macos-26-intel`
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-001.md` — `sha256:c513e5894a4ea9b573a8630dcf106a9b546cd18b5975b30e38ddd499c1691773`, FROZEN (v1.0.0); `specs/SPEC-007.md` — `sha256:73f331475fd23ab4c950813bdc799122736c7d59483e87d350f06f5603a63aaa`, FROZEN; `specs/SPEC-040.md` — `sha256:cb1b14661f272082a2cb9ae59aeab59b5eea6fc26756dc6bd6ea42b7f9a8b915`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-30 in `GATE-0048`; amended in `GATE-0049` (macOS runner label updated to `macos-26-intel`). Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope.**

1. **R1 — Standard JSON-RPC MCP discovery (`core/mcpgateway.go`):**
   - `POST /mcp` MUST accept standard MCP JSON-RPC 2.0 requests when the
     `Mcp-Method` header is omitted or matches the JSON-RPC `method`.
   - `method == "initialize"` MUST return HTTP `200` with a JSON-RPC 2.0
     `result` containing `protocolVersion: "2026-07-28"`,
     `serverInfo: {"name":"rail-mcp-gateway","version":"0.2.3"}`, and
     `capabilities: {"tools":{}}`; it is read-only and emits no mutation
     receipt.
   - `method == "tools/list"` MUST return HTTP `200` with a JSON-RPC 2.0
     `result` containing a deterministic `tools` array of configured tool
     descriptors (`name`, `description`, `inputSchema`); it is read-only and
     emits no mutation receipt.
   - `method == "tools/call"` (via `Mcp-Method: tools/call` header and/or the
     JSON-RPC `method`) MUST preserve strict fail-closed validation: tool name
     from `Mcp-Name` header or `params.name` (mismatched both fails closed),
     unknown tools rejected, policy/spend/rate/idempotency/escrow clearing and
     `Rail-Clearing-Receipt` + `Content-Digest` emission preserved.
   - Malformed JSON-RPC, wrong `jsonrpc` version, duplicate keys, bad `id`,
     header/method mismatch, unsupported protocol version, or session header
     MUST fail closed with JSON-RPC error `-32600`; missing tool name or
     unknown tool MUST fail closed with `-32602`; no upstream effect occurs on
     any rejected request.
2. **R2 — Windows NTFS ACL remediation hint (`cmd/rail/doctor.go`):**
   - When `rail doctor` runs on `runtime.GOOS == "windows"` and reports a
     `key_permissions` warning/failure for `rail.secret` or `.rail` key
     material, its remediation `action` MUST include copy-pasteable `icacls`
     commands restricting each key file to the current user, e.g.
     `icacls rail.secret /inheritance:r /grant:r "%USERNAME%:(R,W)"`, alongside
     the existing POSIX `chmod 600 rail.secret .rail/approver.key
     .rail/attest.key .rail/mldsa.key` guidance.
   - A pure helper MUST format the remediation per OS so the Windows wording is
     unit-testable on every OS; the integration doctor report on Windows MUST
     carry the `icacls` command.
3. **R3 — `rail exec --json` child output visibility (`cmd/rail/exec.go`):**
   - In `rail exec --json`, the final single JSON document MUST include
     `child_stdout` and `child_stderr` strings captured from the child when
     executed, in addition to every existing JSON field (`workload_id`,
     `ipc_socket`, `external_isolation`, `external_isolation_verified`,
     `sandbox`, `sandbox_verified`, `i1_self_declared`, `i1_enforced`,
     `receipt`, `verify_command`).
   - Captured output MUST be bounded (at most 64 KiB per stream with a
     deterministic truncation marker), redacted for the loaded workspace
     secret (`[REDACTED]`), UTF-8-safe, and safe for JSON encoding; child
     output MUST still stream to stderr so existing consumers keep live
     diagnostics and stdout remains a single JSON document.
   - Stripped environment secrets MUST never appear in JSON fields or streamed
     child output.
4. **R4 — Cross-OS smoke and macOS 26 Intel CI coverage:**
   - `scripts/dx_smoke_cross_os.sh` and `scripts/dx_smoke_cross_os.ps1` MUST
     verify `POST /mcp` standard JSON-RPC 2.0 `initialize` + `tools/list`
     without `Mcp-Method` headers and fail-closed `tools/call` validation
     (missing tool name / malformed request), in addition to the existing
     cold-start, exec `--json`, verify, escrow, serve, and trust-bundle checks.
   - `.github/workflows/ci.yml` `dx-smoke-cross-os` matrix MUST use
     `os: [ubuntu-24.04, macos-26-intel, windows-latest]` so macOS coverage
     runs modern macOS 26 (Tahoe) on GitHub's separate 4-CPU / 14 GB Intel
     pool (`macos-26-intel`) instead of the congested standard M1 pool.
5. **Version alignment (`0.2.3`):** Go `core.Version` and CLI banner, Rust
   `Cargo.toml` + `Cargo.lock` (rail crates only; dependency versions such as
   `crypto-common` MUST NOT change), Node `package.json` (2), Python
   `pyproject.toml` + `__version__`, Helm `Chart.yaml`/`values.yaml`,
   Kustomize image, `scripts/install.sh`, `scripts/install.ps1`,
   `scripts/test-installers.ps1`, `scripts/dx_smoke_cross_os.*`,
   `tools/blackbox/e2e_v020_drill.*`, `README.md`, `SECURITY.md`, `SKILL.md`,
   `docs/CLI.md`, `docs/ARCHITECTURE.md`, `docs/DEPLOYMENT.md`, workflow
   artifact names/CI labels, `ROADMAP.md`, and `CHANGELOG.md` (`## [0.2.3]`
   above `0.2.2`, preserving historical sections) MUST align to `0.2.3`.
6. **Tests and verification:** Unit and integration tests MUST cover MCP
   `initialize`/`tools/list` with and without `Mcp-Method`, fail-closed
   `tools/call` (missing tool name, policy denial, valid mediated call), doctor
   Windows `icacls` formatting, and `rail exec --json` child stdout/stderr
   capture with redaction, UTF-8 safety, truncation bound, and no secret leak.

**Non-goals / hard stops.** No change to `I1`–`I5`, receipt/policy wire
formats, custody, decision semantics, or clearing headers; no change to frozen
`SPEC-000`–`SPEC-040` or prior ledger entries; no push, tag, hosted CI
trigger, merge to `main`, or package publication; `main` MUST remain
`1de7097`.

## 2. Decisions and alternatives

| Decision | Alternatives considered | Why selected |
|----------|-------------------------|--------------|
| Accept standard JSON-RPC methods with header optional for initialize/tools/list | Require `Mcp-Method`/`Mcp-Name` headers for every request | Standard MCP clients (Claude Code, Cursor, MCP Inspector, blind smoke agents) send JSON-RPC methods without custom headers; read-only discovery needs no clearing receipt. |
| Keep tools/call fail-closed with header or params name | Accept either without cross-check; relax tool-name requirement | Preserves replay/policy/escrow enforcement and rejects header/body mismatch; missing tool name maps to `-32602`. |
| Deterministic sorted `tools/list` descriptors with schema when configured | Empty tool list; echo raw config | Lets standard clients discover configured workspace tools while keeping output deterministic and free of secrets. |
| Capture bounded child output in the final JSON document and keep stderr streaming | Keep child output only on stderr; capture unbounded; write JSON before child exits | Gives `--json` callers stdout/stderr in one document without a second command while keeping stdout single-JSON and live stderr compatibility. |
| Redact workspace secret and sanitize/truncate at 64 KiB per stream | Raw capture; no bound; redact only on display | Prevents secret leakage and unbounded memory/JSON bloat; deterministic truncation marker. |
| Use `macos-26-intel` matrix entry | Keep `macos-latest`; keep `macos-14`; drop macOS | Runs modern macOS 26 (Tahoe) on GitHub's separate 4-CPU / 14 GB Intel pool instead of the congested standard Apple Silicon M1 pool. |
| Keep historical 0.2.2/0.2.1/0.2.0/0.1.4 text | Rewrite history | Frozen specs, ledger, and release notes are immutable audit evidence. |

## 3. Requirements

- `MCPGateway` MUST expose `initialize` result with exact keys
  `protocolVersion`, `serverInfo.name` (`rail-mcp-gateway`),
  `serverInfo.version` (`core.Version` = `0.2.3`), `capabilities.tools`.
- `tools/list` MUST return a JSON array under `result.tools` sorted by tool
  name, each entry with `name`, optional `description`, and `inputSchema`
  (configured schema JSON or `{"type":"object"}`).
- `Mcp-Method` present and unequal to the JSON-RPC method MUST reject `-32600`;
  `Mcp-Session-Id` and unsupported `MCP-Protocol-Version` MUST reject `-32600`;
  `tools/call` without tool name MUST reject `-32602`; malformed JSON,
  duplicate keys, wrong `jsonrpc`, missing/invalid `id`, non-object params,
  or non-object arguments MUST reject `-32600` with zero upstream calls.
- `rail doctor` Windows `key_permissions` action MUST contain
  `icacls rail.secret /inheritance:r /grant:r "%USERNAME%:(R,W)"`, `icacls`
  entries for `.rail\approver.key`, `.rail\attest.key`, `.rail\mldsa.key`, and
  the POSIX `chmod 600 ...` fallback.
- `rail exec --json` MUST emit exactly one JSON document on stdout containing
  all pre-existing keys plus `child_stdout` and `child_stderr`; each captured
  field MUST be <= 65536 bytes, valid UTF-8 JSON text, contain `[REDACTED]`
  instead of the workspace secret, and include `[truncated]` when clipped.
- `scripts/dx_smoke_cross_os.sh`/`.ps1` MUST assert initialize result fields,
  `tools/list` contains `echo`, and missing-tool-name `tools/call` returns a
  JSON-RPC error without upstream effect.
- `release-check license`, `workflows`, `ruleset`, `package` MUST pass;
  `scripts/test-installers.ps1` and `scripts/dx_smoke_cross_os.ps1` MUST pass
  locally on Windows.

## 4. Adversarial analysis

- **A1 — Standard client cannot discover tools.** Stopping property:
  `initialize` and `tools/list` succeed with and without `Mcp-Method` headers,
  return the exact protocol/server/capabilities/tools shapes, and produce no
  upstream call, receipt, or secret material.
- **A2 — Discovery path weakens tools/call fail-closed validation.** Stopping
  property: header/method mismatch, missing tool name, unknown tool, malformed
  JSON, duplicate keys, bad id, bad params, session header, and bad protocol
  version all reject with `-32600`/`-32602` and zero sender/lease calls; valid
  mediated call still enforces policy/spend/rate/idempotency/escrow and emits
  clearing headers.
- **A3 — Windows operators lack an actionable ACL fix.** Stopping property:
  `keyPermissionsAction("windows")` contains exact `icacls` commands for
  `rail.secret` and `.rail` keys plus POSIX `chmod 600`; integration doctor
  report on Windows carries the same action on `key_permissions`.
- **A4 — `exec --json` leaks secrets or unbounded child output.** Stopping
  property: capture redacts workspace secret occurrences, escapes invalid
  UTF-8/control bytes, clips at 64 KiB with `[truncated]`, keeps stdout a
  single JSON document with all legacy fields, and keeps child output on
  stderr; tests cover secret echo, invalid UTF-8, and >64 KiB output.
- **A5 — Cross-OS smoke / CI regression or version drift.** Stopping property:
  POSIX and PowerShell smoke scripts exercise standard JSON-RPC discovery and
  fail-closed tools/call; `ci.yml` matrix is `macos-26-intel` with 40-char action
  pins and `contents: read`; `TestVersionAlignmentV020`/hygiene tests and all
  manifests align to `0.2.3`; frozen `SPEC-000`–`SPEC-040` and prior ledger
  entries are byte-identical.

## 5. Acceptance evidence and release checklist

- `SPEC-041` frozen, `GATE-0048`/`RESULT-048` sealed with manifest hash and
  SSH-signed DCO commit on `release/v0.2.3`; SPDX count recorded in
  `RESULT-048`.
- Evidence: `gofmt -l .`, `go vet ./...`, Go `-race` tests on `core`,
  `cmd/rail`, `tools/release-check`, Go tests on `tools/rail-gate`, Rust
  fmt/clippy/test, Node `npm test`, Python `pytest`,
  `release-check license/workflows/ruleset/package`, local Windows
  `scripts/test-installers.ps1` and `scripts/dx_smoke_cross_os.ps1`,
  `rail-gate verify-staged`/`verify`/`verify-range`, and `release-check dco`.
- Human-approved next step (not executed here): push `release/v0.2.3` and
  confirm `macos-26-intel`, `ubuntu-24.04`, and `windows-latest` dx-smoke legs.
