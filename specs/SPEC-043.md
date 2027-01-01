<!-- SPDX-FileCopyrightText: 2026 Rail Contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# SPEC-043 — Zero-Config UX: `rail wrap`, `rail env import`, `rail learn`, and `rail mcp install`

- **Spec ID:** SPEC-043
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2027-01-01
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN
- **Implementation dependencies:** `specs/SPEC-001.md` — `sha256:c513e5894a4ea9b573a8630dcf106a9b546cd18b5975b30e38ddd499c1691773`, FROZEN; `specs/SPEC-006.md`, `specs/SPEC-025.md`, `specs/SPEC-042.md` — FROZEN
- **Freeze rule:** Frozen on 2027-01-01 in `GATE-0056`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

This specification defines four zero-friction CLI commands added in v0.4.0 Phase 1.
Package versions remain `0.3.0` during Phase 1; the `0.4.0` bump occurs in Phase 3.

1. **`rail wrap`** — one-command workspace bootstrap plus isolated workload launch
   through an ephemeral local proxy with a COSE_Sign1 launch receipt.
2. **`rail env import`** — import `.env` secrets into the workspace custodian
   secret store without printing secret values, optionally binding hosts and
   zero-overwriting the source file.
3. **`rail learn`** — observe outbound traffic through a local ephemeral proxy and
   synthesize a valid, locked-down `rail.toml` policy.
4. **`rail mcp install`** — idempotently wrap MCP client server entries so the
   client launches them through `rail wrap`, with backup and restore.

**Non-goals.** No changes to frozen `SPEC-000`–`SPEC-042`, no new third-party Go
dependencies in new code, no version bump to `0.4.0` in Phase 1, no hosted CI,
push, tag, merge, or publication. No secret value may ever appear on stdout or
stderr of any command in this spec.

## 2. Exit codes

All four commands use the repository exit-code contract:

| Code | Meaning |
|------|---------|
| `0` | Success. |
| `1` | Usage, I/O, or config error (including malformed `.env`, invalid JSON config, invalid `--allow-host`, missing explicit `--config`). |
| `2` | Policy, denial, escrow, or verification negative (including `rail wrap` policy compile diagnostics, launch denial/escrow, and native `--require-i1` kernel-isolation refusal, matching SPEC-042 observed behavior). |
| `3` | Refused legacy external I1/I4 gate (`--sandbox` or self-declared `--external-isolation`), preserved from existing `rail exec` semantics. |

`rail learn` and `rail wrap` propagate the child workload's exit code when the
child runs and exits non-zero; a launch or verification failure precedes the
child and returns the applicable code above.

## 3. Command contracts

### 3.1 `rail wrap [--workspace <dir>] [--require-i1] [--amount <n>] [--json] -- <cmd> [args...]`

- `--workspace` defaults to `.`. If the workspace is missing `rail.toml`,
  `rail.workspace.json`, or `rail.secret`, Rail MUST initialize it silently
  (`rail init` equivalent, preserving keys) using zero-config policy defaults:
  `max_amount_minor = 1000`, `spend_limit_minor = 5000`, `rate_limit = 60`,
  `max_calls_per_window = 60`, `window_ms = 60000` (60 requests/minute
  runaway-loop circuit breaker), `escrow_threshold_minor = 500`,
  `require_escrow = false`.
- If `.rail/policy.bin` is missing, Rail MUST compile `rail.toml` into
  `.rail/policy.bin` before launching. Compile diagnostics MUST fail with exit `2`.
- Rail MUST start an ephemeral local `rail serve` HTTP/CONNECT proxy bound to
  `127.0.0.1:0` using the workspace configuration and policy, and close it
  cleanly after the child exits. CONNECT interception requires configured TLS
  termination; without it CONNECT fails closed (`501`), matching `rail serve`.
- Rail MUST inject `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `http_proxy`,
  `https_proxy`, and `all_proxy` set to `http://127.0.0.1:<port>` into the
  sanitized child environment. The parent environment is never modified.
- The child MUST execute through the existing `rail exec` path: sanitized
  allowlisted environment, launch authorization before the child starts, I1-Native
  kernel isolation attempt (`--require-i1` fails closed with exit `2` when native
  isolation is unavailable), and full COSE_Sign1 launch receipt artifacts
  (`receipt.bin`, `entry.bin`, `log.pub`, `mldsa.pub`, `meta.json`) under
  `.rail/receipts/`.
- `--amount <n>` overrides the launch amount (non-negative integer); it is passed
  to launch authorization and may trigger escrow (`exit 2`).
- `--json` MUST emit a single JSON document on stdout: the existing `rail exec
  --json` object augmented with `proxy_url` (string), `workspace` (absolute
  slash-normalized path), and `auto_initialized` (bool). Child stdout/stderr are
  captured/redacted/bounded as in `rail exec --json`.

### 3.2 `rail env import <file> [--workspace <dir>] [--allow-host <host>] [--delete] [--json]`

- The `<file>` positional MAY appear before or after flags.
- `.env` parsing rules (deterministic, bounded to 1 MiB and 1024 entries):
  - UTF-8 optional BOM, LF or CRLF line endings.
  - Blank lines and lines whose first non-space character is `#` are ignored.
  - Optional `export` prefix followed by space/tab.
  - `KEY=VALUE`; `KEY` MUST match `[A-Za-z_][A-Za-z0-9_]*` (max 128 bytes).
  - Double-quoted values support `\n`, `\r`, `\t`, `\\`, `\"`, `\$`; closing
    quote may be followed only by whitespace and an optional `#` comment.
  - Single-quoted values are literal; closing quote may be followed only by
    whitespace and an optional `#` comment.
  - Unquoted values trim leading/trailing spaces/tabs; `#` starts an inline
    comment only at position 0 or after whitespace.
  - Duplicate keys: the last assignment wins; key order is first-seen.
- Rail MUST reject symlinked or non-regular source files before reading.
- If `rail.workspace.json` or `rail.secret` is missing, Rail initializes the
  workspace first using the standard starter policy.
- Each secret MUST be stored owner-only (`0600`) at `.rail/secrets/<KEY>` inside
  the workspace secret store (hidden from workloads by I1-Native), and the
  value-free index `env_secrets` in `rail.workspace.json` MUST record
  `{name, file, hosts?}`. Raw values MUST NOT appear in `rail.workspace.json`,
  stdout, stderr, errors, or logs.
- `--allow-host <host>` is repeatable; normalized lowercase host values are added
  to `hosts` in `rail.workspace.json` and bound to the imported `env_secrets`
  entries. Invalid hosts exit `1` before any write.
- `--delete`: after a successful import, Rail MUST overwrite the `.env` file
  bytes in place with zeros of the same length, `fsync`, close, then remove the
  file. A symlink source is never overwritten.
- `--json` schema:
  `{"imported_count": <int>, "keys": ["<KEY>", ...], "deleted_source": <bool>}`
  where `keys` is sorted lexicographically. No other fields are emitted.
- Human output lists only the count and key names (never values).

### 3.3 `rail learn [--workspace <dir>] [--out <path>] [--force] [--json] -- <cmd> [args...]`

- Rail MUST start a local observation-mode HTTP/CONNECT proxy bound to
  `127.0.0.1:0`, inject the six proxy environment variables into the sanitized
  child environment, run `<cmd>` with the workspace as working directory, and
  stop the proxy after the child exits. Observation mode forwards traffic
  unchanged (no credential injection, no policy denial) and records every
  distinct upstream `host:port`, HTTP method, and request count.
- Rail MUST write `.rail/learn.json` (`0600`) with schema:
  `{"command": ["..."], "exit_code": <int>, "observed": [{"host": "...", "port": <int>, "methods": {"GET": <int>, ...}, "requests": <int>}], "total_requests": <int>}`
  sorted by `host`, then `port`.
- Rail MUST synthesize a valid `rail.toml` that compiles cleanly with
  `rail policy compile`: one starter rule (`resource_id = 1`, ops
  `read/authorize_mutation/escrow_release`) with conservative caps
  (`max_amount_minor = 1000`, `spend_limit_minor = 5000`, `rate_limit = 60`,
  `max_calls_per_window = 60`, `window_ms = 60000`,
  `escrow_threshold_minor = 500`, `require_escrow = false`). Observed
  `host:port` and method inventory MUST be recorded as `# observed_host:` comment
  lines (the policy TOML schema has no host/method keys and rejects unknown keys).
- Output path: `--out` if set (relative paths resolve against the workspace);
  otherwise `rail.toml` when it does not exist, or `rail.learned.toml` when
  `rail.toml` already exists, unless `--force` is passed, which targets
  `rail.toml`.
- When `rail.workspace.json` exists and traffic was observed, Rail MUST narrow
  `hosts` to the observed destinations (`host`, plus `:port` only for non-80/443
  ports) and set `allowed_methods` to the observed HTTP methods excluding
  `CONNECT`. If no traffic was observed the workspace config is left unchanged.
- `--json` MUST keep stdout a single JSON document (child stdout is redirected to
  stderr) with schema:
  `{"workspace": "...", "out": "...", "learn_json": "...", "observed": [...], "total_requests": <int>, "child_exit_code": <int>, "compiled": true}`.
- `rail learn` returns the child exit code on success/failure; start failures
  return `1`.

### 3.4 `rail mcp install [--client claude|cursor|windsurf|cline|all] [--config <path>] [--workspace <dir>] [--dry-run] [--restore] [--json]`

- Standard client config detection:
  - Claude Desktop: Windows `%APPDATA%/Claude/claude_desktop_config.json`; macOS
    `~/Library/Application Support/Claude/claude_desktop_config.json`; Linux
    `~/.config/Claude/claude_desktop_config.json`.
  - Cursor: `~/.cursor/mcp.json`.
  - Windsurf: `~/.codeium/windsurf/mcp_config.json`.
  - Cline: Windows `%APPDATA%/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json`;
    macOS `~/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json`;
    Linux `~/.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json`.
- `--config <path>` overrides detection and targets exactly that file; it is
  mutually exclusive with `--client` (exit `1`). Missing explicit `--config`
  exits `1`; missing auto-detected client configs are skipped.
- Without `--client`/`--config`, Rail processes all detected configs that exist.
- For each `mcpServers.<name>` entry with a non-empty `command`, Rail MUST rewrite
  `command` to `"rail"` and `args` to
  `["wrap", "--workspace", "<abs-workspace>", "--", "<orig-command>", ...<orig-args>]`.
  Other server fields (`env`, etc.) and other top-level keys MUST be preserved.
- Idempotency: an entry whose command basename is `rail`/`rail.exe` and whose
  first arg is `wrap` MUST be skipped. If no entry changes, the config file MUST
  NOT be rewritten and no backup is created.
- Before the first rewrite, Rail MUST create `<config>.bak` with the exact
  original bytes (`0600`); an existing `.bak` is never overwritten, preserving
  the pre-Rail original across repeated installs.
- `--dry-run` computes planned `wrapped`/`skipped` entries without creating
  backups or modifying files.
- `--restore` copies `<config>.bak` back to the config byte-for-byte and removes
  the backup. Missing backup for an explicit `--config` exits `1`.
- `--json` schema:
  `{"dry_run": <bool>, "restore": <bool>, "changed": <int>, "results": [{"client": "...", "config": "...", "exists": <bool>, "changed": <bool>, "restored": <bool>, "restore": <bool>, "dry_run": <bool>, "backup": "...", "wrapped": ["..."], "skipped": ["..."], "error": "..."}]}`.
- Malformed JSON or non-object `mcpServers`/server entries exit `1` without
  writing.

## 4. Security invariants

- **I1:** `rail wrap` never passes workspace secrets to the child; only proxy
  URLs are added to the sanitized environment, and `RAIL_*` variables cannot be
  overridden by internal extras. `rail env import` stores secrets owner-only
  under `.rail/secrets/` (denied to workloads by I1-Native) and never prints,
  logs, or serializes raw values. `--delete` zero-overwrites before unlink.
- **I2:** No decision hot path changes; new commands are CLI orchestration only.
- **I3:** `rail wrap` preserves launch authorization before effect, escrow
  fail-closed behavior, and default-deny proxy allowlists from the workspace
  config. `rail learn` observation mode never injects credentials and is
  explicitly a policy-generation aid, not an enforcement path.
- **I4:** `rail wrap` emits the existing COSE_Sign1 launch receipt artifacts
  verifiable offline with `rail verify receipt`; ledger entries remain
  append-only hash-chained.
- **I5:** New Go code uses the standard library only (no new module requirements),
  canonical SPDX headers (`Apache-2.0` for `cmd/rail/**`), and cross-platform
  path handling (Linux, macOS, Windows).

## 5. Adversarial analysis

- **A1 — Secret leak through `env import` output/errors/config.** Stopping
  property: only counts and key names are printed; parse errors name line
  numbers only; `rail.workspace.json` stores only `{name, file, hosts}`; tests
  assert sentinel values never appear in stdout/stderr/config and `.env` is
  zero-overwritten and removed with `--delete`.
- **A2 — Symlink attack on `.env` delete or secret store.** Stopping property:
  source and store paths are `Lstat`-checked and symlinks are rejected before
  any read, zero-overwrite, or write.
- **A3 — `mcp install` double-wraps or corrupts client config.** Stopping
  property: already-wrapped entries are skipped; unknown keys are preserved;
  second run is byte-identical; `.bak` holds exact original bytes and `--restore`
  reproduces them byte-for-byte.
- **A4 — `learn` generates an invalid or permissive policy.** Stopping property:
  generated TOML is compiled with `policyfile.CompileTOML` before writing and is
  covered by `rail policy compile` tests; caps are fixed conservative defaults;
  workspace allowlists are narrowed, not widened, to observed hosts/methods.
- **A5 — `wrap` proxy is orphaned or leaks proxy env to the parent.** Stopping
  property: proxy listens on `127.0.0.1:0` with a deferred close after child
  exit; proxy variables exist only in the child's sanitized environment; tests
  assert the child observes the injected values and the receipt verifies.
- **A6 — `wrap` overwrites an existing workspace or fails on a fresh directory.**
  Stopping property: existing `rail.toml` is preserved and only compiled when
  `.rail/policy.bin` is missing; an empty directory auto-initializes with the
  zero-config circuit-breaker policy and exits `0` with a verifiable receipt.

## 6. Acceptance evidence and release checklist

- `specs/SPEC-043.md` frozen; `GATE-0056`/`RESULT-056` sealed with manifest hash
  and SSH-signed DCO commit on `release/v0.4.0`.
- Evidence: `gofmt -l .`, `go vet ./...` across `core`, `cmd/rail`,
  `tools/rail-gate`, `tools/release-check`, `go test -race ./...`,
  `release-check license/workflows/ruleset/package`, `rail-gate
  verify-staged`/`verify`/`verify-range`, and `release-check dco`.
- Human-approved next step (not executed here): `git push -u origin
  release/v0.4.0`; the `0.4.0` version bump and final release PR occur in Phase 3.
