# Rail Skill (`v0.4.0`)

Canonical agent/operator skill for the compiled `rail` CLI and `rail serve`
gateway. Every command, flag, exit code, and fail-closed rule below matches
`rail --help`, each subcommand `--help`, and [`docs/CLI.md`](docs/CLI.md) at
`0.4.0` (`SPEC-042`).

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Success. |
| `1` | Usage, I/O, config error, or `rail recover` diagnostics with unresolved issues (including `--json` with `--pretty`). |
| `2` | Verification, policy, denial, escrow, or refusal negative, including native `--require-i1` kernel-isolation refusal (`rail exec`, `rail selftest`). |
| `3` | Unsupported substrate or refused legacy `--sandbox` / self-declared `--external-isolation` gate. |

## Commands

```text
rail version
rail init [--dir D | --workspace D] [--force] [--json]
rail policy compile --file F [--out F] [--json]
rail policy check --file F [--json]
rail policy explain --file F [--resource ID] [--op OP] [--amount N] [--json|--pretty]
rail policy test --file F --cases F [--json]
rail policy diff --old F --new F --cases F [--json]
rail doctor [--workspace D] [--json]
rail recover --workspace D [--dry-run] [--repair-tail] [--json]
rail audit query [--since DURATION] [--decision ALLOW|DENY|ESCROW] [--reason CODE] [--workspace D] [--json]
rail exec [--workspace D] [--config F] [--workload-id HEX32] [--amount N] [--resource N]
          [--idempotency-key HEX32] [--policy F] [--no-policy]
          [--require-i1] [--external-isolation] [--namespace] [--sandbox] [--json] -- CMD [ARGS...]
rail approve [--workspace D] [--escrow-id HEX32] [--approval-key F] [--no-exec]
             [--qr] [--web-ui OUT.html] [--response TOKEN | --response-file F]
             [--allow-local-webhook] [--notify] [--json]
rail approve <HEX32> [--workspace D] [--approval-key F] [--no-exec] [--json]
rail escrow list|poll <id>|approve <id>|veto <id> --reason TEXT [--workspace D] [--json]
rail circuit status|reset --lease <id> [--workspace D] [--json]
rail lease delegate|issue --parent <lease-id|root> --spend-limit MICROS --ttl DURATION
                          [--scope PATTERN]... [--method METHOD]... [--workspace D] [--json]
rail lease list|revoke <id> [--reason TEXT] [--workspace D] [--json]
rail verify receipt --receipt F --entry F (--pub HEX | --pub-file F) [--mldsa-pub HEX | --mldsa-pub-file F] [--alg 8|19|both] [--json|--pretty]
rail verify consistency --receipt F --old-root HEX --new-root HEX (--pub HEX | --pub-file F)
                        [--mldsa-pub HEX | --mldsa-pub-file F] [--alg 8|19|both] [--json|--pretty]
rail verify checkpoint --body F --bundle F --log-pub HEX --witness-pubs HEX[,HEX]
                       [--alg 8|19|both] [--json|--pretty]
rail verify entry --entry F [--json|--pretty]
rail verify bundle --bundle F (--pub HEX | --pub-file F) [--mldsa-pub HEX | --mldsa-pub-file F] [--require-hardware]
                   [--allow-private-hosts] [--allow-embedded-keys] [--json|--pretty]
rail verify trust-bundle --bundle F (--pub HEX | --pub-file F) [--mldsa-pub HEX | --mldsa-pub-file F] [--allow-embedded-keys] [--json]
rail platforms [--json]
rail serve [--workspace D] [--config F] [--listen ADDR] [--allow-private-hosts]
           [--webhook-url URL] [--webhook-secret-file F] [--webhook-signing-key-file F]
           [--metrics-addr ADDR] [--json]
rail proof export --url URL --sequence N --out F [--json]
rail selftest [--substrate unix|vsock|namespace|ebpf] [--require-i1] [--external-isolation]
              [--force-memory-lock-failure] [--multi-node] [--json]
rail wrap [--workspace D] [--require-i1] [--amount N] [--json] -- CMD [ARGS...]
rail env import FILE [--workspace D] [--allow-host HOST] [--delete] [--json]
rail learn [--workspace D] [--out PATH] [--force] [--json] -- CMD [ARGS...]
rail mcp install [--client claude|cursor|windsurf|cline|all] [--config PATH] [--workspace D]
                 [--dry-run] [--restore] [--json]
```

## Zero-config workflows (`SPEC-043`)

- **Wrap anything:** `rail wrap --workspace . -- <cmd>` auto-initializes a
  missing workspace with 60 req/min circuit-breaker defaults, starts an
  ephemeral `127.0.0.1:0` proxy, injects `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`
  into the sanitized child, and runs `rail exec` with a COSE_Sign1 receipt.
  `--json` adds `proxy_url`, `workspace`, and `auto_initialized`.
- **Import `.env` safely:** `rail env import .env --delete --json` stores each
  key owner-only under `.rail/secrets/<KEY>`, binds `--allow-host` values into
  `rail.workspace.json`, never prints secret values, zero-overwrites and removes
  the source file, and returns
  `{"imported_count":N,"keys":[...],"deleted_source":bool}`.
- **Learn a policy:** `rail learn -- <cmd>` records observed upstream
  `host:port`/methods in `.rail/learn.json` and writes a compilable locked-down
  `rail.toml` (or `rail.learned.toml` when `rail.toml` exists unless `--force`).
  `--json` keeps stdout a single JSON document.
- **Install into MCP clients:** `rail mcp install --client all` (or `--config
  PATH`) rewrites `mcpServers.<name>` to `rail wrap --workspace <abs> -- <cmd>`,
  skips already-wrapped entries, writes `<config>.bak` once, supports
  `--dry-run`, and `--restore` restores the original JSON byte-for-byte.

## Zero-backend escrow approvals (`SPEC-044`)

- **QR challenge:** `rail approve --workspace D --qr` prints
  `rail://approve?v=1&ws=...&escrow=...&hash=...&exp=...&chal=...` and a
  terminal QR without releasing. `[approvals] qr = true` also shows it on
  `exec`/`wrap` escrow holds.
- **Offline token:** `rail approve --web-ui approve.html` writes a
  self-contained WebCrypto Ed25519 / ECDSA P-256 / WebAuthn
  `navigator.credentials.get` page producing
  `rail-approve-v1.<b64url_payload>.<b64url_sig>`. Verify and release with
  `rail approve --response <token>` or `--response-file F`; tamper, expiry,
  and replay exit `2`.
- **Signed webhooks:** `[approvals.webhook] url = "https://..."` and
  `format = "generic"|"slack"|"discord"|"ntfy"` in `rail.toml` sends
  `X-Rail-Signature-Ed25519` TLS 1.3 POSTs on `ESCROW_REQUIRED` from `exec`,
  `wrap`, and `serve`; loopback/private requires `--allow-local-webhook`.
- **Desktop notify:** `--notify` or `[approvals] desktop_notify = true`
  dispatches `osascript` / `notify-send` / PowerShell balloon; headless/CI is
  a silent no-op.

## Autonomous runtime & offline verifier (`SPEC-045`)

- `rail init --preset coding` / `rail wrap --preset coding` enable passive
  baseline, loop breaker (15 identical calls/10 s → `LOOP_DETECTED`), and
  `[receipts]` retention. `rail allow HOST [--method M]` updates allowlist and
  recompiles policy.
- `rail status [--json]`, `rail top --once [--json]`, `rail replay
  [--seq N|--last N] [--json]`, `rail compact [--json]`, `rail doctor --fix`,
  `rail export --html OUT.html`, `rail trust install [--dry-run]`.
- Offline HTML verifier embeds receipt/entry/public keys and inline WebCrypto
  Ed25519 + ML-DSA-65 structural/hash-chain checks with green/red badge.

## Install (verified, cross-OS)

Checksums are mandatory; neither installer has a skip-verification switch.
Both read `SHA256SUMS.txt`, fail closed on a missing/malformed/mismatched
entry, and install into `~/.local/bin` (`%USERPROFILE%\.local\bin` on Windows).

```bash
# Linux / macOS / Git Bash (POSIX shells)
bash scripts/install.sh --version 0.4.0
```

```powershell
# Windows PowerShell (downloads rail_<ver>_windows_<arch>.zip, verifies SHA-256)
powershell -ExecutionPolicy Bypass -File scripts/install.ps1
# optional: -Version 0.4.0 -InstallDir "$env:USERPROFILE\.local\bin"
```

If the install directory is not on `PATH`, the installers print copy-pasteable
setup commands:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

```powershell
$env:Path = "$env:USERPROFILE\.local\bin;$env:Path"
[Environment]::SetEnvironmentVariable("Path", "$env:USERPROFILE\.local\bin;" + [Environment]::GetEnvironmentVariable("Path","User"), "User")
```

## Complete Self-Contained Workspace & Policy Schemas (`v0.4.0`)

Everything below is grounded in `SPEC-006` (§3.1 workspace/policy) and
`SPEC-025` (§3.1 escrow/velocity rules). `rail init --dir .` scaffolds all
files; use these exact key names — unknown policy keys are rejected
(`POLICY_UNKNOWN_KEY`), and unknown workspace JSON keys are silently ignored.

### 1. `rail.workspace.json` — outbound host allowlist (`hosts`)

Outbound host allowlisting lives ONLY in `rail.workspace.json` under
`"hosts"` (plus per-tool `serve_tools[].host` for `rail serve`), NOT in
`rail.toml`. There is no `allowed_hosts` key in v0.4.0; adding one has no
effect and an empty/missing `hosts` fails closed (`config requires
secret_file, header_name, hosts`). Exact version-1 shape:

```json
{
  "version": 1,
  "workload_id": "<workload_id from rail init>",
  "policy": "rail.toml",
  "secret_file": "rail.secret",
  "header_name": "X-API-Key",
  "prefix": "Bearer ",
  "hosts": ["api.example.com"],
  "tls_ca_file": "",
  "socket_path": "",
  "verifier_pub_hex": "<verifier_pub_hex from rail init>",
  "reference_measurement_hex": "<reference_measurement_hex from rail init>",
  "attest_key_file": ".rail/attest.key",
  "receipts_dir": ".rail/receipts",
  "pending_dir": ".rail/pending",
  "approver_key_file": ".rail/approver.key",
  "approver_pub_file": ".rail/approver.pub",
  "approver_id": "<approver_id from rail init>",
  "resource_id": 1,
  "amount_minor": 0,
  "serve_addr": "127.0.0.1:8787",
  "serve_tools": [
    {
      "name": "echo",
      "resource_id": 1,
      "host": "api.example.com",
      "port": 443,
      "method": "POST",
      "path": "/v1/echo",
      "amount": 0
    }
  ]
}
```

Replace each `<... from rail init>` placeholder with the matching value from
the `rail.workspace.json` written by `rail init`; `rail init` also creates the
referenced `rail.secret` and `.rail/*` keys. Optional keys: `serve_tools`,
`serve_addr`, `allow_private_hosts` (local development only;
link-local/metadata remain denied), `sandbox`, `compact_receipt_pointers`,
`scrub_response_secrets`, `canary_tokens`, `webhook_url`,
`webhook_secret_file`, `webhook_signing_key_file`.

### 2. `rail.toml` — policy rules, ops mask, escrow, and velocity

Key names are exact: `resource_id`, `ops`, `max_amount_minor`,
`spend_limit_minor`, `escrow_threshold_minor`, `require_escrow`. There is no
`[[velocity]]` table and no `resource`/`max_amount`/`escrow_threshold`/
`allowed_ops` aliases: velocity fields (`max_calls_per_window`,
`max_spend_micros_per_window`, `window_ms`) live in the same `[[rules]]`
table, and `auto_release_after_ms` requires an escrow rule. Allowed ops are
`read`, `authorize_mutation`, `escrow_release`.

**Fail-closed warning:** `default_allowed_ops` is a required global op mask
ANDed with every rule's `ops`. `default_allowed_ops = []` denies every op
(including reads/mutations) even when a `[[rules]]` entry lists them. There
is no implicit allow.

```toml
policy_epoch = 1
authority_epoch = 1
min_policy_epoch = 1
lease_ttl = 5000
max_escrow_ticks = 900000
# Required global op mask; must include every op you intend to allow.
default_allowed_ops = ["read", "authorize_mutation", "escrow_release"]

[[rules]]
resource_id = 1
ops = ["read", "authorize_mutation", "escrow_release"]
max_amount_minor = 1000
spend_limit_minor = 5000
rate_limit = 100
# amount >= escrow_threshold_minor is held for approval (rail approve).
escrow_threshold_minor = 500
require_escrow = false
# Optional SPEC-025 fields (all in [[rules]]):
auto_release_after_ms = 60000
max_calls_per_window = 10
max_spend_micros_per_window = 1000000
window_ms = 1000
label = "starter"
```

Validation bounds (SPEC-006/SPEC-025): `auto_release_after_ms` is `0` or
`[100, 86400000]` and requires escrow; `max_calls_per_window`,
`max_spend_micros_per_window`, and `window_ms` are either all `0` or both
thresholds non-zero with `window_ms` in `[1, 86400000]`; at most 64 velocity
rules per policy.

### 3. `policy-cases.json` — `rail policy test --cases` schema

```json
{
  "cases": [
    {"name": "small mutation allowed", "resource": 1, "op": "authorize_mutation", "amount": 100, "expect": "ALLOW", "reason": "OK"},
    {"name": "over max denied", "resource": 1, "op": "authorize_mutation", "amount": 2000, "expect": "DENY", "reason": "AMOUNT_INVALID"},
    {"name": "escrow threshold", "resource": 1, "op": "authorize_mutation", "amount": 600, "expect": "ESCROW", "reason": "ESCROW_REQUIRED"},
    {"name": "unknown resource denied", "resource": 9, "op": "authorize_mutation", "amount": 10, "expect": "DENY", "reason": "RESOURCE_NOT_ALLOWED"},
    {"name": "read allowed", "resource": 1, "op": "read", "expect": "ALLOW"}
  ]
}
```

Fields: `name` (optional string), `resource` (non-zero integer resource id),
`op` (`read` | `authorize_mutation` | `escrow_release`), `amount` (optional
non-negative integer; omit for `read`), `expect` (`ALLOW` | `DENY` |
`ESCROW`), `reason` (optional expected reason code such as `OK`,
`AMOUNT_INVALID`, `ESCROW_REQUIRED`, `RESOURCE_NOT_ALLOWED`,
`SPEND_LIMIT_EXCEEDED`, `RATE_LIMIT_EXCEEDED`). The file is strict JSON:
unknown fields (including `host`), duplicate keys, BOM, trailing data, and
depth > 8 are rejected; 1–10,000 cases, 1 MiB max. `host` is NOT a policy
case field — host allowlisting is enforced at the workspace/transport level
via `rail.workspace.json` `hosts`.

```bash
rail policy compile --file rail.toml --out .rail/policy.bin
rail policy test --file .rail/policy.bin --cases policy-cases.json --json
```

### 4. End-to-end `rail exec` → verify → `rail approve` sequence

```bash
# 1. Initialize workspace (rail.toml, rail.workspace.json, rail.secret, .rail/ keys)
rail init --dir .

# 2. Validate policy and cases (exit 0 only when every case matches)
rail policy compile --file rail.toml --out .rail/policy.bin
rail policy test --file .rail/policy.bin --cases policy-cases.json --json

# 3. Authorize and run a child command; signed receipt is written before launch
rail exec --config rail.workspace.json --idempotency-key <32-hex> -- echo hello

# 4. Verify the hybrid Ed25519 + ML-DSA-65 receipt offline
rail verify receipt \
  --receipt .rail/receipts/receipt.bin \
  --entry .rail/receipts/entry.bin \
  --pub-file .rail/receipts/log.pub \
  --mldsa-pub-file .rail/receipts/mldsa.pub \
  --alg both --pretty

# 5. Escrow: an amount >= escrow_threshold_minor exits 2 with request_id
#    (pending metadata in .rail/pending/<id>.env|json); approve releases once.
rail exec --config rail.workspace.json --amount 600 --idempotency-key <new-32-hex> -- echo escrow-demo
rail approve --workspace . --escrow-id <32-hex-request-id> --json
```

`rail verify receipt` flags: `--receipt F --entry F (--pub HEX | --pub-file F)
[--mldsa-pub HEX | --mldsa-pub-file F] [--alg 8|19|both] [--json|--pretty]`
(`--alg both` is the default suite;
`--json` and `--pretty` are mutually exclusive). `rail approve` accepts
`--workspace D --escrow-id HEX32 [--no-exec] [--json]`; `--no-exec` writes the
approval receipt without executing the held command. Serve-created autonomous
escrow tickets use `rail escrow list|poll|approve|veto` instead.

## Workflows

### Workspace, policy, and diagnosis

- `rail init --dir D [--json]` scaffolds `rail.toml`, `rail.workspace.json`,
  `rail.secret`, and `.rail` keys; `--force` rewrites starter files but keeps
  keys.
- `rail policy compile|check|explain|test|diff` operate offline on TOML/JSON or
  compiled RAILPOL2 binaries. `policy test` exits `0` only when all cases
  match; `policy diff` exits `2` when any case changes.
- `rail doctor --workspace D --json` is read-only and redacts secrets; checks
  substrate, Linux `user_namespaces` availability for `--sandbox` (`PASS` or
  actionable `WARN` with the EPERM/AppArmor detail), memory lock, boot/wall
  clock, keys, policy, and pending escrow.
- `rail recover --workspace D [--dry-run] [--repair-tail] [--json]` inspects
  `.rail/cli.wal`, `.rail/receipts/serve.wal`, escrow tickets, and delegation
  state. Torn tails/checksum corruption exit `1` with structured diagnostics;
  `--repair-tail` truncates only an incomplete trailing WAL frame and preserves
  intact prior frames; mid-log corruption is never repaired.
- `rail audit query` filters local clearing metadata and escrow records by
  `--since` duration, `--decision ALLOW|DENY|ESCROW`, and `--reason` code.

### Execution, escrow, and sandbox

- `rail exec --workspace D` resolves `D/rail.workspace.json` (and
  `D/.rail/policy.bin` when `--policy` is omitted); `--workspace` and
  `--config` are mutually exclusive (exit `1`). `rail exec --config F -- CMD
  [ARGS...]` authorizes the launch, writes a
  signed COSE/hybrid receipt before the child starts, and runs the child with
  a sanitized environment. Use a fresh `--idempotency-key HEX32` for each new
  launch with the same workload/resource/amount. Escrow-triggered launches
  write `.rail/pending/<id>.env|json` and exit `2`.
- `rail approve --workspace D [--escrow-id HEX32] [--no-exec] [--json]`
  releases a pending CLI escrow exactly once. `rail init` pins an Ed25519
  `operator_approval_pubkey` (plus `workspace_id`) in `rail.workspace.json`;
  the private key defaults to `~/.rail-operator/approval.key` and is overridden
  by `--approval-key` or `RAIL_APPROVAL_KEY` (never inside `.rail/`). `rail
  approve` auto-discovers it, signs `RAIL-APPROVE-V1` (workspace id, escrow id,
  request hash, issued_at_unix), and fails closed on missing, mismatched,
  tampered, or stale approvals, closing same-session self-approval; legacy
  workspaces without the pinned key keep working. `rail exec` automatically
  applies native kernel isolation: Linux namespaces+Landlock+Seccomp, Windows
  AppContainer+Job Object with kernel DACL deny fallback for unpackaged
  binaries on restricted builds, macOS Seatbelt denying `rail.secret`, `.rail/`,
  `~/.ssh`, and outbound TCP/UDP sockets. `--require-i1` exits `2` if kernel
  isolation cannot be established; otherwise a structured
  `WARNING: I1_NATIVE_DEGRADED` is emitted and the child still runs on
  restricted nested containers. `rail selftest --require-i1` spawns a real
  isolated probe, verifies signed approval enforcement, and exits `2` when
  kernel isolation cannot be initialized. Host-root compromise still requires
  I1-Hardware (Firecracker microVM / confidential-computing enclaves, tracked
  in `ROADMAP.md`). `rail exec --json` emits one JSON
  document including bounded, redacted, UTF-8-safe `child_stdout` and
  `child_stderr` fields (64 KiB per stream) while streaming child output to
  stderr. On Windows, `rail doctor` `key_permissions` warnings include
  copy-pasteable `icacls` commands alongside POSIX `chmod 600` guidance.
- `rail exec --sandbox` runs the child in a Linux user/mount/PID/net namespace
  plus seccomp filter. On non-Linux hosts it fails closed with exit `3`
  (`UNSUPPORTED_SUBSTRATE`). On Linux hosts that deny unprivileged user
  namespaces (`CLONE_NEWUSER` `EPERM`, e.g. Ubuntu 24.04+
  `kernel.apparmor_restrict_unprivileged_userns=1`) it fails closed with exit
  `3` and an actionable diagnostic (`linux sandbox namespace probe failed
  (EPERM: unprivileged user namespaces restricted by kernel/AppArmor)`); it
  never falls back to unsandboxed execution. For the legacy `--sandbox`,
  `--require-i1` refuses unverified isolation with exit `3`;
  `--external-isolation` is only a declaration and must not be used as proof
  of isolation.

### Autonomy controls

- `rail escrow list|poll <id>|approve <id>|veto <id> --reason TEXT` manages
  serve-created autonomous escrow tickets in `.rail/escrow-tickets.json`.
  `veto` is terminal (`VETOED`/`DENY`); `approve` requests immediate release;
  auto-released tickets produce signed receipts under
  `.rail/escrow-receipts/<id>.receipt` with `decision=ALLOW` and
  `escrow_resolution=AUTO_RELEASED`.
- `rail circuit status|reset --lease <id>` reads persisted velocity trips and
  resets a 32-hex lease/workload scope (or `all`). `VELOCITY_TRIPPED` denies
  subsequent mutations until reset.
- `rail lease delegate --parent <lease-id|root> --spend-limit MICROS --ttl
  DURATION [--scope PATTERN]... [--method METHOD]...` mints an attenuated
  child lease (budget/expiry/scope/method subset, depth <= 4); over-budget or
  widened children fail with exit `2`. `rail lease issue` is a root lease
  alias; `rail lease revoke <id>` cascades revocation to descendants.

### Gateway and proxy (`rail serve`)

- `rail serve --workspace <dir> --listen 127.0.0.1:0 --json` starts the stateless
  MCP `2026-07-28` gateway (`/mcp`), HTTP/CONNECT proxy, discovery, trust
  bundle, proof export, and compact receipt endpoints. `--listen 127.0.0.1:0`
  binds an OS-assigned ephemeral port; the `"listening"` field in JSON output
  and the printed URLs always contain the actual bound `127.0.0.1:<port>`
  (never `:0`). `SIGINT`/`SIGTERM` trigger a clean drain and exit `0`.
  `--workspace D` resolves `D/rail.workspace.json` when `--config` is omitted
  (passing both is a usage error, exit `1`). `POST /mcp` accepts standard
  JSON-RPC 2.0 `initialize` and `tools/list` without `Mcp-Method`/`Mcp-Name`
  headers (read-only, no receipt) and accepts `tools/call` via the JSON-RPC
  method and/or `Mcp-Method: tools/call` with `Mcp-Name` or `params.name`;
  malformed requests fail closed with `-32600`/`-32602`.
- `--webhook-url URL [--webhook-secret-file F] [--webhook-signing-key-file F]`
  enables signed outbound webhooks (`ESCROW_REQUIRED`,
  `ESCROW_AUTO_RELEASED`, `ESCROW_VETOED`, `VELOCITY_TRIPPED`,
  `LEASE_DELEGATED`, `WITNESS_EQUIVOCATION`, `DENY`,
  `EGRESS_GUARD_BLOCKED`) with `Rail-Webhook-Id`, `Rail-Webhook-Timestamp`,
  and `Rail-Webhook-Signature` (`v1=<hex hmac_sha256>` plus optional
  `ed25519=<hex>` over `timestamp + "." + body`). HTTPS is required except
  loopback development (`http://127.0.0.1` / `localhost`); redirects are
  refused.
- `--metrics-addr ADDR` exposes OpenMetrics `/metrics` (also on the main
  listener) with bounded-cardinality labels only
  (`rail_clearing_decisions_total{decision,reason}`,
  `rail_clearing_latency_seconds`, `rail_velocity_trips_total`,
  `rail_escrow_pending`, `rail_webhook_queue_depth`, `rail_active_leases`).
- `/healthz` reports process liveness (`200` while serving); `/readyz` reports
  custodian, policy, witness-set, and authority-lease readiness (`503` with
  failing code otherwise). `SIGTERM` drains in-flight requests for up to 30s.
- `--allow-private-hosts` is an explicit local-development opt-in for loopback
  and RFC 1918/ULA upstreams; link-local, metadata (`169.254.169.254`),
  unspecified, and multicast addresses remain denied. Never enable it in
  production.
- Workspace config `scrub_response_secrets: true` with `canary_tokens`
  redacts registered canary values from upstream responses; policy rules with
  `max_request_bytes`, `allowed_content_types`, and `deny_body_patterns`
  (RAILPOL2 v3) block with `EGRESS_GUARD_BLOCKED` before egress.
- Local loopback IPC `POST /rail/ipc/delegate` accepts
  `{parent_lease_id, spend_limit_micros, ttl_ms, scopes, methods}` and rejects
  non-loopback peers with `403`.

### Offline verification

- `rail verify receipt|consistency|checkpoint|bundle|trust-bundle` verifies
  COSE/hybrid receipts, Merkle proofs, checkpoints, and trust bundles offline.
  Pass `--pub-file` / `--mldsa-pub-file` (or inline `--pub` / `--mldsa-pub`)
  for pinned keys; file forms are read directly by `rail` and work unchanged
  in PowerShell, `cmd.exe`, Bash, and Zsh. Passing both inline and file forms
  exits `1`. Use `--require-hardware` to reject software-only attestation.
  `--pub`/`--pub-file` is mandatory unless the development-only
  `--allow-embedded-keys` flag is given. `rail verify entry` is a structural
  CBOR check only and is never authorization evidence.

```bash
# Offline proof bundle verification with file-based pinned keys
rail verify bundle --bundle proof.json \
  --pub-file .rail/receipts/log.pub \
  --mldsa-pub-file .rail/receipts/mldsa.pub --json

# Development-only trust bundle verification (embedded keys)
rail verify trust-bundle --bundle ... --allow-embedded-keys --json
rail verify trust-bundle --bundle trust-bundle.json --allow-embedded-keys --json

# Pinned trust bundle verification with file-based keys
rail verify trust-bundle --bundle trust-bundle.json \
  --pub-file .rail/receipts/log.pub \
  --mldsa-pub-file .rail/receipts/mldsa.pub --json
```
- `rail proof export --url URL --sequence N --out F` fetches a self-contained
  proof bundle from a running serve instance for offline `rail verify bundle`.

## Fail-closed rules

- Default deny: unknown resources, disallowed ops/methods/paths, missing or
  malformed amounts, missing approvals, expired leases, replayed sequences, and
  revoked/unknown keys fail closed.
- Hybrid downgrade protection: when the trust bundle carries an ML-DSA-65 key,
  single-signature receipts are rejected unless verification explicitly opts
  into a historical policy.
- Confused-deputy/secret-echo: never put raw secrets in bodies, headers, logs,
  or errors; canary tokens are non-secret sentinels. Custodian secrets stay in
  locked custodian memory.
- Crash/corruption: WAL checksum failures, torn frames without `--repair-tail`,
  corrupt escrow/delegation state, and missing trust anchors fail closed; never
  silently drop or forge receipts.
- Substrate: `rail exec` attempts native kernel I1 isolation by default;
  `--require-i1` fails closed with exit `2` when kernel isolation cannot be
  established. The legacy `--sandbox` flag and a bare self-declared
  `--external-isolation` refuse with exit `3`; never claim I1 enforcement
  without kernel isolation or a verifiable external substrate.
- Release boundary: never push to `main`, create tags, trigger hosted CI, or
  publish packages without explicit human approval.

## Shared golden vectors and conformance

- `specs/vectors/phase1.json`..`phase4.json` are validated across Go, Rust,
  Node.js, and Python via `bash scripts/conformance.sh` (Linux/macOS/Git Bash)
  or `scripts/conformance.ps1` (Windows).
- Enterprise lifecycle drill: `bash tools/blackbox/e2e_v020_drill.sh`.
- License/SPDX boundary: `(cd tools/release-check && go run . license --repo ../..)`.
