# Rail Skill (`v0.2.0`)

Canonical agent/operator skill for the compiled `rail` CLI and `rail serve`
gateway. Every command, flag, exit code, and fail-closed rule below matches
`rail --help`, each subcommand `--help`, and [`docs/CLI.md`](docs/CLI.md) at
`0.2.0` (`SPEC-029`).

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Success. |
| `1` | Usage, I/O, config error, or `rail recover` diagnostics with unresolved issues (including `--json` with `--pretty`). |
| `2` | Verification, policy, denial, escrow, or refusal negative. |
| `3` | Unsupported substrate or refused I1/I4 gate (`--require-i1`, sandbox, selftest). |

## Commands

```text
rail version
rail init [--dir D] [--force] [--json]
rail policy compile --file F [--out F] [--json]
rail policy check --file F [--json]
rail policy explain --file F [--resource ID] [--op OP] [--amount N] [--json|--pretty]
rail policy test --file F --cases F [--json]
rail policy diff --old F --new F --cases F [--json]
rail doctor [--workspace D] [--json]
rail recover --workspace D [--dry-run] [--repair-tail] [--json]
rail audit query [--since DURATION] [--decision ALLOW|DENY|ESCROW] [--reason CODE] [--workspace D] [--json]
rail exec [--config F] [--workload-id HEX32] [--amount N] [--resource N]
          [--idempotency-key HEX32] [--policy F] [--no-policy]
          [--require-i1] [--external-isolation] [--namespace] [--sandbox] [--json] -- CMD [ARGS...]
rail approve [--workspace D] [--escrow-id HEX32] [--no-exec] [--json]
rail escrow list|poll <id>|approve <id>|veto <id> --reason TEXT [--workspace D] [--json]
rail circuit status|reset --lease <id> [--workspace D] [--json]
rail lease delegate|issue --parent <lease-id|root> --spend-limit MICROS --ttl DURATION
                          [--scope PATTERN]... [--method METHOD]... [--workspace D] [--json]
rail lease list|revoke <id> [--reason TEXT] [--workspace D] [--json]
rail verify receipt --receipt F --entry F --pub HEX [--mldsa-pub HEX] [--alg 8|19|both] [--json|--pretty]
rail verify consistency --receipt F --old-root HEX --new-root HEX --pub HEX
                        [--mldsa-pub HEX] [--alg 8|19|both] [--json|--pretty]
rail verify checkpoint --body F --bundle F --log-pub HEX --witness-pubs HEX[,HEX]
                       [--alg 8|19|both] [--json|--pretty]
rail verify entry --entry F [--json|--pretty]
rail verify bundle --bundle F --pub HEX [--mldsa-pub HEX] [--require-hardware]
                   [--allow-private-hosts] [--allow-embedded-keys] [--json|--pretty]
rail verify trust-bundle --bundle F --pub HEX [--mldsa-pub HEX] [--allow-embedded-keys] [--json]
rail platforms [--json]
rail serve [--config F] [--listen ADDR] [--allow-private-hosts]
           [--webhook-url URL] [--webhook-secret-file F] [--webhook-signing-key-file F]
           [--metrics-addr ADDR] [--json]
rail proof export --url URL --sequence N --out F [--json]
rail selftest [--substrate unix|vsock|namespace|ebpf] [--require-i1] [--external-isolation]
              [--force-memory-lock-failure] [--multi-node] [--json]
```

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

- `rail exec --config F -- CMD [ARGS...]` authorizes the launch, writes a
  signed COSE/hybrid receipt before the child starts, and runs the child with
  a sanitized environment. Use a fresh `--idempotency-key HEX32` for each new
  launch with the same workload/resource/amount. Escrow-triggered launches
  write `.rail/pending/<id>.env|json` and exit `2`.
- `rail approve --workspace D [--escrow-id HEX32] [--no-exec] [--json]`
  releases a pending CLI escrow exactly once.
- `rail exec --sandbox` runs the child in a Linux user/mount/PID/net namespace
  plus seccomp filter. On non-Linux hosts it fails closed with exit `3`
  (`UNSUPPORTED_SUBSTRATE`). On Linux hosts that deny unprivileged user
  namespaces (`CLONE_NEWUSER` `EPERM`, e.g. Ubuntu 24.04+
  `kernel.apparmor_restrict_unprivileged_userns=1`) it fails closed with exit
  `3` and an actionable diagnostic (`linux sandbox namespace probe failed
  (EPERM: unprivileged user namespaces restricted by kernel/AppArmor)`); it
  never falls back to unsandboxed execution. `--require-i1` refuses unverified
  isolation with exit `3`; `--external-isolation` is only a declaration and
  must not be used as proof of isolation.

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

- `rail serve --config F --listen ADDR [--allow-private-hosts] [--json]` starts
  the stateless MCP `2026-07-28` gateway (`/mcp`), HTTP/CONNECT proxy,
  discovery, trust bundle, proof export, and compact receipt endpoints.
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
  Pass `--mldsa-pub` for hybrid receipts and use `--require-hardware` to reject
  software-only attestation. `--pub` is mandatory unless the development-only
  `--allow-embedded-keys` flag is given. `rail verify entry` is a structural
  CBOR check only and is never authorization evidence.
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
- Substrate: `--require-i1` and `--sandbox` refuse with exit `3` when the
  required isolation is unavailable; never claim I1 enforcement without
  verifiable external isolation.
- Release boundary: never push to `main`, create tags, trigger hosted CI, or
  publish packages without explicit human approval.

## Shared golden vectors and conformance

- `specs/vectors/phase1.json`..`phase4.json` are validated across Go, Rust,
  Node.js, and Python via `bash scripts/conformance.sh` (Linux/macOS/Git Bash)
  or `scripts/conformance.ps1` (Windows).
- Enterprise lifecycle drill: `bash tools/blackbox/e2e_v020_drill.sh`.
- License/SPDX boundary: `(cd tools/release-check && go run . license --repo ../..)`.
