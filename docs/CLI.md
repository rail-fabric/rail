<!-- SPDX-FileCopyrightText: 2026 Rail Contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Rail CLI and Gateway Reference

Full command reference, gateway and proxy behavior, SDK integration, offline
proof export, and local checks. For the 20-second quickstart see
[`../README.md`](../README.md); for architecture and benchmarks see
[`ARCHITECTURE.md`](ARCHITECTURE.md); for the threat model see
[`THREAT-MODEL.md`](THREAT-MODEL.md).

## 1. Exit codes and output hygiene

- `0` success.
- `1` usage, I/O, or config error (including `--json` with `--pretty`).
- `2` verification, policy, denial, escrow, or refusal negative.
- `3` unsupported substrate or refused I1/I4 gate.

Human-readable output passes through `sanitizeTerminal` so untrusted paths,
labels, and diagnostics cannot inject ANSI or terminal control sequences.

### Verified installers (`scripts/install.sh` / `scripts/install.ps1`)

- Linux/macOS/Git Bash: `bash scripts/install.sh --version V [--install-dir D]`
  downloads or copies the POSIX binary (Windows Git Bash extracts
  `rail_<ver>_windows_<arch>.zip`), requires exactly one matching non-zero
  entry in `SHA256SUMS.txt`, verifies SHA-256, and installs atomically.
- Windows PowerShell: `powershell -ExecutionPolicy Bypass -File
  scripts/install.ps1 [-Version 0.4.0] [-InstallDir "$env:USERPROFILE\.local\bin"]`
  enforces TLS 1.2, downloads `rail_<ver>_windows_<arch>.zip` and
  `SHA256SUMS.txt` into a cleaned-up temp directory, verifies SHA-256 strictly
  (missing entry or mismatch exits non-zero; there is no `-SkipChecksum`
  switch), extracts `rail.exe`, and runs `rail.exe version`.
- Both installers print copy-pasteable `PATH` setup commands when the install
  directory is not on `PATH` (`export PATH="$HOME/.local/bin:$PATH"` for POSIX
  shells, `$env:Path` / `[Environment]::SetEnvironmentVariable` for Windows
  PowerShell).

`rail serve --workspace <dir> --listen 127.0.0.1:0 --json` resolves
`<dir>/rail.workspace.json` and reports the actual OS-assigned
`127.0.0.1:<port>` in `"listening"` (never `:0`). `rail exec --workspace <dir>`
resolves `<dir>/rail.workspace.json` and `<dir>/.rail/policy.bin`; passing
`--workspace` together with `--config` on `exec` or `serve` exits `1`.

## 2. CLI reference

```text
rail version
rail init               [--dir D | --workspace D] [--force] [--json]
rail policy compile     --file F [--out F] [--json]
rail policy check       --file F [--json]
rail policy explain     --file F [--resource ID] [--op read|authorize_mutation|escrow_release]
                        [--amount N] [--json] [--pretty]
rail exec               [--workspace D] [--config F] [--workload-id HEX32] [--amount N] [--resource N]
                        [--idempotency-key HEX32] [--policy F] [--no-policy]
                        [--require-i1] [--external-isolation] [--namespace] [--sandbox] [--json]
                        -- <command...>
rail policy test        --file F --cases F [--json]
rail policy diff        --old F --new F --cases F [--json]
rail approve            [--workspace D] [--escrow-id HEX32] [--approval-key F] [--no-exec]
                        [--qr] [--web-ui OUT.html] [--response TOKEN | --response-file F]
                        [--allow-local-webhook] [--notify] [--json]
rail approve <HEX32>    [--workspace D] [--approval-key F] [--no-exec] [--json]
rail escrow list|poll <id>|approve <id>|veto <id> --reason TEXT [--workspace D] [--json]
rail circuit status|reset --lease <id> [--workspace D] [--json]
rail lease delegate     --parent <lease-id|root> --spend-limit MICROS --ttl DURATION
                        [--scope PATTERN]... [--method METHOD]... [--workspace D] [--json]
rail lease list|revoke <id> [--reason TEXT] [--workspace D] [--json]
rail doctor             [--workspace D] [--json]
rail recover            --workspace D [--dry-run] [--repair-tail] [--json]
rail audit query        [--since DURATION] [--decision ALLOW|DENY|ESCROW] [--reason CODE]
                        [--workspace D] [--json]
rail platforms          [--json]
rail serve              [--workspace D] [--config F] [--listen ADDR] [--allow-private-hosts]
                        [--webhook-url URL] [--webhook-secret-file F]
                        [--webhook-signing-key-file F] [--metrics-addr ADDR] [--json]
rail proof export       --url URL --sequence N --out F [--json]
rail wrap               [--workspace D] [--require-i1] [--amount N] [--json] -- CMD [ARGS...]
rail env import         FILE [--workspace D] [--allow-host HOST] [--delete] [--json]
rail learn              [--workspace D] [--out PATH] [--force] [--json] -- CMD [ARGS...]
rail mcp install        [--client claude|cursor|windsurf|cline|all] [--config PATH]
                        [--workspace D] [--dry-run] [--restore] [--json]
rail allow              HOST [--method M]... [--workspace D] [--json]
rail status             [--workspace D] [--json]
rail top                [--workspace D] [--once] [--json]
rail replay             [--workspace D] [--seq N | --last N] [--json]
rail compact            [--workspace D] [--json]
rail export             --html OUT.html [--workspace D] [--json]
rail trust install      [--workspace D] [--dry-run] [--json]
rail doctor             [--workspace D] [--fix] [--json]
rail verify receipt     --receipt F --entry F (--pub HEX | --pub-file F)
                        [--mldsa-pub HEX | --mldsa-pub-file F] [--alg 8|19|both]
                        [--json] [--pretty]
rail verify consistency --receipt F --old-root HEX --new-root HEX (--pub HEX | --pub-file F)
                        [--mldsa-pub HEX | --mldsa-pub-file F] [--alg 8|19|both] [--json] [--pretty]
rail verify checkpoint  --body F --bundle F --log-pub HEX --witness-pubs HEX,HEX[,HEX]
                        [--alg 8|19|both] [--json] [--pretty]
rail verify entry       --entry F [--json] [--pretty]
                        (structural canonical-CBOR decode only; no signature check)
rail verify bundle      --bundle F (--pub HEX | --pub-file F)
                        [--mldsa-pub HEX | --mldsa-pub-file F] [--require-hardware]
                        [--allow-private-hosts] [--allow-embedded-keys] [--json] [--pretty]
rail verify trust-bundle --bundle F (--pub HEX | --pub-file F)
                        [--mldsa-pub HEX | --mldsa-pub-file F]
                        [--allow-embedded-keys] [--json]
rail selftest           [--json] [--substrate unix|vsock|namespace|ebpf] [--require-i1]
                        [--external-isolation] [--multi-node]
```

`rail verify bundle --require-hardware` fails closed with
`ATTESTATION_REQUIRED` (exit `2`) when the bundle carries only software-level
attestation. `rail verify bundle` and `rail verify trust-bundle` require
`--pub` or `--pub-file` (and reject an unpinned invocation with
`INVALID_ARGUMENT`) unless the
development-only `--allow-embedded-keys` flag is explicitly passed. Proof
bundles exported by `rail serve --allow-private-hosts` record
`allow_private_hosts: true`; verifying their loopback statements requires
`rail verify bundle --allow-private-hosts`. `rail verify entry` is a structural
canonical-CBOR decoding check only: it validates entry fields and encoding but
does not verify any signature, inclusion proof, or checkpoint, so it must not
be used as authorization evidence. `rail proof export` fetches
`/rail/proof/<sequence>` from a running `rail serve` and writes a self-contained
JSON bundle for offline verification with `rail verify bundle`. `rail approve`
releases an escrowed launch exactly once and executes the held child command
(with the same custodian boundary and sanitized environment as `rail exec`);
pass `--no-exec` to write only the approval receipt. `rail policy compile`
always emits the canonical `RAILPOL2` arena (up to 100,000 rules), so
`policy compile` and `rail serve` report the same policy hash for single-rule
and multi-rule policies; `policy check` and `policy explain` accept both
`RAILPOL1` and `RAILPOL2`, and `@rail-fabric/rail-wire` (Node.js) and
`rail-wire` (Rust) decode and validate the same `RAILPOL2` wire format.

### Zero-config commands (`SPEC-043`)

- **`rail wrap [--workspace D] [--require-i1] [--amount N] [--json] -- CMD [ARGS...]`**
  Auto-initializes a missing workspace (`rail.toml`, `rail.workspace.json`,
  `rail.secret`) with conservative circuit-breaker defaults (60 requests/minute
  via `max_calls_per_window = 60` / `window_ms = 60000`, `escrow_threshold_minor
  = 500`), compiles `.rail/policy.bin` when missing, starts an ephemeral
  `rail serve` HTTP/CONNECT proxy on `127.0.0.1:0`, injects `HTTP_PROXY`,
  `HTTPS_PROXY`, `ALL_PROXY` and lowercase variants into the sanitized child
  environment, and runs the existing isolated `rail exec` launch path with a
  COSE_Sign1 receipt. `--json` emits the `rail exec --json` object plus
  `proxy_url`, `workspace`, and `auto_initialized`. Policy compile diagnostics
  exit `2`; native `--require-i1` refusal exits `2` (SPEC-042 semantics).
- **`rail env import FILE [--workspace D] [--allow-host HOST] [--delete] [--json]`**
  Parses `KEY=VALUE`, optional `export`, `#` comments, and single/double-quoted
  values. Each secret is written owner-only to `.rail/secrets/<KEY>` and indexed
  in `rail.workspace.json` `env_secrets` without values; `--allow-host`
  (repeatable) adds hosts to `hosts`. Secret values are never printed.
  `--delete` zero-overwrites the source `.env` before removal. JSON:
  `{"imported_count":N,"keys":[...],"deleted_source":bool}`.
- **`rail learn [--workspace D] [--out PATH] [--force] [--json] -- CMD [ARGS...]`**
  Runs `CMD` through a local observation-mode HTTP/CONNECT proxy, records
  distinct upstream `host:port`, method, and request counts in
  `.rail/learn.json`, and writes a compilable `rail.toml` (default; or
  `rail.learned.toml` when `rail.toml` exists unless `--force`). Observed
  hosts/methods are recorded as comments and narrow `hosts` / `allowed_methods`
  in an existing `rail.workspace.json`. `--json` keeps stdout a single JSON
  document (child stdout goes to stderr).
- **`rail mcp install [--client claude|cursor|windsurf|cline|all] [--config PATH] [--workspace D] [--dry-run] [--restore] [--json]`**
  Detects Claude Desktop, Cursor, Windsurf, and Cline configs across Linux,
  macOS, and Windows, or targets `--config PATH`. Rewrites each
  `mcpServers.<name>` to `command: "rail"`, `args: ["wrap","--workspace",
  "<abs-workspace>","--","<orig-cmd>",...]`, skipping entries already wrapped by
  `rail wrap`. Creates `<config>.bak` once before the first rewrite; `--dry-run`
  plans without touching disk; `--restore` copies `.bak` back byte-for-byte.
  Malformed JSON exits `1`.

### Zero-backend escrow approvals (`SPEC-044`)

- **Challenge URI/QR:** `rail approve [--workspace D] [--escrow-id ID] --qr`
  prints `rail://approve?v=1&ws=<32hex>&escrow=<32hex>&hash=<64hex>&exp=<unix>&chal=<32hex>`
  and a Unicode half-block terminal QR without releasing the escrow. `--json`
  adds `uri`, `workspace_id`, `escrow_id`, `request_hash`, `expires_at`,
  `challenge`, `qr`, and inline `svg`. `[approvals] qr = true` also prints the
  QR/URI on `rail exec` / `rail wrap` escrow holds. The pure-Go stdlib QR
  encoder supports Byte mode, ECC L/M, versions 1–10.
- **Offline approver:** `rail approve --web-ui <out.html>` writes a fully
  self-contained HTML file (no external scripts/URLs) that signs the canonical
  `RAIL-APPROVE-V1` bytes using WebCrypto Ed25519, WebCrypto ECDSA P-256, or
  `navigator.credentials.get` WebAuthn, producing
  `rail-approve-v1.<base64url_payload>.<base64url_sig>`. `rail approve
  --response <token>` or `--response-file <path>` verifies workspace, escrow,
  request hash, expiry, and signature against the pinned Ed25519 operator key
  or registered `webauthn_p256_pubkey` / `approval_p256_pubkey`, then releases
  the escrow atomically. Tampered hash, expired challenge, and replay exit `2`.
- **Signed webhooks:** `[approvals.webhook]` in `rail.toml` accepts `url`,
  `format = "generic"|"slack"|"discord"|"ntfy"`, optional
  `signing_key_file`, and optional `ca_cert` (PEM CA bundle; workspace
  `webhook_ca_cert` / `tls_ca_file` are fallbacks). TLS 1.3 certificate
  verification is always enforced; verification is never disabled. On
  `ESCROW_REQUIRED` from `exec`, `wrap`, or `serve`,
  Rail sends a TLS 1.3 HTTPS POST with `X-Rail-Signature-Ed25519` (hex Ed25519
  over exact body bytes), `X-Rail-Timestamp`, and `X-Rail-Event`, using a
  public-IP SSRF dial filter. Loopback/private destinations are refused unless
  `--allow-local-webhook` (or `allow_local_webhook: true`) is set; `http` is
  only accepted for loopback under that opt-in. Metadata does not change the
  compiled policy hash.
- **Desktop notifications:** `--notify` on `exec`/`wrap`/`serve` or
  `[approvals] desktop_notify = true` dispatches a non-blocking native
  notification on `ESCROW_REQUIRED`: `osascript` (macOS), `notify-send`
  (Linux when available and a display is present), or PowerShell
  `NotifyIcon` balloon (Windows). `CI` and headless environments are silent
  no-ops.

### Autonomous runtime & portable verifier (`SPEC-045`)

- **`rail init --preset coding` / `rail wrap --preset coding`** adds
  `[autonomous] preset="coding" baseline=true loop_threshold=15
  loop_window_seconds=10` and `[receipts] max_local_mb=250 retain_days=14`.
  Passive baselines live in `.rail/baseline.json`; identical calls beyond 15 in
  10 s return `429 LOOP_DETECTED` on the proxy; private/metadata hosts are
  denied; `DELETE`/`PUT`/`PATCH`/over-policy spend escalate to escrow.
- **`rail allow HOST [--method M]...`** updates `rail.workspace.json` `hosts` /
  `allowed_methods`, records the baseline, and recompiles `.rail/policy.bin`.
- **`rail status`** emits a one-line (or JSON) protection summary with I1-Native
  mechanism, sealed secret count, loop/SSRF blocks, latest Merkle root and
  sequence. **`rail top --once`** snapshots calls/allow/deny/escrow/spend.
  **`rail replay`** deterministically decodes `.rail/cli.ops` with SHA-256
  digests and no upstream calls. **`rail doctor --fix`** repairs missing
  directories, stale `*.lock` files, and missing/stale `.rail/policy.bin`.
- **`rail compact`** (and auto-retention after exec/approve) seals a signed
  `RetentionCheckpoint` under `.rail/receipts/checkpoints/` before pruning
  expired/oversized raw artifacts while preserving WAL and latest receipt
  files.
- **`rail export --html OUT.html`** writes a zero-network single-file audit
  report embedding receipt/entry bytes, public keys, detached Ed25519
  signature, SHA-256 digest, and inline WebCrypto verification with a live
  green/red badge (plus ML-DSA-65 structural and Merkle root checks).
- **`rail trust install [--dry-run]`** generates `.rail/ca/rail-root-ca.pem`
  (ECDSA P-256 root CA, `0600` key) and prints/executes OS-native user trust
  store commands (`security`, `certutil -user -addstore Root`,
  `update-ca-certificates`).

### Policy unit tests and diffs

`rail policy test --file F --cases F [--json]` compiles the policy (source or
compiled binary) and evaluates a JSON case file of resource, op, amount, and
expected decision/reason assertions. It exits `0` only when every case matches
and `2` on any assertion mismatch or malformed case. `rail policy diff --old F
--new F --cases F [--json]` evaluates the same cases against both policies and
reports every decision change, exiting `0` when behavior is identical and `2`
when a case changes. Both are deterministic, offline, and never read secrets.

Case file schema (strict JSON; unknown fields, duplicate keys, BOM, trailing
data, and nesting deeper than 8 are rejected; 1–10,000 cases, 1 MiB max):

```json
{
  "cases": [
    {"name": "small mutation", "resource": 1, "op": "authorize_mutation",
     "amount": 100, "expect": "ALLOW", "reason": "OK"},
    {"name": "escrow hold", "resource": 1, "op": "authorize_mutation",
     "amount": 600, "expect": "ESCROW", "reason": "ESCROW_REQUIRED"}
  ]
}
```

`op` is `read`, `authorize_mutation`, or `escrow_release`; `expect` is
`ALLOW`, `DENY`, or `ESCROW`; `reason` is an optional stable reason name
(`OK`, `AMOUNT_INVALID`, `ESCROW_REQUIRED`, `RESOURCE_NOT_ALLOWED`,
`SPEND_LIMIT_EXCEEDED`, `RATE_LIMIT_EXCEEDED`, ...). Each case evaluates from
a clean policy snapshot.

### Native kernel I1 isolation (automatic, `SPEC-042`)

`rail exec` automatically attempts native OS kernel isolation of the child:

- **Linux:** user/mount/PID/net namespaces, `PR_SET_NO_NEW_PRIVS`, Landlock
  filesystem allow-list (mount overmounts hide `rail.secret` and `.rail/`), and
  Seccomp-BPF denying ptrace, process_vm_readv/writev, bpf, mount, umount2,
  unshare, setns, pivot_root, chroot, raw sockets, and internet sockets (only
  `AF_UNIX` custodian IPC is allowed).
- **Windows:** AppContainer low-integrity SID
  (`CreateAppContainerProfile` + `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`)
  with a kill-on-close Job Object (`KILL_ON_JOB_CLOSE`), automatic fallback to
  kernel DACL `DENY_ACCESS` ACEs on `rail.secret`/`.rail/` when unpackaged
  Win32/Go binaries run on builds restricting AppContainer unpackaged init.
- **macOS:** Seatbelt (`sandbox-exec`) profile denying reads/writes to
  `rail.secret`, `.rail/`, and `~/.ssh`, and denying outbound TCP/UDP sockets
  so only the local `AF_UNIX` custodian endpoint is reachable.

With `--require-i1`, `rail exec` and `rail selftest --require-i1` fail closed
with exit `2` when native kernel isolation cannot be established, before the
child runs. Without `--require-i1`, Rail prints a structured
`WARNING: I1_NATIVE_DEGRADED: ...` to stderr and degrades cleanly so restricted
nested containers and CI keep working. Host-root compromise still requires
I1-Hardware (Firecracker microVM / confidential-computing enclaves, tracked in
`ROADMAP.md`). `rail exec --json` adds `i1_native`, `i1_native_verified`, and
(when degraded) `i1_native_warning`.

### Signed operator escrow approval (`SPEC-042`)

`rail init` generates an Ed25519 operator approval keypair. The public key is
pinned as `operator_approval_pubkey` (with random `workspace_id`) in
`rail.workspace.json`; the private key is stored outside `.rail/` at
`~/.rail-operator/approval.key` (override with `--approval-key` or
`RAIL_APPROVAL_KEY`) with `0600`/owner-only permissions and symlink rejection.
`rail approve` auto-discovers the key, signs canonical
`RAIL-APPROVE-V1 || workspace_id || escrow_id || request_hash ||
issued_at_unix`, and the custodian verifies the signature and freshness before
releasing the hold. This closes same-session self-approval by a workload that
can invoke the CLI: it does not hold the operator private key. Workspaces
without `operator_approval_pubkey` (legacy v0.2.x) continue to work without an
operator key.

### `rail selftest --require-i1`

Spawns a real isolated probe child that must be denied access to
`rail.secret` and `.rail/`, and verifies signed approve enforcement (valid
accepted; tampered, mismatched, wrong-key, stale, and unsigned rejected). JSON
output includes `native_isolation_mechanism`, `native_isolation_verified`, and
the `native_isolation_probe` / `signed_approve_enforcement` checks. Exits `2`
when native isolation cannot be initialized.

### Linux I1 sandbox (`rail exec --sandbox`)

`rail exec --sandbox` (or workspace config `"sandbox": true`) runs the child
inside a Linux user, mount, PID, and network namespace created with
`CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET`, pivots to a fresh
tmpfs root that does not contain the workspace (`rail.secret` and `.rail/` are
absent), mounts a namespace-local `/proc`, and installs a seccomp BPF filter
blocking `ptrace`, `process_vm_readv`, `process_vm_writev`, and non-`AF_UNIX`
or raw sockets. On Linux the sandbox is probed before launch and satisfies
`--require-i1` as kernel sandbox isolation; on Windows and macOS the command
fails closed with `UNSUPPORTED_SUBSTRATE` (exit `3`) before writing a receipt.
The preflight probe and the real launch share one `SysProcAttr` builder
(`hostiso.NewSandboxSysProcAttr`), so both use the exact same
`CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWNET` flags and UID/GID
mappings. On Linux hosts that restrict unprivileged user namespaces (Ubuntu
24.04+ defaults to `kernel.apparmor_restrict_unprivileged_userns=1`, so
`CLONE_NEWUSER` returns `EPERM`), the command never falls back to unsandboxed
execution: preflight failures exit `3` with `UNSUPPORTED_SUBSTRATE: linux
sandbox namespace probe failed (EPERM: unprivileged user namespaces restricted
by kernel/AppArmor)`, while a launch-time `cmd.Start` failure exits `3` with
the exact wrapped Go error (`UNSUPPORTED_SUBSTRATE: sandbox launch failed:
fork/exec ...: operation not permitted`) and is never relabeled as a probe
failure. Child setup failures exit `3` with `UNSUPPORTED_SUBSTRATE: linux
sandbox setup failed` plus the exact failing operation. Enable unprivileged
user namespaces (`sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`
on the host/CI runner) to run the sandbox. The sandbox child is started
before the custodian hardens the parent process (`PR_SET_DUMPABLE=0`): a
non-dumpable parent cannot write the child's `/proc/<pid>/setgroups` or
`uid_map`/`gid_map` (Go reports `fork/exec ...: permission denied`), so the
child starts first, blocks on a readiness pipe, and is released only after the
isolation self-test and custodian IPC server are serving. The custodian IPC
socket is bind-mounted at `/run/rail/<name>`.

### `rail doctor`

`rail doctor [--workspace D] [--json]` is a read-only 3 AM SRE diagnostic. It
does not mutate workspace state (the only write is an ephemeral writability
probe file that is immediately removed) and redacts secret values and key
material from its output. It checks:

- OS substrate, architecture, and whether `SO_PEERCRED` peer-UID enforcement is
  available on this target;
- Linux user-namespace availability for `rail exec --sandbox`
  (`user_namespaces`: `PASS` when the exact
  `clone(CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWNET)` self-reexec
  probe succeeds for the `rail` binary; `WARN` with the exact `EPERM` /
  AppArmor restriction detail and sysctl next action when restricted; the
  check is only emitted on Linux and never shells out to `/usr/bin/unshare`,
  so it always agrees with `rail exec --sandbox`);
- memory locking support (`mlock`/`VirtualLock`) and the locked-secret
  self-test;
- monotonic vs. wall clock sanity (no backwards jump, boot clock advancing);
- key file permissions (`0600`) for `rail.secret`, `.rail/approver.key`,
  `.rail/attest.key`, and `.rail/mldsa.key` (Windows reports NTFS ACL advisory
  warnings because POSIX bits are not enforced there, with copy-pasteable
  `icacls rail.secret /inheritance:r /grant:r "%USERNAME%:(R,W)"` remediation
  for `rail.secret` and the `.rail` key files alongside POSIX `chmod 600`);
- TLS/CA and corporate proxy environment variables (`HTTPS_PROXY`,
  `HTTP_PROXY`, `NO_PROXY`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, and workspace
  `tls_ca_file`); proxy credentials are redacted;
- read-only root filesystem and writable state paths (`.rail`, receipts,
  pending escrow);
- durable state health (CLI and serve WAL framing, authority state checksum,
  and `.rail/freeze` marker state when present).

Each failed check emits a concrete next action. The command exits `0` when all
checks are `PASS`/`WARN` and `2` when any check fails (`FAIL`).

## 3. Quickstart details

The starter workspace created by `rail init` contains `rail.toml`,
`rail.workspace.json`, `rail.secret` (0600), `.rail/approver.key`,
`.rail/attest.key`, `.rail/mldsa.key`, `.rail/receipts`, and `.rail/pending`.
The starter serve tool `echo` targets `api.example.com:443 POST /v1/echo`.

Expected highlights:

- `rail init` prints the policy hash, workload ID, created files, and a `next`
  list whose verify command includes `--mldsa-pub`.
- `rail exec` prints `rail: launch receipt written: ...` and the exact verify
  command (including `--mldsa-pub`) on stderr; the child sees no
  `RAIL_SECRET`, `*_KEY`, `*_TOKEN`, or `*_PASSWORD` variables from the parent
  environment. `rail exec --json` emits one JSON document on stdout including
  bounded, secret-redacted, UTF-8-safe `child_stdout` and `child_stderr`
  fields (64 KiB per stream, `[truncated]` when clipped) while still streaming
  child output to stderr.
- `rail verify receipt --pretty` prints `RAIL RECEIPT VERIFIED` with root,
  sequence, and source and exits `0`. A tampered receipt or entry prints
  `RAIL VERIFY FAILED` and exits `2`; omitting `--mldsa-pub` on a hybrid
  receipt fails closed with `RECEIPT_MALFORMED: receipt tag` (exit `2`).
- The `--amount 600` run prints `reason: ESCROW_REQUIRED`, `request_id`, and a
  one-line `rail approve` command, starts no child, and exits `2`. A second
  `rail approve` exits `2` (`FILE_NOT_FOUND: no pending escrow`). Re-running the
  same launch is refused with `REPLAY_DETECTED` (exit `2`); pass a new
  `--idempotency-key` for a new launch. Spend limits are enforced cumulatively
  across separate CLI processes.
- `rail selftest --json` reports `"passed":true`, `"memory_locked":true`,
  `"i1_boundary_verified":true`, `"i4_verified":true`; `rail selftest
  --require-i1` spawns the isolated probe and verifies signed approval
  enforcement, exiting `2` if native kernel isolation cannot be initialized. A
  bare `--external-isolation` flag is a self-declaration without verifiable
  hardware or sandbox evidence, so `selftest --external-isolation --require-i1`
  reports `"i1_self_declared":true`, `"i1_enforced":false`, and exits `3`;
  `--multi-node --json` adds `multi_node_election`, `multi_node_replication`,
  and `multi_node_partition_fencing`.

### Compact receipt pointers

Set `"compact_receipt_pointers": true` in `rail.workspace.json` to emit
`Rail-Receipt-Ref: <64 lowercase hex receipt_id>; sha-256=:<base64 sha256(receipt)>:`
(under 256 bytes) instead of the full `Rail-Clearing-Receipt` header. The full
receipt is served at `GET /.well-known/rail-receipt/<receipt_id>`. Downstream
Go/Node clearing verifiers must opt in with an explicit
`AllowedReceiptOrigins` / `allowedReceiptOrigins` HTTPS allowlist; resolution
pins DNS, denies private/loopback/metadata addresses and redirects, caps the
body at 16 KiB, and verifies both the SHA-256 digest and receipt id against the
header. Unallowlisted origins, SSRF attempts, redirects, conflicting headers,
and digest mismatches fail closed with HTTP `403`. Rust verifies a
caller-supplied resolved receipt after allowlist/digest/id checks; its live
HTTPS fetch is not bundled in the zero-dependency crate.

### Trust-bundle key rotation, revocation, and equivocation

Trust bundles may include signed `previous_keys` (`log_public_key`,
optional `mldsa65_public_key`, `valid_until_ms`) and `revoked_key_ids`
(`hex(sha256("RAIL-KEY-ID-V1" || log_public_key))`). Historical receipts signed
by a previous key verify offline while `issued_at_ms <= valid_until_ms`
(otherwise `KEY_GRACE_EXPIRED`); revoked keys fail immediately with
`KEY_REVOKED`. Checkpoint set verification fails with `WITNESS_EQUIVOCATION`
when two valid checkpoints share the same tree size and epoch but disagree on
root or previous-checkpoint hash.

## 4. Gateway and proxy (`rail serve`)

From a workspace directory (in its own terminal, because `serve` runs in the
foreground until `SIGINT`/`SIGTERM`):

```bash
rail serve --config rail.workspace.json --json
```

`rail serve` prints startup diagnostics (listening address, MCP endpoint,
discovery URL, proxy URL, tool count, policy hash). The starter workspace binds
one example tool (`echo`) to `api.example.com:443` and listens on
`127.0.0.1:8787`; edit `rail.workspace.json` (`hosts`, `serve_tools`,
`serve_addr`) and `rail.toml` for your upstreams before production use.
Upstreams are **HTTPS only**; plain HTTP upstreams are not supported. For a
local test CA, set `tls_ca_file` in `rail.workspace.json` to the CA PEM file
used to verify the upstream certificate. Every MCP and proxy mutation is routed
through `MutationAuthority`: `max_amount_minor`, cumulative `spend_limit_minor`,
`escrow_threshold_minor`, and `rate_limit` are enforced identically to
`rail exec`. A `serve_tools` entry may set an explicit `amount_field` (argument
name carrying minor units) or a fixed `amount`; otherwise integer `amount` /
`amount_minor` arguments are auto-detected, and a missing or malformed amount
fails closed (`AMOUNT_INVALID`) when the policy sets amount, spend, escrow, or
rate limits. `rail serve` persists authority spend, rate, escrow, and fencing
high-water state in `.rail/receipts/serve-auth.state` before egress; corrupt or
truncated state fails closed at startup. A background loop renews the authority
lease before `lease_ttl` expiry (respecting the 2000-tick renewal floor) and
recovers a lapsed lease after host suspend/stall without resetting state;
`/healthz` returns non-200 whenever the authority cannot currently authorize.

**Proxy amount and idempotency rules.** The forward proxy and `CONNECT` path
accept monetary amounts only from a top-level JSON object (surrounding JSON
whitespace allowed) with `amount` and/or `amount_minor`, or from an
`application/x-www-form-urlencoded` body with top-level `amount` /
`amount_minor`. Missing amounts, parse errors, trailing data, BOM, non-object
JSON, duplicate keys, `amount != amount_minor`, case variants or nested amount
keys (for example `{"Amount":1}` or `{"payment":{"amount":1000000}}`),
negative/fractional/exponent/string/null/overflow values, mismatched
`Content-Type`, non-identity `Content-Encoding`, multipart bodies, and
query-string amounts all fail closed with `403 AMOUNT_INVALID` and zero
upstream calls. A bodyless `GET` fails closed unless the operator explicitly
configured a fixed `default_amount_minor` (unset is distinct from `0`).
`POST`/`PUT`/`PATCH`/`DELETE` requests without a client `Idempotency-Key`
execute and charge spend on every call; supplying `Idempotency-Key` preserves
deterministic de-duplication and returns `IDEMPOTENCY_CONFLICT` on body
mismatch.

Private and loopback upstreams are refused by default (SSRF protection). For
local development only, opt in explicitly with `--allow-private-hosts`:

```bash
rail serve --config rail.workspace.json --allow-private-hosts --json
```

`--allow-private-hosts` permits loopback and RFC 1918/ULA literal hosts (and
`localhost`) in `rail serve` for local integration testing with a downstream
middleware on `127.0.0.1`. Link-local, metadata (`169.254.169.254`),
unspecified, and multicast destinations remain denied, and `rail exec` never
enables the flag.

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/mcp` | `POST` | Stateless MCP `2026-07-28` JSON-RPC 2.0 endpoint. Standard `initialize` and `tools/list` work with or without `Mcp-Method` headers (read-only, no clearing receipt); `tools/call` accepts the JSON-RPC method and/or `Mcp-Method: tools/call` plus `Mcp-Name` or `params.name` and enforces policy/spend/rate/idempotency/escrow clearing with `Rail-Clearing-Receipt` + `Content-Digest`. `MCP-Protocol-Version: 2026-07-28` is required when present; sessions are rejected; malformed requests fail closed with JSON-RPC `-32600`/`-32602` and error responses echo the request `id` when the body is a strict JSON object. |
| `http://127.0.0.1:8787` | `HTTP` proxy / `CONNECT` | Forward proxy for `HTTP_PROXY`/`HTTPS_PROXY` clients. Disallowed hosts return `403`; redirects are refused. |
| `/healthz` | `GET` | Authority liveness: `200 {"status":"ok"}` only while the authority lease can authorize; `503` with the authority error code otherwise. |
| `/.well-known/rail-trust-bundle.json` | `GET`, `HEAD` | Signed canonical-JSON trust bundle (Ed25519 + optional ML-DSA-65) with log key, policy hash, witness epochs, attestation policy, and escrow approvers. Cacheable (`ETag`, `304`, `Cache-Control: public, max-age=30`). |
| `/.well-known/agent-plugin.json` | `GET` | Rail discovery metadata (`extensions["org.rail"]` advertises the MCP endpoint, proxy URL, tools, trust-bundle URL/digest, and clearing headers). This is a Rail discovery document, **not** a claim of Agent Plugins specification conformance; the published Agent Plugins 1.x specification uses `plugin.json` at the plugin root and Rail ships no plugin manifest. |
| `/rail/proof/<sequence>` | `GET` | Self-contained offline clearing proof bundle for a recorded sequence. Unknown sequences return `404`; other methods return `405`. |
| `/.well-known/rail-receipt/<receipt_id>` | `GET`, `HEAD` | Compact pointer mode (`compact_receipt_pointers = true`): serves the full signed COSE/hybrid clearing receipt for a 64-hex receipt id retained for 5 minutes (256-entry cap). Malformed/uppercase ids return `400`; unknown or expired ids `404`; other methods `405`. |
| `/healthz` | `GET` | Process liveness (always `200` while the HTTP server is running). |
| `/readyz` | `GET` | Readiness: custodian secret loaded, active policy snapshot, witness set, and authority lease healthy; `503` with the failing code otherwise. |
| `/metrics` | `GET` | OpenMetrics/Prometheus text with bounded-cardinality labels only (`rail_clearing_decisions_total{decision,reason}`, `rail_clearing_latency_seconds`, `rail_velocity_trips_total`, `rail_escrow_pending`, `rail_webhook_queue_depth`, `rail_active_leases`). Also served on `--metrics-addr` when configured. |
| `/rail/ipc/delegate` | `POST` | Loopback-only local custodian IPC endpoint for programmatic sub-agent budget delegation (SPEC-026). Accepts `{parent_lease_id, spend_limit_micros, ttl_ms, scopes, methods}` and returns the attenuated child lease JSON; non-loopback callers receive `403`. |

**Autonomous escrow and velocity circuits (SPEC-025).** A policy rule with
`require_escrow = true` (or an `escrow_threshold_minor` trigger) may set
`auto_release_after_ms` in `[100, 86400000]`. An escrow-triggered MCP/proxy
request then records a deterministic `PENDING` ticket in
`.rail/escrow-tickets.json` and returns `ESCROW_PENDING`; `rail escrow list`,
`poll`, `approve`, and `veto --reason` inspect or resolve it. When the delay
elapses without a veto, a frozen circuit, or an active velocity trip, the serve
worker commits the escrow, writes a signed clearing receipt under
`.rail/escrow-receipts/<escrow_id>.receipt` carrying signed extension metadata
`decision=ALLOW` and `escrow_resolution=AUTO_RELEASED`, and emits
`ESCROW_AUTO_RELEASED`. `veto` permanently transitions the ticket to `VETOED`
(`decision=DENY`). Sliding-window rules add optional
`max_calls_per_window`, `max_spend_micros_per_window`, and `window_ms` fields;
the hot-path evaluator uses fixed-size ring buckets with zero heap allocations
and trips to `VELOCITY_TRIPPED`, blocking later mutations, freezing pending
tickets for the scope, and emitting a signed denial receipt. `rail circuit
status` reads persisted trips; `rail circuit reset --lease <id>` (or `all`)
waits for a live serve worker to consume the control request and persist the
reset (or falls back to an offline state edit when no worker is running),
advances the circuit reset epoch, zeroes all sliding-window buckets for the
scope, and clears both scope and rule-slot trip entries so status is
immediately clean within the same `window_ms`; a new burst after reset still
trips `VELOCITY_TRIPPED` deterministically.

**Crash recovery, egress guard, and audit (SPEC-027).** `rail recover
--workspace D [--dry-run] [--repair-tail] [--json]` validates `.rail/cli.wal`,
`.rail/receipts/serve.wal`, `.rail/escrow-tickets.json`, and
`.rail/delegations.json`; torn WAL tails and checksum corruption exit `1` with
structured diagnostics, and `--repair-tail` truncates only an incomplete
uncommitted trailing WAL frame while preserving intact prior frames. Policy
rules accept `max_request_bytes`, `allowed_content_types` (1–4 media types),
and `deny_body_patterns` (1–4 bounded printable substrings; RAILPOL2 v3,
evaluated deterministically without regex in under 2 microseconds).
Workspace config `scrub_response_secrets: true` with `canary_tokens` redacts
registered canary values from upstream responses and denies requests that echo
them (`EGRESS_GUARD_BLOCKED`, also emitted as a webhook event).
`rail audit query [--since DURATION] [--decision ALLOW|DENY|ESCROW] [--reason CODE] [--workspace D] [--json]`
filters local clearing metadata and escrow ticket records.

**Signed webhooks and delegation (SPEC-026).** `rail serve --webhook-url URL`
dispatches bounded, non-blocking JSON events (`ESCROW_REQUIRED`,
`ESCROW_AUTO_RELEASED`, `ESCROW_VETOED`, `VELOCITY_TRIPPED`, `LEASE_DELEGATED`,
`WITNESS_EQUIVOCATION`, `DENY`) with `Rail-Webhook-Id`,
`Rail-Webhook-Timestamp`, and `Rail-Webhook-Signature`
(`v1=<hex hmac_sha256>` plus optional `ed25519=<hex>` over
`timestamp + "." + body`). HTTPS is required except for loopback development
(`http://127.0.0.1` / `localhost`); redirects are refused; retries are bounded
to 3 attempts with exponential backoff. `rail lease delegate` creates
attenuated child leases (budget, expiry, scope, method, depth <= 4) and
revocation cascades to descendants; clearing receipts embed `parent_lease_id`
and `delegation_depth` extension metadata.

## 5. Agent and downstream API integration

The Python and Node.js clients are drop-in adapters with zero dependencies.
The same handlers can be mounted in a Go service via `core.NewMCPGateway` and
`core.NewProxyHandler`.

```python
# Python (packages/python/rail_agent.py) — existing tool loop, two lines:
from rail_agent import RailMCPClient, rail_proxy

client = RailMCPClient("http://127.0.0.1:8787/mcp")
result = client.call_tool("search", {"query": "hello"}, idempotency_key="req-1")

with rail_proxy("http://127.0.0.1:8787"):   # route raw HTTP clients through Rail
    ...  # unmodified SDK calls now receive JIT credentials and receipts
```

```typescript
// TypeScript / Node.js (@rail-fabric/sdk/agent):
import { RailMCPClient, railProxyEnv } from '@rail-fabric/sdk/agent';

const client = new RailMCPClient({ endpoint: 'http://127.0.0.1:8787/mcp' });
const result = await client.callTool('search', { query: 'hello' }, { idempotencyKey: 'req-1' });
const env = railProxyEnv('http://127.0.0.1:8787');
```

Every mediated egress call carries `Rail-Clearing-Receipt` (a COSE_Sign1 or
tag-399 hybrid Ed25519 + ML-DSA-65 receipt embedding a canonical 26-item
version 2 statement) and RFC 9530 `Content-Digest`. The statement binds request
method, scheme, host, port, path, headers digest, content digest, policy hash,
attestation level/measurement/result digest, escrow approval digest, action
digest, idempotency key, fencing token, epochs, and issuance/expiry timestamps
(`issued_at_ms`, `exp_ms`). Verification is offline and needs only the
trust-bundle keys. Receipts older than `replay_window_ms`, expired receipts,
and future timestamps beyond 5 seconds of clock skew are rejected with
`RECEIPT_EXPIRED` (`403`), including after a replay-cache entry is evicted.
Reserved `rail-*`, `Content-Digest`, and `X-Rail-Approval` headers are rejected
from clients and stripped by the proxy.

```go
// Go net/http (core.ClearingMiddleware):
trustRaw, _ := os.ReadFile("trust-bundle.json")
handler := core.ClearingMiddleware(core.ClearingMiddlewareConfig{
    TrustBundleRaw: trustRaw, // or Trust: *core.TrustBundleKeySet
    RequireEscrow:  false,
    // AllowPrivateHosts: true, // local development only
}, next)
// Inside next: stmt, ok := core.ClearingStatementFromContext(r.Context())
```

```javascript
// Node.js (@rail-fabric/sdk/clearing) — Express/Fastify/Hono-style and Fetch:
import { verifyTrustBundle } from '@rail-fabric/sdk';
import { createClearingMiddleware, withRailClearing } from '@rail-fabric/sdk/clearing';

const trust = verifyTrustBundle(
  await (await fetch('https://api.example.com/.well-known/rail-trust-bundle.json')).text(),
);
app.use(createClearingMiddleware({ trust }));

const handler = withRailClearing(async (request, clearing) => {
  return Response.json({ resourceId: clearing.statement.resourceId.toString() });
}, { trust });
```

```rust
// Rust (rail_sdk::middleware):
use rail_sdk::middleware::{ClearingVerifier, ClearingVerifierConfig, verify_trust_bundle};

let trust = verify_trust_bundle(&trust_bundle_bytes, None, None)?;
let verifier = ClearingVerifier::new(ClearingVerifierConfig {
    trust,
    require_hybrid: true,
    allow_classical_downgrade: false,
    require_hardware: false,
    require_escrow: false,
    replay_window_ms: Some(300_000),
})?;
let verified = verifier.verify_parts(
    "POST", "api.example.com", "/v1/echo", &headers, &body, now_ms,
)?;
```

Middleware denial semantics: missing receipt `401`; malformed input `400`;
exhausted body or replay cache `413`; replay `REPLAY_DETECTED` (`409`);
idempotency conflict `IDEMPOTENCY_CONFLICT` (`409`); expired or future-skewed
receipts `RECEIPT_EXPIRED` (`403`); other policy, attestation, escrow, or
signature failures `403`. Hybrid receipts are required by default when the
trust bundle publishes an ML-DSA-65 key; `allowClassicalDowngrade` is an
explicit opt-out. Replay caches are per verifier instance; receipt lifetime is
bound independently of cache retention.

### Export and verify a proof bundle offline

```bash
# With rail serve running (start it with --allow-private-hosts when the tool
# targets a loopback upstream), export the proof bundle for sequence 1 and
# verify it offline with the served trust keys. Exported development bundles
# record "allow_private_hosts": true; verification requires the explicit
# --allow-private-hosts opt-in. --pub/--pub-file is mandatory unless the
# development-only --allow-embedded-keys flag is passed.
curl -fsS http://127.0.0.1:8787/.well-known/rail-trust-bundle.json -o /tmp/rail-trust-bundle.json
python -c "import json;d=json.load(open('/tmp/rail-trust-bundle.json'));open('/tmp/log.pub','w').write(d['log_public_key']+'\n');open('/tmp/mldsa.pub','w').write(d['mldsa65_public_key']+'\n')"
rail verify trust-bundle --bundle /tmp/rail-trust-bundle.json --pub-file /tmp/log.pub --mldsa-pub-file /tmp/mldsa.pub --json
rail verify trust-bundle --bundle /tmp/rail-trust-bundle.json --allow-embedded-keys --json
rail proof export --url http://127.0.0.1:8787 --sequence 1 --out /tmp/rail-proof-1.json --json
rail verify bundle --bundle /tmp/rail-proof-1.json --pub-file /tmp/log.pub --mldsa-pub-file /tmp/mldsa.pub --allow-private-hosts --pretty
```

## 6. Local checks

```bash
(cd core && gofmt -l . && go vet ./... && go test ./...)
(cd cmd/rail && gofmt -l . && go vet ./... && go test ./...)
(cd tools/rail-gate && go test ./...)
(cd tools/release-check && go test ./...)
(cd tools/release-check && go run . license --repo ../.. --json)
(cd tools/release-check && go run . workflows --repo ../.. --json)
(cd tools/release-check && go run . ruleset --repo ../.. --json)
(cd tools/release-check && go run . package --repo ../.. --json)
(cd tools/rail-gate && go run . verify --repo ../.. --base "$(git -C ../.. rev-parse HEAD^)" --head "$(git -C ../.. rev-parse HEAD)" --json)
(cd packages/rust/rail-wire && cargo test --locked)
(cd packages/rust/rail-verify && cargo test --locked)
(cd packages/rust/rail-sdk && cargo test --locked)
(cd packages/npm/rail-wire && npm test)
(cd packages/npm/sdk && npm test)
(cd packages/python && python -m unittest -v test_rail_agent)
```
