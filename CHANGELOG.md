<!-- SPDX-FileCopyrightText: 2026 Rail Contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Changelog

## [0.4.1] — 2027-01-01 — GATE-0061

Patch release over `v0.4.0` (cross-OS zero-config runtime, autonomous flight
recorder, offline HTML verifier, and cryptographic escrow approvals). Fixes
crates.io metadata limits and restores full version parity across packages,
installers, deploy manifests, and documentation.

### Fixed

- Trimmed Rust crate keywords to at most 5 items (each ≤20 characters) in
  `packages/rust/rail-wire/Cargo.toml`, `packages/rust/rail-verify/Cargo.toml`,
  and `packages/rust/rail-sdk/Cargo.toml` to satisfy the crates.io 5-keyword
  limit.
- Bumped package, CLI, deploy, installer, packaging, CI, and active
  documentation versions from `0.4.0` to `0.4.1` (`core/version.go`, Rust/npm/
  Python manifests and lockfiles, Helm/Kustomize, installers, Homebrew/WinGet
  templates, docs).

## [0.4.0] — 2027-01-01 — GATE-0058

`v0.4.0` autonomous runtime, zero-config UX, zero-backend escrow approvals,
bounded local storage, and portable offline verification (`SPEC-043`–`SPEC-045`).
No new third-party Go dependencies; frozen `SPEC-000`–`SPEC-044` preserved.

### Added

- **Zero-config UX (`SPEC-043`, Phase 1):** `rail wrap` (auto-init workspace +
  ephemeral `127.0.0.1:0` proxy + I1-Native isolated exec + COSE_Sign1 receipt),
  `rail env import` (dotenv subset into owner-only `.rail/secrets`, never prints
  values, zero-overwrites `--delete`), `rail learn` (observation proxy +
  compilable locked-down `rail.toml`), and `rail mcp install` (idempotent
  Claude/Cursor/Windsurf/Cline wrapping with `.bak`/`--restore`).
- **Zero-backend escrow approvals (`SPEC-044`, Phase 2):** canonical
  `rail://approve?v=1` challenge URI + pure-Go QR (Byte mode, ECC L/M, v1–10,
  Unicode half-blocks + SVG); offline single-file WebCrypto/WebAuthn approver
  (`rail approve --web-ui` / `--response` / `--response-file`) with Ed25519,
  ECDSA P-256, and WebAuthn assertion tokens; `[approvals.webhook]` signed
  `X-Rail-Signature-Ed25519` TLS 1.3 + SSRF-filtered webhooks
  (`generic|slack|discord|ntfy`); cross-OS native desktop notifications.
- **Autonomous runtime & retention (`SPEC-045`, Phase 3):** `--preset coding`
  with passive `.rail/baseline.json` baselines, deterministic loop circuit
  breaker (`LOOP_DETECTED`, >15 identical calls in 10s), adaptive blast-radius
  classifier; `rail allow`; `[receipts] max_local_mb`/`retain_days` auto
  checkpoint-before-prune retention and `rail compact`; `rail status`,
  `rail top --once`, deterministic `rail replay`, `rail doctor --fix`;
  standalone offline HTML receipt verifier (`rail export --html`) with inline
  WebCrypto Ed25519 + ML-DSA-65 structural/hash-chain checks; transparent local
  root CA (`rail trust install [--dry-run]`).
- **Ecosystem primers:** composite GitHub Action `.github/actions/verify`,
  `packages/python/rail_sdk/protect.py`, `packages/node/src/protect.ts`,
  Homebrew/WinGet 0.4.0 manifest templates, and cross-OS CI smoke coverage for
  all commands plus `rail-bench`.

### Changed

- Version bumped to `0.4.0` across Go, Rust, npm, Python, deploy manifests,
  installers, and active documentation.
- Cross-OS DX smoke workflow now builds the real binary and exercises live
  init/policy/exec/serve/verify/export/wrap/env/learn/mcp/approve/status/top/
  replay/allow/compact/trust flows plus a `rail-bench` smoke check.

## [0.3.0] — 2026-12-31 — GATE-0050

`v0.3.0` bounded security upgrade (`SPEC-042`). Single-host, frictionless
hardening with no breaking CLI flags, JSON schemas, or SDK APIs. Frozen
`SPEC-000`–`SPEC-041` and prior ledger entries remain unchanged.

### Added

- **Native kernel I1 child isolation (I1-Native):** `rail exec` automatically
  isolates the untrusted child with Linux user/mount/PID/net namespaces +
  `PR_SET_NO_NEW_PRIVS` + Landlock filesystem allow-list + Seccomp-BPF
  guardrails (ptrace, process_vm_readv/writev, bpf, mount, umount2, unshare,
  setns, pivot_root, chroot, raw/internet sockets), Windows AppContainer
  (`CreateAppContainerProfile` + `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`)
  with deny ACEs on `rail.secret`/`.rail/` plus kill-on-close Job Object (and
  automatic kernel DACL `DENY_ACCESS` fallback on `rail.secret`/`.rail/` when
  unpackaged Win32/Go binaries run on builds restricting AppContainer
  unpackaged init), and macOS Seatbelt denying reads/writes to `rail.secret`,
  `.rail/`, `~/.ssh`, and outbound TCP/UDP sockets. `rail exec --require-i1`
  and `rail selftest --require-i1` fail closed with exit `2`; without
  `--require-i1` Rail emits `WARNING: I1_NATIVE_DEGRADED: ...` and degrades
  cleanly on restricted nested containers.
- **Signed operator escrow approval (`RAIL-APPROVE-V1`):** `rail init`
  generates an Ed25519 operator keypair (public key pinned as
  `operator_approval_pubkey` in `rail.workspace.json`, private key at
  `~/.rail-operator/approval.key` or `--approval-key`/`RAIL_APPROVAL_KEY`,
  outside `.rail/`, mode `0600`). `rail approve` auto-discovers the key (and
  accepts a leading positional escrow id), signs canonical
  `"RAIL-APPROVE-V1" || workspace_id || escrow_id || request_hash ||
  issued_at_unix`, and the custodian verifies workspace/escrow/request hash,
  freshness, and Ed25519 signature before releasing the hold. Legacy v0.2.x
  workspaces without `operator_approval_pubkey` keep working.
- **`rail selftest --require-i1`** spawns a real isolated probe child that must
  be denied access to `rail.secret` and `.rail/`, and verifies signed approve
  enforcement (valid accepted; tampered/mismatched/wrong-key/stale/unsigned
  rejected).
- **Local hygiene:** close-on-exec / `InheritHandles: false` on `rail.secret`
  and `.rail/` (secret and WAL) handles; symlink rejection for `rail.secret`,
  `.rail/`, and key files.
- **Enterprise extensions roadmap:** `ROADMAP.md` documents v0.4.0 (multi-node
  distributed consensus storage, OIDC/SPIFFE federation) and v0.5.0 (Firecracker
  AF_VSOCK, AWS Nitro / AMD SEV-SNP attestation, WebAuthn/FIDO2 hardware
  approval).

### Changed

- All version manifests, lockfiles, installer defaults, Helm/Kustomize
  defaults, workflow artifact names, CI labels, and active docs aligned from
  `0.2.3` to `0.3.0`.

## [0.2.3] — 2026-12-30 — GATE-0048

`v0.2.3` cross-OS DX and MCP polish release (`SPEC-041`). Version manifests and
active docs align to `0.2.3`; frozen `SPEC-000`–`SPEC-040` and prior ledger
history remain unchanged.

### Added

- Standard MCP JSON-RPC 2.0 discovery on `POST /mcp`: `initialize`
  (`protocolVersion: "2026-07-28"`, `serverInfo: {"name":"rail-mcp-gateway",
  "version":"0.2.3"}`, `capabilities.tools`) and deterministic `tools/list`
  descriptors are accepted with or without `Mcp-Method`/`Mcp-Name` headers and
  emit no mutation receipt. `tools/call` accepts the JSON-RPC method and/or
  `Mcp-Method` header while preserving fail-closed tool-name, policy, spend,
  rate, idempotency, escrow, and clearing enforcement.
- `rail doctor` Windows `key_permissions` remediation now includes concrete
  `icacls` commands (`icacls rail.secret /inheritance:r /grant:r
  "%USERNAME%:(R,W)"`, plus `.rail` key files) alongside the POSIX `chmod 600`
  guidance.
- `rail exec --json` now includes bounded (64 KiB), secret-redacted,
  UTF-8-safe `child_stdout` and `child_stderr` fields in its single JSON
  document while continuing to stream child output to stderr.
- Cross-OS smoke scripts verify standard JSON-RPC `initialize` + `tools/list`
  and fail-closed `tools/call` validation; the `dx-smoke-cross-os` macOS matrix
  entry moved to `macos-15` (Apple Silicon `darwin/arm64`).

### Changed

- All version manifests, lockfiles, installer defaults, Helm/Kustomize
  defaults, workflow artifact names, CI labels, and active docs aligned from
  `0.2.2` to `0.2.3`.

## [0.2.2] — 2026-12-29 — GATE-0046

`v0.2.2` developer-experience and cross-OS hardening release (`SPEC-040`).
Version manifests and active docs align to `0.2.2`; frozen `SPEC-000`–`SPEC-039`
and prior ledger history remain unchanged.

### Added

- `rail verify` key-file flags `--pub-file` and `--mldsa-pub-file` for
  `receipt`, `consistency`, `bundle`, and `trust-bundle`; key files are read
  directly in Go and trimmed, with exit `1` on conflicting inline/file flags or
  empty/unreadable files.
- Universal `--workspace <dir>` support across `rail exec`, `rail serve`,
  `rail init` (alias for `--dir`), `rail doctor`, `rail approve`, `rail circuit`,
  and `rail lease`; `exec` resolves `<dir>/.rail/policy.bin` when `--policy`
  is omitted and conflicting `--workspace` + `--config` exits `1`.
- Native hardened `scripts/install.ps1` (TLS 1.2, strict SHA-256 verification,
  zip extraction, temp cleanup, `PATH` guidance) alongside `scripts/install.sh`.
- `dx-smoke-cross-os` CI matrix on `ubuntu-24.04`, `macos-latest`, and
  `windows-latest` covering installers, paths with spaces, ephemeral-port
  `rail serve`, and blind `SKILL.md`-only cold-start verification.

### Changed

- `rail init` and `rail exec` emit copy-pasteable `--pub-file` /
  `--mldsa-pub-file` verify hints with no `$(cat ...)` shell substitution, and
  OS-aware `cmd /c echo` hints on Windows.
- `rail serve --listen 127.0.0.1:0 --json` reports the actual bound
  `127.0.0.1:<port>` and drains cleanly on `SIGINT`/`SIGTERM`.
- `rail exec --json` keeps stdout a single JSON document by routing child
  stdout to stderr; stray positional arguments are rejected with exit `1`.
- Windows release artifacts are published as `rail_<ver>_windows_<arch>.zip`
  archives containing `rail.exe`; SBOM artifact target properties recognize
  archive names.
- Active version manifests, lockfiles, Helm/Kustomize defaults, installer
  defaults, workflow artifact names, and docs aligned from `0.2.1` to `0.2.2`.

### Fixed

- `scripts/install.ps1` (and PowerShell smoke/test scripts) compute SHA-256
  with pure .NET `SHA256.Create()` over `File.OpenRead` instead of
  `Get-FileHash`, so `pwsh -NoProfile` on minimal Windows runners works without
  module dependencies.
- `cmd/rail` tests assert platform-appropriate verify-hint quoting (single
  quotes on POSIX, double quotes on Windows), fixing Linux CI execution while
  preserving Windows coverage.

## [0.2.1] — 2026-12-28 — GATE-0044

`v0.2.1` patch release (`SPEC-038`) with atomic GitHub Immutable Release
publishing and clean `0.2.1` version alignment. Includes the `GATE-0043`
Node.js clearing spool temp-dir cleanup race fix.

### Changed

- `.github/workflows/release-publish.yml` now creates the GitHub Release in
  `--draft` state, uploads all six OS/arch archives, `SHA256SUMS.txt`, and the
  CycloneDX `bom.json` while the release is still a draft, and only after all
  uploads and provenance attestations succeed publishes it with
  `gh release edit "$GITHUB_REF_NAME" --draft=false` so assets are attached
  before the release becomes immutable.
- All version manifests, lockfiles, installer defaults, Helm/Kustomize
  defaults, active docs, and workflow artifact names bumped from `0.2.0` to
  `0.2.1`; `release-check workflows` enforces the draft-then-publish sequence.

## [0.2.0] — 2026-12-27 — GATE-0035

`v0.2.0` final enterprise audit and release-readiness gate (`SPEC-029`,
`GATE-0035`) covering everything after `v0.1.4` (`GATE-0026`, commit
`89021f0`). All manifests and code constants are aligned to `0.2.0`. `main`
remains at `v0.1.4` (`89021f0`) until a human-approved release is performed;
no package registry publication, tag, push, or hosted CI run is performed by
the gate work.

### Added

- **Phase 1 (`GATE-0027`/`GATE-0028`, `SPEC-021`/`SPEC-022`)**: split `docs/`
  front door, spec-ID governance and licensing clarity; `rail doctor`,
  `rail policy test`/`diff`, verified install script, hardened container,
  cross-OS release artifacts, SBOM, and workflow/ruleset checks.
- **Phase 2A (`GATE-0029`, `SPEC-023`)**: Linux namespace + seccomp I1 sandbox
  helper, streaming RFC 9530 `Content-Digest` middleware, and Go/Node
  streaming parity.
- **Phase 2B (`GATE-0030`, `SPEC-024`)**: compact `Rail-Receipt-Ref` pointers
  with pinned-origin resolution, trust-bundle key rotation/revocation grace
  windows, and witness equivocation detection with shared golden vectors.
- **Phase 3A (`GATE-0031`, `SPEC-025`)**: RAILPOL2 v2 extended rules,
  autonomous time-delayed escrow tickets with `rail escrow list|poll|approve|veto`
  and signed `AUTO_RELEASED` clearing receipts, sub-microsecond zero-allocation
  velocity circuit breakers with `rail circuit status|reset`, and signed
  clearing-statement extension metadata.
- **Phase 3B (`GATE-0032`, `SPEC-026`)**: attenuated sub-agent lease
  delegation (`rail lease delegate`, loopback `/rail/ipc/delegate`, cascading
  revocation), signed outbound webhooks with SSRF protection and Go/Rust/Node
  verification helpers, and shared `phase3.json` vectors.
- **Phase 4A (`GATE-0033`, `SPEC-027`)**: `rail recover` WAL/escrow/delegation
  inspection and safe tail repair, RAILPOL2 v3 egress guard
  (`max_request_bytes`, `allowed_content_types`, `deny_body_patterns`) with
  response secret/canary scrubbing, bounded-cardinality OpenMetrics telemetry,
  distinct `/healthz` and `/readyz`, graceful SIGTERM drain, and
  `rail audit query`.
- **Phase 4B (`GATE-0034`, `SPEC-028`)**: Kubernetes Helm chart, Kustomize
  base, Envoy ext_authz template, unified cross-language conformance scripts
  (`scripts/conformance.sh` / `scripts/conformance.ps1`) over
  `phase1.json`–`phase4.json`, and deployment documentation.

### Changed

- `rail serve` now accepts `--webhook-url`, `--webhook-secret-file`,
  `--webhook-signing-key-file`, and `--metrics-addr`; workspace config accepts
  `webhook_*`, `scrub_response_secrets`, and `canary_tokens`.
- Clearing statements accept an optional signed 27-item extension map; legacy
  26-item statements remain verifiable.
- `/healthz` reports process liveness; `/readyz` reports custodian, policy,
  witness, and authority-lease readiness.

### Fixed

- Escrow ticket store magic aligned to an 8-byte header (`RAILETK1`).
- Rust SDK clearing decoder kept in sync with the clearing-statement
  extension fields.
- Policyfile and RAILPOL2 parsers reject malformed/out-of-range guard fields.

### Blocked / known limitations

- Linux namespace/seccomp sandbox runtime is `BLOCKED` on the Windows
  development host (implementation cross-compiles; Linux CI/runtime evidence
  required).
- Rust live HTTPS receipt-pointer fetch remains `BLOCKED` (zero-dependency
  no-TLS design; caller-supplied resolved receipt is verified).

### Node.js clearing spool temp-dir cleanup race (`SPEC-037`, `GATE-0043`)

- Fixed the flaky `ENOENT: open '/tmp/rail-clearing-.../body.bin'` failure in
  `packages/npm/sdk` clearing middleware: `spoolRequestStream` now opens the
  spool file synchronously and passes the descriptor to
  `fs.createWriteStream`, removes the temp directory only after the stream
  emits `close`, retains an `error` listener after settlement, and resolves
  success only after `finish` + `close`.
- Response cleanup is idempotent and bound to both `finish` and `close`;
  added a 64-request concurrent oversize regression test and verified the SDK
  suite 25 consecutive times under CPU load with zero `ENOENT` flakes.

### Circuit reset window baseline and daemon/file sync (`SPEC-036`, `GATE-0042`)

- `VelocityCircuit` reset now advances a reset epoch, clears every sliding-window
  bucket and scope/slot trip, and attributes tripped rule slots to their lease
  scope so persisted status and `rail circuit reset --lease` remove both scope
  and rule-slot entries immediately.
- `rail circuit reset` waits for a live serve worker to consume the control
  request and persist the cleared state before falling back to an offline state
  edit, eliminating the fast-CPU Linux race where a stale CLI read-modify-write
  could resurrect a trip entry.
- Added `TestCircuitResetClearsWindowImmediatelyWithinSameWindowMs` covering
  0 ms reset, immediate status/state cleanup, single post-reset call allow, and
  deterministic re-trip on a new burst.

### Rust formatting conformance (`SPEC-035`, `GATE-0041`)

- Applied `cargo fmt --all` across `rail-wire`, `rail-verify`, and `rail-sdk`
  (fixing `rail-verify/src/clearing.rs` and keeping vendored clearing copies
  byte-identical) so `cargo fmt --all -- --check` passes in CI.

### Sandbox launch ordering vs. custodian hardening (`SPEC-034`, `GATE-0040`)

- Fixed `fork/exec .../rail: permission denied` (`EACCES`) on Linux: the
  custodian and isolation self-test harden the parent with
  `PR_SET_DUMPABLE=0`, which makes the child's `/proc/<pid>/setgroups` and
  `uid_map`/`gid_map` root-owned and unwritable by the unprivileged parent.
  Sandbox launches now call `cmd.Start()` before the self-test/custodian and
  hold the child on a readiness pipe (`RAIL_SANDBOX_READY_FD=3`) until the
  custodian and IPC server are serving; non-sandbox launches keep the original
  order.
- Added `TestNewSandboxedCommandMatchesProbeCmdContract` (Linux) covering
  `newSandboxedCommand` path/Dir/SysProcAttr and a real sandboxed `/bin/true`
  start whenever `SandboxDiagnose` reports available.

### Sandbox launch diagnostics and shared SysProcAttr (`SPEC-033`, `GATE-0039`)

- `hostiso.NewSandboxSysProcAttr` is now the single builder used by both the
  preflight probe and `rail exec --sandbox` (`newSandboxedCommand`), pinning
  identical clone flags, UID/GID mappings, and setgroups handling.
- Launch-time `cmd.Start` failures for `--sandbox` are reported as
  `UNSUPPORTED_SUBSTRATE: sandbox launch failed: <wrapped Go error>` (exit `3`)
  instead of being mislabeled as a preflight probe failure; child setup
  failures keep `UNSUPPORTED_SUBSTRATE: linux sandbox setup failed` plus the
  exact failing operation.

### Sandbox probe clone parity and CI user-namespace enforcement (`SPEC-032`, `GATE-0038`)

- `SandboxDiagnose` and `probeNamespace` now test the exact
  `clone(CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWNET)` syscall path
  used by `rail exec --sandbox` via a lightweight self-reexec probe child,
  removing the `/usr/bin/unshare` AppArmor-whitelist mismatch on Ubuntu 24.04.
- `RAIL_SANDBOX_FORCE_EPERM=1` deterministically forces the fail-closed EPERM
  diagnostic path for tests and blackbox probes (deny-only hook).
- CI logs and sets `kernel.apparmor_restrict_unprivileged_userns=0` with
  unconditional passwordless `sudo sysctl` before the blackbox replay;
  `gateway_seal.sh` uses the deterministic hook for `linux_sandbox_fail_closed`.

### Linux sandbox diagnostics and CI user namespaces (`SPEC-031`, `GATE-0037`)

- `rail exec --sandbox` / `--require-i1` keep failing closed with exit `3`
  (`UNSUPPORTED_SUBSTRATE`) when `CLONE_NEWUSER` returns `EPERM`, now with the
  actionable cause (`EPERM: unprivileged user namespaces restricted by
  kernel/AppArmor`).
- `rail doctor` adds a Linux `user_namespaces` check (`PASS` when permitted,
  actionable `WARN` when restricted).
- CI enables unprivileged user namespaces on the ephemeral `ubuntu-24.04`
  runner before the blackbox replay; `gateway_seal.sh` verifies full child
  isolation when available plus fail-closed exit `3` for blocked/simulated
  namespaces, and on locked-down hosts verifies fail-closed and cleanly `SKIP`s
  the child-execution assertion.

### Pre-push cleanup (`SPEC-030`, `GATE-0036`)

- Active branch renamed to `release/v0.2.0`; `SECURITY.md` 0.2.x support row
  updated to the active release line.
- Zero superseded branch references remain in active docs, scripts, source,
  packages, or deploy manifests; frozen historical specs and ledger entries
  are untouched.
- Full multi-layer re-verification at the final commit: Go `gofmt`/`vet`/race
  suites and benchmarks, Rust clippy/tests, Node.js tests, Python
  pytest/unittest, cross-language conformance, 11-stage E2E drill,
  `gateway_seal.sh`, and `release-check` license/package/workflows/ruleset.

### Release-readiness audit (`SPEC-029`, `GATE-0035`)

- Canonical `0.2.0` version alignment across Go (`rail version`), Rust crates
  and lockfiles, Node packages, Python `pyproject.toml`, Helm chart, workflows,
  installer, and documentation.
- Governance docs (`SECURITY.md` 0.2.x support and cryptographic disclosure,
  `CONTRIBUTING.md` SPDX/boundary/conformance rules) and canonical `SKILL.md`
  audited against the compiled CLI.
- Static analysis and supply-chain sweep: `gofmt`, `go vet`, `cargo clippy
  --all-targets -- -D warnings`, Node/Python tests, workflow/deploy YAML
  validation, SPDX/license boundary check.
- Automated enterprise lifecycle drill (`tools/blackbox/e2e_v020_drill.sh` /
  `.ps1`) covering all 11 stages from `rail init` through crash recovery.
