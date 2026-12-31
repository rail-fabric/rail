<!-- SPDX-FileCopyrightText: 2026 Rail Contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# SPEC-042 — Bounded v0.3.0 Security Upgrade: Native Kernel I1 Isolation, Signed Operator Escrow Approval, and Local Hygiene

- **Spec ID:** SPEC-042
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-31
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-001.md` — `sha256:c513e5894a4ea9b573a8630dcf106a9b546cd18b5975b30e38ddd499c1691773`, FROZEN (v1.0.0); `specs/SPEC-006.md`, `specs/SPEC-025.md`, `specs/SPEC-041.md` — FROZEN
- **Freeze rule:** Frozen on 2026-12-31 in `GATE-0050`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope (Bucket A — fixed in v0.3.0).**

1. **R1 — Frictionless kernel-enforced I1 child isolation (I1-Native):**
   - `rail exec` MUST attempt native kernel isolation of the untrusted child automatically on Linux, Windows, and macOS without requiring extra mandatory flags.
   - Linux: unprivileged user + mount + PID + net namespaces (`CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET`), `PR_SET_NO_NEW_PRIVS`, Landlock LSM filesystem rules hiding/denying `rail.secret` and `.rail/` (mount overmount plus Landlock write allow-list), and Seccomp-BPF guardrails denying `ptrace`, `process_vm_readv`, `process_vm_writev`, `bpf`, `mount`, `umount2`, `unshare`, `setns`, `pivot_root`, `chroot`, raw sockets, and internet sockets (only `AF_UNIX` custodian IPC allowed).
   - Windows: Windows AppContainer (`CreateAppContainerProfile` + `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`) with explicit deny ACEs for the AppContainer SID on `rail.secret` and `.rail/`, plus a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
   - macOS: Seatbelt profile via `sandbox-exec` denying read/write of `rail.secret`, `.rail/`, and `~/.ssh`, and denying outbound TCP/UDP so only local custodian IPC remains.
   - Graceful degradation: with `--require-i1`, kernel isolation initialization failure MUST fail closed with exit code `2` before the child executes. Without `--require-i1`, Rail MUST emit a concise structured warning (`WARNING: I1_NATIVE_DEGRADED: ...`) and continue unisolated so restricted containers/CI do not break.
   - The legacy `--sandbox` flag and existing `--external-isolation` honesty rules remain backward compatible.
2. **R2 — Frictionless cryptographic escrow authorization (`rail approve`):**
   - `rail init` MUST generate an Ed25519 operator approval keypair: the public key is pinned as `operator_approval_pubkey` in `rail.workspace.json` alongside a random `workspace_id`; the private key is stored outside `.rail/` at `~/.rail-operator/approval.key` (or `RAIL_APPROVAL_KEY` / `--approval-key <path>`), with `0600` / owner-only permissions and symlink rejection.
   - `rail approve [<escrow-id>] [--escrow-id <id>] [--approval-key <path>]` MUST automatically locate the operator key, sign canonical `"RAIL-APPROVE-V1" || 0x00 || workspace_id || 0x00 || escrow_id || 0x00 || request_hash(32 raw bytes) || issued_at_unix(uint64 big-endian)`, and the custodian (`MutationAuthority.ApproveWithOperator`) MUST verify workspace, escrow, request hash, freshness (600 s max age / 60 s future skew), and Ed25519 signature before releasing the escrow hold.
   - Unsigned, tampered, mismatched, wrong-key, stale/replayed, or future-dated operator approvals MUST fail closed.
   - Legacy v0.2.x workspaces without `operator_approval_pubkey` MUST continue to approve without an operator key; new workspaces always enforce cryptographic verification.
3. **R3 — `rail selftest --require-i1` and local hygiene:**
   - `rail selftest --require-i1` MUST spawn a real isolated probe child and verify the kernel blocks reading `rail.secret` and `.rail/`, and MUST verify signed `rail approve` enforcement (valid accepted; tampered, mismatched, wrong-key, stale, unsigned rejected).
   - Rail MUST apply close-on-exec / `InheritHandles: false` on `rail.secret` and `.rail/` handles (secret read and WAL), reject symlinks targeting `rail.secret` or `.rail/` (and key files), and preserve local IPC caller validation (Linux `SO_PEERCRED`, socket `0600` in a `0700` directory).

**Non-goals (Bucket B — deferred to ROADMAP.md v0.4.0–v0.5.0).** Multi-node distributed consensus storage (Raft/etcd replicated replay cache, rate windows, escrow state); turnkey hardware enclave/microVM drivers (AF_VSOCK, AWS Nitro `/dev/nsm` COSE attestation, AMD SEV-SNP report verifier, Firecracker launcher); WebAuthn/FIDO2 hardware approval and OIDC/SPIFFE identity federation.

**Hard stops.** No breaking CLI flags, JSON schemas, or SDK APIs; no version change other than `0.3.0`; frozen `SPEC-000`–`SPEC-041` and prior ledger entries byte-identical; no push, tag, hosted CI, merge, or publication; `main` remains `181c343`.

## 2. Decisions and alternatives

| Decision | Alternatives considered | Why selected |
|----------|-------------------------|--------------|
| Automatic native isolation with graceful degradation + `--require-i1` fail-closed exit 2 | Mandatory sandbox breaking existing flows; opt-in only | Preserves zero-DX-regression while enforcing kernel isolation where available and failing closed on demand. |
| Linux namespace + Landlock + Seccomp non-invasive host-view helper alongside legacy pivot-root `--sandbox` | Replace `--sandbox` pivot-root; Landlock-only | Keeps host tooling/test binaries usable under automatic isolation while hiding secrets via overmounts and denying dangerous syscalls; legacy `--sandbox` remains compatible. |
| Windows AppContainer + kill-on-close Job Object with preflight probe and fallback | Restricted token only; Job Object only | Matches contract primitives; preflight prevents broken launches on hosts where AppContainer children cannot initialize. |
| macOS Seatbelt profile with allow-default + deny secret/.rail/~/.ssh + deny TCP/UDP | App Sandbox entitlements; no macOS isolation | Non-invasive profile syntax available via `sandbox-exec`; fails closed under `--require-i1` if unavailable. |
| Operator key in `~/.rail-operator/approval.key` (env/flag override), public key pinned in workspace config | Store private key in `.rail/`; pass key on every call | Zero-friction default discovery while keeping operator key outside workload-reachable `.rail/`; env/flag override for automation. |
| Detached `RAIL-APPROVE-V1` Ed25519 approval verified inside `MutationAuthority` | Reuse existing approver signature only; verify in CLI only | Separates operator intent from workspace approver key and enforces verification inside the custodian state machine. |
| Legacy workspaces without `operator_approval_pubkey` keep working | Force migration error | Smooth v0.2.x migration; newly initialized workspaces enforce crypto. |
| Symlink rejection + close-on-exec on secret/WAL handles | Follow symlinks; rely on Go defaults | Explicit fail-closed hygiene for `rail.secret` and `.rail/`. |
| Defer Raft/etcd, enclave/microVM, WebAuthn/OIDC to ROADMAP v0.4.0/v0.5.0 | Include partial distributed/hardware code in v0.3.0 | Keeps v0.3.0 single-host, bounded, and frictionless. |

## 3. Requirements

- Native isolation MUST never leak the raw secret into child environment/args; child env remains allowlist-based.
- `rail exec --json` MUST keep existing keys and may add `i1_native`, `i1_native_verified`, `i1_native_warning`; degraded mode MUST print `WARNING: I1_NATIVE_DEGRADED: ...` to stderr without corrupting JSON stdout.
- Linux seccomp filter MUST deny the syscall list in R1 and kill non-native ABIs; Landlock failure is fatal under `--require-i1` and warning-only otherwise.
- Windows AppContainer profile SID MUST have explicit deny ACEs on `rail.secret` and `.rail/`; child handles are limited to stdio via `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`.
- `rail init` JSON output MUST include `operator_approval_pubkey`; `rail.workspace.json` MUST contain `workspace_id` and `operator_approval_pubkey`.
- `rail approve` MUST accept both `--escrow-id <id>` and leading positional `<id>`, and MUST support `--approval-key` / `RAIL_APPROVAL_KEY`.
- `rail approve` MUST fail closed with `APPROVAL_INVALID` when the operator key is missing, mismatched, or the approval is stale/tampered; legacy workspaces MUST approve without operator key.
- `rail selftest --require-i1 --json` MUST include `native_isolation_mechanism`, `native_isolation_verified`, checks `native_isolation_probe` and `signed_approve_enforcement`, and MUST exit `2` on native isolation failure.
- Symlinked `rail.secret`, `.rail/`, or key files MUST be rejected before use.
- Active version manifests/docs MUST align to `0.3.0`; `CHANGELOG.md` adds `0.3.0` above `0.2.3`; `ROADMAP.md` documents v0.3.0/v0.4.0/v0.5.0.

## 4. Adversarial analysis

- **A1 — Child reads rail.secret/.rail or escapes namespace/seccomp.** Stopping property: Linux child is in user/mount/PID/net namespaces with `rail.secret`/`.rail` overmounted by empty nodes, `PR_SET_NO_NEW_PRIVS`, Landlock write allow-list, and seccomp denying ptrace/process_vm/bpf/mount/unshare/setns/chroot/pivot_root/internet sockets; `selftest --require-i1` probe child fails to read both paths.
- **A2 — Native isolation breaks restricted containers.** Stopping property: without `--require-i1`, preflight failure prints `WARNING: I1_NATIVE_DEGRADED` and runs the child unisolated; with `--require-i1`, exit `2` and no child execution.
- **A3 — Windows AppContainer isolation is claimed but unenforced.** Stopping property: AppContainer profile SID receives explicit deny ACEs on `rail.secret`/`.rail`, Job Object kill-on-close is assigned, and a real probe child must exit 0 before AppContainer is trusted; otherwise Rail degrades/fails closed.
- **A4 — macOS Seatbelt profile leaks secrets or network.** Stopping property: profile denies `file-read*`/`file-write*` on `rail.secret`, `.rail/`, `~/.ssh` and denies TCP/UDP outbound; `selftest --require-i1` probe verifies denial.
- **A5 — Unsigned or replayed escrow approval releases funds.** Stopping property: `ApproveWithOperator` verifies workspace id, escrow id, request digest, issued_at window, and Ed25519 signature inside the custodian lock; tampered/mismatched/wrong-key/stale/unsigned all reject; selftest covers each negative case.
- **A6 — Legacy workspace breaks or DX regresses.** Stopping property: workspaces without `operator_approval_pubkey` approve via legacy path; existing init/exec/approve/verify tests and cross-OS smoke scripts pass; `--sandbox` behavior preserved.

## 5. Acceptance evidence and release checklist

- `SPEC-042` frozen, `GATE-0050`/`RESULT-050` sealed with manifest hash and SSH-signed DCO commit on `release/v0.3.0`.
- Evidence: `gofmt -l .`, `go vet ./...`, Go `-race` tests across `core`, `cmd/rail`, `tools/release-check`, Go tests in `tools/rail-gate`, cross-OS compile checks (`GOOS=linux/darwin/windows`), Rust fmt/clippy/test, Node `npm test`, Python `pytest`, `release-check license/workflows/ruleset/package`, `scripts/test-installers.ps1`, `scripts/dx_smoke_cross_os.ps1`, `rail-gate verify-staged`/`verify`/`verify-range`, and `release-check dco`.
- Human-approved next step (not executed here): push `release/v0.3.0`, tag `v0.3.0`, observe hosted CI, and publish artifacts.
