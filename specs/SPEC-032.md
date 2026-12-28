# SPEC-032 — Sandbox Probe Clone-Syscall Parity and CI User-Namespace Enforcement

- **Spec ID:** SPEC-032
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-28
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1); `specs/SPEC-009.md` — `sha256:d7cf627c2ece808ed86c85047946ebbebcdeab170930a9d2f55bd8d27822459d`, FROZEN (v1.0.0); `specs/SPEC-027.md` — `sha256:62662c312e5110634ca3269a7154487f6a2659a4df044173873f0ecac4828506`, FROZEN (v1.0.0); `specs/SPEC-031.md` — `sha256:af78a65bf2956256558f8876e61ea4408e95c65f60b04cad33ef86579d6b6ebb`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-28 in `GATE-0038`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope.**

1. Probe parity with the real sandbox launch (`core/hostiso`):
   - `SandboxDiagnose` and `probeNamespace` MUST probe user/mount/PID/net
     namespace availability by creating the exact
     `clone(CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWNET)` namespace
     set with the same `SysProcAttr` flags and uid/gid mappings used by
     `rail exec --sandbox`, re-executing the current binary as a lightweight
     probe child (`RAIL_SANDBOX_PROBE=1`, argument `__sandbox-probe`) that
     exits `0` from package `init` before any CLI logic runs.
   - The probe MUST NOT shell out to `/usr/bin/unshare`, because Ubuntu 24.04
     AppArmor rules whitelist `/usr/bin/unshare` while normal binaries such as
     `/tmp/.../rail` remain restricted, causing doctor/exec disagreement.
   - On probe failure the diagnostic MUST remain stable and actionable:
     `linux sandbox namespace probe failed (EPERM: unprivileged user
     namespaces restricted by kernel/AppArmor)` for EPERM/AppArmor, with
     specific wording for `kernel.unprivileged_userns_clone=0` and bounded
     printable generic causes. Fail-closed behavior is unchanged: exit `3`
     (`UNSUPPORTED_SUBSTRATE`) and the child never executes.
   - `RAIL_SANDBOX_FORCE_EPERM=1` MUST deterministically force the restricted
     EPERM diagnostic path across Linux and non-Linux builds for tests and
     blackbox probes. The hook can only deny and MUST NOT enable execution.
   - Non-Linux `SandboxSupported`/`SandboxEvidence` and `cmd/rail`
     `sandboxPreflight` MUST route through `SandboxDiagnose` so the forced
     hook and diagnostics are consistent on every OS.
2. CI user-namespace enforcement (`.github/workflows/ci.yml`):
   - In the exact `ci-verify` job that runs `gateway_seal.sh`, immediately
     before the blackbox replay step, run unconditional best-effort
     `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 || true`
     and `sudo sysctl -w kernel.unprivileged_userns_clone=1 || true`, and log
     the value with `sysctl -n kernel.apparmor_restrict_unprivileged_userns`
     before and after so CI logs confirm the transition from `1` to `0`.
   - All actions remain SHA-pinned and permissions least-privilege.
3. Blackbox probe (`tools/blackbox/gateway_seal.sh`):
   - `linux_sandbox_fail_closed` MUST use `RAIL_SANDBOX_FORCE_EPERM=1` (no
     `PATH` override shim), assert exit `3`, `UNSUPPORTED_SUBSTRATE`, the
     exact EPERM/AppArmor diagnostic detail, and an absent child marker.
   - Then run `rail exec --sandbox --require-i1` normally and assert
     `0/SANDBOX_CHILD_OK` when `rail doctor --json` reports
     `user_namespaces PASS`; on locked-down Linux hosts verify real fail-closed
     `3/UNSUPPORTED_SUBSTRATE` and cleanly `SKIP` the child-execution assertion.
4. Verification and ledger seal:
   - `gofmt -l .`, `go vet ./...`, Go `-race` for `./core/hostiso/...` and
     `./cmd/rail/...`, Linux `amd64`/`arm64` cross-compilation,
     `gateway_seal.sh`, `e2e_v020_drill.ps1`, `release-check
     workflows/license/package`, `rail-gate verify`/`verify-range`, and one
     SSH-signed DCO commit on `release/v0.2.0`.

**Non-goals / hard stops.** No weakening of `--sandbox` or `--require-i1`; no
changes to frozen `SPEC-000`–`SPEC-031` or prior ledger entries; no push, tag,
hosted CI trigger, merge to `main`, or package publication; `main` MUST remain
`89021f0`. Live `ubuntu-24.04` execution is a CI/host-dependent step (BLOCKED
on the Windows development host).

## 2. Decisions and alternatives

| Decision | Alternatives considered | Why selected |
|----------|-------------------------|--------------|
| Self-reexec clone probe exiting from package `init` | Shell out to `/usr/bin/unshare`; cgo clone wrapper; pure sysctl checks | Uses the exact same Go `SysProcAttr` clone path and binary/AppArmor profile as `rail exec --sandbox`, guaranteeing doctor/exec agreement without cgo. |
| Sentinel env + sentinel argument for the probe child | Env var only; special CLI subcommand | Env-only would make `RAIL_SANDBOX_PROBE=1 rail ...` exit early for normal invocations; requiring `__sandbox-probe` in `os.Args[1]` confines the early exit to the probe child. |
| `RAIL_SANDBOX_FORCE_EPERM=1` deny-only test hook | PATH `unshare` shim; production env override that changes behavior positively | Deterministic across hosts and exercises the real diagnostic path; because it can only deny, it cannot weaken security. |
| Log and set sysctl unconditionally with `sudo` in `ci-verify` | Conditional `if sysctl ...`/`sudo -n` probing; separate job | The conditional probe could silently skip the write; unconditional `sudo sysctl ... || true` plus before/after logging makes CI logs authoritative. |
| Non-Linux preflight routes through `SandboxDiagnose` | Keep fixed non-Linux error | Keeps the forced-EPERM hook and diagnostics testable and identical across OSes. |
| No version bump | Bump to 0.2.1 | Targeted probe/CI fix with no wire/API change; `0.2.0` remains the release target. |

## 3. Requirements

- `SandboxDiagnose` on Linux MUST spawn the probe child with exactly
  `CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET` and the same
  UID/GID mappings as `cmd/rail.newSandboxedCommand`; success requires the
  child to reach package init and exit `0`.
- Probe child environment MUST strip inherited `RAIL_SANDBOX_PROBE` /
  `RAIL_SANDBOX_FORCE_EPERM` before adding `RAIL_SANDBOX_PROBE=1`.
- `rail exec --sandbox --require-i1` with `RAIL_SANDBOX_FORCE_EPERM=1` MUST
  exit `3`, print the exact
  `UNSUPPORTED_SUBSTRATE: linux sandbox namespace probe failed (EPERM:
  unprivileged user namespaces restricted by kernel/AppArmor)` line, and leave
  no child marker on every OS.
- `ci.yml` MUST keep pinned actions, read-only permissions, SPDX header, and
  place the sysctl step in `ci-verify` directly before the blackbox replay.
- The `GATE-0038` commit MUST be SSH-signed, DCO-signed, include
  `Rail-Change`, `Rail-Gate`, and `Rail-CLA` trailers, and leave `main` at
  `89021f0`.

## 4. Adversarial analysis

- **A1 — Doctor/exec disagreement persists.** Stopping property: both
  `SandboxDiagnose` and `rail exec --sandbox` use the same clone flags,
  mappings, executable, and AppArmor profile; no `/usr/bin/unshare` call
  remains in `core/hostiso`; Linux cross-compile plus `doctor_linux_test.go`
  and blackbox capability gating assert consistency.
- **A2 — Sandbox silently falls back on EPERM.** Stopping property:
  `probeCloneNamespaces` returns a non-empty detail on any child failure;
  `SandboxSupported` maps it to `UNSUPPORTED_SUBSTRATE`; exec preflight and
  launch-time `EPERM`/`EACCES` exit `3` before any child launch;
  `TestExecSandboxForceEPERMFailsClosed` and blackbox assert absent marker.
- **A3 — Test hook weakens security.** Stopping property:
  `RAIL_SANDBOX_FORCE_EPERM=1` only short-circuits `SandboxDiagnose` to a
  restricted failure; it never makes the probe or exec succeed; the probe
  sentinel argument is required so normal CLI invocations are unaffected.
- **A4 — CI sysctl still ineffective.** Stopping property: `ci-verify` logs
  before/after `sysctl -n kernel.apparmor_restrict_unprivileged_userns` and
  runs unconditional `sudo sysctl -w ...=0 || true` in the same job
  immediately before `gateway_seal.sh`; blackbox asserts full isolation when
  `user_namespaces PASS`, otherwise verifies fail-closed and SKIPs cleanly.
- **A5 — Probe masks failure by skipping.** Stopping property: locked-down
  branch requires real exit `3` with `UNSUPPORTED_SUBSTRATE` and absent child
  marker; any other result is `FAIL`.
- **A6 — Frozen history or release boundary violated.** Stopping property:
  `git diff 93f806a` over `SPEC-000`–`SPEC-031` and prior ledger entries is
  empty; `main` stays `89021f0`; no push/tag/publish executed.

## 5. Acceptance evidence and release checklist

- `SPEC-032` frozen, `GATE-0038`/`RESULT-038` sealed with manifest hash and
  SSH-signed DCO commit on `release/v0.2.0`; SPDX count recorded in
  `RESULT-038`.
- Local evidence (Windows host): `gofmt`, `go vet`, Go `-race` for
  `core/hostiso` and `cmd/rail`, Linux `amd64`/`arm64` cross-compilation and
  Linux test-binary compile, forced-EPERM unit/CLI tests, `gateway_seal.sh`
  (Linux probe SKIP on non-Linux), `e2e_v020_drill.ps1`, `release-check
  workflows/license/package`, `rail-gate verify/verify-range`.
- Live `ubuntu-24.04` evidence (BLOCKED until human-approved push): CI logs
  show `before: ...=1` and `after: ...=0`, and `gateway_seal.sh` asserts
  `linux_user_namespaces PASS`, `linux_sandbox_fail_closed PASS`, and
  `linux_sandbox_isolation PASS` (or verified fail-closed + SKIP if the runner
  denies sysctl).
