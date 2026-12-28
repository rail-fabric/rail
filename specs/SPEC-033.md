# SPEC-033 — Shared Sandbox SysProcAttr Builder and True Launch-Time EPERM Diagnostics

- **Spec ID:** SPEC-033
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-28
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1); `specs/SPEC-009.md` — `sha256:d7cf627c2ece808ed86c85047946ebbebcdeab170930a9d2f55bd8d27822459d`, FROZEN (v1.0.0); `specs/SPEC-027.md` — `sha256:62662c312e5110634ca3269a7154487f6a2659a4df044173873f0ecac4828506`, FROZEN (v1.0.0); `specs/SPEC-031.md` — `sha256:af78a65bf2956256558f8876e61ea4408e95c65f60b04cad33ef86579d6b6ebb`, FROZEN (v1.0.0); `specs/SPEC-032.md` — `sha256:0f102bcf7a118dd3e2e0889a4196ea6bba122c98f60a58c7cab4ecbaf4d04c84`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-28 in `GATE-0039`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope.**

1. Single shared `SysProcAttr` builder (`core/hostiso` + `cmd/rail`):
   - `hostiso.NewSandboxSysProcAttr()` MUST be the only construction of the
     sandbox clone attributes: `Cloneflags = CLONE_NEWUSER|CLONE_NEWNS|
     CLONE_NEWPID|CLONE_NEWNET`, single UID map `0 -> os.Getuid()` size 1,
     single GID map `0 -> os.Getgid()` size 1,
     `GidMappingsEnableSetgroups = false`, and no `Chroot`, `Unshareflags`,
     `AmbientCaps`, `Pdeathsig`, or `Credential` fields.
   - Both `probeCloneNamespaces` (preflight / `rail doctor`) and
     `cmd/rail.newSandboxedCommand` (`rail exec --sandbox` launch) MUST call
     this builder so probe and launch can never diverge on `SysProcAttr`.
   - `newSandboxedCommand` MUST continue to launch the in-namespace init helper
     (`__sandbox-init -- CMD`) that performs standard unprivileged-userns
     primitives: private mounts, tmpfs root, read-only `/usr` and `/etc` bind
     mounts, device file binds, socket dir bind, proc/tmp/workspace mounts,
     `pivot_root`, old-root detach, environment sanitization, seccomp BPF
     install, and `execve` of the child.
2. True launch-time error diagnostics (`cmd/rail`):
   - For `--sandbox`, the child MUST be launched with `cmd.Start()` and then
     awaited separately from non-sandbox `cmd.Run()`.
   - Any `cmd.Start()` failure MUST exit `3` with the exact wrapped Go error:
     `UNSUPPORTED_SUBSTRATE: sandbox launch failed: <wrapped error>`
     (`sandboxLaunchError` uses `fmt.Errorf("%s: sandbox launch failed: %w", ...)`),
     preserving the underlying syscall/operation (for example
     `fork/exec /tmp/.../rail: operation not permitted`). It MUST NOT be
     overwritten with `linux sandbox namespace probe failed`.
   - Child exit code `125` from the init helper MUST still map to
     `UNSUPPORTED_SUBSTRATE: linux sandbox setup failed` (exit `3`) with the
     child's own exact failing operation on stderr.
   - Preflight probe failures MUST still report the actionable probe detail
     from `SandboxDiagnose`; `RAIL_SANDBOX_FORCE_EPERM=1` behavior is
     unchanged.
3. Verification and ledger seal:
   - `gofmt -l .`, `go vet ./...`, Go `-race` for `./core/hostiso/...` and
     `./cmd/rail/...`, Linux `amd64`/`arm64` cross-compilation and Linux test
     binary compile, `gateway_seal.sh`, `e2e_v020_drill.ps1`, `release-check
     workflows/license/package`, `rail-gate verify`/`verify-range`, and one
     SSH-signed DCO commit on `release/v0.2.0`.

**Non-goals / hard stops.** No weakening of `--sandbox` or `--require-i1`; no
changes to frozen `SPEC-000`–`SPEC-032` or prior ledger entries; no push, tag,
hosted CI trigger, merge to `main`, or package publication; `main` MUST remain
`89021f0`. Live `ubuntu-24.04` execution is a CI/host-dependent step (BLOCKED
on the Windows development host).

## 2. Decisions and alternatives

| Decision | Alternatives considered | Why selected |
|----------|-------------------------|--------------|
| One exported `NewSandboxSysProcAttr` builder used by probe and launch | Keep duplicated structs in `core/hostiso` and `cmd/rail`; probe only flags subset | Eliminates drift by construction; the Linux test pins the exact fields and `newSandboxedCommand` is asserted to use the shared builder. |
| Split `cmd.Start` and `cmd.Wait` for sandbox launches | Keep `cmd.Run` and inspect `errors.Is(err, EPERM)` | `Run` conflates launch and child-exit errors; splitting lets launch failures carry the exact wrapped Go error while exit code 125 keeps its own diagnostic. |
| `fmt.Errorf("%s: sandbox launch failed: %w", ...)` | Fixed diagnostic string; `%v` | `%w` preserves the error chain (`errors.Is`) and the exact Go operation/path in logs, so CI never misdiagnoses launch failures as probe failures. |
| Keep child setup as standard unprivileged userns primitives | Rewrite to cgo/rootless library; skip filesystem hiding | Current setup already uses unprivileged userns-compatible primitives (tmpfs, bind, proc, pivot_root, seccomp) and fails closed with exact step names on any error; audit found no extra `SysProcAttr` fields. |
| No version bump | Bump to 0.2.1 | Targeted diagnostics/consolidation fix with no wire/API change; `0.2.0` remains the release target. |

## 3. Requirements

- `NewSandboxSysProcAttr()` MUST be used by `probeCloneNamespaces` and
  `newSandboxedCommand`; no second `syscall.SysProcAttr{...}` literal for the
  sandbox may exist.
- `sandboxLaunchError(err)` MUST return an error whose `Error()` equals
  `UNSUPPORTED_SUBSTRATE: sandbox launch failed: <err>` and for which
  `errors.Is(wrapped, err)` is true.
- `rail exec --sandbox --require-i1` with `RAIL_SANDBOX_FORCE_EPERM=1` MUST
  still exit `3` with the exact probe diagnostic and no child marker.
- The `GATE-0039` commit MUST be SSH-signed, DCO-signed, include
  `Rail-Change`, `Rail-Gate`, and `Rail-CLA` trailers, and leave `main` at
  `89021f0`.

## 4. Adversarial analysis

- **A1 — Probe/launch drift.** Stopping property: single builder
  `hostiso.NewSandboxSysProcAttr`; `TestNewSandboxSysProcAttrMatchesSandboxContract`
  pins flags/mappings/absent extra fields; `TestNewSandboxedCommandUsesSharedSysProcAttr`
  asserts `newSandboxedCommand` uses it; no `/usr/bin/unshare` call remains.
- **A2 — Launch EPERM mislabeled as probe failure.** Stopping property:
  `cmd.Start` failure goes through `sandboxLaunchError` and prints
  `UNSUPPORTED_SUBSTRATE: sandbox launch failed: <wrapped>`; the old
  `errors.Is(err, EPERM)` overwrite branch is removed;
  `TestSandboxLaunchErrorPreservesCause` asserts exact string and
  `errors.Is` preservation and absence of the probe-failure wording.
- **A3 — Sandbox silently falls back on any failure.** Stopping property:
  preflight failure exits `3`; launch failure exits `3`; child init exit `125`
  maps to `UNSUPPORTED_SUBSTRATE: linux sandbox setup failed` exit `3`; child
  never executes on any failure; `TestExecSandboxForceEPERMFailsClosed` and
  blackbox assert absent marker.
- **A4 — Child setup fails on unprivileged userns.** Stopping property: audit
  confirms standard userns primitives and step-specific error messages
  (`make mounts private`, `mount root tmpfs`, `bind ...`, `remount ro ...`,
  `mount proc`, `pivot_root`, `unmount old root`, `prctl ...`), each exiting
  `125` with the exact failing operation; no capability/chroot/unshare-field
  dependency exists.
- **A5 — Frozen history or release boundary violated.** Stopping property:
  `git diff 6bc7138` over `SPEC-000`–`SPEC-032` and prior ledger entries is
  empty; `main` stays `89021f0`; no push/tag/publish executed.

## 5. Acceptance evidence and release checklist

- `SPEC-033` frozen, `GATE-0039`/`RESULT-039` sealed with manifest hash and
  SSH-signed DCO commit on `release/v0.2.0`; SPDX count recorded in
  `RESULT-039`.
- Local evidence (Windows host): `gofmt`, `go vet`, Go `-race` for
  `core/hostiso` and `cmd/rail`, Linux `amd64`/`arm64` cross-compilation and
  Linux test-binary compile, forced-EPERM and launch-error unit tests,
  `gateway_seal.sh` (Linux probe SKIP on non-Linux), `e2e_v020_drill.ps1`,
  `release-check workflows/license/package`, `rail-gate verify/verify-range`.
- Live `ubuntu-24.04` evidence (BLOCKED until human-approved push): CI logs
  show sysctl `1 -> 0`, `PROBE linux_user_namespaces status=PASS`,
  `PROBE linux_sandbox_fail_closed PASS`, and `PROBE linux_sandbox_isolation
  PASS expected=0/SANDBOX_CHILD_OK`; any failure prints the exact wrapped Go
  error or child setup step.
