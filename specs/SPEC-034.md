# SPEC-034 — Sandbox Launch Ordering Before Custodian Hardening and Readiness Handshake

- **Spec ID:** SPEC-034
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-28
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1); `specs/SPEC-009.md` — `sha256:d7cf627c2ece808ed86c85047946ebbebcdeab170930a9d2f55bd8d27822459d`, FROZEN (v1.0.0); `specs/SPEC-027.md` — `sha256:62662c312e5110634ca3269a7154487f6a2659a4df044173873f0ecac4828506`, FROZEN (v1.0.0); `specs/SPEC-033.md` — `sha256:88c707fd811ddb213fd0b53cd1416acf7f4892d7890fe2b7486d8ab0d5d77271`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-28 in `GATE-0040`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope.**

1. Root cause and launch ordering (`cmd/rail`):
   - The Linux sandbox launch MUST call `cmd.Start()` before any step that
     hardens the parent process with `PR_SET_DUMPABLE=0` (the isolation
     self-test adapter `Start`/`RunSubstrateSelfTest` and `NewCustodian`).
     A non-dumpable parent cannot write the child's
     `/proc/<pid>/setgroups`, `uid_map`, or `gid_map`; Go's `forkAndExec`
     maps that failure to `fork/exec <path>: permission denied` (`EACCES`).
   - The sandbox child (`__sandbox-init`) MUST block on a readiness pipe
     (`RAIL_SANDBOX_READY_FD=3`, passed via `cmd.ExtraFiles`) before any
     mount/pivot/seccomp/exec work and is released only after the isolation
     self-test gate (`RequireI1`/`ExternalIsolation`), custodian creation,
     secret registration, and local IPC server startup have succeeded.
   - If any pre-release step fails, the parent MUST close the readiness pipe
     without writing, reap the child, and fail closed (`exit 3` or the
     original gate error); the workload MUST NOT run.
   - Non-sandbox launches MUST keep the original order (isolation gate and
     custodian before `cmd.Run`) and behavior.
   - Launch-time `cmd.Start` errors MUST keep the `UNSUPPORTED_SUBSTRATE:
     sandbox launch failed: <wrapped Go error>` diagnostic (`%w` preserved);
     child exit `125` keeps `UNSUPPORTED_SUBSTRATE: linux sandbox setup
     failed`; preflight probe failures keep `SandboxDiagnose` details.
2. Shared command construction contract (`core/hostiso` + `cmd/rail`):
   - `newSandboxedCommand` MUST use `os.Executable()` (absolute path),
     leave `cmd.Dir` empty (inherit parent working directory, matching
     `probeCloneNamespaces`), use `hostiso.NewSandboxSysProcAttr()`, and pass
     no unexpected extra files except the readiness pipe for launch.
   - Add Linux test `TestNewSandboxedCommandMatchesProbeCmdContract` that
     verifies `cmd.Path == os.Executable()`, empty `cmd.Dir`, shared
     `SysProcAttr`, and starts/waits a real sandboxed `/bin/true` via
     `newSandboxedCommand` with the readiness handshake whenever
     `SandboxDiagnose` reports `available` (skips when unavailable).
3. Verification and ledger seal:
   - `gofmt -l .`, `go vet ./...`, Go `-race` for `./core/hostiso/...` and
     `./cmd/rail/...`, Linux `amd64`/`arm64` cross-compilation and Linux test
     binary compile, `gateway_seal.sh`, `e2e_v020_drill.ps1`, `release-check
     workflows/license/package`, `rail-gate verify`/`verify-range`, and one
     SSH-signed DCO commit on `release/v0.2.0`.

**Non-goals / hard stops.** No weakening of `--sandbox`, `--require-i1`, or
`PR_SET_DUMPABLE=0` hardening (the parent is never made dumpable again after
hardening); no changes to frozen `SPEC-000`–`SPEC-033` or prior ledger
entries; no push, tag, hosted CI trigger, merge to `main`, or package
publication; `main` MUST remain `89021f0`. Live `ubuntu-24.04` execution is a
CI/host-dependent step (BLOCKED on the Windows development host).

## 2. Decisions and alternatives

| Decision | Alternatives considered | Why selected |
|----------|-------------------------|--------------|
| Start sandbox child before isolation gate/custodian, gate child with readiness pipe | Temporarily restore `PR_SET_DUMPABLE=1` around `cmd.Start`; child self-unshare + fork for PID ns; re-exec launcher process | Never weakens process hardening (parent stays non-dumpable once hardened); keeps the single `clone(CLONE_NEWUSER|NEWNS|NEWPID|NEWNET)` design and process tree; no extra launcher process or signal relay. |
| Readiness pipe via `cmd.ExtraFiles` (`RAIL_SANDBOX_READY_FD=3`) | Poll for socket file; sleep; start IPC server before custodian | Deterministic handshake: child cannot run workload before self-test + custodian + IPC server are serving; EOF on parent failure makes child exit 125. |
| Defer only `NewCustodian`, keep adapter self-test before Start | Defer both self-test and custodian | `RunSubstrateSelfTest` also calls `NewCustodian` and hardens the parent, so both must move after `cmd.Start`. |
| Keep `os.Executable()` + empty `cmd.Dir` + shared SysProcAttr | Set `cmd.Dir` to workspace; pass relative `os.Args[0]` | Matches probe exactly; absolute path and inherited cwd avoid `EACCES` from path resolution; shared builder prevents drift. |
| No version bump | Bump to 0.2.1 | Targeted launch-ordering fix with no wire/API change; `0.2.0` remains the release target. |

## 3. Requirements

- At the moment of `cmd.Start()` for a sandbox launch, this process MUST NOT
  have called `NewCustodian`/`RunSubstrateSelfTest` (dumpable remains 1) so
  Go's `writeUidGidMappings` can open `/proc/<pid>/setgroups`, `uid_map`, and
  `gid_map`; after `Start`, hardening MUST occur before the readiness byte is
  written.
- The `__sandbox-init` child MUST read one byte from
  `RAIL_SANDBOX_READY_FD` before `setupSandboxAndExec`; on EOF/error it MUST
  print `UNSUPPORTED_SUBSTRATE: sandbox setup failed: parent readiness pipe
  closed` and exit `125`.
- On any failure between `cmd.Start()` and readiness release, the parent MUST
  close the write end, wait for the child, and return the gate error; the
  workload MUST NOT execute.
- `TestNewSandboxedCommandMatchesProbeCmdContract` MUST exist with `linux`
  build tag and skip cleanly when `SandboxDiagnose` is not `available`.
- The `GATE-0040` commit MUST be SSH-signed, DCO-signed, include
  `Rail-Change`, `Rail-Gate`, and `Rail-CLA` trailers, and leave `main` at
  `89021f0`.

## 4. Adversarial analysis

- **A1 — Hardened parent breaks userns mapping writes.** Stopping property:
  sandbox path calls `cmd.Start()` before `startIsolationGate` and
  `setupServices`; `NewCustodian`/self-test remain after `Start`; parent
  never resets `PR_SET_DUMPABLE`; blackbox + Linux contract test assert
  `cmd.Start()` succeeds when probe reports available.
- **A2 — Workload races ahead of custodian/self-test.** Stopping property:
  child blocks on readiness pipe before any setup; parent writes readiness
  only after `startIsolationGate` and `setupServices` return `exitOK`; on
  failure the pipe is closed without a byte and child exits `125`.
- **A3 — Child hangs if parent dies or fails.** Stopping property: pipe EOF
  unblocks child read with error; child prints exact setup failure and exits
  `125`; parent reaps with `cmd.Wait`; no orphaned workload.
- **A4 — Path/Dir/ExtraFiles drift vs probe.** Stopping property:
  `TestNewSandboxedCommandMatchesProbeCmdContract` asserts
  `cmd.Path == os.Executable()` (absolute), `cmd.Dir == ""`, shared
  `SysProcAttr`, and runs sandboxed `/bin/true`; `TestNewSandboxedCommandUsesSharedSysProcAttr`
  pins flags/mappings.
- **A5 — Diagnostics regress.** Stopping property: `sandboxLaunchError` `%w`
  wrapping unchanged; `TestSandboxLaunchErrorPreservesCause` and
  `TestExecSandboxForceEPERMFailsClosed` unchanged and passing; child setup
  exit `125` keeps `UNSUPPORTED_SUBSTRATE: linux sandbox setup failed`.
- **A6 — Frozen history or release boundary violated.** Stopping property:
  `git diff 94610f1` over `SPEC-000`–`SPEC-033` and prior ledger entries is
  empty; `main` stays `89021f0`; no push/tag/publish executed.

## 5. Acceptance evidence and release checklist

- `SPEC-034` frozen, `GATE-0040`/`RESULT-040` sealed with manifest hash and
  SSH-signed DCO commit on `release/v0.2.0`; SPDX count recorded in
  `RESULT-040`.
- Local evidence (Windows host): `gofmt`, `go vet`, Go `-race` for
  `core/hostiso` and `cmd/rail`, Linux `amd64`/`arm64` cross-compilation and
  Linux test-binary compile, forced-EPERM and launch-error unit tests,
  `gateway_seal.sh` (Linux probe SKIP on non-Linux), `e2e_v020_drill.ps1`,
  `release-check workflows/license/package`, `rail-gate verify/verify-range`.
- Live `ubuntu-24.04` evidence (BLOCKED until human-approved push): CI logs
  show sysctl `1 -> 0`, `PROBE linux_user_namespaces status=PASS`,
  `PROBE linux_sandbox_fail_closed PASS`, and `PROBE linux_sandbox_isolation
  PASS expected=0/SANDBOX_CHILD_OK`; any failure reports the exact wrapped Go
  error or child setup step.
