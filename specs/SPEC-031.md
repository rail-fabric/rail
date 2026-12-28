# SPEC-031 — Linux Sandbox EPERM/AppArmor Diagnostics and CI User-Namespace Enablement

- **Spec ID:** SPEC-031
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-28
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1); `specs/SPEC-009.md` — `sha256:d7cf627c2ece808ed86c85047946ebbebcdeab170930a9d2f55bd8d27822459d`, FROZEN (v1.0.0); `specs/SPEC-027.md` — `sha256:62662c312e5110634ca3269a7154487f6a2659a4df044173873f0ecac4828506`, FROZEN (v1.0.0); `specs/SPEC-030.md` — `sha256:e90b41ca50f7cb506fd34fce2cb4cedb1de0a3c501da6600fb08de7d4e134f99`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-28 in `GATE-0037`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope.**

1. Linux sandbox probe diagnostics (`core/hostiso`):
   - `SandboxDiagnose(ctx)` MUST report `Supported`, `Status`
     (`available`/`restricted`/`unsupported`), `Code`, `Detail`, and an
     actionable `Action`.
   - When `CLONE_NEWUSER`/`unshare` fails with `EPERM` (Ubuntu 24.04+ default
     `kernel.apparmor_restrict_unprivileged_userns=1`), `SandboxSupported`
     MUST return `UNSUPPORTED_SUBSTRATE` with detail
     `linux sandbox namespace probe failed (EPERM: unprivileged user
     namespaces restricted by kernel/AppArmor)`.
   - When `kernel.unprivileged_userns_clone=0`, detail MUST say unprivileged
     user namespaces are disabled; when `unshare` is absent, detail MUST say
     the unshare utility is absent; generic failures MUST carry a bounded
     printable cause. No failure path may fall back to unsandboxed execution.
   - `rail exec --sandbox` and `--require-i1` MUST keep exiting `3`
     (`UNSUPPORTED_SUBSTRATE`) on every preflight or launch `EPERM`/`EACCES`
     failure and MUST never execute the child.
2. `rail doctor` (`cmd/rail`):
   - On Linux, emit a `user_namespaces` check: `PASS` when the probe succeeds
     (`linux user/mount/pid/net namespace probe passed`), `WARN` with the
     probe detail and sysctl next action when restricted; `WARN` keeps the
     workspace healthy so unrelated doctor checks are not masked.
3. CI and blackbox probe (`tools/blackbox/gateway_seal.sh`,
   `.github/workflows/ci.yml`):
   - `ci-verify` on `ubuntu-24.04` MUST include a Linux step before the
     blackbox replay that best-effort enables unprivileged user namespaces
     (`sudo -n sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` and
     `kernel.unprivileged_userns_clone=1` when each sysctl exists).
   - `gateway_seal.sh` MUST query `rail doctor --json` for `user_namespaces`
     first. When `PASS`, it MUST assert the full child isolation probe
     (`exit 0` / `SANDBOX_CHILD_OK`) AND a second fail-closed assertion using
     a failing `unshare` shim earlier in `PATH` (`exit 3`,
     `UNSUPPORTED_SUBSTRATE`, exact EPERM/AppArmor detail, child marker
     absent). When not `PASS` on Linux, it MUST verify the real fail-closed
     `exit 3` behavior (child marker absent) and `SKIP` the child-execution
     assertion with a clear locked-down diagnostic (never a falsified PASS).
4. Verification and ledger seal:
   - `gofmt -l .`, `go vet ./...`, Go `-race` for `./core/hostiso/...` and
     `./cmd/rail/...`, `gateway_seal.sh`, `e2e_v020_drill.ps1`,
     `release-check workflows`, `release-check license`, `release-check
     package`.
   - Freeze `SPEC-031`, seal `GATE-0037` and `RESULT-037`, pass `rail-gate
     verify` and `verify-range`, and create one SSH-signed DCO commit on
     `release/v0.2.0`.

**Non-goals / hard stops.** No weakening or fallback of `rail exec --sandbox`
or `--require-i1`; no changes to frozen `SPEC-000`–`SPEC-030` or prior ledger
entries; no push, tag, hosted CI trigger, merge to `main`, or package
publication; `main` MUST remain `89021f0`. Live `ubuntu-24.04` execution is a
CI/host-dependent verification step (BLOCKED on the Windows development host).

## 2. Decisions and alternatives

| Decision | Alternatives considered | Why selected |
|----------|-------------------------|--------------|
| Shared pure classifier in `sandbox_diag.go` + Linux probe wrapper | Linux-only code with no cross-platform tests; embed messages inline | Makes EPERM/AppArmor classification unit-testable on every host while keeping syscall/probe code Linux-only. |
| Detect EPERM from unshare stderr + run error + AppArmor sysctl | Only check sysctl files; only parse stderr | Sysctl names differ across distros/kernels; stderr captures the actual denial; combining both yields deterministic actionable detail. |
| `rail doctor` `user_namespaces` = `WARN` when restricted | `FAIL`; omit check | `WARN` keeps `healthy` true (doctor still exits 0) so a host restriction is actionable without masking unrelated failures; Linux-only to avoid non-Linux noise. |
| `gateway_seal.sh` capability-gated probe with locked-down `SKIP` + fail-closed assertion | Always require child exec; always SKIP | Never falsifies a PASS on locked-down hosts while still proving fail-closed; runs full child isolation when namespaces are enabled. |
| Simulate blocked userns with failing `unshare` shim in `PATH` | Test-only env override in production binary; seccomp wrapper | Exercises the real probe path without adding any bypass/test hook to production code. |
| CI best-effort `sudo -n sysctl` step before blackbox | Hard-fail CI when sysctl fails; no CI change | Enables namespaces on ephemeral runners; if the runner forbids sysctl the probe degrades to verified fail-closed + SKIP rather than a false red. |
| No version bump | Bump to 0.2.1 | Targeted diagnostic/CI fix with no wire or API change; `0.2.0` remains the release target. |

## 3. Requirements

- `rail exec --sandbox` / `--require-i1` MUST exit `3` and never run the child
  whenever the namespace probe fails, with the stable `UNSUPPORTED_SUBSTRATE`
  prefix and an actionable cause for `EPERM`/AppArmor, disabled userns,
  missing `unshare`, or generic probe failure.
- `rail doctor --json` on Linux MUST include `user_namespaces` with status
  `PASS` or `WARN`, bounded printable detail, and a non-empty `action` on
  `WARN`.
- `gateway_seal.sh` MUST remain valid bash, print `PROBE linux_user_namespaces`,
  `PROBE linux_sandbox_fail_closed`, and either
  `PROBE linux_sandbox_isolation PASS` or `SKIP` with diagnostic, and exit
  non-zero on any FAIL.
- `.github/workflows/ci.yml` MUST keep pinned actions, read-only permissions,
  SPDX header, and add the Linux-only sysctl enablement step; it MUST pass
  `release-check workflows`.
- The `GATE-0037` commit MUST be SSH-signed, DCO-signed, include
  `Rail-Change`, `Rail-Gate`, and `Rail-CLA` trailers, and leave `main` at
  `89021f0`.

## 4. Adversarial analysis

- **A1 — Sandbox silently falls back on EPERM.** Stopping property:
  `SandboxDiagnose`/`SandboxSupported` return `UNSUPPORTED_SUBSTRATE` for
  EPERM/AppArmor/disabled/absent-unshare; `rail exec --sandbox` and config
  `sandbox=true` paths preflight before any receipt/child; launch-time
  `EPERM`/`EACCES` also maps to exit `3`. Blackbox asserts child marker absent
  in both simulated and real fail-closed runs.
- **A2 — Misleading or missing root-cause diagnostic.** Stopping property:
  unit tests pin the exact EPERM detail string
  `linux sandbox namespace probe failed (EPERM: unprivileged user namespaces
  restricted by kernel/AppArmor)`, AppArmor sysctl wording, generic bounded
  printable message, and `rail doctor` `user_namespaces` PASS/WARN contract.
- **A3 — CI still fails on Ubuntu 24.04 AppArmor default.** Stopping property:
  `ci-verify` enables `kernel.apparmor_restrict_unprivileged_userns=0` before
  the replay; `gateway_seal.sh` uses `rail doctor --json` capability gating,
  asserts full isolation when available, asserts fail-closed when blocked,
  and never falsifies PASS.
- **A4 — Probe mask by skipping on any error.** Stopping property: the
  locked-down branch requires the real command to exit `3` with
  `UNSUPPORTED_SUBSTRATE` and no child marker; any other result is `FAIL`.
- **A5 — Frozen history or release boundary violated.** Stopping property:
  `git diff 383b332` over `SPEC-000`–`SPEC-030` and prior ledger entries is
  empty; `main` stays `89021f0`; no push/tag/publish commands executed.

## 5. Acceptance evidence and release checklist

- `SPEC-031` frozen, `GATE-0037`/`RESULT-037` sealed with manifest hash and
  SSH-signed DCO commit on `release/v0.2.0`; SPDX count recorded in
  `RESULT-037`.
- Local evidence (Windows host): `gofmt`, `go vet`, Go `-race` for
  `core/hostiso` and `cmd/rail`, cross-compile of Linux-tagged files,
  `gateway_seal.sh` (Linux probe SKIP on non-Linux), `e2e_v020_drill.ps1`,
  `release-check workflows/license/package`, `rail-gate verify/verify-range`.
- Live `ubuntu-24.04` evidence (BLOCKED until human-approved push): CI
  `ci-verify` runs the enablement step and `gateway_seal.sh` asserts
  `linux_user_namespaces PASS`, `linux_sandbox_fail_closed PASS`, and
  `linux_sandbox_isolation PASS` (or verified fail-closed + SKIP if the runner
  denies sysctl).
