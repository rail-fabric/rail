# SPEC-040 — Cross-OS Developer-Experience Hardening, Zero-Shot `SKILL.md`, Native Windows Installer, and `0.2.2` Alignment

- **Spec ID:** SPEC-040
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-29
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-001.md` — `sha256:c513e5894a4ea9b573a8630dcf106a9b546cd18b5975b30e38ddd499c1691773`, FROZEN (v1.0.1); `specs/SPEC-022.md` — `sha256:150f34ab656935e55ceec99cc85e882ab98a26d7486172a7453d773efc22d990`, FROZEN (v1.0.0); `specs/SPEC-039.md` — `sha256:3c11a769c43e9df367a935dd94a707dd2fee7265c0f82f89a721d1e01171b8ab`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-29 in `GATE-0046`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope.**

1. **CLI ergonomics (`cmd/rail`):**
   - `rail verify receipt`, `consistency`, `bundle`, and `trust-bundle` MUST
     accept `--pub-file F` and `--mldsa-pub-file F` as alternatives to inline
     `--pub HEX` / `--mldsa-pub HEX`. Key files MUST be read directly in Go,
     whitespace/newlines trimmed, and empty, unreadable, directory, or oversized
     files MUST fail with exit `1`. Passing both inline and file forms for the
     same key MUST fail with exit `1`.
   - `rail init` MUST accept `--workspace D` as an alias for `--dir D` and MUST
     reject passing both with exit `1`.
   - `rail exec` and `rail serve` MUST accept `--workspace D` resolving
     `D/rail.workspace.json` when `--config` is omitted; `rail exec` MUST
     resolve `D/.rail/policy.bin` when `--policy` is omitted and the file
     exists. Passing `--workspace` with `--config` MUST fail with exit `1`.
   - `rail init` and `rail exec` MUST emit `--pub-file` / `--mldsa-pub-file`
     verify hints with zero `$(cat ...)` shell substitution; on Windows the
     `init` next-command hint MUST use `rail exec -- cmd /c echo hello` and on
     POSIX `rail exec -- echo hello`.
   - `rail serve --listen 127.0.0.1:0 --json` MUST report the actual bound
     `ln.Addr().String()` in `"listening"` (never `:0`) and MUST shut down
     cleanly on `os.Interrupt`/`SIGTERM`.
   - `rail exec --json` MUST keep stdout a single JSON document by routing
     child stdout to stderr; subcommands that accept no positional arguments
     MUST reject stray positional tokens with exit `1`; Windows path quoting
     MUST use double quotes so hints work in `cmd.exe` and PowerShell.
   - `cmd/rail` tests MUST be OS-portable: assert platform-appropriate shell
     quoting (`'` on POSIX, `"` on Windows) and OS-aware `init`/`exec` hints
     (`cmd /c echo` on Windows, `echo` on POSIX), and MUST compile and pass
     identically on Windows, Linux, and macOS.
2. **Installers (`scripts/install.sh`, `scripts/install.ps1`):**
   - Both installers MUST verify SHA-256 strictly against `SHA256SUMS.txt`
     (exactly one well-formed non-zero entry for the asset; fail closed on
     mismatch, missing, malformed, or missing sums) and MUST NOT expose any
     skip-checksum switch or environment variable.
   - `scripts/install.ps1` MUST be a native Windows PowerShell installer with
     `-Version` default `0.2.2`, `-InstallDir` default
     `$env:USERPROFILE\.local\bin`, TLS 1.2 enforcement, temp-directory cleanup
     in `finally`, `rail_<ver>_windows_<arch>.zip` download/extraction of
     `rail.exe`, and `rail.exe version` verification. It MUST compute SHA-256
     with pure .NET (`[System.Security.Cryptography.SHA256]::Create()` over
     `[System.IO.File]::OpenRead`, lowercase hex via `[BitConverter]`, stream
     and hasher disposed in `finally`) with no `Get-FileHash` or PowerShell
     module dependency; all PowerShell smoke/test scripts MUST use the same
     helper so `pwsh -NoProfile` works on minimal runners.
   - Both installers MUST check whether the install directory is on `PATH` and
     print copy-pasteable setup commands for POSIX shells
     (`export PATH="$HOME/.local/bin:$PATH"`) and Windows PowerShell
     (`$env:Path` and `[Environment]::SetEnvironmentVariable`).
   - `scripts/install.sh` MUST support `curl` and `wget`, `sha256sum` and
     `shasum -a 256` (and `openssl`), Git Bash `\`-prefixed digest output,
     Windows zip extraction, and loopback-HTTP mock release servers while
     rejecting non-loopback HTTP.
3. **Zero-shot `SKILL.md`:** `SKILL.md` MUST document `--pub-file` /
   `--mldsa-pub-file`, `--workspace` on `serve`/`exec`, `rail serve --workspace
   <dir> --listen 127.0.0.1:0 --json`, `rail verify trust-bundle --bundle ...
   --allow-embedded-keys --json`, `scripts/install.ps1` alongside
   `scripts/install.sh`, and exact `rail.workspace.json` (`hosts`,
   `serve_tools`), `rail.toml` (`default_allowed_ops`, `[[rules]]`), and
   `policy-cases.json` blocks extractable without `specs/` or `docs/`.
4. **Cross-OS CI (`dx-smoke-cross-os`):** `.github/workflows/ci.yml` MUST
   define a `dx-smoke-cross-os` job with matrix
   `os: [ubuntu-24.04, macos-latest, windows-latest]`, `fail-fast: false`,
   minimal `permissions: contents: read`, and 40-char SHA-pinned
   `actions/checkout` and `actions/setup-go`. The job MUST build `rail` into a
   temp folder with spaces initially not on `PATH`, verify `install.sh`
   (Linux/macOS) or `install.ps1` (Windows) against a loopback mock release
   server, prepend the bin folder to `PATH`, and run the blind `SKILL.md`
   cold-start journey: `rail version`, `rail init --workspace`, `rail doctor
   --workspace`, blind-extracted `rail.workspace.json` / `rail.toml` /
   `policy-cases.json` → `policy compile` + `policy test`, `exec` (normal and
   `--json` with zero child stdout leakage), hybrid receipt verification with
   `--pub-file` / `--mldsa-pub-file --alg both --pretty`, escrow `--amount 600`
   exit `2` → `rail approve --workspace --escrow-id --json`, and background
   `rail serve --workspace --listen 127.0.0.1:0 --json` → `/healthz`,
   `/.well-known/agent-plugin.json`, `/.well-known/rail-trust-bundle.json` →
   `rail verify trust-bundle --allow-embedded-keys --json` → clean termination.
   No hardcoded ports are permitted; scripts MUST clean up background processes.
5. **Version alignment (`0.2.2`):** Go `core.Version` and CLI usage banner,
   Rust `Cargo.toml` + `Cargo.lock` (3 crates), Node `package.json` (2),
   Python `pyproject.toml` + `__version__`, Helm `Chart.yaml`/`values.yaml`,
   Kustomize deployment image, `scripts/install.sh`, `scripts/install.ps1`,
   `README.md`, `SECURITY.md`, `SKILL.md`, `docs/`, CI assertions, and
   `CHANGELOG.md` (`## [0.2.2]`) MUST align to `0.2.2`; historical `0.2.1`,
   `0.2.0`, `0.1.4` changelog/spec/ledger text MUST remain intact.
6. **Release artifact consistency:** `release-publish.yml` MUST build Windows
   targets as `rail_<ver>_windows_<arch>.zip` archives containing `rail.exe`
   (POSIX targets remain raw binaries) and publish them with `SHA256SUMS.txt`
   and `bom.json` using the existing draft-then-publish immutable release flow.

**Non-goals / hard stops.** No change to `I1`–`I5` guarantees, receipt/policy
wire formats, custody, or decision semantics; no skip-checksum flag; no
modification of frozen `SPEC-000`–`SPEC-039` or prior ledger entries; no push,
tag, hosted CI trigger, merge to `main`, or package publication.

## 2. Decisions and alternatives

| Decision | Alternatives considered | Why selected |
|----------|-------------------------|--------------|
| File-based key flags (`--pub-file`, `--mldsa-pub-file`) read in Go | Keep `$(cat ...)` shell substitution; accept only inline hex | Shell substitution fails in `cmd.exe` and breaks on spaces; Go file reads are identical across PowerShell, `cmd.exe`, Bash, and Zsh. |
| Universal `--workspace D` with explicit conflict errors | Per-command bespoke path flags; accept both silently | One predictable mental model; fail-closed exit `1` on conflicting `--workspace`/`--config` avoids ambiguity. |
| Native `install.ps1` plus hardened `install.sh` | POSIX-only install script; `irm | iex` script | Native PowerShell avoids Git Bash dependency on Windows, enforces TLS 1.2 and strict SHA-256, and has no checksum bypass. |
| Windows release archives (`rail_<ver>_windows_<arch>.zip`) | Publish raw `.exe`; publish archives for all targets | Matches the PowerShell installer extraction contract and keeps POSIX raw-binary compatibility for `install.sh`. |
| Blind `SKILL.md`-only extraction in CI smoke | Rely on `rail init` starter files; fetch `specs/`/`docs/` | Proves external agents with only raw HTTPS `SKILL.md` can configure and run Rail; catches schema drift mechanically. |
| Real-metal three-OS matrix with ephemeral ports | Single Ubuntu job; hardcoded port 8787 | Avoids port collisions/flakiness and exercises PowerShell vs Bash, spaces in paths, zip extraction, and signal shutdown on target OSes. |

## 3. Requirements

- `resolveKeyFlag` MUST reject inline+file conflicts, unreadable/directory
  files, files over 4096 bytes, and empty/whitespace-only files with exit `1`
  and a clear message; valid file contents MUST be trimmed and parsed exactly
  like inline hex.
- `rail serve` MUST bind `--listen 127.0.0.1:0` without hardcoding and print
  the real assigned port in JSON `"listening"` and derived endpoint URLs.
- `rail init` next hints MUST contain `--pub-file .rail/receipts/log.pub` and
  `--mldsa-pub-file .rail/receipts/mldsa.pub`, no `$(cat`, and the OS-aware
  `exec` command.
- `rail exec` verify hints MUST use `--pub-file` / `--mldsa-pub-file` and quote
  paths containing spaces for the host shell.
- `scripts/install.ps1` MUST have no `-SkipChecksum` parameter; checksum
  mismatch and missing SHA256SUMS entry MUST exit non-zero without installing
  `rail.exe`.
- `scripts/install.ps1`, `scripts/dx_smoke_cross_os.ps1`, and
  `scripts/test-installers.ps1` MUST NOT call `Get-FileHash`; SHA-256 MUST be
  computed through `[System.Security.Cryptography.SHA256]::Create()` reading
  `[System.IO.File]::OpenRead` with deterministic lowercase hex output and
  disposal in `finally`.
- `cmd/rail` tests MUST NOT hardcode Windows quoting or Windows-only command
  syntax; `TestCheckpoint1InitAndExecNextHints` MUST expect single quotes on
  POSIX and double quotes on Windows and MUST pass `GOOS=linux go test
  -vet=off -c` compilation plus runtime execution on Linux/macOS.
- `scripts/install.sh` MUST NOT contain any checksum-skip flag and MUST fail
  closed on missing/malformed/duplicate/zero/mismatched checksum entries.
- `release-check license` MUST enforce SPDX headers on `.ps1` files; SBOM
  artifact properties MUST parse `.zip` and `.tar.gz` suffixes.
- `dx-smoke-cross-os` MUST use only 40-char SHA-pinned actions allowed by
  `tools/release-check` and MUST pass `release-check workflows` and
  `release-check ruleset`.
- `TestVersionAlignmentV020` and `TestReleaseHygieneV020` MUST assert `0.2.2`
  manifests and the updated `SECURITY.md` row.

## 4. Adversarial analysis

- **A1 — Checksum bypass or tamper.** Stopping property: neither installer
  exposes a skip flag; both require exactly one matching non-zero SHA-256 entry
  and compare computed hash before extraction/install; mock-server tests prove
  bad checksum and missing entry exit non-zero and leave no installed binary.
- **A2 — Shell quoting / spaces / cmd.exe breakage.** Stopping property:
  verify hints use `--pub-file`/`--mldsa-pub-file` with zero `$(cat)`, Windows
  paths use double quotes, and the cross-OS smoke runs in temp directories with
  spaces on all three OSes.
- **A3 — Ephemeral-port or shutdown flake.** Stopping property: serve and mock
  server bind `127.0.0.1:0`; tests parse the real `"listening"` port and assert
  it is not `:0`; POSIX smoke asserts SIGTERM exit `0`; Windows smoke kills and
  reaps the process with a bounded wait.
- **A4 — Blind `SKILL.md` schema drift.** Stopping property: the smoke extracts
  only `SKILL.md` fenced blocks (workspace, `rail.toml`, `policy-cases.json`),
  resolves init placeholders, and proves compile/test/exec/verify/escrow/
  approve/serve all succeed without reading `specs/` or `docs/`.
- **A6 — Module-less PowerShell or Linux-only test failure.** Stopping
  property: installer and smoke PowerShell scripts use pure .NET SHA-256 with
  explicit stream/hasher disposal (no `Get-FileHash`), and `cmd/rail` tests
  branch on `runtime.GOOS` for shell quoting and child command syntax; the
  Linux test binary compiles under `GOOS=linux go test -vet=off -c` and the
  real-metal `dx-smoke-cross-os` matrix exercises `ubuntu-24.04`,
  `macos-latest`, and `windows-latest`.
- **A5 — Version drift or frozen history rewrite.** Stopping property:
  `TestVersionAlignmentV020` asserts `0.2.2` across Go/Rust/Node/Python/
  Helm/Kustomize/installer; historical changelog/spec/ledger entries remain
  byte-identical; `rail-gate verify`/`verify-range` verify manifest and
  append-only ledger.

## 5. Acceptance evidence and release checklist

- `SPEC-040` frozen, `GATE-0046`/`RESULT-046` sealed with manifest hash and
  SSH-signed DCO commit on `release/v0.2.2`.
- Evidence: `gofmt -l .`, `go vet ./...`, Go `-race` tests on `cmd/rail` and
  `tools/release-check`, Rust fmt/clippy/test, Node `npm test`, Python
  `pytest`, `release-check license/workflows/package/ruleset`, local Windows
  `dx-smoke-cross-os` leg, and `rail-gate verify`/`verify-range`/`dco`.
- Human-approved next step (not executed here): push `release/v0.2.2`.
