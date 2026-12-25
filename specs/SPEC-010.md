# SPEC-010 — Test Harness Concurrency and Repository Hygiene

- **Spec ID:** SPEC-010
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-25
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN
- **Implementation dependencies:** `specs/SPEC-001.md` — `sha256:c513e5894a4ea9b573a8630dcf106a9b546cd18b5975b30e38ddd499c1691773`, FROZEN; `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN
- **Freeze rule:** Frozen on 2026-12-25 under `GATE-0016` (`RAIL-HYGIENE-0016`); the frozen content hash is recorded in `RESULT-0016`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope, non-goals, and invariants

### 1.1 Scope

This specification governs one atomic repository change (`RAIL-HYGIENE-0016`):

1. Remove the unsynchronized shared state in the `scriptedWitness` test double in `core/checkpointcoord_test.go` that `go test -race` reports under concurrent witness dispatch, and audit every concurrent test double under `core/` and `cmd/rail/` for the same class of defect.
2. Remove AI-assistant and agent-scaffolding artifacts from Git tracking: `.agents/`, `AGENTS.md`, and the root `SKILL.md` mirror.
3. Replace `.gitignore` with a production-grade ignore set covering AI assistants, IDEs/editors, OS clutter, local secrets/runtime state, and build/test/fuzz/benchmark artifacts.
4. Update repository references to the removed paths in the gatekeeper, release checker, and contributor/licensing documentation so every static and executable check remains green.
5. Preserve the governing verification spine: `specs/`, `specs/gates/LEDGER.md`, `tools/rail-gate/`, `tools/release-check/`, `LICENSES/`, and `.github/`.

### 1.2 Non-goals

- No production behavior, wire format, cryptographic construction, policy decision, receipt format, or runtime concurrency semantics change.
- No change to frozen `SPEC-000`–`SPEC-009` bytes or historical ledger entries. This specification supersedes the removed-path references in those documents by amendment; it does not rewrite their frozen text.
- No change to the dual-license matrix, canonical license texts, or package contents.
- No deletion of the verification and compliance spine listed in §1.1(5).
- No claim that a bounded race/stress run is a universal proof.

### 1.3 Invariants served

| Invariant | Mechanism |
|---|---|
| I1 | Repository hygiene removes local secret-bearing workspace/agent artifacts from tracking and ignores them prospectively. |
| I2 | No production hot-path change; the race fix is confined to test doubles. |
| I3 | Gate and release-check protections remain intact after removing agent paths; fail-closed checks remain the authority. |
| I4 | The gate ledger and gatekeeper remain preserved; the commit itself is verified by `rail-gate`. |
| I5 | Portable source tree; no new runtime dependency; test-only synchronization uses the Go standard library. |

## 2. Threat model delta and assumptions

| Asset | Violation | Control |
|---|---|---|
| Test-harness integrity | An unsynchronized mock hides or triggers a race; CI `go test -race` fails; a flaky test masks a real concurrency defect. | Mutex-protected deadline, channel handoff for the replay signature, deterministic wait, and a `-race` + stress gate. |
| Repository confidentiality | Local AI/assistant state, secrets, IDE/OS metadata, or build artifacts are tracked and published. | Remove tracked agent scaffolding; comprehensive `.gitignore`; tracked-file audit. |
| Verification spine | Removing `AGENTS.md`/`SKILL.md`/`.agents/` breaks `rail-gate`, `release-check`, or CI references. | Update protected-path and license-exemption logic; preserve all spine paths; run all checks. |
| Governance history | A removal silently weakens protected paths or license enforcement. | SPEC-010 records the supersession; `SPEC-001` remains the gatekeeper governing spec; `SPEC-004` remains the license governing spec. |

Assumptions: the Go race detector is available on the test host (CGO and a C compiler; Windows requires mingw-w64 runtime 8+); the repository base is `031498fe6689fb5ef56bad6f5f864db1b08e7192`; no production code path is changed.

## 3. Repository hygiene contract

### 3.1 Removed paths

The following MUST NOT be tracked at HEAD:

- `.agents/**` (including `.agents/skills/frontier-2027-architect/SKILL.md`)
- `AGENTS.md`
- `SKILL.md` (root mirror)

They remain in Git history; this change does not rewrite history. They MUST appear in `.gitignore` so a future local checkout cannot re-add them.

### 3.2 Preserved paths

The following MUST remain tracked and unignored:

- `specs/**`, including `specs/gates/LEDGER.md`
- `tools/rail-gate/**`
- `tools/release-check/**`
- `LICENSES/**`, `LICENSE`, `LICENSE-APACHE-2.0`, `NOTICE`
- `.github/**`, including workflows, rulesets, CODEOWNERS, issue templates, and PR template
- all production source, tests, packages, and manifests

`.gitignore` MUST NOT contain a pattern that matches any preserved path. `git check-ignore` MUST NOT report a preserved path as ignored.

### 3.3 `.gitignore` required coverage

The file MUST cover at least:

- AI assistants/agent scaffolding: `.agents/`, `AGENTS.md`, `SKILL.md`, `CLAUDE.md`, `.claude/`, `.cursor/`, `.cursorrules`, `.windsurf/`, `.workbuddy/`, `.workbuddy-ai/`, `.aider*`, `.copilot/`, `.gemini/`, `.codex/`, `.specstory/`.
- IDEs/editors: `.idea/`, `.vscode/`, `*.swp`, `*.swo`, `*~`, `.project`, `.settings/`, `*.iml`, `.history/`.
- OS clutter: `.DS_Store`, `Thumbs.db`, `ehthumbs.db`, `Desktop.ini`, `._*`, `$RECYCLE.BIN/`, `System Volume Information/`, `.Spotlight-V100/`, `.Trashes/`.
- Local secrets/keys/runtime state: `.env`, `.env.*`, `*.pem`, `*.key`, `*.secret`, `*.p12`, `*.pfx`, `*.jks`, `id_rsa*`, `id_ed25519*`, `.aws/`, `.ssh/`, `.rail/`, `rail.workspace.json`, `rail.secret`.
- Build/test/fuzz/benchmark artifacts: `bin/`, `dist/`, `build/`, `out/`, `target/`, `node_modules/`, `vendor/`, `coverage/`, `coverage.*`, `*.exe`, `*.dll`, `*.so`, `*.dylib`, `*.o`, `*.obj`, `*.a`, `*.class`, `*.wasm`, `*.rlib`, `*.rmeta`, `*.test`, `*.out`, `*.prof`, `*.cpuprofile`, `*.memprofile`, `*.tmp`, `*.temp`, `*.log`, `*.bak`, `*.orig`, `*.rej`, `*.part`, `.cache/`, `tmp/`, `.tmp/`.

### 3.4 Reference updates and supersession

- `tools/rail-gate/verify.go`: protected-path logic MUST no longer special-case `AGENTS.md`, `SKILL.md`, or `.agents/skills/`; `.gitignore`, `.gitattributes`, and `specs/**` remain protected.
- `tools/release-check/license.go`: header exemptions MUST no longer list `AGENTS.md`, `SKILL.md`, or `.agents/`; the scanner MUST skip local AI/agent/IDE directories and `.rail/`.
- `CONTRIBUTING.md` MUST direct contributors to `specs/SPEC-000.md`, `specs/SPEC-001.md`, and `specs/gates/LEDGER.md`, not to removed files.
- `LICENSING.md` MUST remove `AGENTS.md` and `SKILL.md` from the Apache-2.0 matrix row.
- **Supersession:** for repository hygiene, this specification supersedes `SPEC-000` §1.2 and AS-5, `SPEC-001` §3.9, and `SPEC-004` §3.1/§3.3/§12 only where they name `AGENTS.md`, `SKILL.md`, or `.agents/**` as present governance artifacts. Those frozen texts are not edited; historical ledger entries remain append-only. All other requirements of those specifications remain in force.

## 4. Concurrency contract for test doubles

### 4.1 `scriptedWitness`

`core/checkpointcoord_test.go` MUST define `scriptedWitness` with:

- `mu sync.Mutex` guarding `lastDeadline`;
- `Cosign` records `lastDeadline` under `mu` before invoking the immutable `fn`;
- `deadline()` reads `lastDeadline` under `mu`;
- optional `called chan struct{}` plus `calledOnce sync.Once`; `Cosign` closes `called` once before invoking `fn`; `waitDeadline()` waits for `called` (when present) and then reads `deadline()`.

No method holds `mu` while calling `fn`. The mutex is never copied after first use.

### 4.2 Replay-signature handoff

The duplicate-signature test MUST publish the first witness signature through a buffered channel (`chan []byte`, capacity 1) guarded by `sync.Once`, and the replayer MUST receive from that channel. This establishes a happens-before edge from the writer to the reader; no unsynchronized slice variable is shared between goroutines.

### 4.3 Audited test doubles

| Double | Location | Concurrent shared state | Decision |
|---|---|---|---|
| `scriptedWitness` | `core/checkpointcoord_test.go` | `lastDeadline`, replay signature | Mutex + channel handoff + deterministic wait. |
| `rebindResolver` | `core/transport/transport_test.go` | `calls` | Mutex and `Calls()` accessor. |
| `fakeResolver` | `core/transport/transport_test.go` | `calls` | Already mutex-protected; no change. |
| `hostileResolver` | `core/transport/hostile_test.go` | `calls` map | Already mutex-protected; no change. |
| `hangingWitness` | `core/hardening007_test.go` | `block` channel | Channel-only; no mutable field. |
| `fakeAttestationProvider` | `core/gate0013_test.go` | none | Immutable; no change. |
| `recordingCustodian` | `core/substrate_test.go` | fields written once | Used single-goroutine; not concurrent. |

### 4.4 Ordering and deadlock freedom

- Deadline write happens-before `called` close; `called` close happens-before `waitDeadline` return.
- First-signature send happens-before replay receive; the channel is buffered to avoid a send/receive deadlock if scheduling reverses.
- `scriptedWitness.mu` is held only around field access; no lock is held across a channel operation or `fn` call.
- No test double calls back into a coordinator while holding its own lock.

## 5. Failure semantics

| Condition | Result |
|---|---|
| Race detector reports any race in `core/`, `cmd/rail/`, `tools/rail-gate/`, or `tools/release-check/` | REJECT; fix before commit. |
| Stress run of checkpoint/pipeline concurrency tests fails | REJECT. |
| Any removed path remains tracked at HEAD | REJECT. |
| `.gitignore` ignores a preserved path | REJECT. |
| Gatekeeper, release checker, or CI still references a removed path | REJECT. |
| `rail-gate` protected-path or license-exemption change weakens `.gitignore`, `.gitattributes`, `specs/**`, or the preserved spine | REJECT. |
| Any required check exits non-zero | REJECT; no commit. |

## 6. State machine

`scriptedWitness` replay handoff:

| State | Guard | Next | Forbidden |
|---|---|---|---|
| IDLE | `Cosign` entered | DEADLINE_RECORDED | Calling `fn` before deadline is recorded. |
| DEADLINE_RECORDED | `called` closed once | SIGNED | Closing `called` twice. |
| SIGNED | first signature produced | PUBLISHED | Publishing an unsynchronized slice. |
| PUBLISHED | channel send completes | REPLAYED | Replayer reading before receive. |
| REPLAYED | receive completes | terminal | Sending twice on the buffered channel. |

## 7. Substrate interfaces

- **Go test harness:** standard library `sync`, `sync.Once`, channels; no new dependency.
- **Git tracking:** `git ls-files`, `git check-ignore`, `git status --porcelain`; `.gitignore` is the policy file.
- **Gatekeeper/release checker:** unchanged CLI contracts; only path-exemption lists change.

## 8. Budgets and acceptance tests

| ID | Invariant | Acceptance |
|---|---|---|
| T-RACE | I3 | `go test -race -count=1 ./...` passes in `core`, `cmd/rail`, `tools/rail-gate`, `tools/release-check`. |
| T-STRESS | I3 | `go test -count=50 -run 'TestCheckpointCoordinator|TestPipelineConcurrent' ./core` passes on Windows when CGO is disabled; with CGO enabled, the same `-race` run passes at least once. |
| T-HYGIENE | I1 | `git ls-files` contains none of `.agents/`, `AGENTS.md`, `SKILL.md`; `git check-ignore -v` matches them; no preserved path is ignored. |
| T-REFS | I3 | `rg`/`git grep` over tracked non-ledger files finds no `AGENTS.md`, `SKILL.md`, or `.agents/` references except SPEC-010's supersession text and historical ledger entries. |
| T-STATIC | I4 | `gofmt -l`, `go vet ./...`, `rail-gate verify-staged`, `rail-gate verify`, `release-check license`, `workflows`, `ruleset`, `dco` all exit 0. |
| T-CLEAN | I4 | `git status --porcelain` empty after commit. |

Budgets: no production latency or allocation budget is affected; test-only mutex/channel overhead is outside the I2 hot path. Bounded `-race`/stress runs are not universal proofs.

## 9. Compatibility and migration

- No wire, API, package, or runtime compatibility change.
- Contributors lose the agent-scaffolding files; `CONTRIBUTING.md` and the gatekeeper/release-check docs point to the frozen specs and ledger.
- Historical commits and ledger entries retain the removed paths as history. New checkouts ignore them.
- Rollback is a revert of the single atomic commit; the gate ledger remains append-only.

## Appendix A — Gate 1 live research (2026-12-25)

Queries run live: Go race detector test mock shared state; `sync.Mutex` vs `sync/atomic` vs channels; AI-assistant `.gitignore` patterns; GitHub repository hygiene and secret scanning.

Primary sources (`PUBLISHED` unless noted):

- Go Data Race Detector, `https://go.dev/doc/articles/race_detector` (fetched 2026-12-25): race definition, `-race`, CGO/C-compiler requirement, Windows amd64 support, 5–10x memory and 2–20x time overhead; mutex/channel/atomic fixes.
- Go `sync` package, `https://pkg.go.dev/sync` (fetched 2026-12-25): `Mutex` zero value, unlock synchronizes before lock, must not be copied; `Once` and `WaitGroup` semantics.
- Go `sync/atomic`, `https://pkg.go.dev/sync/atomic` (fetched 2026-12-25): sequential consistency, typed atomics, do-not-copy, alignment caveats.
- GitHub Docs, Best practices for repositories, `https://docs.github.com/en/repositories/creating-and-managing-repositories/best-practices-for-repositories` (fetched 2026-12-25): secret scanning, push protection, repository hygiene.

Approaches compared against criteria fixed before comparison (correctness under `-race`, deadlock risk, readability, minimal change, no production impact):

1. **`sync/atomic` for `lastDeadline` + atomic pointer for signature.** Minimal locking, but the signature publication/read still needs an ordering primitive; atomic pointer does not make the test's "first signature before replay" intent obvious and risks a nil read. Rejected as the sole mechanism.
2. **Channel/actor for all shared state.** Idiomatic Go and strong ordering, but wrapping every deadline read in a channel adds ceremony and can deadlock if a witness is never called. Rejected as the sole mechanism; retained for the one-way replay handoff.
3. **Selected: `sync.Mutex` for `scriptedWitness.lastDeadline` + buffered channel/`sync.Once` for replay signature + `rebindResolver` mutex.** Smallest change that preserves test intent, removes the race, gives deterministic deadline waiting, and avoids lock-held callbacks. Chosen.

## Appendix B — Gate 2 adversarial falsification

| ID | Class | Attacker capability and steps | Stopping property | Test/proof |
|---|---|---|---|---|
| A1 | Race / flaky test | Hostile scheduler delays the timeout witness goroutine until after `MaybeCheckpoint` returns; test reads `lastDeadline` concurrently. | Mutex guards the field; `waitDeadline` waits on `called`; no unsynchronized read/write. | `go test -race -count=50 -run TestCheckpointCoordinatorQuorumFailuresAndRecovery ./core`; full `-race`. |
| A2 | Deadlock | Scheduler runs `replayer` before `first`; replayer waits on channel while first is not yet scheduled. | Channel is buffered; `first` send does not depend on replayer; coordinator dispatches all witnesses before waiting. | Stress run; `TestCheckpointCoordinatorInvalidAndDuplicateSignatures` with `-race -count=50`. |
| A3 | Gate bypass by deletion | Contributor deletes `AGENTS.md`/`SKILL.md`/`.agents` to remove governance protection and weakens `.gitignore`/`specs`. | SPEC-001 remains selected; `.gitignore`, `.gitattributes`, `specs/**` remain protected; SPEC-010 records the supersession; gate verifies the manifest. | `rail-gate verify`; `release-check workflows/license/ruleset`; path audit. |
| A4 | Over-broad ignore | `.gitignore` ignores `specs/`, `tools/`, `LICENSES/`, or `.github/`, hiding a removal. | Patterns are scoped; `git check-ignore` on preserved paths; tracked-file audit. | `git check-ignore` negative checks; `git ls-files`. |
| C1 | Timeout witness writes after return | `MaybeCheckpoint` selects `ctx.Done()` while the inner `Cosign` goroutine is still writing `lastDeadline`; test reads stale/racing value. | Mutex removes the data race; `waitDeadline` waits for the first `Cosign` call; test asserts the recorded deadline only after it is published. | `-race -count=50` on the quorum-failure test. |
| C2 | Replay signature published without happens-before | `first` assigns a slice, `replayer` reads it concurrently. | Buffered channel send happens-before receive; `sync.Once` limits publication to one send; receiver gets an owned copy. | `-race -count=50` on the duplicate-signature test. |
