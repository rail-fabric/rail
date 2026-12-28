# SPEC-037 — Node.js Clearing Middleware Spool Temp-Dir Cleanup Race

- **Spec ID:** SPEC-037
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-28
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1); `specs/SPEC-009.md` — `sha256:d7cf627c2ece808ed86c85047946ebbebcdeab170930a9d2f55bd8d27822459d`, FROZEN (v1.0.0); `specs/SPEC-036.md` — `sha256:e2561e721d087de9012d527de2facecf55be4980c68cc58b7c6e4eedf78b0df2`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-28 in `GATE-0043`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope.**

1. Node.js SDK clearing middleware spooling (`packages/npm/sdk/clearing.js`,
   `spoolRequestStream` and `createClearingMiddleware`):
   - `spoolRequestStream` MUST open the spool file synchronously
     (`fs.openSync(filePath, 'wx', 0o600)`) and construct the write stream
     from that descriptor (`{ fd, autoClose: true }`), so no asynchronous
     `open` can race a synchronous `fs.rmSync` of the temp directory when a
     request is rejected (oversize 413, abort, or stream error).
   - On synchronous open failure, the temp directory MUST be removed and the
     promise rejected with `CLEARING_DENIED` (`400`).
   - Failure cleanup MUST destroy the write stream and remove the temp
     directory only after the stream emits `close` (or immediately when
     already closed), and MUST retain an `error` listener so a late stream
     error can never become an unhandled exception.
   - Success MUST resolve only after the write stream has emitted both
     `finish` and `close`, guaranteeing the descriptor is closed before the
     response-driven cleanup removes the temp directory.
   - Response cleanup MUST be idempotent and registered on both `finish` and
     `close` of the response.
2. Node.js SDK regression tests (`packages/npm/sdk/test/clearing_vectors.test.js`):
   - All HTTP responses MUST be fully consumed, and servers MUST be closed
     (`await new Promise((resolve) => server.close(resolve))`) before any
     temp-directory cleanup or test completion.
   - Add a concurrent oversize regression test that issues 64 concurrent
     oversize requests (`413`), asserts zero `next` calls, and closes the
     server cleanly without any unhandled `ENOENT`.
   - The full SDK suite MUST pass 25 consecutive iterations under concurrent
     CPU load with zero `ENOENT` or timing flakes.
3. Verification and ledger seal: `npm test` in `packages/npm/rail-wire` and
   `packages/npm/sdk`, `go test -race ./tools/release-check/...
   -run TestPackageRepositoryDryRun`, `gofmt -l .`, `go vet ./...`, Rust
   `cargo fmt --all -- --check` / `clippy` / `test`, Python `pytest`,
   `release-check workflows/license/package/ruleset`, `rail-gate
   verify`/`verify-range`, and one SSH-signed DCO commit on
   `release/v0.2.0`.

**Non-goals / hard stops.** No wire/API/version change (`0.2.0` remains the
release target); no changes to frozen `SPEC-000`–`SPEC-036` or prior ledger
entries; no push, tag, hosted CI trigger, merge to `main`, or package
publication; `main` MUST remain `89021f0`.

## 2. Decisions and alternatives

| Decision | Alternatives considered | Why selected |
|----------|-------------------------|--------------|
| Open spool file synchronously and pass the fd to `createWriteStream` | Keep lazy async open and wait for `'open'` before allowing failure cleanup | Eliminates the ENOENT race at its source with no async state machine; the file exists before any request data or failure handler can run. |
| Remove temp dir on stream `close` and retain the `error` listener | Remove synchronously in `fail()` after `destroy()` | Prevents `rmSync` racing the open/close of the descriptor (especially on Windows) and prevents late stream errors from crashing the process as unhandled events. |
| Resolve success on `finish` + `close` | Resolve on `finish` only | Guarantees the fd is closed before the response `finish`/`close` cleanup deletes the directory. |
| Add concurrent 64-request oversize regression test | Rely only on existing single-request test | Reproduces threadpool/CPU-load scheduling where the async open previously lost the race, and guards future regressions. |
| No version bump | Bump to 0.2.1 | Targeted test/middleware race fix with no wire/API change; `0.2.0` remains the release target. |

## 3. Requirements

- `spoolRequestStream` MUST NOT call asynchronous `fs.createWriteStream(path)`
  without a pre-opened descriptor.
- `fail()` MUST NOT call `fs.rmSync` while the write stream is still open;
  cleanup MUST be ordered after `close` and be best-effort.
- A late write-stream `error` after settlement MUST be absorbed (no unhandled
  `error` event).
- The concurrent oversize regression test MUST pass, and the SDK suite MUST
  pass 25 consecutive runs under concurrent CPU load.
- The `GATE-0043` commit MUST be SSH-signed, DCO-signed, include
  `Rail-Change`, `Rail-Gate`, and `Rail-CLA` trailers, and leave `main` at
  `89021f0`.

## 4. Adversarial analysis

- **A1 — Async open races `rmSync`.** Stopping property: the spool file is
  created with `fs.openSync` before the write stream or request listeners
  exist; no asynchronous `open` remains to fail after cleanup.
- **A2 — Late write-stream error after failure cleanup.** Stopping property:
  the `error` listener remains attached after settlement and `fail()` is a
  no-op once settled, so late errors are absorbed rather than thrown as
  uncaught exceptions.
- **A3 — Cleanup deletes directory while descriptor is open or runs twice.**
  Stopping property: success resolves on `finish` + `close`; failure removes
  only after `close`; middleware cleanup is guarded by an idempotent flag.
- **A4 — Test still flakes under CPU load.** Stopping property: 64 concurrent
  oversize requests exercise the former race window; the full SDK suite
  passed 25/25 consecutive iterations with 4 CPU burners active and zero
  `ENOENT` or timing flakes.
- **A5 — Frozen history or release boundary violated.** Stopping property:
  `git diff 11ecebf` over `SPEC-000`–`SPEC-036` and prior ledger entries is
  empty; `main` stays `89021f0`; no push/tag/publish executed.

## 5. Acceptance evidence and release checklist

- `SPEC-037` frozen, `GATE-0043`/`RESULT-043` sealed with manifest hash and
  SSH-signed DCO commit on `release/v0.2.0`; SPDX count recorded in
  `RESULT-043`.
- Evidence: Node `npm test` (rail-wire, sdk), 25x SDK stress under CPU load,
  `TestPackageRepositoryDryRun` under `-race`, Go `gofmt`/`vet`, Rust
  fmt/clippy/test, Python `pytest`, `release-check`
  license/workflows/package/ruleset, `rail-gate verify`/`verify-range`.
- Human-approved next step (not executed here): push `release/v0.2.0` and
  confirm the GitHub Merge Queue job passes `TestPackageRepositoryDryRun`.
