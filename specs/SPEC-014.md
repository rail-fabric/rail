# SPEC-014 — Security Closure: Linear-Time Header Trim, Dependency Advisory Upgrade, and Ecosystem Badges

- **Spec ID:** SPEC-014
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-26
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-001.md` — `sha256:c513e5894a4ea9b573a8630dcf106a9b546cd18b5975b30e38ddd499c1691773`, FROZEN (v1.0.1); `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1); `specs/SPEC-009.md` — `sha256:d7cf627c2ece808ed86c85047946ebbebcdeab170930a9d2f55bd8d27822459d`, FROZEN (v1.0.0); `specs/SPEC-012.md` — `sha256:c1e2957e7f4bcc1b1317cc0937fa3ca0fd64363da68d05bfa8b0d8898937b215`, FROZEN (v1.0.0); `specs/SPEC-013.md` — `sha256:7974df5bc53581a27cb3dcde025177a005c3f2d7aa0c82761dc4106d6e43d805`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-26 in `GATE-0020`. Any change requires a new gate, an explicit amendment, and a new frozen hash.

## 1. Scope and non-goals

**Scope.**

1. Close CodeQL alert `js/polynomial-redos` at
   `packages/npm/sdk/index.js:2365` by replacing
   `String(rawValue).replace(/^[ \t]+|[ \t]+$/g, '')` with a linear character
   index scan over leading and trailing SP (0x20) and HTAB (0x09).
2. Audit every regular expression across `packages/npm/`, `packages/python/`,
   `packages/rust/`, `core/`, `cmd/rail/`, and `tools/` for polynomial or
   exponential backtracking and confirm all remaining patterns are linear.
3. Upgrade `github.com/cloudflare/circl` from `v1.6.1` to `v1.6.5` (latest
   `>= v1.6.3`) in `core/go.mod` and `cmd/rail/go.mod`, run `go mod tidy` in
   both modules, update `go.sum`, and run `go mod verify` where the toolchain
   supports dotless local replace modules.
4. Add accurate cross-linking ecosystem badges and direct links to the root
   `README.md` and all five package READMEs (`@rail-fabric/rail-wire`,
   `@rail-fabric/sdk`, `rail-wire`, `rail-verify`, `rail-sdk`) covering GitHub,
   crates.io, docs.rs, npm, and the dual licenses (`AGPL-3.0-only` for core,
   `Apache-2.0` for packages), and correct the Rust package dependency
   descriptions to match the pinned cryptographic dependencies.
5. Add a Node.js regression test for linear trimming and header value bounds.

**Non-goals.**

- No change to frozen `SPEC-000` through `SPEC-013` bytes.
- No change to clearing statement or digest wire formats; the trim result for
  all valid headers is byte-identical to the previous implementation.
- No change to package versions (`0.1.1` remains).
- No new runtime dependency in any language; `circl` remains the only external
  Go module dependency (plus `golang.org/x/sys` indirect).

**Invariants served.** I2 (no hot-path change), I3 (bounded input handling;
header value cap enforced after trim), I5 (portable, reproducible dependency
pins and accurate cross-language documentation).

## 2. Security findings and contracts

### 2.1 Linear-time header trim

`canonicalClearingHeadersDigest` trims leading and trailing SP/HTAB from
clearing header values before length validation, ASCII validation, and
hashing. The new implementation:

1. converts `rawValue` with `String(...)`;
2. advances `vStart` while the code unit is `0x20` or `0x09`;
3. decrements `vEnd` while the code unit at `vEnd - 1` is `0x20` or `0x09`;
4. slices `rawText.slice(vStart, vEnd)`.

Time is O(n) with no alternation and no backtracking. Interior whitespace is
preserved. Values longer than 1024 code units after trimming still fail with
`INVALID_ARGUMENT`. The digest for every previously accepted input is
unchanged.

### 2.2 Regular expression audit

| Location | Pattern | Assessment |
|----------|---------|------------|
| `packages/npm/sdk/index.js` `canonicalClearingHeadersDigest` | previous `/^[ \t]+|[ \t]+$/g` | **Fixed** (polynomial alternation; replaced by index scan) |
| `packages/npm/sdk/index.js` header name | `/^[!#$%&'*+\-.^_`\|~0-9a-z]+$/` | Single anchored character class; linear |
| `packages/npm/sdk/index.js` content-digest prefix | `/^sha-256=:/i` | Anchored literal; linear |
| `packages/npm/sdk/index.js` content-digest value | `/^[A-Za-z0-9+/]*={0,2}$/` | Bounded quantifiers (`*`, `{0,2}`) on disjoint classes; linear |
| `packages/npm/sdk/index.js` hex fields | `/^[0-9a-fA-F]+$/` | Anchored class; linear |
| `packages/npm/sdk/index.js` receipt header | `/^[A-Za-z0-9_-]+$/` | Anchored class; linear |
| `packages/npm/sdk/index.js` `egressFixedHexOrBytes` | `new RegExp("^[0-9a-fA-F]{N}$")` with fixed numeric N | Anchored fixed repetition; linear |
| `packages/npm/sdk/agent.js` | `/[\r\n\0:]/`, `/[\r\n\0]/` | Single-character classes; linear |
| `packages/npm/rail-wire/` | none | No regex |
| `packages/python/` | none | No `re` module usage |
| `packages/rust/` | none | No regex crate; byte/string scans only |
| `core/`, `cmd/rail/`, `tools/` (Go) | `regexp` package | Go RE2 engine; guaranteed linear-time, no backtracking |

### 2.3 Dependency upgrade

`core/go.mod` and `cmd/rail/go.mod` require
`github.com/cloudflare/circl v1.6.5`; `go.sum` records the v1.6.5 module and
`go.mod` hashes plus `golang.org/x/sys v0.47.0` (transitive). `go mod tidy`
succeeds in both modules. `go mod verify` succeeds in `core`. In `cmd/rail`,
`go mod verify` reports `rail/core v0.0.0: missing ziphash` because the module
path `rail/core` has no dot and is replaced by a local directory; this is a
pre-existing Go 1.26 toolchain behavior (reproduced on the `a711f07` tree before
this gate and with a minimal two-module reproduction), not a dependency or
`go.sum` defect. Builds, `go vet`, and all Go tests in `cmd/rail` pass with the
upgraded module.

### 2.4 Ecosystem badges and links

Root `README.md` and all five package READMEs start with badges linking to:

- GitHub repository `https://github.com/rail-fabric/rail`;
- crates.io `rail-wire`, `rail-verify`, `rail-sdk`;
- docs.rs `rail-wire`, `rail-verify`, `rail-sdk`;
- npm `@rail-fabric/rail-wire`, `@rail-fabric/sdk`;
- licenses `AGPL-3.0-only` (`LICENSE`) and `Apache-2.0`
  (`LICENSE-APACHE-2.0`).

Each package README also carries a one-line ecosystem link paragraph pointing
at every sibling package and both licenses. Rust package READMEs state their
pinned cryptographic dependencies: `rail-wire` has one (`sha2`); `rail-verify`
and `rail-sdk` have three (`sha2`, `ed25519-dalek`, `ml-dsa`).

## 3. Gate 1 decision records

**D1 — ReDoS fix.**

- *Option A: split into two anchored replaces (`/^[ \t]+/` and `/[ \t]+$/`).*
  Linear, but still regex-based and depends on engine behavior; rejected as
  less explicit.
- *Option B: explicit character index scan.* Selected: O(n), zero regex, zero
  allocations beyond the slice, trivially auditable, preserves exact semantics.
- *Option C: precompiled single-character loop via `RegExp`.* Rejected: still a
  regex dependency for a simple SP/HTAB trim.

**D2 — `circl` version.**

- *Option A: pin `v1.6.3` exactly.* Closes the advisory but misses later fixes.
- *Option B: latest `v1.6.5` (`>= v1.6.3`).* Selected: closes the advisory and
  picks up subsequent fixes; verified by tidy, verify, vet, and full tests.
- *Option C: `v1.6.4`.* Rejected: superseded by v1.6.5 with no benefit.

**D3 — Badge layout.**

- *Option A: one badge per README.* Rejected: does not cross-link the
  ecosystem.
- *Option B: badge bar plus a one-line ecosystem link paragraph.* Selected:
  compact, works on GitHub, npm, and crates.io, and links every registry and
  license.
- *Option C: HTML table of badges.* Rejected: noisy and brittle across
  renderers.

**D4 — Contract and regression tests.**

- *Option A: code fix only.* Rejected: no frozen contract or regression guard.
- *Option B: freeze SPEC-014 and add a Node regression test.* Selected:
  records the audit, decision, attack register, and test evidence.
- *Option C: add a Go/Python/Rust test for the JS trim.* Rejected: the trim is
  Node-only; cross-language digest parity is already covered by existing
  vector suites.

**Sources (live, 2026-12-26).** CodeQL query documentation for
`js/polynomial-redos` (https://codeql.github.com/codeql-query-help/javascript/js-polynomial-redos/,
PUBLISHED) describing super-linear regex denial of service; Go module
reference for `go mod verify` and `go mod tidy`
(https://go.dev/ref/mod, PUBLISHED); Go `regexp` package documentation
(https://pkg.go.dev/regexp, PUBLISHED) confirming RE2 linear-time matching;
shields.io badge syntax (https://shields.io/badges, PUBLISHED) for npm,
crates.io, docs.rs, and license badges. Labels: `PUBLISHED` for cited docs;
`MEASURED` for local test, tidy, and verify results in RESULT-0020; bounded
checks are not universal proofs.

## 4. Gate 2 attack register

- **A1 — Polynomial ReDoS through a crafted clearing header value.** Attacker:
  unauthenticated HTTP peer. Steps: send a header value with long SP/HTAB runs
  designed to trigger backtracking in `/^[ \t]+|[ \t]+$/g`. Stopping property:
  explicit index scan is O(n); regression test trims 400,000 whitespace code
  units to `x` and matches the single-character digest. Test:
  `packages/npm/sdk/test/security_regression.test.js`.
- **A2 — Oversized header value bypass after trim.** Stopping property: length
  is checked after trimming (`value.length > 1024` rejects); regression test
  asserts a 1025-character non-space value fails with `INVALID_ARGUMENT`.
- **A3 — Known `circl` advisory (< 1.6.3).** Stopping property: both Go modules
  require v1.6.5, `go.sum` has v1.6.5 hashes, `go mod tidy` is clean, and full
  Go tests pass.
- **A4 — Badge/link drift or wrong license claim.** Stopping property: badges
  and links point to the actual repository, registries, docs.rs, and license
  files; Rust dependency wording matches `Cargo.toml`; checked by README diff
  review and license validation.
- **C1 — Trim semantics change breaks cross-language digest parity.** Stopping
  property: only SP/HTAB at the edges are removed and interior whitespace is
  preserved; existing Node/Rust/Go clearing vectors and the new regression test
  pass.
- **C2 — `go.sum` or indirect dependency drift.** Stopping property: `go mod
  tidy` run in both modules; `go.sum` contains only v1.6.5 circl entries and
  x/sys v0.47.0; `go mod verify` passes in `core` and the pre-existing
  dotless-replace behavior is documented for `cmd/rail`.
- **C3 — Stale registry badges after 0.1.1 publish.** Stopping property: badges
  are dynamic shields.io endpoints for the published package names; they show
  the registry version once `v0.1.1` is published.

## 5. Acceptance tests

- `packages/npm/sdk` `npm test` (44/44, including the new regression test);
  `packages/npm/rail-wire` `npm test` (6/6).
- `go mod tidy` and `go mod verify` in `core`; `go mod tidy` in `cmd/rail`;
  `go test -race ./...` across `core`, `cmd/rail`, `tools/rail-gate`,
  `tools/release-check`.
- `cargo test --locked` in all three crates; `cargo fmt --check`.
- `release-check package` (15/15), `license` (221/221 SPDX), `workflows` (7),
  `ruleset` (6), `dco`; `rail-gate verify-staged` and `rail-gate verify`.

## 6. Residual risks

- `go mod verify` in `cmd/rail` fails on the dotless local `rail/core` replace
  under Go 1.26; this is pre-existing and does not affect builds or tests.
- The JS regexes that remain use simple anchored classes or fixed repetitions;
  they are linear by construction but not machine-proven.
- shields.io availability and registry metadata are external; badges are
  informational and do not affect runtime security.
- Bounded tests are not universal proofs; live `ubuntu-24.04` CI remains the
  authoritative Linux runtime check.
