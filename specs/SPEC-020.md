# SPEC-020 — Serve Lease Renewal, Durable Authority State, Strict Proxy Amounts, Node Stream Middleware, and 0.1.4

- **Spec ID:** SPEC-020
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-26
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-001.md` — `sha256:c513e5894a4ea9b573a8630dcf106a9b546cd18b5975b30e38ddd499c1691773`, FROZEN (v1.0.1); `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1); `specs/SPEC-007.md` — `sha256:73f331475fd23ab4c950813bdc799122736c7d59483e87d350f06f5603a63aaa`, FROZEN (v2.2.0); `specs/SPEC-009.md` — `sha256:d7cf627c2ece808ed86c85047946ebbebcdeab170930a9d2f55bd8d27822459d`, FROZEN (v1.0.0); `specs/SPEC-019.md` — `sha256:68cc881111e3c59331db0f5b1449875694eda89cb215041f733ff0bd06700e53`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-26 in `GATE-0026`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope.**

1. `rail serve` renews the `MutationAuthority` lease in the background before
   `lease_ttl` expiry (respecting the 2000-tick `RenewMinInterval`), rejects
   sub-floor `lease_ttl` at startup, recovers a lapsed lease after a clock jump
   without restarting, preserves spend/rate/escrow/idempotency/fencing state,
   and returns non-200 from `/healthz` whenever the authority cannot authorize.
   `MaxLeaseTTL` is raised to 3,600,000 ticks (1 hour), superseding the
   60,000-tick cap in SPEC-002/SPEC-006/SPEC-007 for serve leases.
2. `proxyAmountMinor` becomes strictly fail-closed: amounts only from a
   top-level JSON object (`amount` and/or `amount_minor`) or
   `application/x-www-form-urlencoded` with top-level amount fields; bodyless
   `GET` only with an explicit `default_amount_minor` pointer; every malformed,
   nested, case-variant, duplicate, encoded, multipart, query-string, or
   non-integer input fails `403 AMOUNT_INVALID` with zero upstream calls.
3. `rail serve` persists spend, rate, escrow, idempotency, and fencing
   high-water state to a checksummed file before egress; corrupt/truncated
   state fails closed at startup.
4. Proxy mutations without a client `Idempotency-Key` execute and charge spend
   on every call; explicit `Idempotency-Key` preserves deterministic
   de-duplication and `IDEMPOTENCY_CONFLICT` on body mismatch.
5. Node `createClearingMiddleware` buffers bare `node:http` request streams
   with `maxBodyBytes` enforcement, rejects consumed streams with
   `raw request body required`, and never calls `next` on aborted sockets.
   `packages/npm/rail-wire/package.json` removes nonexistent `policy2.d.ts`.
6. `rail exec` verify hints use `--mldsa-pub "$(cat <mldsa.pub>)"`; README
   documents HTTPS-only upstreams (`tls_ca_file` for local CA) and the
   same-UID/no-external-isolation security boundary.
7. All five packages, `Cargo.lock` entries, release workflow artifact paths,
   README, and blackbox probes bump to `0.1.4`.

**Non-goals.**

- No change to clearing statement v2 wire format, trust bundle format, proof
  bundle format, or receipt Merkle proofs.
- No distributed Raft/Redis authority state (tracked in `ROADMAP.md`).
- No change to `ml-dsa` dependency version (`=0.1.3`).

**Invariants served.** I1 (documented honest boundary), I2 (deterministic
fail-closed parsing and decisions), I3 (durable fencing/escrow/idempotency,
lease recovery, explicit idempotency), I4 (durable serve state, receipt
integrity), I5 (cross-language package version sync and bare node:http
compatibility).

## 2. Gate 1 research (2026-12-26)

- Live search 2026-12-26 on durable state/WAL, lease renewal, fencing
  high-water marks, and fail-closed JSON duplicate-key/amount parsing.
- Sources: HashiCorp Vault lease/renew/revoke docs (updated 2026,
  https://developer.hashicorp.com/vault/docs/concepts/lease, `PUBLISHED`:
  dynamic leases have TTL, renewal, and revocation); RFC 8259 JSON
  (https://www.rfc-editor.org/rfc/rfc8259, `PUBLISHED`: object member names
  should be unique; duplicate names are unpredictable); Node.js `http` /
  `stream` documentation (https://nodejs.org/api/http.html,
  https://nodejs.org/api/stream.html, `PUBLISHED`: IncomingMessage is a
  readable stream with `aborted`, `readableEnded`, and backpressure);
  WHATWG Fetch/SSE and MCP Streamable HTTP background for future work.
- Options evaluated: (a) renew only on request and fail after lapse — rejected
  because host suspend kills availability; (b) background renew + lapsed lease
  recovery preserving state — selected; (c) restart process on lapse —
  rejected because in-memory state would reset and availability suffers.
  Amount parsing: (a) `encoding/json` map decode — rejected (duplicate keys,
  nested/case bypasses, trailing data); (b) strict token parser with recursive
  key-shape rejection and strict media/encoding checks — selected; (c)
  regex/string scanning — rejected. Persistence: (a) receipt WAL only —
  rejected (does not encode spend/rate/escrow/fencing); (b) checksummed
  atomic JSON authority snapshot written before egress — selected; (c)
  in-memory only — rejected. Labels: `PUBLISHED` for cited docs; `MEASURED`
  for local tests in RESULT-0026.

## 3. Contracts

### 3.1 Lease renewal and lapse recovery

- `rail serve` MUST reject a policy with `lease_ttl < RenewMinInterval`
  (2000 ticks) at startup with `INVALID_ARGUMENT` (exit non-zero).
- `MaxLeaseTTL = 3,600,000` ticks; policyfile TOML/JSON validation accepts
  `1..3600000`.
- Background interval = `max(2000, lease_ttl/3)` ticks; on each tick call
  `RenewLease(now)` if the lease is valid, or `RecoverLease(now)` if the
  lease has lapsed (`now >= leaseExpiresTick`). `RecoverLease` MUST preserve
  snapshot usage, workloads, idempotency records, escrow records, and fencing
  high-water marks.
- `CheckLease(now)` returns `LEASE_EXPIRED` when `now >= leaseExpiresTick`,
  `TICK_REGRESSION` on backward clock, or the persistence error if state
  persistence failed. `/healthz` returns `503` with that code whenever
  `CheckLease` is non-nil.

### 3.2 Durable authority state (`RAILAST1`)

File `.rail/receipts/serve-auth.state`:

```
magic "RAILAST1" (8) | LE64 payload_len | JSON payload | SHA-256(magic||len||payload) (32)
```

JSON payload is strict (unknown fields rejected) with: version `1`,
policy_hash hex, policy_epoch, authority_epoch, highest_token map,
rules2_usage map, optional rules_usage, workloads, idempotency records
(response 80-byte hex, envelope hex), and escrow records. Reads MUST reject
wrong length/magic/checksum, trailing JSON, invalid hex/lengths, negative
amounts, out-of-range states, or policy hash/epoch mismatch with
`AUTHORITY_STATE_CORRUPT`; missing file is a clean first start. Writes MUST be
temp-file + fsync + atomic rename with mode 0600 and MUST complete inside
`Submit`/`Approve`/`Recover`/`ApplyPolicy` before egress. Any persistence
error marks the authority failed closed.

### 3.3 Strict proxy amount parsing

- Reject query-string keys containing `amount` (case-insensitive).
- Reject any `Content-Encoding` token other than empty/`identity`.
- Bodyless request: only `GET` with explicit `default_amount_minor` pointer
  (0 is valid; nil fails `AMOUNT_INVALID`).
- Non-empty body requires `Content-Type` (optional `charset=utf-8` only):
  - `application/json`: trim JSON whitespace `[ \t\r\n]`; reject BOM; strict
    parser rejects duplicate keys/trailing data; root MUST be object; any
    key whose lowercase is `amount`/`amount_minor` MUST be top-level and exact
    lowercase; values MUST be non-negative integer `json.Number` digits
    fitting int64; `amount` and `amount_minor` must agree if both present.
  - `application/x-www-form-urlencoded`: strict `url.ParseQuery`; reject
    duplicate keys; any key containing `amount` (case-insensitive) must be
    exact `amount`/`amount_minor`; value must be 1..19 ASCII digits fitting
    int64; both agree if present.
  - Any other media type (multipart, text, missing) fails.
- Every failure returns `ErrAmountInvalid` → proxy HTTP `403` (CONNECT raw
  `403`) with zero upstream calls.

### 3.4 Proxy idempotency

- Without `Idempotency-Key`, proxy generates a fresh random 16-byte key per
  call (nonzero), so every mutating call executes and charges spend.
- With `Idempotency-Key`, key derivation is deterministic; same body replays
  stored result; different body returns `IDEMPOTENCY_CONFLICT`.

### 3.5 Node clearing middleware streams

- If `getBody` is absent and `req.rawBody` absent on a readable request
  (`on` + `pipe`), buffer chunks up to `maxBodyBytes`; exceeding it rejects
  mid-stream with `RESOURCE_EXHAUSTED` (`413`) and never calls `next`; on
  `end` set `req.rawBody` and verify.
- If stream already consumed (`readableEnded`/`destroyed`/`aborted`), return
  `CLEARING_DENIED` with detail `raw request body required` (`400`).
- On `aborted`/`error`, reject with `aborted` marker; catch path MUST NOT call
  `next` or write a denial to a destroyed response.
- `packages/npm/rail-wire/package.json` `files` MUST NOT list `policy2.d.ts`.

### 3.6 DX and version

- `rail exec` human verify hint includes
  `--mldsa-pub "$(cat <path-to-mldsa.pub>)"`; default workspace displays
  `.rail/receipts/mldsa.pub`.
- README states HTTPS-only upstreams (`tls_ca_file` for local CA), strict
  proxy amount/default rules, durable serve state, and prominently warns that
  without external isolation a same-UID OS child can read `rail.secret`/parent
  env, run `rail approve`, and delete `.rail` CLI state.
- All five packages, `Cargo.lock` own entries, `.github/workflows/release-publish.yml`,
  README version mentions, and blackbox probes are `0.1.4`.

## 4. Gate 2 attack register

- **A1 — Amount under-reporting/bypass on proxy/CONNECT.** Stopping property:
  strict parser rejects all malformed/nested/case/duplicate/encoded/query
  forms with 403 and zero upstream calls; forward, CONNECT, and fuzz tests.
- **A2 — Lease lapse / clock jump denial or state reset.** Stopping property:
  background renewal + `RecoverLease` preserving state; health 503 while
  lapsed; injected clock 5s/60s/5m/1h, 66s real-time, race concurrent tests.
- **A3 — State loss after crash/kill -9 or corruption.** Stopping property:
  fsync+rename before egress; strict checksum decode; restart and kill -9
  tests; corrupt/truncated startup rejection.
- **A4 — Replay/duplicate-charge semantics.** Stopping property: random key
  without header charges every call; explicit key dedupes and conflicts on
  body mismatch.
- **C1 — Concurrent MCP calls with renewal.** Stopping property: `AuthorityMu`
  sequence serialization + authority mutex + race tests.
- **C2 — Bare node:http stream/oversize/abort.** Stopping property: chunked
  buffer with mid-stream 413, consumed-stream 400, aborted-socket no-next;
  Node tests and blackbox valid/replay through bare HTTP server.
- **A5 — Sub-floor lease_ttl or corrupt state accepted at startup.** Stopping
  property: startup validation and non-zero exit tests.
- **C3 — Version drift.** Stopping property: package/README/workflow/blackbox
  sync at 0.1.4; release-check package dry-runs.

## 5. Acceptance tests

- Go: `go test -race ./...` in `core`, `cmd/rail`, `tools/rail-gate`,
  `tools/release-check`; fuzz `FuzzProxyAmountMinor`; 66s real-time lease test.
- Rust: `cargo test --locked` all three crates; npm: both packages.
- `bash tools/blackbox/gateway_seal.sh` with new lease, proxy bypass, restart
  spend, and bare HTTP probes.
- `rail-gate verify-staged`, `rail-gate verify`, release-check `package`,
  `license`, `workflows`, `ruleset`, `dco`.

## 6. Residual risks

- Authority state is single-writer local file; multi-node consistency awaits
  Raft/Redis roadmap work. State persistence is before egress, so a crash after
  persistence may over-count spend (fail-safe) but never under-count.
- `default_amount_minor` is operator policy, not inferred from body.
- Node stream buffering holds the body in memory up to `maxBodyBytes`.
- Real-time 66s test and fuzz runs are bounded evidence, not universal proofs.
