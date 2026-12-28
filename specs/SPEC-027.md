# SPEC-027 — Crash Consistency, Egress Guard, and Bounded-Cardinality Telemetry

- **Spec ID:** SPEC-027
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-27
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-004.md` — `sha256:770c967d017c5304cd22520bde0afcda6164dcfea8a3585ea1068382682e0e99`, FROZEN (v1.0.1); `specs/SPEC-009.md` — `sha256:d7cf627c2ece808ed86c85047946ebbebcdeab170930a9d2f55bd8d27822459d`, FROZEN (v1.0.0); `specs/SPEC-024.md` — `sha256:5532a20fa5ca4e0ffadf07b39695b6998a4167007223eb516874ec4a94735b73`, FROZEN (v1.0.0); `specs/SPEC-025.md` — `sha256:cab6d4f9fb85cbcc82d9a7883295881f24764ce144974444fe85942868013612`, FROZEN (v1.0.0); `specs/SPEC-026.md` — `sha256:c57e2d0b15191d932bc14b4ef995b26d8b651b60d006f0b5ebd899cdacf6fd61`, FROZEN (v1.0.0)
- **Freeze rule:** Frozen on 2026-12-27 in `GATE-0033`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope.**

1. `rail recover --workspace <dir> [--dry-run] [--repair-tail] [--json]`:
   - Read-only deterministic inspection of `.rail/cli.wal`,
     `.rail/receipts/serve.wal`, `.rail/escrow-tickets.json`, and
     `.rail/delegations.json`.
   - Detects truncated trailing WAL frames (`WAL_TORN_TAIL`), invalid frame
     hash/checksum or corrupted records (`WAL_CORRUPT`), and checksummed store
     corruption (`AUTHORITY_STATE_CORRUPT`).
   - Exits `1` with structured JSON diagnostics when issues remain; never
     silently drops or forges committed receipts.
   - `--repair-tail` truncates only an incomplete uncommitted trailing WAL
     frame at the last valid frame boundary, syncs, and preserves every intact
     prior frame; mid-log corruption is never repaired.
2. RAILPOL2 v3 egress guard rule fields (backward-compatible with v1/v2):
   - `max_request_bytes` (1..16777216), `allowed_content_types` (1..4 media
     types, <=64 bytes joined), `deny_body_patterns` (1..4 printable
     substrings, each <=32 bytes, <=128 bytes joined).
   - Deterministic evaluation in the hot path with no regular expressions and
     under 2 microseconds per request (`MEASURED` 296.2 ns/op, 0 allocs/op in
     RESULT-033).
   - Optional workspace `scrub_response_secrets: true` with registered
     `canary_tokens` redacts canary/secret values from upstream response
     bodies and headers to `[REDACTED]`; requests echoing a canary or secret
     value are denied with `EGRESS_GUARD_BLOCKED` and a webhook event.
3. Bounded-cardinality OpenMetrics telemetry and endpoints:
   - `rail serve --metrics-addr <host:port>` exposes `/metrics` (also on the
     main listener) with `rail_clearing_decisions_total{decision,reason}`
     (decision in ALLOW/DENY/ESCROW; reason is a static known code or
     UNKNOWN), `rail_clearing_latency_seconds` histogram,
     `rail_velocity_trips_total`, `rail_escrow_pending`,
     `rail_webhook_queue_depth`, and `rail_active_leases`.
   - Forbidden labels: `workload_id`, `receipt_id`, `url`, or any unbounded
     identifier.
   - Distinct `/healthz` (process alive, always 200 while serving) and
     `/readyz` (custodian secret, policy snapshot, witness set, authority
     lease ready; 503 with failing code otherwise).
   - Graceful `SIGTERM` drain window of 30 seconds matching the Kubernetes
     `terminationGracePeriodSeconds: 30`.
4. `rail audit query [--since <duration>] [--decision ALLOW|DENY|ESCROW] [--reason <code>] [--workspace D] [--json]`
   over local clearing metadata and escrow ticket records.
5. Shared golden vectors in `specs/vectors/phase4.json` for egress guard and
   response scrubbing.

**Non-goals.** No change to decision-kernel semantics for existing policies;
no new receipt version; no unbounded telemetry labels; no push/tag/CI/publish.

## 2. Decisions and alternatives

| Decision | Alternatives considered | Why selected |
|----------|-------------------------|--------------|
| RAILPOL2 v3 fixed 320-byte rules | Sidecar guard file; dynamic per-rule blobs; reuse reserved bytes | Keeps v1/v2 byte/hash compatibility; fixed bounds make parsing deterministic and allocation-bounded. |
| Deterministic substring scan with `bytes.IndexByte` | Regex; Aho-Corasick; naive nested loop | No backtracking, 0 allocations, 296 ns/op for 4 patterns over 1 KiB; simpler than an automaton. |
| Canary tokens instead of raw secret copies in heap | Copy custodian secret to gateway heap; scan only headers | Preserves I1 (raw secrets stay in locked custodian memory); canaries provide echo detection and scrubbing. |
| WAL tail repair only for torn tails | Truncate at first corrupt byte; auto-quarantine all corruption | Never discards committed bytes on checksum corruption; mid-log corruption fails closed for operator action. |
| Separate `/healthz` and `/readyz` | Single health endpoint | Kubernetes liveness must not restart on transient lease/readiness loss; readiness drains traffic instead. |
| Separate `--metrics-addr` listener plus main `/metrics` | Metrics on main listener only; push gateway | Allows network isolation of metrics and works in single-process tests. |
| Static reason-label allowlist | Emit arbitrary error strings as labels | Prevents cardinality explosion from untrusted inputs. |

## 3. Requirements

### 3.1 Recovery

- `InspectWALFile` MUST NOT modify files and MUST classify missing, healthy,
  torn-tail (repairable), and corrupt (non-repairable) WAL states.
- `RepairWALTail` MUST fail closed for any non-torn condition and MUST
  preserve all frames preceding `valid_bytes`.
- Escrow and delegation inspections MUST reject truncation, checksum
  mismatch, unknown fields, and invalid magic/version.
- `rail recover` MUST return exit `1` when any issue remains after optional
  repair; `--dry-run` MUST never modify files.

### 3.2 Egress guard

- Guard fields MUST be validated by JSON/TOML policyfile parsing and by
  `ParsePolicy2`/`BuildPolicy2`; RAILPOL2 v1/v2 encoding MUST remain unchanged.
- `CheckEgressGuard` MUST check in order: max body bytes, allowed content type
  (parameters stripped, case-insensitive), deny patterns (substring), canary
  tokens and secret values (body and header values); violations return
  `EGRESS_GUARD_BLOCKED` with a stable detail (`max_request_bytes`,
  `allowed_content_types`, `deny_body_patterns`, `canary_token`,
  `secret_echo`).
- `ScrubSecretValues` MUST replace every occurrence with `[REDACTED]` and
  never mutate its input; scrubbing applies to upstream response body and
  header values when enabled.

### 3.3 Telemetry, probes, drain

- Metrics output MUST be valid OpenMetrics text ending with `# EOF` and MUST
  contain only the listed metric names and label keys.
- `/healthz` MUST return 200 while the server is alive; `/readyz` MUST return
  503 when custodian, policy, witness set, or authority lease is unavailable.
- On context cancellation/SIGTERM, both main and metrics servers MUST stop
  accepting new connections and drain in-flight requests within 30 seconds.

### 3.4 Audit query

- `rail audit query` MUST read local `.rail` metadata/escrow records, apply
  `--since` (duration), `--decision`, and `--reason` filters deterministically,
  and return JSON with `records` and `count`.

## 4. Adversarial analysis

- **A1 — Truncated trailing WAL frame.** Stopping property: inspection reports
  `WAL_TORN_TAIL` with `valid_bytes`; repair preserves exactly the prior
  intact frames; test verifies record count and payloads.
- **A2 — Single-bit corruption in WAL/escrow/delegation.** Stopping property:
  frame hash/checksum mismatch fails closed; repair refuses mid-log
  corruption; tests corrupt one bit in each file and assert non-OK.
- **A3 — Zero-filled trailing bytes.** Stopping property: header magic/flags
  check reports corruption; never treated as a valid empty frame.
- **A4 — Confused-deputy body echo / oversize / wrong content type.**
  Stopping property: guard denies before authority/egress; test asserts zero
  upstream calls and `EGRESS_GUARD_BLOCKED`.
- **A5 — Regex backtracking denial of service.** Stopping property: no regex
  is used; deterministic `bytes.IndexByte` scan is bounded by body length and
  pattern count; benchmark 296 ns/op.
- **A6 — Canary/secret echo in upstream error payload.** Stopping property:
  response body/header scrubbing replaces canary values with `[REDACTED]`;
  test asserts canary absent from MCP response.
- **A7 — High-cardinality label injection via reason strings.** Stopping
  property: reason labels map unknown codes to `UNKNOWN`; tests assert no
  `workload_id=`, `receipt_id=`, or `url=` labels.
- **A8 — Liveness/readiness conflation.** Stopping property: lapsed authority
  makes `/readyz` 503 while `/healthz` stays 200; test verifies both.

## 5. Acceptance evidence

- Go unit/property/fuzz tests for WAL inspection/repair, egress guard vectors,
  policy v3 compile/parse, recovery CLI, audit query, metrics, probes, and
  scrubbing; benchmark `BenchmarkEgressGuardPatterns` (`MEASURED`).
- Race tests across Go modules, fuzz targets `FuzzWALInspectBytes` and
  `FuzzEgressGuard`, `tools/blackbox/gateway_seal.sh`, `release-check license`.
- Ledger `GATE-0033` / `RESULT-033` with manifest hash and SSH-signed commit.
