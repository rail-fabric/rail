<!-- SPDX-FileCopyrightText: 2026 Rail Contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# SPEC-045 — Autonomous Runtime, Bounded Retention, Local Flight Recorder, and Portable Offline HTML Verifier

- **Spec ID:** SPEC-045
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2027-01-01
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN
- **Implementation dependencies:** `specs/SPEC-001.md` — `sha256:c513e5894a4ea9b573a8630dcf106a9b546cd18b5975b30e38ddd499c1691773`, FROZEN; `specs/SPEC-006.md`, `specs/SPEC-020.md`, `specs/SPEC-025.md`, `specs/SPEC-042.md`, `specs/SPEC-043.md`, `specs/SPEC-044.md` — FROZEN
- **Freeze rule:** Frozen on 2027-01-01 in `GATE-0058`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

Final v0.4.0 phase: autonomous coding preset and passive baselines, adaptive
blast-radius classification, bounded local storage with signed checkpoints,
instant verifiability commands, standalone offline HTML verifier, local root
CA, ecosystem primers, cross-OS CI proof, and 0.4.0 release alignment.

**Non-goals.** No new third-party Go dependencies (Go 1.26 stdlib only in
`core/` and `cmd/rail/`), no changes to frozen `SPEC-000`–`SPEC-044`, no
hosted push/tag/CI execution in this environment. Version becomes `0.4.0`.

## 2. Exit codes

| Code | Meaning |
|------|---------|
| `0` | Success. |
| `1` | Usage, I/O, or config error (bad flags, invalid host/method, missing CA write, trust install command failure). |
| `2` | Denial, escrow, policy compile, or verification negative (missing receipt artifacts, policy diagnostics, malformed workspace config). |
| `3` | Refused legacy external I1/I4 gate (unchanged). |

## 3. Contracts

### 3.1 Autonomous behavioral baseline and blast-radius classifier

- `rail init --preset coding` and `rail wrap --preset coding` write a
  `rail.toml` containing the standard policy plus:

```toml
[autonomous]
preset = "coding"
baseline = true
loop_threshold = 15
loop_window_seconds = 10

[receipts]
max_local_mb = 250
retain_days = 14
```

- `[autonomous]` and `[receipts]` are non-policy metadata excluded from compiled
  policy bytes/hash; unknown keys or out-of-range values fail compilation.
- **Passive baseline:** `.rail/baseline.json` schema
  `{"version":1,"hosts":["..."],"read_methods":["GET","HEAD","OPTIONS"],"counts":{"METHOD host":n}}`.
  Established hosts and read methods (GET, HEAD, OPTIONS) run without false
  positives.
- **Loop circuit breaker:** identical `(method, host, path, body_hash)` calls
  are counted in a 10 s sliding window; more than 15 identical calls MUST return
  `429 {"error":"LOOP_DETECTED"}` (HTTP proxy) and increment
  `.rail/stats.json` `loop_blocks`.
- **Blast-radius classifier:** private/loopback/link-local/metadata hosts are
  `DENY`; read methods are `ALLOW`; `DELETE`, `PUT`, `PATCH`, unknown-host
  `POST`, or spend over policy are `ESCROW_REQUIRED`; established-host `POST`
  within policy is `ALLOW`.
- `rail allow <host> [--method M]... [--workspace D] [--json]`: validates and
  adds the host to `rail.workspace.json` `hosts`, optional methods (GET, HEAD,
  OPTIONS, POST, PUT, PATCH, DELETE) to `allowed_methods`, updates
  `.rail/baseline.json`, and recompiles `rail.toml` to `.rail/policy.bin`.
  JSON: `{"allowed":true,"host":"...","methods":[...],"hosts":[...],"allowed_methods":[...],"policy_hash":"<64hex>","policy_bin":"..."}`.
  Policy diagnostics exit `2`.

### 3.2 Autonomous storage lifecycle and `rail compact`

- `[receipts] max_local_mb = 250` (default) and `retain_days = 14` (default).
- Whenever `.rail/receipts/` exceeds `max_local_mb` MiB or contains files older
  than `retain_days`, Rail MUST first write a signed
  `RetentionCheckpoint` (`{"version":1,"sequence":n,"root":"<64hex>","sealed_at_unix":n,"pruned_files":n,"freed_bytes":n,"signature":"<128hex>"}`)
  under `.rail/receipts/checkpoints/`, signing
  `"RAIL-RETENTION-CHECKPOINT-V1|seq|root|sealedAt|prunedFiles|freedBytes"`
  with the workspace Ed25519 log key, then prune expired/oldest raw artifacts
  while protecting `serve.wal`, `serve-auth.state`, latest top-level receipt
  artifacts (`receipt.bin`, `entry.bin`, `log.pub`, `mldsa.pub`, `meta.json`),
  and checkpoint files.
- `rail compact [--workspace D] [--json]`: runs the same retention pass
  explicitly; JSON `{"compacted":bool,"max_local_mb":n,"retain_days":n,"checkpoint":{...}|null}`.
- `rail exec` and `rail approve` invoke retention automatically after writing
  receipts when `[receipts]` is configured.

### 3.3 Instant verifiability and local flight recorder

- `rail status [--workspace D] [--json]`: reads only small local metadata and
  emits one line (or JSON `{"workspace":"...","protected":true,"i1_native":"...","secrets_sealed":n,"loop_blocks":n,"ssrf_blocks":n,"latest_root":"<64hex>","latest_sequence":n,"pending_escrows":n}`).
- `rail top [--workspace D] [--once] [--json]`: live call/decision/spend
  monitor derived from local audit records and receipt metadata. `--once`
  (or `--json`) prints one snapshot:
  `{"workspace":"...","calls":n,"allow":n,"deny":n,"escrow":n,"spend_minor":n,"latest_sequence":n,"decisions":{...}}`.
- `rail replay [--workspace D] [--seq N | --last N] [--json]`: deterministic
  offline replay of `.rail/cli.ops` envelopes/approvals with per-operation
  SHA-256 digests, decoded opcode/sequence/resource/amount/idempotency/request
  digest, and latest Merkle root/sequence; never contacts upstream services.
  `--seq` is 1-based; out-of-range exits `2`.
- `rail doctor --fix [--workspace D]`: creates missing `.rail`,
  `.rail/receipts`, `.rail/pending`, `.rail/secrets`, `.rail/ca`,
  `.rail/receipts/checkpoints`, removes stale `*.lock` files, and recompiles
  `.rail/policy.bin` when missing or older than `rail.toml`; JSON report adds
  `"fixes":[...]`.

### 3.4 Standalone offline HTML receipt verifier

- `rail export --html <out.html> [--workspace D] [--json]`: reads
  `.rail/receipts/{receipt.bin,entry.bin,log.pub,mldsa.pub,meta.json}`, signs
  `entry.bin` with the workspace Ed25519 log key, and writes a single
  self-contained HTML file with no external scripts/URLs.
- Embedded JSON includes `receipt_b64`, `entry_b64`, `log_pub_hex`,
  `mldsa_pub_hex`, `entry_sha256`, `detached_sig_hex`, `root`, `sequence`, and
  `meta`. Inline JavaScript uses `crypto.subtle.digest("SHA-256")` and
  `crypto.subtle.verify("Ed25519")` to verify the detached signature, checks
  ML-DSA-65 public key structural length (3904 hex chars = 1952 bytes) and
  Merkle root format, and renders a green `VERIFIED` or red
  `VERIFICATION FAILED` badge offline.
- Missing receipt artifacts exit `2`. `--json`:
  `{"exported":true,"html":"...","sequence":n,"root":"...","bytes":n}`.

### 3.5 Transparent local root CA

- `rail trust install [--workspace D] [--dry-run] [--json]`: generates (once)
  a workspace-scoped ECDSA P-256 root CA at `.rail/ca/rail-root-ca.pem`
  (`0600` key at `.rail/ca/rail-root-ca.key`), CA=true, 10-year validity.
- Commands per OS: macOS `security add-trusted-cert -d -r trustRoot -k
  ~/Library/Keychains/login.keychain-db <ca>`; Windows `certutil -user
  -addstore Root <ca>`; Linux copy to `~/.local/share/ca-certificates/` and
  `update-ca-certificates`.
- `--dry-run` MUST NOT execute trust-store commands and prints the command list.
  JSON: `{"installed":bool,"dry_run":bool,"os":"...","ca_file":"...","key_file":"...","created":bool,"commands":[["..."]]}`.

## 4. Ecosystem primers and CI

- `.github/actions/verify/action.yml` composite action verifies receipt bundles
  and writes a `Verified by Rail` step summary.
- `packages/python/rail_sdk/protect.py` and `packages/node/src/protect.ts`
  provide zero-dependency `protect()` (sets `HTTP_PROXY`/`HTTPS_PROXY`/
  `ALL_PROXY` and lowercase variants) and `Rail-Clearing-Receipt` header
  verification helpers.
- `packaging/homebrew/rail.rb` and `packaging/winget/rail-fabric.rail.yaml`
  are 0.4.0 package manager manifest templates.
- `.github/workflows/ci.yml` `dx-smoke-cross-os` builds the real `rail` binary
  and runs live checks on Ubuntu, macOS, and Windows across all commands plus
  `rail-bench`.

## 5. Version alignment

- `core.Version`, npm package manifests, Rust crate manifests and lockfiles,
  Python `pyproject.toml`/`rail_agent.py`, deploy Helm/Kustomize manifests,
  installers, and active docs MUST report `0.4.0`; `CHANGELOG.md` adds a
  `[0.4.0]` section while keeping historical entries; frozen specs and prior
  ledger entries remain byte-identical.

## 6. Adversarial analysis

- **A1 — Runaway loop drains credits.** Stopping property: >15 identical calls
  in 10 s trip `LOOP_DETECTED` (429) and increment `loop_blocks`; core
  `LoopDetector` unit test covers boundary (15 allowed, 16th trips) and window
  expiry.
- **A2 — Local disk unbounded.** Stopping property: retention seals a signed
  checkpoint before pruning oversized/expired artifacts; `rail compact` and
  auto-compact keep directory bounded while latest receipt + WAL survive.
- **A3 — HTML verifier spoof/tamper.** Stopping property: badge is green only
  when Ed25519 detached signature verifies via WebCrypto over `entry_b64`,
  SHA-256 matches, log key matches meta, ML-DSA-65 length and root format pass;
  tampering flips badge red; HTML has no network dependencies.
- **A4 — Trust store side effects.** Stopping property: `--dry-run` never
  executes commands; CA key is owner-only `0600`; commands are OS-specific and
  printed for inspection.
- **A5 — Replay mutates upstream.** Stopping property: `rail replay` reads only
  local `.rail/cli.ops` and metadata, computes digests, and performs no network
  or authority submit.
- **A6 — Version drift.** Stopping property: `TestVersionAlignmentV020` updated
  to assert 0.4.0 across Go/Rust/npm/Python/deploy/docs; release-check license
  validates SPDX headers on all new files.

## 7. Acceptance evidence and release checklist

- `specs/SPEC-045.md` frozen; `GATE-0058`/`RESULT-0058` sealed with manifest
  hash and SSH-signed DCO commit on `release/v0.4.0` rebased onto `origin/main`.
- Evidence: `gofmt -l .`, `go vet ./...`, `go test -race ./...`, cross-OS test
  compilation, `release-check license/workflows/ruleset/package`,
  `rail-gate verify-staged`/`verify`/`verify-range origin/main..HEAD`, and
  `release-check dco`.
- Human-approved next step (not executed here): `git push -u origin
  release/v0.4.0` and merge the PR into `main`.
