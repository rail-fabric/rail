<!-- SPDX-FileCopyrightText: 2026 Rail Contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# SPEC-044 — Zero-Backend Escrow Approvals: Challenge URI/QR, Offline WebAuthn/P-256/Ed25519 Tokens, Signed Webhooks, and Desktop Notifications

- **Spec ID:** SPEC-044
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2027-01-01
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN
- **Implementation dependencies:** `specs/SPEC-001.md` — `sha256:c513e5894a4ea9b573a8630dcf106a9b546cd18b5975b30e38ddd499c1691773`, FROZEN; `specs/SPEC-006.md`, `specs/SPEC-025.md`, `specs/SPEC-042.md`, `specs/SPEC-043.md` — FROZEN
- **Freeze rule:** Frozen on 2027-01-01 in `GATE-0057`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

Phase 2 of v0.4.0 removes backend/terminal friction from escrow approval while
preserving I1–I5 and frozen `SPEC-000`–`SPEC-043`:

1. **Canonical approval challenge URI and terminal QR** (`rail approve --qr`,
   `[approvals] qr = true`).
2. **Offline single-file WebAuthn/FIDO2 & Ed25519 approver**
   (`rail approve --web-ui <out.html>`, `rail approve --response <token>` /
   `--response-file <path>`).
3. **Direct outbound signed webhooks** (`[approvals.webhook]` in `rail.toml`).
4. **Native cross-OS desktop notifications** (`--notify`,
   `[approvals] desktop_notify = true`).

**Non-goals.** No backend service, no remote key custody, no browser network
calls from the approval HTML, no new third-party Go dependencies, no version
bump to `0.4.0` in Phase 2, no push/tag/CI/merge/publication. Existing Ed25519
operator key approvals (SPEC-042) and legacy workspaces remain unchanged.

## 2. Exit codes

| Code | Meaning |
|------|---------|
| `0` | Success (QR/Web UI generated, token verified and escrow released). |
| `1` | Usage, I/O, or config error (malformed token format, invalid URI, bad flags, missing files). |
| `2` | Denial, escrow, or verification negative (tampered request hash, expired challenge, replay, invalid signature, missing pending escrow, policy denial). |
| `3` | Refused legacy external I1/I4 gate (unchanged from SPEC-042/SPEC-043). |

## 3. Canonical approval challenge URI and QR

### 3.1 URI format

```text
rail://approve?v=1&ws=<workspace_id>&escrow=<escrow_id>&hash=<request_hash>&exp=<unix>&chal=<hex_nonce>
```

- Parameter order is fixed as shown; values are query-escaped.
- `v` MUST be `1`.
- `ws` MUST be 32 lowercase hex characters (workspace id).
- `escrow` MUST be 32 lowercase hex characters (pending escrow id).
- `hash` MUST be 64 lowercase hex characters (envelope `request_digest`).
- `exp` MUST be a positive decimal Unix timestamp; default TTL is `now + 600`
  seconds, matching SPEC-042 `OperatorApprovalMaxAgeSeconds`.
- `chal` MUST be 32 lowercase hex characters (16 random bytes).
- Duplicate, missing, or unknown parameters MUST be rejected (exit `1`).

### 3.2 `rail approve --qr`

- Prints the canonical URI and a terminal QR without releasing the escrow
  (pending escrow files remain untouched).
- `--json` schema:
  `{"uri":"...","workspace_id":"...","escrow_id":"...","request_hash":"...","expires_at":<int>,"challenge":"...","qr":"<unicode half-block string>","svg":"<inline SVG>"}`.
- When `[approvals] qr = true`, `rail exec` and `rail wrap` escrow-hold output
  MUST also print the terminal QR and URI to stderr (stdout JSON remains a
  single document).

### 3.3 Pure-Go QR encoder (`cmd/rail/qr.go`)

- Byte mode only, ECC Level L/M, versions 1–10, automatic smallest-version
  selection, Reed–Solomon GF(256) with primitive polynomial `0x11D`, standard
  finder/timing/alignment/dark/format/version patterns, 8-mask penalty
  selection, remainder bits, and quiet zone of 4 modules.
- Payloads empty or exceeding version 10 capacity MUST return an error
  (`INVALID_ARGUMENT`, exit `1`).
- Terminal rendering MUST use Unicode half-blocks `▀` (top dark), `▄` (bottom
  dark), `█` (both dark), and space (both light) with a 4-module quiet zone.
- SVG rendering MUST be a crisp inline `<svg>` (`shape-rendering="crispEdges"`)
  with white background and black modules; approval challenge QR uses ECC L so
  the ~217-byte canonical URI fits version 10 L (capacity 271 bytes).
- The QR is a transport encoding only; it carries no secret and grants nothing
  without a valid signed approval token.

## 4. Offline WebAuthn / FIDO2 & Ed25519 approver

### 4.1 Self-contained HTML (`rail approve --web-ui <out.html>`)

- Generates a single HTML file with no external scripts, styles, fonts, or
  network requests. It embeds workspace id, escrow id, request hash, expiry,
  challenge nonce, canonical signing bytes, and the pinned operator Ed25519
  public key / registered P-256 public key.
- Signing modes:
  1. **Ed25519 WebCrypto**: imports a PKCS#8 key derived from a 32-byte seed
     (`302e020100300506032b657004220420 || seed`) and calls
     `crypto.subtle.sign("Ed25519", key, canonicalBytes)`.
  2. **ECDSA P-256 WebCrypto**: imports a P-256 JWK and calls
     `crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"}, key, canonicalBytes)`
     producing a 64-byte raw `r||s` signature.
  3. **WebAuthn/FIDO2**: calls `navigator.credentials.get({publicKey:{challenge:
     base64url(canonicalBytes), ...}})` and packages `authenticatorData`,
     `clientDataJSON`, and the assertion signature.
- Canonical signing bytes (same as SPEC-042 `RAIL-APPROVE-V1`):
  `"RAIL-APPROVE-V1" || 0x00 || ws || 0x00 || escrow || 0x00 || hash(32 raw bytes) || iat(uint64 big-endian)`.
- `--json` schema:
  `{"web_ui":"<path>","uri":"...","expires_at":<int>,"escrow_id":"...","request_hash":"..."}`.
  `--web-ui` MUST NOT release the escrow.

### 4.2 Compact approval token

```text
rail-approve-v1.<base64url_payload>.<base64url_sig>
```

`base64url` is unpadded RFC 4648 URL-safe encoding. Payload JSON fields:
`v` (1), `alg` (`ed25519` | `p256` | `webauthn-p256`), `ws`, `escrow`, `hash`
(hex), `iat` (Unix seconds), `exp` (Unix seconds), optional `chal`, and for
`webauthn-p256` optional `auth_data` and `client_data` (base64url).

### 4.3 `rail approve --response <token>` / `--response-file <path>`

Verification MUST fail closed with exit `2` on any mismatch:
- Token length `1..8192` bytes, exactly 3 dot-separated parts, prefix
  `rail-approve-v1`, payload ≤ 4096 bytes, signature ≤ 512 bytes, `v == 1`.
- `ws` MUST equal workspace id; `escrow` and `hash` MUST match the pending
  escrow id and envelope request digest.
- `exp` MUST be `> now` (else `APPROVAL_EXPIRED`); `iat` MUST be `> 0` and
  `<= now + 60` (future skew).
- `ed25519`: 64-byte Ed25519 signature over canonical signing bytes verified
  against pinned `operator_approval_pubkey`; then released through the
  custodian `ApproveWithOperator` path (which re-verifies workspace, escrow,
  request hash, freshness ≤ 600 s, and signature under lock).
- `p256`: 64-byte raw `r||s` (or DER) ECDSA P-256 signature over SHA-256 of the
  canonical bytes verified against the registered P-256 public key
  (`webauthn_p256_pubkey` or `approval_p256_pubkey` in `rail.workspace.json`,
  uncompressed `04||X||Y` or compressed hex); then released through
  `ApproveWithOperatorP256`.
- `webauthn-p256`: `client_data` MUST be JSON with `type:"webauthn.get"` and
  `challenge` equal to `base64url(canonicalBytes)`; `auth_data` MUST be ≥ 37
  bytes with user-present flag set; assertion signature MUST verify over
  `SHA-256(authData || SHA-256(clientData))` with the P-256 key; then released
  through `ApproveWithOperatorWebAuthn` under the custodian lock.
- Replay: a second attempt after release MUST fail with exit `2`
  (`ESCROW_ALREADY_RELEASED` or missing pending escrow). Pending files are
  removed only after the release receipt is written.
- Release MUST remain atomic through the existing `MutationAuthority` escrow
  state machine and emit a COSE_Sign1 release receipt.

## 5. Signed outbound approval webhooks

### 5.1 Configuration

```toml
[approvals]
qr = true
desktop_notify = true

[approvals.webhook]
url = "https://hooks.example.com/rail"
format = "generic" # generic | slack | discord | ntfy
signing_key_file = ".rail/attest.key" # optional; default workspace attest key
```

- `[approvals]` and `[approvals.webhook]` are parsed from `rail.toml` as
  non-policy metadata and MUST NOT change compiled policy bytes/hash. Unknown
  keys or invalid formats MUST fail policy compilation with diagnostics.
- The Ed25519 signing key resolves in order: `[approvals.webhook]
  signing_key_file`, workspace `webhook_signing_key_file`, workspace attest key
  (`.rail/attest.key`, created by `rail init`).

### 5.2 Delivery

- Trigger: `ESCROW_REQUIRED` from `rail exec`, `rail wrap` (via exec), or
  `rail serve` (non-blocking goroutine in serve; bounded 3 s timeout in CLI).
- Request: `POST` to the configured URL, `Content-Type` per format,
  headers `X-Rail-Signature-Ed25519: <lowercase hex Ed25519 signature over the
  exact request body bytes>`, `X-Rail-Timestamp: <unix seconds>`,
  `X-Rail-Event: ESCROW_REQUIRED`.
- Payloads:
  - `generic` (default): JSON object with `event`, `workspace_id`, `escrow_id`,
    `request_hash`, `resource_id`, `amount_minor`, `expires_at`, `approve_uri`,
    `message`, `timestamp`.
  - `slack`: JSON `{"text":"...","rail":{...}}`.
  - `discord`: JSON `{"content":"...","rail":{...}}`.
  - `ntfy`: `text/plain; charset=utf-8` message body plus `Title` and
    `Priority: high` headers.
- Transport: TLS 1.3 minimum (`MinVersion: tls.VersionTLS13`), no proxy, no
  redirects, 3 s timeout, public-IP SSRF filter: every resolved address MUST
  be global unicast and not loopback/private/link-local/multicast/unspecified.
  `https` is required except loopback `http` under explicit local opt-in.
- `--allow-local-webhook` on `exec`, `wrap`, `serve`, `approve` (or workspace
  `allow_local_webhook: true`) is the only way to permit loopback/private
  destinations; for loopback HTTPS only it also permits the local test
  certificate. Without it, loopback/private URLs MUST be refused before any
  dial and `exec`/`wrap` prints `APPROVAL_WEBHOOK_BLOCKED` without changing the
  escrow exit code (`2`).

## 6. Native desktop notifications

- Trigger: `ESCROW_REQUIRED` when `--notify` is passed or
  `[approvals] desktop_notify = true`.
- Command generation per OS:
  - macOS (`darwin`): `osascript -e 'display notification "<msg>" with title "<title>"'`.
  - Linux: `notify-send <title> <msg>`; no-op when `notify-send` is absent or
    neither `DISPLAY` nor `WAYLAND_DISPLAY` is set.
  - Windows: `powershell -NoProfile -NonInteractive -Command ...` using a
    `System.Windows.Forms.NotifyIcon` balloon fallback.
- Headless/CI (`CI` env set) MUST be a silent no-op; all command failures are
  best-effort and never change exit codes. Production dispatch is
  non-blocking; command construction and execution are injectable for
  deterministic cross-OS tests.

## 7. Adversarial analysis

- **A1 — Tampered token (request hash/escrow/workspace/signature).** Stopping
  property: binding checks + signature verification precede approval; tests
  assert exit `2` and pending escrow remains.
- **A2 — Expired or future-dated challenge.** Stopping property: `exp <= now`
  returns `APPROVAL_EXPIRED`; `iat > now+60` rejected; tests assert exit `2`.
- **A3 — Replay after release.** Stopping property: `usedEscrows` journal
  check and removal of pending files make a second `--response` exit `2`.
- **A4 — SSRF via approval webhook.** Stopping property: default rejects
  loopback/private/link-local/metadata hosts and all resolved private IPs;
  tests assert zero server hits without `--allow-local-webhook`; TLS 1.2-only
  server rejected by TLS 1.3 sender.
- **A5 — Webhook forgery/replay.** Stopping property: `X-Rail-Signature-Ed25519`
  verified over exact body bytes with workspace attest public key; tests
  verify each format's signature.
- **A6 — QR/URI or Web UI abuse.** Stopping property: URI strictly validated;
  QR oversized/empty payload rejected; HTML is fully offline with no external
  URLs and grants nothing without a valid token.

## 8. Acceptance evidence and release checklist

- `specs/SPEC-044.md` frozen; `GATE-0057`/`RESULT-0057` sealed with manifest
  hash and SSH-signed DCO commit on `release/v0.4.0`.
- Evidence: `gofmt -l .`, `go vet ./...`, `go test -race ./...`, cross-OS test
  compilation (linux/amd64, darwin/arm64, windows/amd64), `release-check
  license/workflows/ruleset/package`, `rail-gate verify-staged`/`verify`/
  `verify-range`, and `release-check dco`.
- Human-approved next step (not executed here): `git push -u origin
  release/v0.4.0`; the `0.4.0` version bump and final release PR occur in Phase 3.
