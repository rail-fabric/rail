<!-- SPDX-FileCopyrightText: 2026 Rail Contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Rail Threat Model

This is an operational summary. The normative threat model, assets, attackers,
trust boundaries, and residual risks are frozen in
[`../specs/SPEC-000.md`](../specs/SPEC-000.md); supporting analyses live in
`specs/SPEC-008.md`, `SPEC-009.md`, `SPEC-011.md`, `SPEC-012.md`,
`SPEC-013.md`, and `SPEC-017.md`. For architecture see
[`ARCHITECTURE.md`](ARCHITECTURE.md); for CLI behavior see [`CLI.md`](CLI.md).

## 1. Assets and security invariants

| Asset | Protection |
|-------|------------|
| Upstream credentials / secret bytes | Never in workload memory, environment, logs, errors, or serializers; custodian-only, locked memory, wiped after use (**I1**) |
| Policy and spend authority | Deterministic, bounded, no LLM or ambient state in the decision path (**I2**) |
| Mutation integrity | Fail-closed default deny, capability-bound destinations, replay immunity, monotonic fencing, atomic escrow (**I3**) |
| Audit evidence | Durable receipt WAL, Merkle transparency log, COSE_Sign1 hybrid receipts, 2-of-3 witness checkpoints, offline verification (**I4**) |
| Portability and supply chain | Explicit substrate capability declarations, cross-OS adapters, pinned dependencies, portable wire formats (**I5**) |

**I1 falsifier:** a secret, or anything that reconstructs or uses one outside
policy, is observable from inside the workload, including by its `root`.
**I2 falsifier:** identical inputs and state produce different decisions, or a
stated latency/allocation budget is exceeded. **I3 falsifier:** a stale,
duplicated, reordered, or unauthorized mutation takes effect, or an escrowed
one runs before release. **I4 falsifier:** an action lacks a durable receipt,
or alteration, omission, reordering, or forking goes undetected by the
specified verifier. **I5 falsifier:** the core depends on one substrate, or a
substrate silently weakens I1–I4.

## 2. Trust boundaries and assumptions

- **Workload boundary.** The workload is untrusted. It receives a sanitized
  environment (allowlist only), no raw secrets, and no extra file descriptors.
  It talks to the custodian over a local Unix-domain socket using the
  `RAILCIP1` frame protocol. Since `v0.4.1` (`SPEC-042`), `rail exec`
  automatically enforces OS-native kernel I1 isolation: Linux unprivileged
  user/mount/PID/network namespaces + `PR_SET_NO_NEW_PRIVS` + Landlock LSM
  filesystem deny rules for `rail.secret`/`.rail/` + Seccomp-BPF syscall
  guardrails; Windows AppContainer low-integrity SID + kill-on-close Job
  Object, with automatic fallback to kernel DACL `DENY_ACCESS` ACEs on
  `rail.secret`/`.rail/` when unpackaged Win32/Go binaries run on builds
  restricting AppContainer unpackaged init; and macOS Seatbelt (`sandbox-exec`)
  denying reads/writes to `rail.secret`, `.rail/`, and `~/.ssh` while denying
  outbound TCP/UDP sockets so only local `AF_UNIX` custodian IPC is reachable.
  `rail exec --require-i1` and `rail selftest --require-i1` fail closed with
  exit `2` when kernel isolation cannot be initialized, while the default
  emits `WARNING: I1_NATIVE_DEGRADED` and degrades cleanly on restricted
  nested containers. Host-root compromise still requires I1-Hardware
  (Firecracker microVM / confidential-computing enclaves, tracked in
  `ROADMAP.md`). Escrow release on newly initialized workspaces requires a
  detached Ed25519 operator approval (`RAIL-APPROVE-V1`) over workspace id,
  escrow id, request hash, and `issued_at_unix`, verified inside the custodian
  before release; the operator private key lives outside `.rail/`, closing
  same-session self-approval. Legacy workspaces without
  `operator_approval_pubkey` remain supported. Secret/WAL descriptors are
  close-on-exec / non-inheritable and symlinks to `rail.secret` or `.rail/`
  are rejected.
- **Custodian boundary.** Raw secrets and derived key material live only in
  the custodian, in locked, non-dumpable memory it controls, and are wiped
  after use. Secret bytes never enter a garbage-collected heap, immutable
  string, movable stack, log, error, or serializer.
- **Custodian IPC.** On Linux, `SO_PEERCRED` enforces same-UID peer credentials
  on every accepted connection. On macOS and Windows the Go standard library
  exposes no equivalent peer-UID check, so the socket path and filesystem
  permissions are the trust boundary and `localipc.PeerCredSupported()` reports
  `false`. Linux-specific isolation substrates are unavailable there and fail
  closed when requested.
- **Egress boundary.** Upstreams are HTTPS only. The sender resolves once,
  filters private/link-local/metadata addresses by default, pins the resolved
  address, verifies TLS 1.3, sends one HTTP/1.1 request, and refuses redirects
  before reading the body. `--allow-private-hosts` is an explicit local
  development opt-in for `rail serve` only and never applies to `rail exec`.
- **Trust-bundle boundary.** Offline verification trusts only the log and
  witness keys pinned in the trust bundle; it does not fetch live Intel PCS or
  AMD KDS collateral. `--pub` is mandatory unless the development-only
  `--allow-embedded-keys` flag is passed.

## 2A. Phase 3 autonomy controls (SPEC-025, SPEC-026)

- **Autonomous escrow tickets.** A rule-triggered escrow ticket is keyed by the
  deterministic SHA-256 of domain, request digest, and idempotency key; the
  ticket store is checksummed and updated under a cross-process lock. A veto
  is terminal and blocks auto-release; a velocity trip freezes pending tickets
  for the scope with reason `VELOCITY_TRIPPED`; expired escrows never release.
  Auto-release mints a signed clearing receipt whose signed extension metadata
  carries `decision=ALLOW` and `escrow_resolution=AUTO_RELEASED`.
- **Velocity circuit breaker.** Sliding-window counters are fixed-size and
  evaluated in the authority hot path without heap allocation. Trips are
  persisted in the authority state and deny subsequent mutations with a signed
  `OutcomeFailed` receipt until an explicit operator reset.
- **Delegation attenuation.** Child leases atomically reserve parent budget
  under a lock file, require `child.spend_limit <= parent.remaining_budget`,
  `child.expires_at <= parent.expires_at`, subset scopes and methods, and depth
  <= 4; revocation cascades to every descendant. The local IPC delegation
  endpoint rejects non-loopback callers.
- **Outbound webhooks.** URLs must be HTTPS except loopback development HTTP;
  userinfo, query, fragment, metadata hosts, and private/link-local resolved
  addresses are denied and connections are dialed to a validated pinned
  address with redirects refused. The bounded queue drops overflow instead of
  stalling clearing; delivery failures retry at most 3 times. Receivers verify
  the HMAC-SHA256 `v1` signature and optional Ed25519 signature over
  `timestamp + "." + body`.

## 2B. Phase 4 recovery, egress guard, and telemetry controls (SPEC-027, SPEC-028)

- **Crash recovery.** `rail recover` validates WAL frame magic/length/hash
  chain, checksummed escrow ticket state, and checksummed delegation state
  without modifying files unless `--repair-tail` is given. Tail repair
  truncates only an incomplete trailing WAL frame at the last valid boundary;
  mid-log corruption and store checksum failures fail closed and are never
  silently dropped or forged.
- **Egress guard.** RAILPOL2 v3 rules bound request size, allowed content
  types, and denied body substrings with deterministic, allocation-free scans
  (no regular expressions). Requests echoing registered canary tokens or
  secret values are denied with `EGRESS_GUARD_BLOCKED`; optional response
  scrubbing replaces registered canary values with `[REDACTED]`. Raw custodian
  secrets are never copied into the gateway heap; canary tokens are
  non-secret sentinels.
- **Telemetry and probes.** OpenMetrics labels are restricted to static
  decision and reason codes; workload IDs, receipt IDs, and URLs are never
  emitted. `/healthz` reports process liveness only; `/readyz` fails closed
  when custodian, policy, witness set, or authority lease readiness is lost.
- **Deployment pack.** Helm and Kustomize manifests enforce non-root UID 65532,
  read-only root filesystem, dropped capabilities, seccomp RuntimeDefault,
  liveness/readiness probes, a 30-second termination grace period, and a
  default-deny NetworkPolicy. The Envoy ext_authz template sets
  `failure_mode_allow: false` and a bounded request body.

## 2C. Zero-backend escrow approvals (`SPEC-044`)

- **Offline approval tokens.** `rail approve --response` accepts compact
  `rail-approve-v1` tokens bound to workspace id, escrow id, envelope request
  hash, issuance time, and expiry. Ed25519 tokens verify against the pinned
  `operator_approval_pubkey`; P-256 and WebAuthn assertion tokens verify
  against the registered P-256 key. Verification happens before the custodian
  releases the escrow, and the custodian re-verifies freshness and signature
  under lock (`ApproveWithOperator`, `ApproveWithOperatorP256`,
  `ApproveWithOperatorWebAuthn`). Tampered, expired, future-dated, or replayed
  tokens fail closed with exit `2`; pending escrow files are removed only
  after the release receipt is written.
- **Challenge URI/QR.** `rail://approve` URIs contain no secrets and grant
  nothing without a valid signature; the terminal QR is a transport encoding
  only. The offline HTML approver makes no network requests and contains only
  public verification material.
- **Outbound approval webhooks.** `[approvals.webhook]` posts are signed with
  `X-Rail-Signature-Ed25519` over the exact body bytes using the workspace
  Ed25519 key (or configured signing key). The sender requires TLS 1.3, no
  redirects, a bounded 3 s timeout, and a public-IP SSRF dial filter that
  rejects loopback, private, link-local, multicast, unspecified, and cloud
  metadata addresses. Loopback/private delivery requires explicit
  `--allow-local-webhook` (local testing only). Webhook failure never changes
  the escrow decision or exit code.
- **Desktop notifications.** Native notification commands receive only a
  human-readable escrow summary and approval URI (no secrets); dispatch is
  best-effort and silent when `CI` is set or no display/command is available.
- **Residual risk.** A compromised operator device or browser profile can sign
  a valid approval token within its expiry window; expiry is bounded to 600 s
  by default and replay is blocked after release. Webhook receivers must
  verify `X-Rail-Signature-Ed25519` against the published workspace attest
  public key and enforce their own timestamp freshness window.

## 2D. Autonomous runtime and local artifacts (`SPEC-045`)

- **Loop circuit breaker and baselines.** Identical `(method, host, path,
  body_hash)` calls exceeding 15 in 10 s return `429 LOOP_DETECTED`; passive
  `.rail/baseline.json` records established hosts and read methods; private,
  loopback, link-local, and metadata hosts are denied; irreversible mutations
  escalate to escrow. Baselines are local metadata and grant nothing without
  policy/escrow enforcement.
- **Bounded retention.** Before pruning expired/oversized receipt artifacts,
  Rail signs a `RAIL-RETENTION-CHECKPOINT-V1` checkpoint with the workspace
  Ed25519 log key; WAL, authority state, latest receipt artifacts, and
  checkpoints are protected from pruning.
- **Offline HTML verifier.** Exported HTML makes no network requests; the
  green badge requires a valid Ed25519 detached signature over the embedded
  entry, matching SHA-256, matching log key, ML-DSA-65 structural length, and
  Merkle root format. It verifies integrity, not policy intent.
- **Local root CA.** `rail trust install` generates an owner-only workspace CA
  key; `--dry-run` prints commands without modifying the OS trust store.
  Installing a root CA is an explicit operator action and expands the local
  trust boundary; remove it when no longer using TLS interception.
- **Flight recorder.** `rail replay` reads local journals only and never
  re-submits upstream mutations or spends credits.

## 3. Attackers considered

| Attacker | Capability | Mitigation / status |
|----------|-----------|---------------------|
| Hostile workload `root` | Arbitrary code inside the workload sandbox | I1-Native kernel isolation is default on `rail exec`: Linux namespaces + Landlock + Seccomp, Windows AppContainer + Job Object with kernel DACL deny fallback, macOS Seatbelt. `--require-i1` fails closed with exit `2` when kernel isolation cannot be initialized; host-root compromise still requires I1-Hardware (Firecracker microVM / confidential-computing enclaves, ROADMAP v0.5.0). |
| Same-UID OS child on a restricted host (`--require-i1` omitted) | Read `rail.secret`, parent environment, delete `.rail` state, or invoke `rail approve` | Native kernel isolation denies `rail.secret`/`.rail/` by default; when restricted nested containers block unprivileged user namespaces, `rail exec` emits `WARNING: I1_NATIVE_DEGRADED` and degrades cleanly. Pass `--require-i1` to fail closed (exit `2`). Operator escrow approval (`RAIL-APPROVE-V1`) requires the Ed25519 operator key outside `.rail/`, closing same-session self-approval. |
| Prompt-injected / confused-deputy agent | Issue authorized-looking tool calls to exfiltrate or mutate | Capability-bound destinations, deterministic policy, amount/spend/escrow/rate limits, receipt binding, reserved header stripping |
| Lying network / MITM | Redirect, DNS rebinding, TLS downgrade | Resolve-once public-IP pinning, no redirects, TLS 1.3 verification, explicit scoped CA trust (never disable verification) |
| Replay / duplicate mutation | Re-submit old requests or crash between effect and receipt | Per-workload sequence, monotonic fencing, idempotency keys, durable WAL, `UNKNOWN` hold instead of auto-retry for non-idempotent effects |
| Clock discontinuity / suspend / restore | Jump wall clock or VM pause to revive expired leases/receipts | Boot-advancing clock (`CLOCK_BOOTTIME`, `QueryInterruptTimePrecise`), lease renewal/lapse recovery, receipt `exp_ms` + replay window + 5 s future-skew bound |
| Compromised host where isolation is claimed | Kernel-level attacker outside the workload | Only verifiable hardware/platform root of trust (TEE/TPM quote with nonce, measurement policy, expiry, revocation) supports isolation claims; a workload identity such as SPIFFE is not attestation by itself |
| Detached receipt pointer origin / DNS rebinding | Serve a forged or internal-target receipt via `Rail-Receipt-Ref` | Opt-in HTTPS origin allowlist, DNS-pinned public-IP dial, no redirects, private/metadata IP denial, 16 KiB cap, mandatory SHA-256 + receipt-id binding; fail closed 403. |
| Key compromise after rotation | Sign receipts with an old or stolen key | Signed `revoked_key_ids` reject immediately (`KEY_REVOKED`); `previous_keys` are bounded by `valid_until_ms` grace window (`KEY_GRACE_EXPIRED`); conflicting checkpoints fail `WITNESS_EQUIVOCATION`. |
| Malicious dependency / supply chain | Tampered package or build artifact | Pinned dependencies, license/SPDX and workflow validators, cross-OS release artifacts, SHA-256 sums, CycloneDX SBOM, GitHub build provenance |

## 4. Attestation levels

| Provider | Evidence / binding | Level |
|----------|--------------------|-------|
| `aws-nitro-nsm` | COSE_Sign1 ES384 NSM attestation document bound to workload nonce and measurement | hardware-rooted |
| `tpm2-quote` | TPM 2.0 quote over nonce-bound workload digest with pinned AK | hardware-rooted |
| `spiffe-x509-svid` | X.509-SVID chain plus `RAILSPF1` workload binding | platform identity |
| `intel-tdx` | DCAP Quote v4 with QE/PCK verification, report-data binding, deterministic measurements | hardware-rooted |
| `amd-sev-snp` | 1184-byte SEV-SNP attestation report with signature chain and report-data binding | hardware-rooted |
| development key | `rail init` software attestation key (explicitly software level) | software |

Replayed attestations are rejected (`ATTESTATION_REPLAYED`). Operator
declaration grants nothing: isolation claims require a verified hardware or
platform root of trust with verifier nonce, measurement policy, expiry, and
revocation. A substrate without this refuses workloads that require I1 against
host `root`. `rail verify bundle --require-hardware` fails closed with
`ATTESTATION_REQUIRED` (exit `2`) for software-only bundles.

## 5. Clearing and middleware failure semantics

Every mediated egress call carries `Rail-Clearing-Receipt` and RFC 9530
`Content-Digest`. The receipt binds request method, scheme, host, port, path,
headers digest, content digest, policy hash, attestation level/measurement/
result digest, escrow approval digest, action digest, idempotency key, fencing
token, epochs, and issuance/expiry timestamps. Reserved `rail-*`,
`Content-Digest`, and `X-Rail-Approval` headers are rejected from clients and
stripped by the proxy.

Middleware denials: missing receipt `401`; malformed input `400`; exhausted
body or replay cache `413`; replay `REPLAY_DETECTED` (`409`); idempotency
conflict `IDEMPOTENCY_CONFLICT` (`409`); expired or future-skewed receipts
`RECEIPT_EXPIRED` (`403`); other policy, attestation, escrow, or signature
failures `403`. Hybrid receipts are required by default when the trust bundle
publishes an ML-DSA-65 key; `allowClassicalDowngrade` is an explicit opt-out.
Replay caches are per verifier instance.

## 6. Out of scope and residual risks

- "Un-bypassable" is relative to the `SPEC-000` threat model; no claim is made
  against a compromised host kernel when hardware-rooted isolation is not
  present. I1-Native isolates the child at the OS kernel boundary by default;
  host-root compromise still requires I1-Hardware (Firecracker microVM /
  confidential-computing enclaves, tracked in `ROADMAP.md`). A bare
  `--external-isolation` flag is self-declared and refused by `--require-i1`.
- Offline verification does not fetch live Intel PCS or AMD KDS collateral.
- Replay caches are per verifier instance; horizontally scaled downstream
  services need sticky routing or a shared idempotency store for global replay
  prevention. CLI replay and spend state is local to one workspace and assumes
  a single writer. `rail serve` persists spend, rate, escrow, and fencing
  high-water state to `.rail/receipts/serve-auth.state` before egress.
- On macOS and Windows, `SO_PEERCRED` is unavailable; Linux-only legacy
  substrates (`virtio-vsock-custodian`, `linux-namespace-workload`,
  `linux-ebpf-egress`) are unavailable there. Native I1 isolation uses
  Seatbelt on macOS and AppContainer + Job Object on Windows.
- Node.js ML-DSA-65 verification is pure JavaScript and slower than native
  code; hybrid receipts require `8192`-byte `Rail-Clearing-Receipt` header
  support.
- TLS record buffers inside Go `crypto/tls` remain on the Go heap (named
  residual risk); the Rust `ml-dsa` crate is not independently audited.
- Bounded fuzz, mutation, and model-check runs are not universal proofs.
- Algorithm choice alone supports no FIPS or GDPR compliance claim.
- No external security audit or certification (SLSA, SOC 2, ISO 42001) is
  claimed; build provenance attestations are produced by GitHub Actions.
