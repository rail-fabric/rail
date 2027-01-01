# Rail Roadmap

This roadmap covers the work after the January 7, 2026 MVP audit closure
(`GATE-0023`, Rail `0.1.3`) and the 2026-12-27 Phase 1 front-door/tooling
checkpoints (`GATE-0027`/`GATE-0028`). It is a planning document, not a claim
that any item is implemented, certified, or production-ready. Every change
still requires the four-gate protocol and a frozen specification before code.

## 0. Specification identifier policy

`SPEC-000` through `SPEC-020` are **frozen** and MUST NOT be reused, renamed,
or reassigned. Post-MVP specifications use sequential, non-colliding
identifiers starting at `SPEC-021`:

| Range | Status |
|-------|--------|
| `SPEC-000`–`SPEC-020` | Frozen historical specifications; content hashes are recorded in the gate ledger. |
| `SPEC-021` | Phase 1A: engineering front door, `docs/` split, spec-ID governance, licensing clarity. |
| `SPEC-022` | Phase 1B: `rail doctor`, `rail policy test`/`diff`, install script, hardened container, cross-OS release artifacts and SBOM. |
| `SPEC-023` | Phase 2A: Linux namespace+seccomp sandbox and streaming Content-Digest (`GATE-0029`). |
| `SPEC-024` | Phase 2B: compact receipt pointers, key rotation/revocation, witness equivocation (`GATE-0030`). |
| `SPEC-025` | Phase 3A: autonomous escrow tickets and velocity kill-switches (`GATE-0031`). |
| `SPEC-026` | Phase 3B: sub-agent budget delegation and signed webhooks (`GATE-0032`). |
| `SPEC-027` | Phase 4A: crash recovery, egress guard, bounded-cardinality telemetry, audit query (`GATE-0033`). |
| `SPEC-028` | Phase 4B: Kubernetes/Helm/Kustomize/Envoy pack, cross-language conformance, `v0.2.0` readiness (`GATE-0034`). |
| `SPEC-029` | Final enterprise audit and `v0.2.0` release readiness (`GATE-0035`). |
| `SPEC-030` | Final pre-push cleanup and brutal enterprise verification on `release/v0.2.0` (`GATE-0036`). |
| `SPEC-031` | Linux sandbox EPERM/AppArmor diagnostics, `rail doctor` user-namespace check, and CI user-namespace enablement (`GATE-0037`). |
| `SPEC-032` | Sandbox probe clone-syscall parity with `rail exec --sandbox` and CI sysctl enforcement (`GATE-0038`). |
| `SPEC-033` | Shared sandbox `SysProcAttr` builder and true launch-time `EPERM` diagnostics (`GATE-0039`). |
| `SPEC-034` | Sandbox launch ordering before custodian `PR_SET_DUMPABLE=0` hardening and readiness handshake (`GATE-0040`). |
| `SPEC-035` | Rust formatting conformance across all crates (`GATE-0041`). |
| `SPEC-036` | Circuit reset window baseline, reset epoch, and daemon/file sync (`GATE-0042`). |
| `SPEC-037` | Node.js clearing middleware spool temp-dir cleanup race (`GATE-0043`). |
| `SPEC-038` | Atomic GitHub Immutable Release publishing and `0.2.1` version alignment (`GATE-0044`). |
| `SPEC-039` | Self-sufficient `SKILL.md` workspace, policy, cases, and verification schemas (`GATE-0045`). |
| `SPEC-040` | Cross-OS DX hardening, native Windows installer, zero-shot `SKILL.md`, and `0.2.2` alignment (`GATE-0046`). |
| `SPEC-041` | Standard JSON-RPC MCP discovery, Windows ACL remediation, `exec --json` child output, and Apple Silicon CI (`GATE-0048`). |
| `SPEC-042` | Bounded v0.4.0 security upgrade: native kernel I1 isolation, signed operator escrow approval, selftest probe, and local hygiene (`GATE-0050`). |
| `SPEC-043+` | Next free identifiers for the transport, custody, and scale tracks below; each MUST be frozen in a new gate before implementation. |

## 0A. Phase status (`GATE-0027`–`GATE-0034`)

- [x] `GATE-0027` — Phase 1A docs/front door and spec-ID governance (`SPEC-021`).
- [x] `GATE-0028` — Phase 1B `rail doctor`, policy test/diff, install/container/SBOM (`SPEC-022`).
- [x] `GATE-0029` — Phase 2A Linux sandbox and streaming Content-Digest (`SPEC-023`).
- [x] `GATE-0030` — Phase 2B compact receipt pointers, key rotation/revocation, witness equivocation (`SPEC-024`).
- [x] `GATE-0031` — Phase 3A autonomous escrow tickets and velocity kill-switches (`SPEC-025`).
- [x] `GATE-0032` — Phase 3B budget delegation and signed webhooks (`SPEC-026`).
- [x] `GATE-0033` — Phase 4A crash recovery, egress guard, metrics, audit query (`SPEC-027`).
- [x] `GATE-0034` — Phase 4B Kubernetes/Helm pack, conformance suite, `v0.2.0` candidate docs (`SPEC-028`).
- [x] `GATE-0035` — Final enterprise audit and `v0.2.0` release readiness (`SPEC-029`): version alignment, governance/SKILL audit, static analysis, E2E lifecycle drill.
- [x] `GATE-0036` — Final pre-push cleanup (`release/v0.2.0`) and brutal enterprise verification (`SPEC-030`): branch/doc hygiene, full multi-layer re-verification, ledger seal.
- [x] `GATE-0037` — Linux sandbox diagnostics and `ubuntu-24.04` CI user-namespace fix (`SPEC-031`).
- [x] `GATE-0038` — Sandbox probe clone-syscall parity and CI sysctl enforcement (`SPEC-032`).
- [x] `GATE-0039` — Shared sandbox `SysProcAttr` builder and true launch-time `EPERM` diagnostics (`SPEC-033`).
- [x] `GATE-0040` — Sandbox launch ordering before custodian hardening and readiness handshake (`SPEC-034`).
- [x] `GATE-0041` — Rust formatting conformance across all crates (`SPEC-035`).
- [x] `GATE-0042` — Circuit reset window baseline, reset epoch, and daemon/file sync (`SPEC-036`).
- [x] `GATE-0043` — Node.js clearing middleware spool temp-dir cleanup race (`SPEC-037`).
- [x] `GATE-0044` — Atomic GitHub Immutable Release publishing and `0.2.1` version alignment (`SPEC-038`).
- [x] `GATE-0045` — Self-sufficient `SKILL.md` schemas and zero-shot verification (`SPEC-039`).
- [x] `GATE-0046` — Cross-OS DX hardening, native Windows installer, and `0.2.2` alignment (`SPEC-040`).
- [x] `GATE-0048` — Standard JSON-RPC MCP discovery, Windows ACL hint, `exec --json` child output, and Apple Silicon CI (`SPEC-041`).
- [x] `GATE-0050` — Bounded v0.4.0 security upgrade: native kernel I1 isolation, signed operator escrow approval, selftest probe, and local hygiene (`SPEC-042`).
- [x] `v0.4.0` release cut — `v0.4.0` tagged on `main` with I1-Native isolation and signed operator approval (`SPEC-042`, `GATE-0050`); hosted CI and registry publication remain human-approved release steps.
- [x] `v0.4.1` release cut — crates.io 5-keyword metadata fix and version parity across packages, installers, and documentation (`GATE-0061`).

## 0B. Enterprise Extensions Roadmap (v0.4.0 -> v0.4.0 -> v0.5.0)

`v0.4.0` deliberately stays single-host, bounded, and frictionless. The
following items are **recorded here only** and are not implemented or claimed
in `v0.4.0`; each requires a frozen specification and a new gate.

### v0.4.0 — SHIPPED in v0.4.0 (`SPEC-042`, `GATE-0050`)

- Native OS kernel I1 child isolation: Linux namespaces + Landlock + Seccomp,
  Windows AppContainer + Job Object, macOS Seatbelt, with graceful degradation
  and `--require-i1` fail-closed exit `2`.
- Frictionless Ed25519 operator escrow approval (`RAIL-APPROVE-V1`) with
  default key discovery outside `.rail/` and legacy workspace compatibility.
- `rail selftest --require-i1` isolated probe + signed approval enforcement.
- Close-on-exec / `InheritHandles: false`, symlink rejection, local IPC caller
  validation.

### v0.4.0 — Multi-node consensus storage and identity federation

- Raft/etcd-backed distributed storage for replay cache, sliding-window rate
  limits, escrow state, circuit breakers, and lease delegation across
  stateless replicas.
- OIDC and SPIFFE/SPIRE workload identity federation for custodian and operator
  authentication with policy-bound issuer/audience/SPIFFE-ID allowlists.
- Replicated receipt-log checkpointing and cross-replica fencing coordination.

### v0.5.0 — Turnkey enclave/microVM and hardware approval

- Firecracker microVM launcher with `AF_VSOCK` custodian transport and
  one-command workspace boot.
- AWS Nitro Enclaves `/dev/nsm` COSE attestation verifier and AMD SEV-SNP
  report verification with pinned measurement policies.
- WebAuthn/FIDO2 hardware touch approval for high-value escrow release and
  operator key ceremonies.

## 1. Autonomy Track (`SPEC-023+`)

The autonomy track extends Rail from per-call authorization to bounded,
policy-governed agent autonomy while keeping the deterministic hot path free
of LLMs. New work uses the next free specification identifiers (`SPEC-043+`)
and must be frozen before implementation; the frozen `specs/SPEC-014.md`
records an earlier 2026 security-closure change and is not reused.

1. **Sliding-window velocity tripwires (`SPEC-025`, `GATE-0031`; shared Redis/Raft state remains future work).** Replace the
   per-rule fixed-window rate counter with deterministic sliding-window and
   token-bucket velocity budgets per workload, resource, destination, and
   amount bucket. Tripwires must fail closed, preserve I2 (no LLM, bounded
   allocations), and expose an auditable denial receipt. Evaluate GCRA /
   token-bucket state in memory and Redis/Raft-backed shared state for
   horizontally scaled gateways.
2. **`auto_release_after_ms` escrow (`SPEC-025`, `GATE-0031`).** Allow a policy rule to authorize
   automatic release of a held escrow after a bounded delay when a human does
   not respond. The contract must bind the release deadline into the signed
   escrow record, forbid early release, require a signed approval for manual
   release, and produce a distinct `ESCROW_AUTO_RELEASED` receipt outcome.
3. **Signed webhooks (`SPEC-026`, `GATE-0032`).** Deliver clearing, escrow, and denial notifications
   with Ed25519 + ML-DSA-65 signatures, timestamped replay windows, key
   rotation, and at-least-once retry with idempotency keys. A webhook failure
   must never silently allow a mutation; delivery state is recorded durably.
4. **Detached 4 KB receipt pointers (`SPEC-024`, `GATE-0030`).** Keep the full Merkle inclusion proof
   and clearing receipt off the hot path by issuing a compact, signed
   detached pointer (target ≤ 4 KB) that binds receipt ID, sequence, root,
   policy hash, expiry, and retrieval endpoint. Downstream verifiers resolve
   or cache the full proof offline without weakening I4.

## 2. Transport and Agent Runtime

5. **HTTP/2 + SSE streaming.** Add Streamable HTTP over HTTP/2 with SSE
   event streams, resumability cursors (`Last-Event-ID`), backpressure, and
   bounded concurrency for long-running agent tool calls. Keep the stateless
   MCP 2026-07-28 request contract and route every streamed mutation through
   the same `MutationAuthority` and clearing receipt path.
6. **Detached proof transport.** Pair the compact pointer with content-
   addressed bundle storage and range requests so agents and downstream APIs
   can verify without embedding multi-kilobyte receipts in headers.

## 3. Secrets, Keys, and Custody

7. **KMS / Vault plugins.** Add substrate plugins for HashiCorp Vault, AWS
   KMS, GCP KMS, Azure Key Vault, and PKCS#11/HSM-backed signing. Dynamic
   secret leases must remain short-lived and revoked on lease expiry; signing
   keys must never enter workload memory (I1). Plugin capability declarations
   must state which invariants are enforced, inherited, or unavailable.
8. **Workload identity federation.** Integrate SPIFFE/SPIRE X.509 and JWT-SVID
   attestation as first-class providers alongside the existing hardware
   providers, with explicit trust-bundle pinning and rotation.

## 4. Distributed State and Scale

9. **Raft and Redis shared state.** Add an optional replicated authority
   state machine for multi-node `rail serve` deployments: Raft for fencing,
   escrow, idempotency, and receipt-log coordination; Redis-backed sliding
   windows for high-throughput velocity limits. Partitions and loss of quorum
   must deny mutations (I3), and shared state must never weaken single-node
   fail-closed behavior.
10. **Multi-region witness and transparency log.** Support witness epochs
    across regions, checkpoint gossip, and auditable consistency proofs for
    large log sizes with bounded proof sizes and checkpoint latency budgets.

## 5. Open-Core and Commercial Control Plane

11. **Open-core boundary.** Keep the deterministic execution core, wire
    formats, CLI, SDKs, verification middleware, and specifications openly
    licensed under the existing dual-license boundary (`core/**`
    AGPL-3.0-only; specifications, CLI source, tools, and client packages
    Apache-2.0). The open core must remain fully functional offline.
12. **Commercial control plane (planned, not offered by this repository).**
    A separate hosted or self-managed enterprise control plane may provide
    organization-wide policy authoring and approval workflows, SSO/SCIM,
    audit retention, fleet key management, billing, and managed KMS/Vault
    connectors. It must not hold workload secrets outside the declared
    custodian boundary, must verify against the same open wire formats, and
    must not fork or weaken the open-core invariants. Commercial terms, if
    any, are separate from `LICENSING.md`.

## 6. Verification and Release Milestones

- **M1 — Autonomy controls (completed `GATE-0030`–`GATE-0032`):** `SPEC-024`–`SPEC-026`
  frozen, sliding window tripwires, `auto_release_after_ms` escrow, signed
  webhooks, and detached receipt pointer vectors in Go, Node.js, and Rust;
  cross-language conformance scripts added in `GATE-0034` (`SPEC-028`).
- **M2 — Streaming and custody:** HTTP/2 + SSE gateway, Vault/KMS and
  SPIFFE/SPIRE plugins, capability declarations, and fail-closed tests.
- **M3 — Distributed scale:** Raft-backed authority state, Redis velocity
  windows, partition/denial model checks, and multi-region witness epochs.
- **M4 — Commercial boundary:** documented control-plane API, compatibility
  tests against the open core, and independent security review.

Each milestone requires Gate 1 live research dated at implementation time,
three-way primitive comparisons, adversarial falsification, a frozen spec
with content hash, and zero-stub proof with race, fuzz, vector, and
benchmark evidence.
