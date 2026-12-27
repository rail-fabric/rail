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
| `SPEC-023+` | Next free identifiers for the autonomy, transport, custody, and scale tracks below; each MUST be frozen in a new gate before implementation. |

## 1. Autonomy Track (`SPEC-023+`)

The autonomy track extends Rail from per-call authorization to bounded,
policy-governed agent autonomy while keeping the deterministic hot path free
of LLMs. The autonomy contract below will be assigned the next free
specification identifier (`SPEC-023` or later) and frozen before
implementation; the frozen `specs/SPEC-014.md` records an earlier 2026
security-closure change and is not reused.

1. **Sliding-window velocity tripwires (next free `SPEC-023+`).** Replace the
   per-rule fixed-window rate counter with deterministic sliding-window and
   token-bucket velocity budgets per workload, resource, destination, and
   amount bucket. Tripwires must fail closed, preserve I2 (no LLM, bounded
   allocations), and expose an auditable denial receipt. Evaluate GCRA /
   token-bucket state in memory and Redis/Raft-backed shared state for
   horizontally scaled gateways.
2. **`auto_release_after_ms` escrow.** Allow a policy rule to authorize
   automatic release of a held escrow after a bounded delay when a human does
   not respond. The contract must bind the release deadline into the signed
   escrow record, forbid early release, require a signed approval for manual
   release, and produce a distinct `ESCROW_AUTO_RELEASED` receipt outcome.
3. **Signed webhooks.** Deliver clearing, escrow, and denial notifications
   with Ed25519 + ML-DSA-65 signatures, timestamped replay windows, key
   rotation, and at-least-once retry with idempotency keys. A webhook failure
   must never silently allow a mutation; delivery state is recorded durably.
4. **Detached 4 KB receipt pointers.** Keep the full Merkle inclusion proof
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

- **M1 — Autonomy controls:** autonomy contract (next free `SPEC-023+`) frozen, sliding
  window tripwires, `auto_release_after_ms` escrow, signed webhooks, and
  detached receipt pointer vectors in Go, Node.js, and Rust.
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
