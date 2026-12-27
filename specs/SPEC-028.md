# SPEC-028 — Kubernetes/Helm Pack, Cross-Language Conformance Suite, and v0.2.0 Readiness

- **Spec ID:** SPEC-028
- **Status:** FROZEN
- **Version:** 1.0.0
- **Date:** 2026-12-27
- **Governing parent:** `specs/SPEC-000.md` — `sha256:cbf9cb3c9526fd6bad4ea4d395325c404faf45a9ad029ac1bee798925b929a28`, FROZEN (v2.1.0)
- **Implementation dependencies:** `specs/SPEC-024.md` — `sha256:5532a20fa5ca4e0ffadf07b39695b6998a4167007223eb516874ec4a94735b73`, FROZEN (v1.0.0); `specs/SPEC-025.md` — `sha256:cab6d4f9fb85cbcc82d9a7883295881f24764ce144974444fe85942868013612`, FROZEN (v1.0.0); `specs/SPEC-026.md` — `sha256:c57e2d0b15191d932bc14b4ef995b26d8b651b60d006f0b5ebd899cdacf6fd61`, FROZEN (v1.0.0); `specs/SPEC-027.md` (this milestone)
- **Freeze rule:** Frozen on 2026-12-27 in `GATE-0034`. Any change requires a new gate, an explicit amendment, and a new frozen hash.
- **Normative language:** MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119/8174.
- **Claim labels:** `PROVEN`, `MEASURED`, `PUBLISHED`, `UNVERIFIED` as defined in `SPEC-000`.

## 1. Scope and non-goals

**Scope.**

1. Kubernetes deployment pack under `deploy/`:
   - Helm chart `deploy/helm/rail/` (`Chart.yaml`, `values.yaml`,
     `templates/deployment.yaml`, `service.yaml`, `networkpolicy.yaml`,
     `_helpers.tpl`).
   - Kustomize base `deploy/kustomize/base/` (`kustomization.yaml`,
     `deployment.yaml`, `service.yaml`, `networkpolicy.yaml`).
   - Envoy drop-in template `deploy/envoy/ext_authz.yaml`.
   - Deployment documentation `docs/DEPLOYMENT.md`.
   - Pod/container security baseline: non-root UID/GID `65532`,
     `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`,
     `allowPrivilegeEscalation: false`, `seccompProfile: RuntimeDefault`,
     `/healthz` liveness and `/readyz` readiness probes,
     `terminationGracePeriodSeconds: 30`, and default-deny NetworkPolicy.
2. Unified cross-language conformance suite:
   - `scripts/conformance.sh` and `scripts/conformance.ps1` execute the shared
     golden vectors `specs/vectors/phase1.json`, `phase2.json`, `phase3.json`,
     and `phase4.json` across Go, Rust, Node.js, and Python and fail
     immediately on any divergence.
   - `phase1.json` records the canonical ActionEnvelope bytes, action digest,
     request digest, and decoded fields; `phase4.json` records egress guard
     decisions and response scrubbing outputs.
3. `v0.2.0` candidate release documentation:
   - `CHANGELOG.md` covering `v0.1.4` (`GATE-0026`) through `GATE-0034`.
   - `ROADMAP.md` checkboxes and gate references for `GATE-0027`..`GATE-0034`
     and sequential spec IDs `SPEC-021`..`SPEC-028`.
   - `README.md` documentation map linking `docs/DEPLOYMENT.md`,
     `docs/ARCHITECTURE.md`, `docs/CLI.md`, `docs/THREAT-MODEL.md`, and
     `LICENSING.md`.

**Non-goals.** No push, tag, hosted CI trigger, merge to `main`, package
registry publication, or claim that `main` has moved from `89021f0`
(`0.1.4`). The Envoy template is an example integration manifest, not a
certified ext_authz adapter.

## 2. Decisions and alternatives

| Decision | Alternatives considered | Why selected |
|----------|-------------------------|--------------|
| Helm chart with Kustomize base as separate deploy trees | Helm-only; raw manifests only | Helm for parameterized installs, Kustomize for GitOps overlays; both share the same hardened pod security baseline. |
| Writable `emptyDir` at `/etc/rail/.rail` and `/tmp` | Writable root filesystem; PVC only | Preserves `readOnlyRootFilesystem: true` while allowing durable per-pod state; production can replace with a PVC. |
| `failure_mode_allow: false` in Envoy template | Fail-open ext_authz; no template | Fail-closed authorization is mandatory; docs explain adapter/MCP path caveats. |
| One conformance script per shell with language-native vector tests | Custom cross-language harness binary; single Go test | Runs each SDK's real test suite against shared JSON vectors with fail-fast exit propagation. |
| Explicit `phase1.json`/`phase4.json` JSON vectors | Embedded constants in tests | Makes divergence visible across all four languages and lets scripts assert file presence. |
| `CHANGELOG.md` as candidate notes without version bump | Bump package versions to 0.2.0; no changelog | Package versions remain `0.1.4` until a human-approved release; changelog documents the candidate scope. |

## 3. Requirements

### 3.1 Deployment manifests

- Helm templates MUST render a Deployment with `runAsNonRoot: true`,
  `runAsUser: 65532`, `runAsGroup: 65532`, `readOnlyRootFilesystem: true`,
  `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`,
  `terminationGracePeriodSeconds: 30`, liveness `/healthz`, readiness
  `/readyz`, and explicit `resources`.
- Helm MUST include a Service exposing HTTP and metrics ports and a
  NetworkPolicy with `policyTypes: [Ingress, Egress]`, restricted ingress
  ports, and DNS/HTTPS-only egress.
- Kustomize base MUST define the same hardened Deployment, Service, and
  NetworkPolicy resources.
- `deploy/envoy/ext_authz.yaml` MUST set `failure_mode_allow: false`,
  bounded `with_request_body.max_request_bytes: 65536`, and a Rail gateway
  cluster/server URI; `docs/DEPLOYMENT.md` MUST explain how to adapt it.
- All YAML files under `deploy/` MUST carry Apache-2.0 SPDX headers.

### 3.2 Conformance suite

- `scripts/conformance.sh` MUST run under `bash` with `set -euo pipefail`,
  execute Go, Rust, Node.js, and Python vector tests in order, and exit
  non-zero immediately if any step fails.
- `scripts/conformance.ps1` MUST provide the equivalent Windows PowerShell
  flow with `$ErrorActionPreference = "Stop"` and `$LASTEXITCODE` checks.
- Go, Rust, Node.js, and Python MUST each validate `phase1.json` and
  `phase4.json`; Rust/Node/Go additionally validate `phase2.json`/`phase3.json`
  through their existing SDK vector tests; Python MUST validate the phase2
  schema and phase3 HMAC vectors.
- Any divergence in envelope bytes/digest, guard decision/detail, scrubbed
  output, webhook HMAC, or phase2 schema MUST fail the suite.

### 3.3 v0.2.0 readiness documentation

- `CHANGELOG.md` MUST summarize `GATE-0027` through `GATE-0034` and state that
  `main` remains at `0.1.4`/`89021f0` pending human-approved release.
- `ROADMAP.md` MUST list completed checkpoints `GATE-0027`..`GATE-0034` and
  sequential specs `SPEC-021`..`SPEC-028` without reusing frozen IDs.
- `README.md` documentation map MUST link `docs/DEPLOYMENT.md`,
  `docs/ARCHITECTURE.md`, `docs/CLI.md`, `docs/THREAT-MODEL.md`, and
  `LICENSING.md`.

## 4. Adversarial analysis

- **A1 — Privilege escalation in cluster manifests.** Stopping property:
  static inspection/test asserts non-root 65532, read-only root FS,
  drop ALL, no privilege escalation, seccomp RuntimeDefault, and 30s grace.
- **A2 — Unrestricted network exposure.** Stopping property: NetworkPolicy
  selects Rail pods, declares Ingress+Egress, limits ingress to HTTP/metrics
  ports, and egress to DNS/443.
- **A3 — SDK divergence on shared vectors.** Stopping property: conformance
  scripts fail on first mismatching test; phase1/phase4 tests assert exact
  digests, decisions, and scrub outputs in Go, Rust, Node.js, and Python.
- **A4 — Fail-open authorization in Envoy.** Stopping property:
  `failure_mode_allow: false` and bounded request body in the template.
- **A5 — Documentation claims a release that did not happen.** Stopping
  property: CHANGELOG/ROADMAP/README explicitly mark `v0.2.0` as candidate and
  `main` as untouched at `89021f0`.

## 5. Acceptance evidence

- Static manifest assertions and `release-check license` (SPDX headers on
  YAML/scripts and all new code).
- `scripts/conformance.ps1` (and `scripts/conformance.sh` in bash) pass with
  Go, Rust, Node.js, and Python vector tests.
- Full Go `-race` suites, Rust/Node/Python tests, `release-check package`,
  `tools/blackbox/gateway_seal.sh`, and `rail-gate verify-range`.
- Ledger `GATE-0034` / `RESULT-034` with manifest hash and SSH-signed commit.
