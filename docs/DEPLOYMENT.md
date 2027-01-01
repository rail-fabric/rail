<!-- SPDX-FileCopyrightText: 2026 Rail Contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Rail Deployment Guide

This document covers the Kubernetes/Helm pack, Kustomize base, Envoy
integration template, operational probes, metrics, crash recovery, and audit
queries shipped for `v0.4.0` (`GATE-0050`). All manifests are examples that
must be reviewed against your cluster's admission, network, and secret
policies before production use.

## 0. Installers and workspace resolution

- Linux/macOS/Git Bash: `bash scripts/install.sh --version V` verifies
  `SHA256SUMS.txt` strictly before installing into `~/.local/bin`.
- Windows PowerShell: `powershell -ExecutionPolicy Bypass -File
  scripts/install.ps1` downloads `rail_<ver>_windows_<arch>.zip` over TLS 1.2,
  verifies SHA-256 against `SHA256SUMS.txt` (fail-closed, no skip switch), and
  installs `rail.exe` into `%USERPROFILE%\.local\bin`.
- Both installers print copy-pasteable `PATH` commands when the install
  directory is missing from `PATH`.
- `rail serve --workspace <dir> --listen 127.0.0.1:0 --json` resolves
  `<dir>/rail.workspace.json` and reports the actual bound port.

## 1. Container hardening baseline

The Deployment manifests in `deploy/helm/rail/` and `deploy/kustomize/base/`
run the gateway with:

- non-root UID/GID `65532`, `runAsNonRoot: true`, `allowPrivilegeEscalation: false`;
- `readOnlyRootFilesystem: true` with writable `emptyDir` mounts only for
  `/etc/rail/.rail` (receipts, authority state, escrow tickets, delegation
  state) and `/tmp`;
- `capabilities.drop: ["ALL"]` and `seccompProfile: RuntimeDefault`;
- `terminationGracePeriodSeconds: 30`, matching `rail serve`'s in-flight
  `SIGTERM` drain window;
- `/healthz` liveness (process alive) and `/readyz` readiness (custodian,
  active policy snapshot, witness set, and authority lease);
- a default-deny `NetworkPolicy` allowing only gateway/metrics ingress and
  DNS + HTTPS egress.

Create the workspace ConfigMap and Secret referenced by the chart
(`rail-workspace` with `rail.workspace.json` and `rail.toml`, `rail-secret`
with `rail.secret`) before installing.

## 2. Helm

```bash
kubectl create namespace rail
kubectl -n rail create configmap rail-workspace \
  --from-file=rail.workspace.json --from-file=rail.toml
kubectl -n rail create secret generic rail-secret \
  --from-file=rail.secret
helm install rail ./deploy/helm/rail -n rail \
  --set image.repository=ghcr.io/rail-fabric/rail \
  --set image.tag=0.4.0
```

Key values in `deploy/helm/rail/values.yaml`: `replicaCount`, `image.*`,
`service.httpPort` (8787), `service.metricsPort` (9090),
`workspace.configMapName`, `workspace.secretName`, `resources`, and
`networkPolicy.enabled`.

## 3. Kustomize

```bash
kubectl apply -k deploy/kustomize/base
```

The base creates the `rail` namespace resources (`rail-gateway` Deployment,
Service, and NetworkPolicy). Overlay image tags, workspace ConfigMap/Secret
names, and `allowedIngressNamespaces` with a cluster-specific overlay.

## 4. Envoy ext_authz drop-in

`deploy/envoy/ext_authz.yaml` is a template for forwarding authorization
checks to the Rail gateway sidecar with `failure_mode_allow: false` and a
64 KiB bounded request body. Adjust `rail-gateway.rail.svc.cluster.local:8787`,
the `path_prefix`, and the upstream cluster for your mesh. Rail's MCP endpoint
is JSON-RPC 2.0 (`initialize`/`tools/list`, and `tools/call` via the JSON-RPC
method and/or `Mcp-Method: tools/call` with `Mcp-Name: <tool>`); if your Envoy
deployment expects the HTTP `ext_authz` response contract rather than an MCP
call, place a small adapter in front of `/mcp` or route through the Rail
forward proxy instead. Do not set `failure_mode_allow: true`.

## 5. Telemetry, recovery, and audit

- `rail serve --metrics-addr 0.0.0.0:9090` exposes OpenMetrics at `/metrics`
  with bounded-cardinality labels only: `rail_clearing_decisions_total`
  (`decision`, `reason`), `rail_clearing_latency_seconds` histogram,
  `rail_velocity_trips_total`, `rail_escrow_pending`,
  `rail_webhook_queue_depth`, and `rail_active_leases`. No `workload_id`,
  `receipt_id`, or `url` labels are emitted.
- `rail recover --workspace /etc/rail [--dry-run] [--repair-tail] [--json]`
  inspects `.rail` WAL files, escrow tickets, and delegation state. It exits
  `1` with structured diagnostics on torn tails or checksum corruption and
  `--repair-tail` truncates only an incomplete trailing WAL frame while
  preserving every intact prior frame.
- `rail audit query --workspace /etc/rail [--since 24h] [--decision ALLOW|DENY|ESCROW] [--reason CODE] [--json]`
  filters local clearing metadata and escrow records.

## 6. Secret-echo and egress guard settings

Workspace config supports `scrub_response_secrets: true` and
`canary_tokens: ["..."]`; policy rules support `max_request_bytes`,
`allowed_content_types`, and `deny_body_patterns` (RAILPOL2 v3). Canary
tokens are non-secret sentinel values; raw custodian secrets are never copied
into the gateway heap.
