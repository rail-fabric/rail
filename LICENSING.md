# Rail Licensing

**Effective: 2026-12-26 (Rail v1.0.0) — Canonical Dual-License Boundaries.**

This file summarizes `specs/SPEC-004.md` section 3.

## Matrix

| Path | SPDX identifier | Why |
|---|---|---|
| `core/**` | `AGPL-3.0-only` | Secret custodian, decision kernel, durable WAL, egress pipeline, witness coordinator, and benchmarks. Network use of modified versions requires source disclosure, preventing closed SaaS wrapping without a commercial license. |
| `cmd/rail/**` | `Apache-2.0` | Unified `rail` CLI source (`init`, `serve`, `exec`, `approve`, `verify`, `proof`, `policy`, `platforms`, `selftest`). The combined binary that links AGPL-3.0-only core code is distributed as `AGPL-3.0-only`. |
| `specs/**` | `Apache-2.0` | Wire formats and specifications for independent implementation. |
| `tools/**` | `Apache-2.0` | Gatekeeper and release verification utilities. |
| `packages/rust/**` | `Apache-2.0` | Rust wire-format, verification, and SDK packages. |
| `packages/npm/**` | `Apache-2.0` | JavaScript/TypeScript wire-format and SDK packages. |
| `packages/python/**` | `Apache-2.0` | Stdlib-only Python agent adapter and tests. |
| `.github/**`, documentation | `Apache-2.0` | Governance, CI, and documentation. |

Canonical texts are `LICENSE` (AGPL-3.0-only), `LICENSE-APACHE-2.0`
(Apache-2.0), and `LICENSES/`. Package distributions include `LICENSE` and
`NOTICE`.

## Boundaries

- **Process, IPC, and network:** independent implementations that exchange
  canonical wire formats with the core are separate works. The specifications
  and permissive client packages remain Apache-2.0.
- **Linking, embedding, FFI, Wasm:** a combined work that links or embeds the
  AGPL core must comply with AGPL-3.0-only unless it obtains a commercial
  license.
- **No relicensing:** Apache-2.0 files stay Apache-2.0; AGPL files stay
  AGPL-3.0-only. Notices and license texts must be retained.

## Contributing

Every commit needs a DCO `Signed-off-by` trailer matching the author email.
Commits touching `core/**` also need `Rail-CLA: v1`, accepting `CLA.md`.
See `CONTRIBUTING.md`.

## Commercial licensing

The copyright holder may offer `core/**` under separate commercial terms. The
CLA grants the rights needed for that dual offering. Contact the maintainers
through the repository governance channel for commercial terms; no terms are
offered by this file.
