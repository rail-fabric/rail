# Rail Licensing

**Effective: 2026-12-26 (Rail v1.0.0) — Canonical Dual-License Boundaries.**

This file summarizes `specs/SPEC-004.md` section 3.

## Plain-English summary

**In plain English:** `core/**` is `AGPL-3.0-only`. If you modify `core/**`
and let users interact with that modified version over a network, or if you
link or embed `core/**` (including the combined `rail` binary) into something
you distribute, the AGPL applies: you must make the corresponding source
available under `AGPL-3.0-only` and keep the notices, unless you obtain a
separate commercial license from the copyright holder. Everything else in this
repository — specifications, `cmd/**` source, tools, Rust/Node/Python SDKs, and
documentation — is permissive `Apache-2.0`: you may use, modify, and
redistribute it in closed or open products with attribution, the license
notice, and the patent grant, and independent implementations that exchange
Rail wire formats over a process, IPC, or network boundary remain separate
works; merely running an unmodified `rail` binary or calling it over a
documented interface does not make your own code AGPL. Apache-2.0 components
must not import or link AGPL-3.0-only code; the `rail` CLI source is Apache-2.0
but the binary it produces links `core/**` and is therefore distributed as
`AGPL-3.0-only`.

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
