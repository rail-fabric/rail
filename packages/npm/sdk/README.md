# @rail-fabric/sdk

[![npm](https://img.shields.io/npm/v/@rail-fabric/sdk.svg?label=npm)](https://www.npmjs.com/package/@rail-fabric/sdk)
[![GitHub](https://img.shields.io/badge/GitHub-rail--fabric%2Frail-181717?logo=github)](https://github.com/rail-fabric/rail)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](https://github.com/rail-fabric/rail/blob/main/LICENSE-APACHE-2.0)

Part of the [Rail](https://github.com/rail-fabric/rail) ecosystem: [GitHub](https://github.com/rail-fabric/rail) · crates.io [rail-wire](https://crates.io/crates/rail-wire), [rail-verify](https://crates.io/crates/rail-verify), [rail-sdk](https://crates.io/crates/rail-sdk) ([docs.rs rail-wire](https://docs.rs/rail-wire), [rail-verify](https://docs.rs/rail-verify), [rail-sdk](https://docs.rs/rail-sdk)) · npm [@rail-fabric/rail-wire](https://www.npmjs.com/package/@rail-fabric/rail-wire), [@rail-fabric/sdk](https://www.npmjs.com/package/@rail-fabric/sdk) · licenses [AGPL-3.0-only](https://github.com/rail-fabric/rail/blob/main/LICENSE) (core) and [Apache-2.0](https://github.com/rail-fabric/rail/blob/main/LICENSE-APACHE-2.0) (packages).

Apache-2.0 zero-dependency verification, custodian IPC, and ergonomic egress
SDK for Rail (SPEC-005, SPEC-006). It provides deterministic ActionEnvelope
construction, canonical receipt-entry CBOR, RFC 9162 Merkle proof
verification, RFC 9942 COSE receipt and 2-of-3 witness checkpoint
verification, the SPEC-003 WAL frame codec, RAILCIP1 custodian frame encoding
with a Unix-socket/named-pipe client, RAILJIT1/RAILRSP1 egress codecs, and the
`createRail` / `wrapTool` helpers.

## Three-line workload call

```js
import { createRail } from '@rail-fabric/sdk';

const rail = createRail({ socketPath: process.env.RAIL_IPC_SOCKET, workloadId: process.env.RAIL_WORKLOAD_ID });
const res = await rail.fetch('https://api.example.com/v1/items', { leaseToken });
console.log(res.status, new TextDecoder().decode(res.body));
```

`rail.fetch(url, init)` frames a RAILJIT1 request, sends it to the custodian
over RAILCIP1 (`JIT_CALL` with `leaseToken || egressRequest`), verifies the
RAILRSP1 response, and returns `{status, headers, body}`. `rail.call(op,
requestId, payload)` exposes the raw custodian ops and maps denials to
`SdkError` with `code = reasonName(reason)` and `reasonCode`. Errors never
carry the lease token, headers, or body.

## Drop-in MCP / tool-call wrapper

```js
import { wrapTool } from '@rail-fabric/sdk';

const readFile = wrapTool('read_file', async ({ path }) => readText(path), { workloadId, resourceId: 7 });
const { result, envelope, actionDigest } = await readFile({ path: 'README.md' });
```

The tool payload is deterministic: `{"tool":<name>,"arguments":<canonicalJson(args)>}`
inside a canonical RAILACT1 envelope with an auto-incrementing sequence and a
deterministic idempotency key derived from the envelope digest.

## Lower-level primitives

```js
import {
  buildEnvelope,
  parseEnvelope,
  verifyInclusionReceipt,
  encodeEgressRequest,
  decodeEgressRequest,
  canonicalJson,
  reasonName,
  REASON_NAMES,
  RAIL_EXEC_SECRET_ID,
} from '@rail-fabric/sdk';

const env = buildEnvelope(1, 0, 1n, 0n, 2n, 600n, new Uint8Array(16).fill(0x11), 7n, new Uint8Array(16).fill(0x22), new TextEncoder().encode('effect'));
const parsed = parseEnvelope(env);
console.log(parsed.sequence); // 2n
```

All verification functions are pure and deterministic. Ed25519 verification
uses `node:crypto`; the custodian client uses `node:net`. There are no runtime
dependencies, no network access, no wall-clock dependence in verification, and
no automatic JIT retry on timeout.


## Downstream clearing middleware (SPEC-009)

```js
import { verifyTrustBundle } from '@rail-fabric/sdk';
import { createClearingMiddleware, withRailClearing } from '@rail-fabric/sdk/clearing';

const trust = verifyTrustBundle(await (await fetch('https://api.example.com/.well-known/rail-trust-bundle.json')).text());
// Express/Fastify/Hono-style (mount before body parsing, or pass getBody):
app.use(createClearingMiddleware({ trust, requireEscrow: true }));
// Fetch/Web handler:
const handler = withRailClearing(async (request, clearing) => {
  return Response.json({ resource: clearing.statement.resourceId.toString() });
}, { trust });
```

`verifyClearingRequest`, `createReplayGuard`, `RailClearingError`, and the
low-level `verifyClearingReceipt` / `requestBindingDigest` / `formatContentDigest`
helpers are exported. Verification is pure and offline; no runtime dependencies
are added (ML-DSA-65 verification uses the bundled pure-JS verifier).
