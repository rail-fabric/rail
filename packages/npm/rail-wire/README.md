# @rail-fabric/rail-wire

[![npm](https://img.shields.io/npm/v/@rail-fabric/rail-wire.svg?label=npm)](https://www.npmjs.com/package/@rail-fabric/rail-wire)
[![GitHub](https://img.shields.io/badge/GitHub-rail--fabric%2Frail-181717?logo=github)](https://github.com/rail-fabric/rail)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](https://github.com/rail-fabric/rail/blob/main/LICENSE-APACHE-2.0)

Part of the [Rail](https://github.com/rail-fabric/rail) ecosystem: [GitHub](https://github.com/rail-fabric/rail) · crates.io [rail-wire](https://crates.io/crates/rail-wire), [rail-verify](https://crates.io/crates/rail-verify), [rail-sdk](https://crates.io/crates/rail-sdk) ([docs.rs rail-wire](https://docs.rs/rail-wire), [rail-verify](https://docs.rs/rail-verify), [rail-sdk](https://docs.rs/rail-sdk)) · npm [@rail-fabric/rail-wire](https://www.npmjs.com/package/@rail-fabric/rail-wire), [@rail-fabric/sdk](https://www.npmjs.com/package/@rail-fabric/sdk) · licenses [AGPL-3.0-only](https://github.com/rail-fabric/rail/blob/main/LICENSE) (core) and [Apache-2.0](https://github.com/rail-fabric/rail/blob/main/LICENSE-APACHE-2.0) (packages).

Apache-2.0 wire-format library implementing the SPEC-003 durable receipt WAL
frame layout and the SPEC-007 RAILPOL2 compiled-policy arena for JavaScript
and TypeScript ecosystems.

```js
import { encodeWalFrame, decodeWalFrame } from '@rail-fabric/rail-wire';

const prev = new Uint8Array(32);
const frame = encodeWalFrame(1, prev, new TextEncoder().encode('payload'));
const decoded = decodeWalFrame(frame, 1, prev);
console.log(new TextDecoder().decode(decoded.payload));
```

The WAL codec rejects torn tails, corrupted fields, sequence gaps,
previous-hash mismatches, and payloads outside 1..4096 bytes.

```js
import { encodePolicy2, decodePolicy2, lookupPolicy2Rule } from '@rail-fabric/rail-wire';

const bytes = encodePolicy2({
  policyEpoch: 7,
  authorityEpoch: 3,
  rules: [{ resourceId: 1, allowedOps: 7, maxAmountMinor: 1000, pathPrefix: '/v1/echo' }],
});
const policy = decodePolicy2(bytes);
const rule = lookupPolicy2Rule(policy, 1);
```

The RAILPOL2 codec strictly validates magic, version, section offsets,
ascending index, rule bounds, 28-byte path prefixes, and hashes the arena as
`SHA-256("RAIL-POLICY-V2" || bytes)`; it shares a 65-rule reference fixture
with the Go and Rust implementations. Neither codec has runtime dependencies
or performs network, filesystem, or environment access.
