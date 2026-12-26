# @rail-fabric/rail-wire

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
