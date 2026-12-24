# @rail-fabric/rail-wire

Apache-2.0 wire-format library implementing the SPEC-003 durable receipt WAL
frame layout for JavaScript and TypeScript ecosystems.

```js
import { encodeWalFrame, decodeWalFrame } from '@rail-fabric/rail-wire';

const prev = new Uint8Array(32);
const frame = encodeWalFrame(1, prev, new TextEncoder().encode('payload'));
const decoded = decodeWalFrame(frame, 1, prev);
console.log(new TextDecoder().decode(decoded.payload));
```

The codec rejects torn tails, corrupted fields, sequence gaps, previous-hash
mismatches, and payloads outside 1..4096 bytes. It has no runtime
dependencies and performs no network, filesystem, or environment access.
