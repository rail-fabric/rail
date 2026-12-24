# @rail-fabric/sdk

Apache-2.0 zero-dependency verification and custodian IPC SDK for Rail
(SPEC-005). It provides deterministic ActionEnvelope construction, canonical
receipt-entry CBOR, RFC 9162 Merkle proof verification, RFC 9942 COSE receipt
and 2-of-3 witness checkpoint verification, the SPEC-003 WAL frame codec, and
RAILCIP1 custodian frame encoding with a Unix-socket client.

```js
import {
  buildEnvelope,
  parseEnvelope,
  verifyInclusionReceipt,
} from '@rail-fabric/sdk';

const env = buildEnvelope(1, 0, 1n, 0n, 2n, 600n, new Uint8Array(16).fill(0x11), 7n, new Uint8Array(16).fill(0x22), new TextEncoder().encode('effect'));
const parsed = parseEnvelope(env);
console.log(parsed.sequence); // 2n
```

All verification functions are pure and deterministic. Ed25519 verification
uses `node:crypto`; the custodian client uses `node:net`. There are no runtime
dependencies, no network access, no wall-clock dependence in verification, and
no automatic JIT retry on timeout.
