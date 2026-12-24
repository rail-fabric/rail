# rail-verify

Apache-2.0 zero-dependency verification SDK for Rail (SPEC-005). It builds
deterministic ActionEnvelopes and verifies canonical receipt entries, RFC 9162
Merkle inclusion/consistency proofs, RFC 9942 COSE receipts, and 2-of-3 witness
checkpoint bundles offline.

```rust
use rail_verify::envelope::{build_envelope, parse_envelope};

let env = build_envelope(1, 0, 1, 0, 2, 600, [0x11; 16], 7, [0x22; 16], b"effect")?;
let parsed = parse_envelope(&env)?;
assert_eq!(parsed.sequence, 2);
# Ok::<(), rail_verify::SdkError>(())
```

The crate implements SHA-256, SHA-512, and Ed25519 verification in pure Rust,
forbids unsafe code, and has no external dependencies. It performs no network,
filesystem, or environment access. Every parser enforces strict canonical CBOR
and hard size caps, and rejects trailing bytes.
