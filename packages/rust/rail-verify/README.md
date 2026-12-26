# rail-verify

[![crates.io](https://img.shields.io/crates/v/rail-verify.svg?label=crates.io)](https://crates.io/crates/rail-verify)
[![docs.rs](https://img.shields.io/docsrs/rail-verify?label=docs.rs)](https://docs.rs/rail-verify)
[![GitHub](https://img.shields.io/badge/GitHub-rail--fabric%2Frail-181717?logo=github)](https://github.com/rail-fabric/rail)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](https://github.com/rail-fabric/rail/blob/main/LICENSE-APACHE-2.0)

Part of the [Rail](https://github.com/rail-fabric/rail) ecosystem: [GitHub](https://github.com/rail-fabric/rail) · crates.io [rail-wire](https://crates.io/crates/rail-wire), [rail-verify](https://crates.io/crates/rail-verify), [rail-sdk](https://crates.io/crates/rail-sdk) ([docs.rs rail-wire](https://docs.rs/rail-wire), [rail-verify](https://docs.rs/rail-verify), [rail-sdk](https://docs.rs/rail-sdk)) · npm [@rail-fabric/rail-wire](https://www.npmjs.com/package/@rail-fabric/rail-wire), [@rail-fabric/sdk](https://www.npmjs.com/package/@rail-fabric/sdk) · licenses [AGPL-3.0-only](https://github.com/rail-fabric/rail/blob/main/LICENSE) (core) and [Apache-2.0](https://github.com/rail-fabric/rail/blob/main/LICENSE-APACHE-2.0) (packages).

Apache-2.0 verification SDK for Rail (SPEC-005) with three minimal
cryptographic dependencies (`sha2`, `ed25519-dalek`, `ml-dsa`). It builds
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

The crate verifies SHA-256, SHA-512, Ed25519, and ML-DSA-65 in pure Rust, forbids
unsafe code, and uses only the three pinned cryptographic dependencies above. It
performs no network, filesystem, or environment access. Every parser enforces strict canonical CBOR
and hard size caps, and rejects trailing bytes.
