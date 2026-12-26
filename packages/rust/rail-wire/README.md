# rail-wire

[![crates.io](https://img.shields.io/crates/v/rail-wire.svg?label=crates.io)](https://crates.io/crates/rail-wire)
[![docs.rs](https://img.shields.io/docsrs/rail-wire?label=docs.rs)](https://docs.rs/rail-wire)
[![GitHub](https://img.shields.io/badge/GitHub-rail--fabric%2Frail-181717?logo=github)](https://github.com/rail-fabric/rail)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](https://github.com/rail-fabric/rail/blob/main/LICENSE-APACHE-2.0)

Part of the [Rail](https://github.com/rail-fabric/rail) ecosystem: [GitHub](https://github.com/rail-fabric/rail) · crates.io [rail-wire](https://crates.io/crates/rail-wire), [rail-verify](https://crates.io/crates/rail-verify), [rail-sdk](https://crates.io/crates/rail-sdk) ([docs.rs rail-wire](https://docs.rs/rail-wire), [rail-verify](https://docs.rs/rail-verify), [rail-sdk](https://docs.rs/rail-sdk)) · npm [@rail-fabric/rail-wire](https://www.npmjs.com/package/@rail-fabric/rail-wire), [@rail-fabric/sdk](https://www.npmjs.com/package/@rail-fabric/sdk) · licenses [AGPL-3.0-only](https://github.com/rail-fabric/rail/blob/main/LICENSE) (core) and [Apache-2.0](https://github.com/rail-fabric/rail/blob/main/LICENSE-APACHE-2.0) (packages).

Apache-2.0 wire-format library implementing the SPEC-003 durable receipt WAL
frame layout and the SPEC-007 RAILPOL2 compiled-policy arena for Rust
ecosystems. It has one cryptographic dependency (`sha2`).

```rust
use rail_wire::{decode_wal_frame, encode_wal_frame};

let prev = [0u8; 32];
let frame = encode_wal_frame(1, &prev, b"payload")?;
let decoded = decode_wal_frame(&frame, 1, &prev)?;
assert_eq!(decoded.payload, b"payload");
# Ok::<(), rail_wire::WireError>(())
```

The WAL codec rejects torn tails, corrupted fields, sequence gaps,
previous-hash mismatches, and payloads outside 1..4096 bytes.

```rust
use rail_wire::{decode_policy2, encode_policy2, lookup_policy2_rule, PolicyRule2};

let mut rule = PolicyRule2::new(1);
rule.allowed_ops = 7;
rule.max_amount_minor = 1000;
rule.path_prefix = "/v1/echo".to_string();
let bytes = encode_policy2(7, 3, 0, 5000, 900_000, 0, &[rule])?;
let policy = decode_policy2(&bytes)?;
assert!(lookup_policy2_rule(&policy, 1).is_some());
# Ok::<(), rail_wire::WireError>(())
```

The RAILPOL2 codec strictly validates magic, version, section offsets,
ascending index, rule bounds, 28-byte path prefixes, and hashes the arena as
`SHA-256("RAIL-POLICY-V2" || bytes)`; it shares a 65-rule reference fixture
with the Go and Node.js implementations. Neither codec performs network,
filesystem, or environment access. The crate forbids unsafe code.
