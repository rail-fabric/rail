# rail-wire

Apache-2.0 wire-format library implementing the SPEC-003 durable receipt WAL
frame layout and the SPEC-007 RAILPOL2 compiled-policy arena for Rust
ecosystems.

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
