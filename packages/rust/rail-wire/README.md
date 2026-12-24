# rail-wire

Apache-2.0 wire-format library implementing the SPEC-003 durable receipt WAL
frame layout for Rust ecosystems.

```rust
use rail_wire::{decode_wal_frame, encode_wal_frame};

let prev = [0u8; 32];
let frame = encode_wal_frame(1, &prev, b"payload")?;
let decoded = decode_wal_frame(&frame, 1, &prev)?;
assert_eq!(decoded.payload, b"payload");
# Ok::<(), rail_wire::WireError>(())
```

The codec rejects torn tails, corrupted fields, sequence gaps, previous-hash
mismatches, and payloads outside 1..4096 bytes. It performs no network,
filesystem, or environment access. The crate forbids unsafe code.
