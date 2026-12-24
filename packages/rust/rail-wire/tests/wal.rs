// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

use rail_wire::{
    WAL_FRAME_HEADER_SIZE, WAL_FRAME_TRAILER_SIZE, WAL_MAX_PAYLOAD, WireError, decode_wal_frame,
    encode_wal_frame,
};

fn prev(seed: u8) -> [u8; 32] {
    [seed; 32]
}

#[test]
fn round_trip_and_layout() {
    let frame = encode_wal_frame(7, &prev(0x11), b"rail-wire").expect("encode");
    assert_eq!(&frame[0..8], b"RAILWAL1");
    assert_eq!(frame[8], 1);
    assert_eq!(frame[9], 1);
    assert_eq!(
        frame.len(),
        WAL_FRAME_HEADER_SIZE + 9 + WAL_FRAME_TRAILER_SIZE
    );
    assert_eq!(
        u32::from_le_bytes(frame[12..16].try_into().unwrap()) as usize,
        frame.len()
    );
    assert_eq!(u64::from_le_bytes(frame[16..24].try_into().unwrap()), 7);
    let decoded = decode_wal_frame(&frame, 7, &prev(0x11)).expect("decode");
    assert_eq!(decoded.sequence, 7);
    assert_eq!(decoded.prev_hash, prev(0x11));
    assert_eq!(decoded.payload, b"rail-wire");
    assert_eq!(decoded.frame_hash.len(), 32);
}

#[test]
fn rejects_every_tamper() {
    let base = encode_wal_frame(1, &prev(0), b"payload").expect("encode");
    let positions = [0usize, 8, 9, 10, 12, 16, 24, 56, 60, 64, base.len() - 1];
    for pos in positions {
        let mut bad = base.clone();
        bad[pos] ^= 0x01;
        assert!(
            decode_wal_frame(&bad, 1, &prev(0)).is_err(),
            "position {pos}"
        );
    }
}

#[test]
fn torn_and_chain_rules() {
    let base = encode_wal_frame(1, &prev(0), b"payload").expect("encode");
    assert_eq!(
        decode_wal_frame(&base[..10], 1, &prev(0)),
        Err(WireError::TornTail)
    );
    assert_eq!(
        decode_wal_frame(&base[..base.len() - 1], 1, &prev(0)),
        Err(WireError::TornTail)
    );
    assert!(matches!(
        decode_wal_frame(&base, 2, &prev(0)),
        Err(WireError::Corrupt("sequence"))
    ));
    assert!(matches!(
        decode_wal_frame(&base, 1, &prev(1)),
        Err(WireError::Corrupt("previous hash"))
    ));
}

#[test]
fn bounds_and_reserved() {
    assert!(encode_wal_frame(0, &prev(0), b"x").is_err());
    assert!(encode_wal_frame(1, &prev(0), b"").is_err());
    assert!(encode_wal_frame(1, &prev(0), &vec![0u8; WAL_MAX_PAYLOAD + 1]).is_err());
    let mut base = encode_wal_frame(1, &prev(0), b"x").expect("encode");
    base[10] = 1;
    assert!(matches!(
        decode_wal_frame(&base, 1, &prev(0)),
        Err(WireError::Corrupt("flags"))
    ));
    let mut base = encode_wal_frame(1, &prev(0), b"x").expect("encode");
    base[60] = 1;
    assert!(matches!(
        decode_wal_frame(&base, 1, &prev(0)),
        Err(WireError::Corrupt("reserved"))
    ));
}
