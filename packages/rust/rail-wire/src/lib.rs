// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Strict wire-format codec for Rail durable receipt WAL frames.
//!
//! The layout is frozen by SPEC-003 section 3.1: an 8-byte magic, version,
//! kind, flags, total frame length, 1-based sequence, previous frame hash,
//! payload length, reserved bytes, a 1..4096 byte payload, and a 32-byte
//! SHA-256 trailer over `RAIL-WAL-FRAME-V1 || header || payload`.

use sha2::{Digest, Sha256};
use std::fmt;

pub const WAL_FRAME_MAGIC: &[u8; 8] = b"RAILWAL1";
pub const WAL_FRAME_VERSION: u8 = 1;
pub const WAL_FRAME_KIND_RECEIPT: u8 = 1;
pub const WAL_FRAME_HEADER_SIZE: usize = 64;
pub const WAL_FRAME_TRAILER_SIZE: usize = 32;
pub const WAL_MAX_PAYLOAD: usize = 4096;
pub const WAL_MAX_FRAME: usize = WAL_FRAME_HEADER_SIZE + WAL_MAX_PAYLOAD + WAL_FRAME_TRAILER_SIZE;
pub const WAL_FRAME_DOMAIN: &[u8] = b"RAIL-WAL-FRAME-V1";

pub mod policy2;
pub use policy2::{
    CompiledPolicy2, POLICY2_DEFAULT_LEASE_TTL, POLICY2_DEFAULT_MAX_ESCROW, POLICY2_HARD_CAP_BYTES,
    POLICY2_HEADER_SIZE, POLICY2_INDEX_SIZE, POLICY2_MAX_ESCROW, POLICY2_MAX_LEASE_TTL,
    POLICY2_MAX_PATH_BYTES, POLICY2_MAX_RULES, POLICY2_MAX_STREAM_BODY,
    POLICY2_RULE_FLAG_REQUIRE_ESCROW, POLICY2_RULE_SIZE, Policy2IndexEntry, PolicyRule2,
    decode_policy2, encode_policy2, lookup_policy2_rule, policy2_hash,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    TornTail,
    Corrupt(&'static str),
    InvalidArgument(&'static str),
    Malformed(&'static str),
    ResourceExhausted(&'static str),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::TornTail => write!(f, "WAL_TORN_TAIL"),
            WireError::Corrupt(reason) => write!(f, "WAL_CORRUPT: {reason}"),
            WireError::InvalidArgument(reason) => write!(f, "INVALID_ARGUMENT: {reason}"),
            WireError::Malformed(reason) => write!(f, "MALFORMED: {reason}"),
            WireError::ResourceExhausted(reason) => write!(f, "RESOURCE_EXHAUSTED: {reason}"),
        }
    }
}

impl std::error::Error for WireError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedFrame {
    pub sequence: u64,
    pub prev_hash: [u8; 32],
    pub payload: Vec<u8>,
    pub frame_hash: [u8; 32],
}

fn frame_hash(header: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(WAL_FRAME_DOMAIN);
    hasher.update(header);
    hasher.update(payload);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn u32_le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn u64_le(bytes: &[u8]) -> u64 {
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

/// Encode one canonical WAL frame. Sequence must be non-zero and the payload
/// must be between 1 and 4096 bytes.
pub fn encode_wal_frame(
    sequence: u64,
    prev_hash: &[u8; 32],
    payload: &[u8],
) -> Result<Vec<u8>, WireError> {
    if sequence == 0 {
        return Err(WireError::InvalidArgument("sequence must be non-zero"));
    }
    if payload.is_empty() || payload.len() > WAL_MAX_PAYLOAD {
        return Err(WireError::InvalidArgument("payload length out of bounds"));
    }
    let frame_len = WAL_FRAME_HEADER_SIZE + payload.len() + WAL_FRAME_TRAILER_SIZE;
    let mut header = [0u8; WAL_FRAME_HEADER_SIZE];
    header[0..8].copy_from_slice(WAL_FRAME_MAGIC);
    header[8] = WAL_FRAME_VERSION;
    header[9] = WAL_FRAME_KIND_RECEIPT;
    header[10..12].copy_from_slice(&0u16.to_le_bytes());
    header[12..16].copy_from_slice(&(frame_len as u32).to_le_bytes());
    header[16..24].copy_from_slice(&sequence.to_le_bytes());
    header[24..56].copy_from_slice(prev_hash);
    header[56..60].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    header[60..64].copy_from_slice(&0u32.to_le_bytes());
    let trailer = frame_hash(&header, payload);
    let mut out = Vec::with_capacity(frame_len);
    out.extend_from_slice(&header);
    out.extend_from_slice(payload);
    out.extend_from_slice(&trailer);
    Ok(out)
}

/// Strictly decode one WAL frame. Truncated frames report `TornTail`; every
/// field or trailer mismatch reports `Corrupt`.
pub fn decode_wal_frame(
    frame: &[u8],
    expected_sequence: u64,
    expected_prev: &[u8; 32],
) -> Result<DecodedFrame, WireError> {
    if expected_sequence == 0 {
        return Err(WireError::InvalidArgument(
            "expected sequence must be non-zero",
        ));
    }
    if frame.len() < WAL_FRAME_HEADER_SIZE {
        return Err(WireError::TornTail);
    }
    let header = &frame[..WAL_FRAME_HEADER_SIZE];
    if header[0..8] != *WAL_FRAME_MAGIC {
        return Err(WireError::Corrupt("magic"));
    }
    if header[8] != WAL_FRAME_VERSION {
        return Err(WireError::Corrupt("version"));
    }
    if header[9] != WAL_FRAME_KIND_RECEIPT {
        return Err(WireError::Corrupt("kind"));
    }
    if u32_le(&header[12..16]) as usize != frame.len() {
        if u32_le(&header[12..16]) as usize > frame.len() {
            return Err(WireError::TornTail);
        }
        return Err(WireError::Corrupt("frame length"));
    }
    let frame_len = u32_le(&header[12..16]) as usize;
    if frame_len > WAL_MAX_FRAME || frame_len < WAL_FRAME_HEADER_SIZE + 1 + WAL_FRAME_TRAILER_SIZE {
        return Err(WireError::Corrupt("frame length bounds"));
    }
    if u16::from_le_bytes([header[10], header[11]]) != 0 {
        return Err(WireError::Corrupt("flags"));
    }
    if u32_le(&header[60..64]) != 0 {
        return Err(WireError::Corrupt("reserved"));
    }
    let sequence = u64_le(&header[16..24]);
    if sequence != expected_sequence {
        return Err(WireError::Corrupt("sequence"));
    }
    if header[24..56] != *expected_prev {
        return Err(WireError::Corrupt("previous hash"));
    }
    let payload_len = u32_le(&header[56..60]) as usize;
    if payload_len == 0 || payload_len > WAL_MAX_PAYLOAD {
        return Err(WireError::Corrupt("payload length bounds"));
    }
    if WAL_FRAME_HEADER_SIZE + payload_len + WAL_FRAME_TRAILER_SIZE != frame_len {
        return Err(WireError::Corrupt("payload length mismatch"));
    }
    let payload = &frame[WAL_FRAME_HEADER_SIZE..WAL_FRAME_HEADER_SIZE + payload_len];
    let trailer = &frame[WAL_FRAME_HEADER_SIZE + payload_len..];
    if trailer.len() != WAL_FRAME_TRAILER_SIZE {
        return Err(WireError::Corrupt("trailer length"));
    }
    let want = frame_hash(header, payload);
    if trailer != want {
        return Err(WireError::Corrupt("frame hash"));
    }
    let mut prev_hash = [0u8; 32];
    prev_hash.copy_from_slice(&header[24..56]);
    let mut frame_hash_out = [0u8; 32];
    frame_hash_out.copy_from_slice(trailer);
    Ok(DecodedFrame {
        sequence,
        prev_hash,
        payload: payload.to_vec(),
        frame_hash: frame_hash_out,
    })
}
