// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//! Deterministic ActionEnvelope construction and parsing (SPEC-002 §3.1).

use crate::SdkError;
use crate::sha256::sha256;

pub const ENVELOPE_HEADER_SIZE: usize = 144;
pub const MAX_ENVELOPE_SIZE: usize = 4096;
pub const MAX_PAYLOAD_SIZE: usize = 3952;

pub const OPCODE_AUTHORIZE_MUTATION: u8 = 1;
pub const OPCODE_AUTHORIZE_READ: u8 = 2;
pub const OPCODE_ESCROW_RELEASE: u8 = 3;
pub const REQUEST_FLAG_ESCROW_REQUIRED: u16 = 0x0001;

const MAGIC: &[u8; 8] = b"RAILACT1";
const ACTION_PREFIX: &[u8] = b"RAIL-ACTION-V1";

/// SHA-256("RAIL-ACTION-V1" || envelope bytes).
pub fn action_digest(envelope: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(ACTION_PREFIX.len() + envelope.len());
    buf.extend_from_slice(ACTION_PREFIX);
    buf.extend_from_slice(envelope);
    sha256(&buf)
}

/// Parsed, validated ActionEnvelope view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub opcode: u8,
    pub flags: u16,
    pub payload_len: u32,
    pub policy_epoch: u64,
    pub fencing_token: u64,
    pub sequence: u64,
    pub amount_minor: i64,
    pub workload_id: [u8; 16],
    pub resource_id: u64,
    pub idempotency_key: [u8; 16],
    pub request_digest: [u8; 32],
    pub payload: Vec<u8>,
    pub total_len: u32,
}

fn err(code: &'static str, detail: &str) -> SdkError {
    SdkError::new(code, detail)
}

fn u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn u64_le(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(a)
}

/// Builds a canonical ActionEnvelope matching SPEC-002 byte-for-byte.
#[allow(clippy::too_many_arguments)]
pub fn build_envelope(
    opcode: u8,
    flags: u16,
    policy_epoch: u64,
    fencing_token: u64,
    sequence: u64,
    amount_minor: i64,
    workload_id: [u8; 16],
    resource_id: u64,
    idempotency_key: [u8; 16],
    payload: &[u8],
) -> Result<Vec<u8>, SdkError> {
    if payload.len() > MAX_PAYLOAD_SIZE {
        return Err(err("MALFORMED", "payload too large"));
    }
    if !(1..=3).contains(&opcode) {
        return Err(err("MALFORMED", "unknown opcode"));
    }
    if flags & !REQUEST_FLAG_ESCROW_REQUIRED != 0 {
        return Err(err("MALFORMED", "unknown flag"));
    }
    if fencing_token != 0 && opcode != OPCODE_ESCROW_RELEASE {
        return Err(err("MALFORMED", "fencing token must be zero"));
    }
    if (opcode == OPCODE_AUTHORIZE_MUTATION || opcode == OPCODE_ESCROW_RELEASE) && amount_minor < 0
    {
        return Err(err("MALFORMED", "negative amount"));
    }
    let total = ENVELOPE_HEADER_SIZE + payload.len();
    if total > MAX_ENVELOPE_SIZE {
        return Err(err("MALFORMED", "envelope too large"));
    }
    let mut out = vec![0u8; total];
    out[0..8].copy_from_slice(MAGIC);
    out[8] = 1;
    out[9] = 1;
    out[12..16].copy_from_slice(&(total as u32).to_le_bytes());
    out[16] = 1;
    out[17] = opcode;
    out[18..20].copy_from_slice(&flags.to_le_bytes());
    out[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    out[24..32].copy_from_slice(&policy_epoch.to_le_bytes());
    out[32..40].copy_from_slice(&fencing_token.to_le_bytes());
    out[40..48].copy_from_slice(&sequence.to_le_bytes());
    out[48..56].copy_from_slice(&(amount_minor as u64).to_le_bytes());
    out[56..72].copy_from_slice(&workload_id);
    out[72..80].copy_from_slice(&resource_id.to_le_bytes());
    out[80..96].copy_from_slice(&idempotency_key);
    let digest = sha256(payload);
    out[96..128].copy_from_slice(&digest);
    out[144..].copy_from_slice(payload);
    Ok(out)
}

/// Strictly parses and validates an ActionEnvelope.
pub fn parse_envelope(b: &[u8]) -> Result<Envelope, SdkError> {
    if b.len() > MAX_ENVELOPE_SIZE {
        return Err(err("ENVELOPE_TOO_LARGE", "envelope too large"));
    }
    if b.len() < 16 {
        return Err(err("MALFORMED", "short envelope"));
    }
    if &b[0..8] != MAGIC {
        return Err(err("MALFORMED", "magic"));
    }
    if b[8] != 1 {
        return Err(err("UNKNOWN_VERSION", "version"));
    }
    if b[9] != 1 {
        return Err(err("UNKNOWN_KIND", "kind"));
    }
    if u16_le(b, 10) != 0 {
        return Err(err("UNKNOWN_FLAG", "header flags"));
    }
    let total_len = u32_le(b, 12);
    if total_len as usize > MAX_ENVELOPE_SIZE {
        return Err(err("ENVELOPE_TOO_LARGE", "total length"));
    }
    if total_len as usize != b.len() {
        return Err(err("MALFORMED", "total length mismatch"));
    }
    if b.len() < ENVELOPE_HEADER_SIZE {
        return Err(err("MALFORMED", "short header"));
    }
    if b[16] != 1 {
        return Err(err("UNKNOWN_VERSION", "body version"));
    }
    let opcode = b[17];
    if !(1..=3).contains(&opcode) {
        return Err(err("UNKNOWN_OPCODE", "opcode"));
    }
    let flags = u16_le(b, 18);
    if flags & !REQUEST_FLAG_ESCROW_REQUIRED != 0 {
        return Err(err("UNKNOWN_FLAG", "request flags"));
    }
    let payload_len = u32_le(b, 20);
    if payload_len as usize > MAX_PAYLOAD_SIZE {
        return Err(err("PAYLOAD_TOO_LARGE", "payload length"));
    }
    if payload_len as usize != b.len() - ENVELOPE_HEADER_SIZE {
        return Err(err("MALFORMED", "payload length mismatch"));
    }
    if b[128..144].iter().any(|&c| c != 0) {
        return Err(err("RESERVED_NONZERO", "reserved bytes"));
    }
    let fencing_token = u64_le(b, 32);
    if fencing_token != 0 && opcode != OPCODE_ESCROW_RELEASE {
        return Err(err("MALFORMED", "fencing token must be zero"));
    }
    let amount_minor = i64::from_le_bytes(b[48..56].try_into().unwrap_or([0u8; 8]));
    if (opcode == OPCODE_AUTHORIZE_MUTATION || opcode == OPCODE_ESCROW_RELEASE) && amount_minor < 0
    {
        return Err(err("AMOUNT_INVALID", "negative amount"));
    }
    let payload = &b[ENVELOPE_HEADER_SIZE..];
    let digest = sha256(payload);
    if digest != b[96..128] {
        return Err(err("REQUEST_DIGEST_MISMATCH", "payload digest"));
    }
    let mut workload_id = [0u8; 16];
    workload_id.copy_from_slice(&b[56..72]);
    let mut idempotency_key = [0u8; 16];
    idempotency_key.copy_from_slice(&b[80..96]);
    let mut request_digest = [0u8; 32];
    request_digest.copy_from_slice(&b[96..128]);
    Ok(Envelope {
        opcode,
        flags,
        payload_len,
        policy_epoch: u64_le(b, 24),
        fencing_token,
        sequence: u64_le(b, 40),
        amount_minor,
        workload_id,
        resource_id: u64_le(b, 72),
        idempotency_key,
        request_digest,
        payload: payload.to_vec(),
        total_len,
    })
}
