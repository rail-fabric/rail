// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//! RAILCIP1 custodian IPC frames and Unix-socket client (SPEC-003 §3.5,
//! SPEC-005, SPEC-006 §3.6). One request per connection with a 4-byte
//! big-endian length prefix. Non-Unix targets return `SDK_UNSUPPORTED`.

use std::time::Duration;

use crate::SdkError;

pub const FRAME_MAGIC: &[u8; 8] = b"RAILCIP1";
pub const FRAME_VERSION: u8 = 1;
pub const FRAME_KIND_REQUEST: u8 = 1;
pub const FRAME_KIND_RESPONSE: u8 = 2;
pub const FRAME_HEADER_SIZE: usize = 64;
pub const FRAME_MAX_BYTES: usize = 65536;
pub const FRAME_MAX_PAYLOAD: usize = FRAME_MAX_BYTES - FRAME_HEADER_SIZE;

pub const OP_CHALLENGE: u8 = 1;
pub const OP_ISSUE_LEASE: u8 = 2;
pub const OP_JIT_CALL: u8 = 3;
pub const OP_ROTATE_SECRET: u8 = 4;
pub const OP_HEALTH: u8 = 5;

pub const STATUS_OK: u16 = 0;
pub const STATUS_DENIED: u16 = 1;

pub const SECRET_LEASE_SIZE: usize = 192;
pub const EGRESS_REQUEST_HEADER_SIZE: usize = 128;
pub const EGRESS_RESPONSE_HEADER_SIZE: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodianFrame {
    pub kind: u8,
    pub op: u8,
    pub request_id: u64,
    pub reason: u16,
    pub status: u16,
    pub workload_id: [u8; 16],
    pub payload: Vec<u8>,
}

fn err(detail: &'static str) -> SdkError {
    SdkError::new("MALFORMED", detail)
}

fn is_zero16(b: &[u8; 16]) -> bool {
    b.iter().all(|&c| c == 0)
}

fn validate_frame(f: &CustodianFrame) -> Result<(), SdkError> {
    if f.kind != FRAME_KIND_REQUEST && f.kind != FRAME_KIND_RESPONSE {
        return Err(err("custodian frame kind"));
    }
    if !(OP_CHALLENGE..=OP_HEALTH).contains(&f.op) {
        return Err(err("custodian frame op"));
    }
    if f.payload.len() > FRAME_MAX_PAYLOAD {
        return Err(err("custodian frame payload length"));
    }
    if f.kind == FRAME_KIND_REQUEST {
        if f.reason != 0 || f.status != 0 {
            return Err(err("custodian request reason or status"));
        }
    } else {
        if f.status != STATUS_OK && f.status != STATUS_DENIED {
            return Err(err("custodian response status"));
        }
        if f.status == STATUS_OK && f.reason != 0 {
            return Err(err("custodian response ok reason"));
        }
        if f.status == STATUS_DENIED && (f.reason == 0 || !f.payload.is_empty()) {
            return Err(err("custodian denied response"));
        }
    }
    if f.op != OP_HEALTH && is_zero16(&f.workload_id) {
        return Err(err("custodian workload id"));
    }
    if f.kind == FRAME_KIND_REQUEST {
        match f.op {
            OP_CHALLENGE | OP_HEALTH => {
                if !f.payload.is_empty() {
                    return Err(err("custodian empty payload op"));
                }
            }
            OP_ISSUE_LEASE => {
                if f.payload.len() != 252 {
                    return Err(err("custodian issue lease payload length"));
                }
            }
            OP_JIT_CALL => {
                if f.payload.len() < SECRET_LEASE_SIZE + EGRESS_REQUEST_HEADER_SIZE {
                    return Err(err("custodian jit call payload length"));
                }
            }
            OP_ROTATE_SECRET => {
                if f.payload.len() < 23 {
                    return Err(err("custodian rotate payload length"));
                }
            }
            _ => {}
        }
    } else if f.status == STATUS_OK {
        match f.op {
            OP_CHALLENGE => {
                if f.payload.len() != 24 {
                    return Err(err("custodian challenge response length"));
                }
            }
            OP_ISSUE_LEASE => {
                if f.payload.len() != SECRET_LEASE_SIZE {
                    return Err(err("custodian lease response length"));
                }
            }
            OP_JIT_CALL => {
                if f.payload.len() < EGRESS_RESPONSE_HEADER_SIZE {
                    return Err(err("custodian jit response length"));
                }
            }
            OP_ROTATE_SECRET => {
                if !f.payload.is_empty() {
                    return Err(err("custodian rotate response length"));
                }
            }
            OP_HEALTH => {
                if f.payload.len() != 8 {
                    return Err(err("custodian health response length"));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Encodes a validated RAILCIP1 frame.
pub fn encode_frame(f: &CustodianFrame) -> Result<Vec<u8>, SdkError> {
    validate_frame(f)?;
    let total = FRAME_HEADER_SIZE + f.payload.len();
    let mut out = vec![0u8; total];
    out[0..8].copy_from_slice(FRAME_MAGIC);
    out[8] = FRAME_VERSION;
    out[9] = f.kind;
    out[10] = f.op;
    out[12..16].copy_from_slice(&(total as u32).to_le_bytes());
    out[16..24].copy_from_slice(&f.request_id.to_le_bytes());
    out[24..26].copy_from_slice(&f.reason.to_le_bytes());
    out[26..28].copy_from_slice(&f.status.to_le_bytes());
    out[28..32].copy_from_slice(&(f.payload.len() as u32).to_le_bytes());
    out[32..48].copy_from_slice(&f.workload_id);
    out[FRAME_HEADER_SIZE..].copy_from_slice(&f.payload);
    Ok(out)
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

/// Decodes and validates a RAILCIP1 frame.
pub fn decode_frame(b: &[u8]) -> Result<CustodianFrame, SdkError> {
    if b.len() < FRAME_HEADER_SIZE || b.len() > FRAME_MAX_BYTES {
        return Err(err("custodian frame length"));
    }
    if &b[0..8] != FRAME_MAGIC || b[8] != FRAME_VERSION {
        return Err(err("custodian frame magic or version"));
    }
    if b[11] != 0 {
        return Err(err("custodian frame flags"));
    }
    if b[48..64].iter().any(|&c| c != 0) {
        return Err(err("custodian frame reserved"));
    }
    if u32_le(b, 12) as usize != b.len() {
        return Err(err("custodian frame total length"));
    }
    let payload_len = u32_le(b, 28) as usize;
    if payload_len != b.len() - FRAME_HEADER_SIZE {
        return Err(err("custodian frame payload length"));
    }
    let mut workload_id = [0u8; 16];
    workload_id.copy_from_slice(&b[32..48]);
    let f = CustodianFrame {
        kind: b[9],
        op: b[10],
        request_id: u64_le(b, 16),
        reason: u16_le(b, 24),
        status: u16_le(b, 26),
        workload_id,
        payload: b[FRAME_HEADER_SIZE..].to_vec(),
    };
    validate_frame(&f)?;
    Ok(f)
}

#[cfg(unix)]
pub fn round_trip(socket_path: &str, frame: &[u8], timeout: Duration) -> Result<Vec<u8>, SdkError> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    if frame.is_empty() || frame.len() > FRAME_MAX_BYTES {
        return Err(SdkError::new(
            "IPC_FRAME_INVALID",
            "frame length out of range",
        ));
    }
    let mut stream = UnixStream::connect(socket_path)
        .map_err(|_| SdkError::new("IPC_IO", "custodian socket connect failed"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|_| SdkError::new("IPC_IO", "custodian socket timeout setup failed"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|_| SdkError::new("IPC_IO", "custodian socket timeout setup failed"))?;
    let mut request = Vec::with_capacity(4 + frame.len());
    request.extend_from_slice(&(frame.len() as u32).to_be_bytes());
    request.extend_from_slice(frame);
    stream.write_all(&request).map_err(map_io_error)?;
    stream.flush().map_err(map_io_error)?;
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).map_err(map_io_error)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len < 1 || len > FRAME_MAX_BYTES {
        return Err(SdkError::new(
            "IPC_FRAME_INVALID",
            "frame length prefix out of range",
        ));
    }
    let mut response = vec![0u8; len];
    stream.read_exact(&mut response).map_err(map_io_error)?;
    Ok(response)
}

#[cfg(unix)]
fn map_io_error(e: std::io::Error) -> SdkError {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => {
            SdkError::new("IPC_TIMEOUT", "custodian call timed out")
        }
        ErrorKind::UnexpectedEof => {
            SdkError::new("IPC_CLOSED", "connection closed before response")
        }
        _ => SdkError::new("IPC_IO", "custodian socket error"),
    }
}

#[cfg(not(unix))]
pub fn round_trip(
    _socket_path: &str,
    _frame: &[u8],
    _timeout: Duration,
) -> Result<Vec<u8>, SdkError> {
    Err(SdkError::new(
        "SDK_UNSUPPORTED",
        "custodian IPC requires a Unix socket",
    ))
}
