// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//! RAILJIT1 egress request and RAILRSP1 response codecs (SPEC-003 §3.6,
//! SPEC-006 §3.6). Validation mirrors `core/egress.go`.

use crate::SdkError;

pub const REQUEST_MAGIC: &[u8; 8] = b"RAILJIT1";
pub const REQUEST_VERSION: u8 = 1;
pub const REQUEST_HEADER_SIZE: usize = 128;
pub const REQUEST_MAX_BYTES: usize = 65536;
pub const RESPONSE_MAGIC: &[u8; 8] = b"RAILRSP1";
pub const RESPONSE_VERSION: u8 = 1;
pub const RESPONSE_HEADER_SIZE: usize = 32;
pub const RESPONSE_MAX_BYTES: usize = 65536;
pub const MAX_HOST_LEN: usize = 253;
pub const MAX_PATH_LEN: usize = 2048;
pub const MAX_HEADERS: usize = 64;
pub const MAX_HEADER_NAME_LEN: usize = 64;
pub const MAX_HEADER_VALUE_LEN: usize = 1024;
pub const MAX_BODY_LEN: usize = 65536;

pub const METHOD_GET: u8 = 1;
pub const METHOD_POST: u8 = 2;
pub const METHOD_PUT: u8 = 3;
pub const METHOD_PATCH: u8 = 4;
pub const METHOD_DELETE: u8 = 5;

const FORBIDDEN_REQUEST_HEADERS: &[&str] = &[
    "host",
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "te",
    "trailer",
    "upgrade",
    "proxy-connection",
];

const FORBIDDEN_RESPONSE_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "www-authenticate",
    "set-cookie",
    "proxy-connection",
    "content-length",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressHeader {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressRequest {
    pub method: u8,
    pub scheme: u8,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub headers: Vec<EgressHeader>,
    pub body: Vec<u8>,
    pub workload_id: [u8; 16],
    pub secret_id: [u8; 16],
    pub idempotency_key: [u8; 16],
    pub request_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressResponse {
    pub status: u16,
    pub headers: Vec<EgressHeader>,
    pub body: Vec<u8>,
}

fn req_err(detail: &'static str) -> SdkError {
    SdkError::new("EGRESS_REQUEST_INVALID", detail)
}

fn host_err(detail: &'static str) -> SdkError {
    SdkError::new("EGRESS_HOST_DENIED", detail)
}

fn is_zero16(b: &[u8; 16]) -> bool {
    b.iter().all(|&c| c == 0)
}

fn is_zero32(b: &[u8; 32]) -> bool {
    b.iter().all(|&c| c == 0)
}

/// Validates a lowercase RFC 1123 hostname and denies IP literals, localhost,
/// metadata endpoints, and numeric-only final labels.
pub fn validate_host(host: &str) -> Result<(), SdkError> {
    let bytes = host.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_HOST_LEN {
        return Err(req_err("host length"));
    }
    if host.contains(':') || host.contains('[') || host.contains(']') {
        return Err(host_err("host ip literal"));
    }
    for &c in bytes {
        let ok = c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-';
        if !ok {
            return Err(req_err("host character"));
        }
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(req_err("host labels"));
    }
    let labels: Vec<&str> = host.split('.').collect();
    for label in &labels {
        let lb = label.as_bytes();
        if lb.is_empty() || lb.len() > 63 {
            return Err(req_err("host label length"));
        }
        if lb[0] == b'-' || lb[lb.len() - 1] == b'-' {
            return Err(req_err("host label hyphen"));
        }
    }
    if host == "localhost"
        || host.ends_with(".localhost")
        || host == "metadata.google.internal"
        || host.ends_with(".metadata.google.internal")
    {
        return Err(host_err("host metadata or localhost"));
    }
    if let Some(last) = labels.last() {
        if !last.is_empty() && last.bytes().all(|c| c.is_ascii_digit()) {
            return Err(host_err("host numeric literal"));
        }
    }
    Ok(())
}

/// Validates a request path: 1..2048 bytes, leading '/', printable ASCII
/// without '#', '\\', or '%', and no ".." segment.
pub fn validate_path(path: &str) -> Result<(), SdkError> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PATH_LEN || bytes[0] != b'/' {
        return Err(req_err("path"));
    }
    for &c in bytes {
        if !(0x21..=0x7e).contains(&c) || c == b'#' || c == b'\\' || c == b'%' {
            return Err(req_err("path"));
        }
    }
    if path.split('/').any(|seg| seg == "..") {
        return Err(req_err("path"));
    }
    Ok(())
}

fn valid_header_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_HEADER_NAME_LEN {
        return false;
    }
    bytes
        .iter()
        .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

fn valid_header_value(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() > MAX_HEADER_VALUE_LEN {
        return false;
    }
    bytes.iter().all(|&c| (0x20..=0x7e).contains(&c))
}

fn validate_headers(
    headers: &[EgressHeader],
    forbidden: &[&str],
    allow_duplicates: bool,
) -> Result<(), SdkError> {
    if headers.len() > MAX_HEADERS {
        return Err(req_err("header count"));
    }
    let mut seen: Vec<&str> = Vec::with_capacity(headers.len());
    for h in headers {
        if !valid_header_name(&h.name) {
            return Err(req_err("header name"));
        }
        if forbidden.contains(&h.name.as_str()) {
            return Err(req_err("forbidden header"));
        }
        if !allow_duplicates {
            if seen.contains(&h.name.as_str()) {
                return Err(req_err("duplicate header"));
            }
            seen.push(&h.name);
        }
        if !valid_header_value(&h.value) {
            return Err(req_err("header value"));
        }
    }
    Ok(())
}

fn request_total(req: &EgressRequest) -> Option<usize> {
    let mut total = REQUEST_HEADER_SIZE
        .checked_add(req.host.len())?
        .checked_add(req.path.len())?
        .checked_add(req.body.len())?;
    for h in &req.headers {
        total = total
            .checked_add(4)?
            .checked_add(h.name.len())?
            .checked_add(h.value.len())?;
    }
    Some(total)
}

/// Validates an egress request using the Go reference rules.
pub fn validate_request(req: &EgressRequest) -> Result<(), SdkError> {
    if !(METHOD_GET..=METHOD_DELETE).contains(&req.method) {
        return Err(req_err("method"));
    }
    if req.scheme != 1 {
        return Err(req_err("scheme"));
    }
    if req.port == 0 {
        return Err(req_err("port"));
    }
    if is_zero16(&req.workload_id)
        || is_zero16(&req.secret_id)
        || is_zero16(&req.idempotency_key)
        || is_zero32(&req.request_digest)
    {
        return Err(req_err("request identifiers"));
    }
    validate_host(&req.host)?;
    validate_path(&req.path)?;
    validate_headers(&req.headers, FORBIDDEN_REQUEST_HEADERS, false)?;
    if req.body.len() > MAX_BODY_LEN {
        return Err(req_err("body length"));
    }
    match request_total(req) {
        Some(total) if total <= REQUEST_MAX_BYTES => Ok(()),
        _ => Err(req_err("request too large")),
    }
}

/// Encodes a canonical RAILJIT1 request.
pub fn encode_request(req: &EgressRequest) -> Result<Vec<u8>, SdkError> {
    validate_request(req)?;
    let total = request_total(req).ok_or_else(|| req_err("request too large"))?;
    let mut out = vec![0u8; total];
    out[0..8].copy_from_slice(REQUEST_MAGIC);
    out[8] = REQUEST_VERSION;
    out[9] = 1;
    out[12..16].copy_from_slice(&(total as u32).to_le_bytes());
    out[16] = req.method;
    out[17] = req.scheme;
    out[18..20].copy_from_slice(&(req.host.len() as u16).to_le_bytes());
    out[20..22].copy_from_slice(&req.port.to_le_bytes());
    out[22..24].copy_from_slice(&(req.path.len() as u16).to_le_bytes());
    out[24..26].copy_from_slice(&(req.headers.len() as u16).to_le_bytes());
    out[28..32].copy_from_slice(&(req.body.len() as u32).to_le_bytes());
    out[32..48].copy_from_slice(&req.workload_id);
    out[48..64].copy_from_slice(&req.secret_id);
    out[64..80].copy_from_slice(&req.idempotency_key);
    out[80..112].copy_from_slice(&req.request_digest);
    let mut off = REQUEST_HEADER_SIZE;
    out[off..off + req.host.len()].copy_from_slice(req.host.as_bytes());
    off += req.host.len();
    out[off..off + req.path.len()].copy_from_slice(req.path.as_bytes());
    off += req.path.len();
    for h in &req.headers {
        out[off..off + 2].copy_from_slice(&(h.name.len() as u16).to_le_bytes());
        out[off + 2..off + 4].copy_from_slice(&(h.value.len() as u16).to_le_bytes());
        off += 4;
        out[off..off + h.name.len()].copy_from_slice(h.name.as_bytes());
        off += h.name.len();
        out[off..off + h.value.len()].copy_from_slice(h.value.as_bytes());
        off += h.value.len();
    }
    out[off..off + req.body.len()].copy_from_slice(&req.body);
    Ok(out)
}

fn u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn slice_str(b: &[u8], start: usize, len: usize) -> Result<String, SdkError> {
    let end = start
        .checked_add(len)
        .ok_or_else(|| req_err("field bounds"))?;
    let raw = b.get(start..end).ok_or_else(|| req_err("field bounds"))?;
    std::str::from_utf8(raw)
        .map(|s| s.to_string())
        .map_err(|_| req_err("field encoding"))
}

/// Decodes and validates a RAILJIT1 request.
pub fn decode_request(b: &[u8]) -> Result<EgressRequest, SdkError> {
    if b.len() < REQUEST_HEADER_SIZE || b.len() > REQUEST_MAX_BYTES {
        return Err(req_err("request length"));
    }
    if &b[0..8] != REQUEST_MAGIC || b[8] != REQUEST_VERSION || b[9] != 1 {
        return Err(req_err("request magic or version"));
    }
    if u16_le(b, 10) != 0 || u16_le(b, 26) != 0 {
        return Err(req_err("request flags or reserved"));
    }
    if u32_le(b, 12) as usize != b.len() {
        return Err(req_err("request total length"));
    }
    if b[112..128].iter().any(|&c| c != 0) {
        return Err(req_err("request reserved1"));
    }
    let host_len = u16_le(b, 18) as usize;
    let port = u16_le(b, 20);
    let path_len = u16_le(b, 22) as usize;
    let header_count = u16_le(b, 24) as usize;
    let body_len = u32_le(b, 28) as usize;
    if host_len < 1
        || host_len > MAX_HOST_LEN
        || path_len < 1
        || path_len > MAX_PATH_LEN
        || header_count > MAX_HEADERS
        || body_len > MAX_BODY_LEN
    {
        return Err(req_err("request field bounds"));
    }
    let mut off = REQUEST_HEADER_SIZE;
    let host_end = off
        .checked_add(host_len)
        .and_then(|v| v.checked_add(path_len))
        .ok_or_else(|| req_err("request host or path truncated"))?;
    if host_end > b.len() {
        return Err(req_err("request host or path truncated"));
    }
    let host = slice_str(b, off, host_len)?;
    off += host_len;
    let path = slice_str(b, off, path_len)?;
    off += path_len;
    let mut headers = Vec::with_capacity(header_count);
    for _ in 0..header_count {
        if off + 4 > b.len() {
            return Err(req_err("request header truncated"));
        }
        let name_len = u16_le(b, off) as usize;
        let val_len = u16_le(b, off + 2) as usize;
        off += 4;
        if name_len < 1
            || name_len > MAX_HEADER_NAME_LEN
            || val_len > MAX_HEADER_VALUE_LEN
            || off + name_len + val_len > b.len()
        {
            return Err(req_err("request header bounds"));
        }
        let name = slice_str(b, off, name_len)?;
        off += name_len;
        let value = slice_str(b, off, val_len)?;
        off += val_len;
        headers.push(EgressHeader { name, value });
    }
    if off + body_len != b.len() {
        return Err(req_err("request body length"));
    }
    let body = b[off..off + body_len].to_vec();
    let mut workload_id = [0u8; 16];
    workload_id.copy_from_slice(&b[32..48]);
    let mut secret_id = [0u8; 16];
    secret_id.copy_from_slice(&b[48..64]);
    let mut idempotency_key = [0u8; 16];
    idempotency_key.copy_from_slice(&b[64..80]);
    let mut request_digest = [0u8; 32];
    request_digest.copy_from_slice(&b[80..112]);
    let req = EgressRequest {
        method: b[16],
        scheme: b[17],
        host,
        port,
        path,
        headers,
        body,
        workload_id,
        secret_id,
        idempotency_key,
        request_digest,
    };
    validate_request(&req)?;
    Ok(req)
}

fn response_total(resp: &EgressResponse) -> Option<usize> {
    let mut total = RESPONSE_HEADER_SIZE.checked_add(resp.body.len())?;
    for h in &resp.headers {
        total = total
            .checked_add(4)?
            .checked_add(h.name.len())?
            .checked_add(h.value.len())?;
    }
    Some(total)
}

/// Validates an egress response: status 100..=599, never 3xx, filtered
/// headers, and bounded size.
pub fn validate_response(resp: &EgressResponse) -> Result<(), SdkError> {
    if !(100..=599).contains(&resp.status) {
        return Err(req_err("response status"));
    }
    if (300..=399).contains(&resp.status) {
        return Err(SdkError::new(
            "EGRESS_REDIRECT_BLOCKED",
            "redirect response",
        ));
    }
    validate_headers(&resp.headers, FORBIDDEN_RESPONSE_HEADERS, true)?;
    if resp.body.len() > MAX_BODY_LEN {
        return Err(req_err("response body length"));
    }
    match response_total(resp) {
        Some(total) if total <= RESPONSE_MAX_BYTES => Ok(()),
        _ => Err(req_err("response too large")),
    }
}

/// Encodes a canonical RAILRSP1 response.
pub fn encode_response(resp: &EgressResponse) -> Result<Vec<u8>, SdkError> {
    validate_response(resp)?;
    let total = response_total(resp).ok_or_else(|| req_err("response too large"))?;
    let mut out = vec![0u8; total];
    out[0..8].copy_from_slice(RESPONSE_MAGIC);
    out[8] = RESPONSE_VERSION;
    out[9] = 1;
    out[12..16].copy_from_slice(&(total as u32).to_le_bytes());
    out[16..18].copy_from_slice(&resp.status.to_le_bytes());
    out[18..20].copy_from_slice(&(resp.headers.len() as u16).to_le_bytes());
    out[20..24].copy_from_slice(&(resp.body.len() as u32).to_le_bytes());
    let mut off = RESPONSE_HEADER_SIZE;
    for h in &resp.headers {
        out[off..off + 2].copy_from_slice(&(h.name.len() as u16).to_le_bytes());
        out[off + 2..off + 4].copy_from_slice(&(h.value.len() as u16).to_le_bytes());
        off += 4;
        out[off..off + h.name.len()].copy_from_slice(h.name.as_bytes());
        off += h.name.len();
        out[off..off + h.value.len()].copy_from_slice(h.value.as_bytes());
        off += h.value.len();
    }
    out[off..off + resp.body.len()].copy_from_slice(&resp.body);
    Ok(out)
}

/// Decodes and validates a RAILRSP1 response.
pub fn decode_response(b: &[u8]) -> Result<EgressResponse, SdkError> {
    if b.len() < RESPONSE_HEADER_SIZE || b.len() > RESPONSE_MAX_BYTES {
        return Err(req_err("response length"));
    }
    if &b[0..8] != RESPONSE_MAGIC || b[8] != RESPONSE_VERSION || b[9] != 1 {
        return Err(req_err("response magic or version"));
    }
    if u16_le(b, 10) != 0 || b[24..32].iter().any(|&c| c != 0) {
        return Err(req_err("response flags or reserved"));
    }
    if u32_le(b, 12) as usize != b.len() {
        return Err(req_err("response total length"));
    }
    let status = u16_le(b, 16);
    let header_count = u16_le(b, 18) as usize;
    let body_len = u32_le(b, 20) as usize;
    if header_count > MAX_HEADERS || body_len > MAX_BODY_LEN {
        return Err(req_err("response field bounds"));
    }
    let mut off = RESPONSE_HEADER_SIZE;
    let mut headers = Vec::with_capacity(header_count);
    for _ in 0..header_count {
        if off + 4 > b.len() {
            return Err(req_err("response header truncated"));
        }
        let name_len = u16_le(b, off) as usize;
        let val_len = u16_le(b, off + 2) as usize;
        off += 4;
        if name_len < 1
            || name_len > MAX_HEADER_NAME_LEN
            || val_len > MAX_HEADER_VALUE_LEN
            || off + name_len + val_len > b.len()
        {
            return Err(req_err("response header bounds"));
        }
        let name = slice_str(b, off, name_len)?;
        off += name_len;
        let value = slice_str(b, off, val_len)?;
        off += val_len;
        headers.push(EgressHeader { name, value });
    }
    if off + body_len != b.len() {
        return Err(req_err("response body length"));
    }
    let body = b[off..off + body_len].to_vec();
    let resp = EgressResponse {
        status,
        headers,
        body,
    };
    validate_response(&resp)?;
    Ok(resp)
}
