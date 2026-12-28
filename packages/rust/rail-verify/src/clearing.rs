// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//! Request-bound clearing receipts and canonical request binding
//! (SPEC-009). Zero-dependency; uses only the crate's CBOR, SHA-256,
//! Ed25519, and ML-DSA-65 verification primitives.

use crate::SdkError;
use crate::cbor::{
    Decoder, write_array_header, write_bstr, write_int, write_map_header, write_tstr, write_uint,
};
use crate::ed25519;
use crate::sha256::sha256;

pub const CLEARING_RECEIPT_MAX_BYTES: usize = 16384;
pub const CLEARING_STATEMENT_MAX_BYTES: usize = 1024;
pub const CLEARING_RECEIPT_TTL_MS: u64 = 300_000;
pub const CLEARING_MAX_CLOCK_SKEW_MS: u64 = 5_000;
pub const MAX_CLEARING_RECEIPT_TTL_MS: u64 = 24 * 60 * 60 * 1000;
pub const CLEARING_HEADER_RECEIPT: &str = "Rail-Clearing-Receipt";
pub const CLEARING_HEADER_CONTENT_DIGEST: &str = "Content-Digest";
pub const CLEARING_HEADER_APPROVAL: &str = "X-Rail-Approval";
pub const RAIL_HEADER_MAX_VALUE_LEN: usize = 8192;
pub const CLEARING_REQUEST_HEADER: usize = 96;

const COSE_ALG_EDDSA: i64 = -8;
const COSE_ALG_ED25519: i64 = -19;
const COSE_ALG_MLDSA65: i64 = -49;
const HYBRID_RECEIPT_TAG: u64 = 399;
const COSE_TAG_SIGN1: u64 = 18;
const COSE_HEADER_ALG: i64 = 1;
const MLDSA65_SIGNATURE_BYTES: usize = 3309;
const MAX_HEADER_VALUE: usize = 1024;
const MAX_HEADERS: usize = 128;

fn err(code: &'static str, detail: &'static str) -> SdkError {
    SdkError::new(code, detail)
}

/// Decoded canonical clearing statement (SPEC-009).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClearingStatement {
    pub version: u8,
    pub resource_id: u64,
    pub method: u8,
    pub scheme: u8,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub headers_digest: [u8; 32],
    pub content_digest: [u8; 32],
    pub body_len: u64,
    pub action_digest: [u8; 32],
    pub policy_hash: [u8; 32],
    pub workload_id: [u8; 16],
    pub idempotency_key: [u8; 16],
    pub fencing_token: u64,
    pub policy_epoch: u64,
    pub authority_epoch: u64,
    pub attestation_level: u8,
    pub attestation_measurement: [u8; 32],
    pub attestation_result_digest: [u8; 32],
    pub credential_header: String,
    pub escrow_approval_digest: [u8; 32],
    pub request_digest: [u8; 32],
    pub request_binding_digest: [u8; 32],
    pub issued_at_ms: u64,
    pub exp_ms: u64,
    pub ext_decision: String,
    pub ext_escrow_resolution: String,
    pub ext_parent_lease_id: String,
    pub ext_delegation_depth: u64,
    pub ext_lease_id: String,
}

/// Verified clearing receipt result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedClearing {
    pub statement: ClearingStatement,
    pub receipt_id: [u8; 32],
    pub hybrid: bool,
    pub payload: Vec<u8>,
}

fn fixed<const N: usize>(v: Vec<u8>, detail: &'static str) -> Result<[u8; N], SdkError> {
    let Ok(arr) = <[u8; N]>::try_from(v.as_slice()) else {
        return Err(err("RECEIPT_MALFORMED", detail));
    };
    Ok(arr)
}

/// Strictly decodes the canonical clearing statement (version 2; 26 items or
/// 27 items when signed extension metadata is present).
pub fn decode_clearing_statement(b: &[u8]) -> Result<ClearingStatement, SdkError> {
    if b.is_empty() || b.len() > CLEARING_STATEMENT_MAX_BYTES {
        return Err(err("RECEIPT_MALFORMED", "clearing statement length"));
    }
    let mut d = Decoder::new(b);
    let n = d
        .array_len(27)
        .map_err(|_| err("RECEIPT_MALFORMED", "clearing statement array"))?;
    if n != 26 && n != 27 {
        return Err(err("RECEIPT_MALFORMED", "clearing statement array"));
    }
    let take = |r: Result<u64, SdkError>| {
        r.map_err(|_| err("RECEIPT_MALFORMED", "clearing statement field"))
    };
    let version = take(d.uint())?;
    if version != 2 {
        return Err(err("UNKNOWN_VERSION", "clearing statement version"));
    }
    let resource_id = take(d.uint())?;
    let method = take(d.uint())?;
    let scheme = take(d.uint())?;
    let host = d
        .text(253)
        .map_err(|_| err("RECEIPT_MALFORMED", "clearing statement host"))?;
    let port = take(d.uint())?;
    let path = d
        .text(2048)
        .map_err(|_| err("RECEIPT_MALFORMED", "clearing statement path"))?;
    let headers_digest = fixed::<32>(
        d.bstr(32)
            .map_err(|_| err("RECEIPT_MALFORMED", "clearing headers digest"))?,
        "clearing headers digest",
    )?;
    let content_digest = fixed::<32>(
        d.bstr(32)
            .map_err(|_| err("RECEIPT_MALFORMED", "clearing content digest"))?,
        "clearing content digest",
    )?;
    let body_len = take(d.uint())?;
    let action_digest = fixed::<32>(
        d.bstr(32)
            .map_err(|_| err("RECEIPT_MALFORMED", "clearing action digest"))?,
        "clearing action digest",
    )?;
    let policy_hash = fixed::<32>(
        d.bstr(32)
            .map_err(|_| err("RECEIPT_MALFORMED", "clearing policy hash"))?,
        "clearing policy hash",
    )?;
    let workload_id = fixed::<16>(
        d.bstr(16)
            .map_err(|_| err("RECEIPT_MALFORMED", "clearing workload id"))?,
        "clearing workload id",
    )?;
    let idempotency_key = fixed::<16>(
        d.bstr(16)
            .map_err(|_| err("RECEIPT_MALFORMED", "clearing idempotency key"))?,
        "clearing idempotency key",
    )?;
    let fencing_token = take(d.uint())?;
    let policy_epoch = take(d.uint())?;
    let authority_epoch = take(d.uint())?;
    let attestation_level = take(d.uint())?;
    let attestation_measurement = fixed::<32>(
        d.bstr(32)
            .map_err(|_| err("RECEIPT_MALFORMED", "clearing measurement"))?,
        "clearing measurement",
    )?;
    let attestation_result_digest = fixed::<32>(
        d.bstr(32)
            .map_err(|_| err("RECEIPT_MALFORMED", "clearing attestation result digest"))?,
        "clearing attestation result digest",
    )?;
    let credential_header = d
        .text(64)
        .map_err(|_| err("RECEIPT_MALFORMED", "clearing credential header"))?;
    let escrow_approval_digest = fixed::<32>(
        d.bstr(32)
            .map_err(|_| err("RECEIPT_MALFORMED", "clearing escrow digest"))?,
        "clearing escrow digest",
    )?;
    let request_digest = fixed::<32>(
        d.bstr(32)
            .map_err(|_| err("RECEIPT_MALFORMED", "clearing request digest"))?,
        "clearing request digest",
    )?;
    let request_binding_digest = fixed::<32>(
        d.bstr(32)
            .map_err(|_| err("RECEIPT_MALFORMED", "clearing binding digest"))?,
        "clearing binding digest",
    )?;
    let issued_at_ms = take(d.uint())?;
    let exp_ms = take(d.uint())?;
    let mut ext_decision = String::new();
    let mut ext_escrow_resolution = String::new();
    let mut ext_parent_lease_id = String::new();
    let mut ext_delegation_depth = 0u64;
    let mut ext_lease_id = String::new();
    if n == 27 {
        let mn = d
            .map_len(8)
            .map_err(|_| err("RECEIPT_MALFORMED", "clearing statement extension map"))?;
        if mn == 0 {
            return Err(err("RECEIPT_MALFORMED", "clearing statement extension map"));
        }
        let mut prev_key = String::new();
        for i in 0..mn {
            let k = d
                .text(64)
                .map_err(|_| err("RECEIPT_MALFORMED", "clearing statement extension key"))?;
            if i > 0 && k <= prev_key {
                return Err(err(
                    "RECEIPT_MALFORMED",
                    "clearing statement extension order",
                ));
            }
            let v = d
                .text(128)
                .map_err(|_| err("RECEIPT_MALFORMED", "clearing statement extension value"))?;
            match k.as_str() {
                "decision" if v == "ALLOW" || v == "DENY" => ext_decision = v,
                "escrow_resolution" if v == "AUTO_RELEASED" || v == "VETOED" || v == "APPROVED" => {
                    ext_escrow_resolution = v
                }
                "parent_lease_id"
                    if v.len() == 32
                        && v.bytes()
                            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) =>
                {
                    ext_parent_lease_id = v
                }
                "lease_id"
                    if v.len() == 32
                        && v.bytes()
                            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) =>
                {
                    ext_lease_id = v
                }
                "delegation_depth"
                    if !v.is_empty() && v.len() <= 3 && v.bytes().all(|c| c.is_ascii_digit()) =>
                {
                    let parsed: u64 = v
                        .parse()
                        .map_err(|_| err("RECEIPT_MALFORMED", "clearing delegation depth"))?;
                    if parsed == 0 || parsed.to_string() != v {
                        return Err(err("RECEIPT_MALFORMED", "clearing delegation depth"));
                    }
                    ext_delegation_depth = parsed;
                }
                _ => {
                    return Err(err(
                        "RECEIPT_MALFORMED",
                        "clearing statement extension field",
                    ));
                }
            }
            prev_key = k;
        }
    }
    d.finish()
        .map_err(|_| err("RECEIPT_MALFORMED", "clearing statement trailing bytes"))?;
    if resource_id == 0
        || !(1..=5).contains(&method)
        || scheme != 1
        || port == 0
        || port > u16::MAX as u64
        || body_len > 16 * 1024 * 1024
        || attestation_level > 1
        || fencing_token == 0
        || policy_epoch == 0
        || authority_epoch == 0
        || credential_header.is_empty()
        || host.is_empty()
        || path.is_empty()
        || issued_at_ms == 0
        || exp_ms < issued_at_ms
        || exp_ms - issued_at_ms > MAX_CLEARING_RECEIPT_TTL_MS
    {
        return Err(err("RECEIPT_MALFORMED", "clearing statement fields"));
    }
    Ok(ClearingStatement {
        version: version as u8,
        resource_id,
        method: method as u8,
        scheme: scheme as u8,
        host,
        port: port as u16,
        path,
        headers_digest,
        content_digest,
        body_len,
        action_digest,
        policy_hash,
        workload_id,
        idempotency_key,
        fencing_token,
        policy_epoch,
        authority_epoch,
        attestation_level: attestation_level as u8,
        attestation_measurement,
        attestation_result_digest,
        credential_header,
        escrow_approval_digest,
        request_digest,
        request_binding_digest,
        issued_at_ms,
        exp_ms,
        ext_decision,
        ext_escrow_resolution,
        ext_parent_lease_id,
        ext_delegation_depth,
        ext_lease_id,
    })
}

fn clearing_sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + protected.len() + payload.len());
    write_array_header(&mut out, 4);
    write_tstr(&mut out, "Signature1");
    write_bstr(&mut out, protected);
    write_bstr(&mut out, &[]);
    write_bstr(&mut out, payload);
    out
}

struct ParsedCOSE {
    alg: i64,
    protected: Vec<u8>,
    payload: Vec<u8>,
    signature: Vec<u8>,
}

fn decode_cose(raw: &[u8]) -> Result<ParsedCOSE, SdkError> {
    if raw.is_empty() || raw.len() > CLEARING_RECEIPT_MAX_BYTES {
        return Err(err("RECEIPT_TOO_LARGE", "clearing receipt length"));
    }
    let mut d = Decoder::new(raw);
    d.tag(COSE_TAG_SIGN1)
        .map_err(|_| err("RECEIPT_MALFORMED", "clearing receipt tag"))?;
    if d.array_len(4)
        .map_err(|_| err("RECEIPT_MALFORMED", "clearing receipt array"))?
        != 4
    {
        return Err(err("RECEIPT_MALFORMED", "clearing receipt array"));
    }
    let protected = d
        .bstr(64)
        .map_err(|_| err("RECEIPT_MALFORMED", "clearing protected header"))?;
    let mut pd = Decoder::new(&protected);
    if pd
        .map_len(2)
        .map_err(|_| err("RECEIPT_MALFORMED", "clearing protected map"))?
        != 1
    {
        return Err(err("RECEIPT_MALFORMED", "clearing protected map"));
    }
    if pd
        .int()
        .map_err(|_| err("RECEIPT_MALFORMED", "clearing protected alg key"))?
        != COSE_HEADER_ALG
    {
        return Err(err("RECEIPT_MALFORMED", "clearing protected alg key"));
    }
    let alg = pd
        .int()
        .map_err(|_| err("RECEIPT_MALFORMED", "clearing protected alg"))?;
    pd.finish()
        .map_err(|_| err("RECEIPT_MALFORMED", "clearing protected trailing bytes"))?;
    if d.map_len(1)
        .map_err(|_| err("RECEIPT_MALFORMED", "clearing unprotected map"))?
        != 0
    {
        return Err(err("RECEIPT_MALFORMED", "clearing unprotected map"));
    }
    let payload = d
        .bstr(CLEARING_STATEMENT_MAX_BYTES)
        .map_err(|_| err("RECEIPT_MALFORMED", "clearing payload"))?;
    let signature = d
        .bstr(4096)
        .map_err(|_| err("RECEIPT_MALFORMED", "clearing signature"))?;
    d.finish()
        .map_err(|_| err("RECEIPT_MALFORMED", "clearing receipt trailing bytes"))?;
    if payload.is_empty() || signature.is_empty() {
        return Err(err("RECEIPT_MALFORMED", "clearing receipt empty field"));
    }
    Ok(ParsedCOSE {
        alg,
        protected,
        payload,
        signature,
    })
}

fn verify_ed_cose(raw: &[u8], ed_public: &[u8; 32]) -> Result<ParsedCOSE, SdkError> {
    let pc = decode_cose(raw)?;
    if pc.alg != COSE_ALG_ED25519 && pc.alg != COSE_ALG_EDDSA {
        return Err(err("ALGORITHM_UNSUPPORTED", "clearing ed alg"));
    }
    if pc.signature.len() != 64 {
        return Err(err(
            "RECEIPT_SIGNATURE_INVALID",
            "clearing ed signature length",
        ));
    }
    let ss = clearing_sig_structure(&pc.protected, &pc.payload);
    if !ed25519::verify(ed_public, &ss, &pc.signature) {
        return Err(err(
            "RECEIPT_SIGNATURE_INVALID",
            "clearing ed signature invalid",
        ));
    }
    Ok(pc)
}

fn mldsa65_verify(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if public.len() != 1952 || signature.len() != MLDSA65_SIGNATURE_BYTES {
        return false;
    }
    let Ok(key_bytes) = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(public) else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&key_bytes);
    let Ok(sig) = ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(signature) else {
        return false;
    };
    ml_dsa::Verifier::verify(&vk, message, &sig).is_ok()
}

/// Verifies a clearing receipt (single Ed25519 or hybrid tag 399) and returns
/// the decoded statement.
pub fn verify_clearing_receipt(
    receipt: &[u8],
    ed_public: &[u8; 32],
    mldsa_public: Option<&[u8]>,
    require_hybrid: bool,
) -> Result<VerifiedClearing, SdkError> {
    if receipt.is_empty() || receipt.len() > CLEARING_RECEIPT_MAX_BYTES {
        return Err(err("RECEIPT_TOO_LARGE", "clearing receipt length"));
    }
    let mut probe = Decoder::new(receipt);
    let is_hybrid = probe.tag(HYBRID_RECEIPT_TAG).is_ok();
    let (ed_pc, hybrid) = if is_hybrid {
        let mut d = Decoder::new(receipt);
        d.tag(HYBRID_RECEIPT_TAG)
            .map_err(|_| err("RECEIPT_MALFORMED", "hybrid clearing tag"))?;
        if d.array_len(2)
            .map_err(|_| err("RECEIPT_MALFORMED", "hybrid clearing array"))?
            != 2
        {
            return Err(err("RECEIPT_MALFORMED", "hybrid clearing array"));
        }
        let ed_raw = d
            .bstr(CLEARING_RECEIPT_MAX_BYTES)
            .map_err(|_| err("RECEIPT_MALFORMED", "hybrid clearing ed part"))?;
        let ml_raw = d
            .bstr(CLEARING_RECEIPT_MAX_BYTES)
            .map_err(|_| err("RECEIPT_MALFORMED", "hybrid clearing ml part"))?;
        d.finish()
            .map_err(|_| err("RECEIPT_MALFORMED", "hybrid clearing trailing bytes"))?;
        let Some(ml_pub) = mldsa_public else {
            return Err(err(
                "ALGORITHM_UNSUPPORTED",
                "hybrid clearing receipt requires mldsa key",
            ));
        };
        let ed_pc = verify_ed_cose(&ed_raw, ed_public)?;
        let ml_pc = decode_cose(&ml_raw)?;
        if ml_pc.alg != COSE_ALG_MLDSA65 {
            return Err(err("ALGORITHM_UNSUPPORTED", "hybrid clearing alg mismatch"));
        }
        if ml_pc.payload != ed_pc.payload {
            return Err(err("RECEIPT_MALFORMED", "hybrid clearing payload mismatch"));
        }
        let ss = clearing_sig_structure(&ml_pc.protected, &ml_pc.payload);
        if !mldsa65_verify(ml_pub, &ss, &ml_pc.signature) {
            return Err(err(
                "RECEIPT_SIGNATURE_INVALID",
                "clearing mldsa signature invalid",
            ));
        }
        (ed_pc, true)
    } else {
        if require_hybrid {
            return Err(err("HYBRID_REQUIRED", "hybrid clearing receipt required"));
        }
        (verify_ed_cose(receipt, ed_public)?, false)
    };
    let statement = decode_clearing_statement(&ed_pc.payload)?;
    let mut id = Vec::with_capacity(23 + receipt.len());
    id.extend_from_slice(b"RAIL-CLEARING-ID-V1");
    id.extend_from_slice(receipt);
    let receipt_id = sha256(&id);
    Ok(VerifiedClearing {
        statement,
        receipt_id,
        hybrid,
        payload: ed_pc.payload,
    })
}

fn decode_b64(s: &str, url_safe: bool) -> Result<Vec<u8>, SdkError> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 == 1 {
        return Err(err("RECEIPT_MALFORMED", "base64 length"));
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3 + 2);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut pad = 0usize;
    for &c in bytes {
        if c == b'=' {
            pad += 1;
            if pad > 2 || !bytes.len().is_multiple_of(4) {
                return Err(err("RECEIPT_MALFORMED", "base64 padding"));
            }
            continue;
        }
        if pad > 0 {
            return Err(err("RECEIPT_MALFORMED", "base64 padding position"));
        }
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' if !url_safe => 62,
            b'/' if !url_safe => 63,
            b'-' if url_safe => 62,
            b'_' if url_safe => 63,
            _ => return Err(err("RECEIPT_MALFORMED", "base64 alphabet")),
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if pad > 0 {
        let rem = (bytes.len() - pad) % 4;
        if rem == 1 {
            return Err(err("RECEIPT_MALFORMED", "base64 padding"));
        }
    }
    if bits > 0 && (acc & ((1u32 << bits) - 1)) != 0 {
        return Err(err("RECEIPT_MALFORMED", "base64 non-canonical"));
    }
    Ok(out)
}

/// Decodes a Rail-Clearing-Receipt header (unpadded base64url).
pub fn parse_clearing_receipt_header(v: &str) -> Result<Vec<u8>, SdkError> {
    let v = v.trim();
    if v.is_empty() || v.len() > (CLEARING_RECEIPT_MAX_BYTES * 4).div_ceil(3) {
        return Err(err("RECEIPT_MALFORMED", "clearing receipt header length"));
    }
    if !v
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Err(err("RECEIPT_MALFORMED", "clearing receipt header alphabet"));
    }
    let raw = decode_b64(v, true)?;
    if raw.is_empty() || raw.len() > CLEARING_RECEIPT_MAX_BYTES {
        return Err(err("RECEIPT_MALFORMED", "clearing receipt header decode"));
    }
    Ok(raw)
}

/// Parses the strict RFC 9530 sha-256 Content-Digest field value.
pub fn parse_content_digest_header(v: &str) -> Result<[u8; 32], SdkError> {
    let v = v.trim();
    if v.len() < 12 || !v.to_ascii_lowercase().starts_with("sha-256=:") || !v.ends_with(':') {
        return Err(err("CONTENT_DIGEST_INVALID", "content-digest format"));
    }
    let b64 = &v[9..v.len() - 1];
    if b64.len() > 64 {
        return Err(err("CONTENT_DIGEST_INVALID", "content-digest length"));
    }
    let raw = decode_b64(b64, false)
        .map_err(|_| err("CONTENT_DIGEST_INVALID", "content-digest value"))?;
    fixed::<32>(raw, "content-digest value")
        .map_err(|_| err("CONTENT_DIGEST_INVALID", "content-digest length"))
}

fn clearing_header_excluded(name: &str, credential_header: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    if n.is_empty() {
        return true;
    }
    if !credential_header.is_empty() && n == credential_header.trim().to_ascii_lowercase() {
        return true;
    }
    if n.starts_with("rail-") {
        return true;
    }
    matches!(
        n.as_str(),
        "host"
            | "content-length"
            | "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "cookie"
            | "set-cookie"
            | "www-authenticate"
            | "content-digest"
            | "x-rail-approval"
    )
}

/// Computes SHA-256("RAIL-REQHDR-V1" || canonical headers).
pub fn canonical_headers_digest(
    headers: &[(String, String)],
    credential_header: &str,
) -> Result<[u8; 32], SdkError> {
    if headers.len() > MAX_HEADERS * 2 {
        return Err(err("INVALID_ARGUMENT", "clearing header count"));
    }
    let mut pairs: Vec<(String, String)> = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let n = name.trim().to_ascii_lowercase();
        if clearing_header_excluded(&n, credential_header) {
            continue;
        }
        if n.is_empty()
            || n.len() > 64
            || !n
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
        {
            return Err(err("INVALID_ARGUMENT", "clearing header name"));
        }
        let v = value.trim_matches(|c| c == ' ' || c == '\t').to_string();
        if v.len() > MAX_HEADER_VALUE || !v.bytes().all(|c| (0x20..=0x7e).contains(&c)) {
            return Err(err("INVALID_ARGUMENT", "clearing header value"));
        }
        pairs.push((n, v));
    }
    if pairs.len() > MAX_HEADERS {
        return Err(err("INVALID_ARGUMENT", "clearing header count"));
    }
    pairs.sort();
    let mut buf = Vec::with_capacity(
        20 + pairs
            .iter()
            .map(|(n, v)| 4 + n.len() + v.len())
            .sum::<usize>(),
    );
    buf.extend_from_slice(b"RAIL-REQHDR-V1");
    for (n, v) in &pairs {
        buf.extend_from_slice(&(n.len() as u16).to_le_bytes());
        buf.extend_from_slice(&(v.len() as u16).to_le_bytes());
        buf.extend_from_slice(n.as_bytes());
        buf.extend_from_slice(v.as_bytes());
    }
    Ok(sha256(&buf))
}

/// Maps an HTTP method to its Rail egress method code.
pub fn clearing_method_code(method: &str) -> Result<u8, SdkError> {
    match method.trim().to_ascii_uppercase().as_str() {
        "GET" => Ok(1),
        "POST" => Ok(2),
        "PUT" => Ok(3),
        "PATCH" => Ok(4),
        "DELETE" => Ok(5),
        _ => Err(err("INVALID_ARGUMENT", "clearing method")),
    }
}

/// Computes SHA-256("RAIL-REQBIND-V1" || canonical RAILREQ1 binding).
#[allow(clippy::too_many_arguments)]
pub fn canonical_request_binding_digest(
    method: u8,
    scheme: u8,
    host: &str,
    port: u16,
    path: &str,
    headers_digest: &[u8; 32],
    content_digest: &[u8; 32],
    body_len: u64,
) -> Result<[u8; 32], SdkError> {
    if !(1..=5).contains(&method) || scheme != 1 || port == 0 {
        return Err(err("INVALID_ARGUMENT", "clearing request fields"));
    }
    if host.is_empty() || host.len() > 253 || path.is_empty() || path.len() > 2048 {
        return Err(err("INVALID_ARGUMENT", "clearing request host or path"));
    }
    if body_len > 16 * 1024 * 1024 {
        return Err(err("INVALID_ARGUMENT", "clearing request body length"));
    }
    let mut buf = Vec::with_capacity(CLEARING_REQUEST_HEADER + host.len() + path.len());
    buf.extend_from_slice(b"RAILREQ1");
    buf.push(1);
    buf.push(0);
    buf.push(method);
    buf.push(scheme);
    buf.extend_from_slice(&port.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&(host.len() as u16).to_le_bytes());
    buf.extend_from_slice(&(path.len() as u16).to_le_bytes());
    buf.extend_from_slice(&body_len.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(headers_digest);
    buf.extend_from_slice(content_digest);
    buf.extend_from_slice(host.as_bytes());
    buf.extend_from_slice(path.as_bytes());
    let mut input = Vec::with_capacity(16 + buf.len());
    input.extend_from_slice(b"RAIL-REQBIND-V1");
    input.extend_from_slice(&buf);
    Ok(sha256(&input))
}

/// Computes the request-bound clearing digest for an HTTP request.
#[allow(clippy::too_many_arguments)]
pub fn request_binding_digest(
    method: &str,
    host: &str,
    port: u16,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    credential_header: &str,
) -> Result<[u8; 32], SdkError> {
    let mc = clearing_method_code(method)?;
    let hd = canonical_headers_digest(headers, credential_header)?;
    let cd = sha256(body);
    canonical_request_binding_digest(mc, 1, host, port, path, &hd, &cd, body.len() as u64)
}

// Keep the CBOR writer imports exercised so the module builds with warnings
// denied only where used; helpers below are used by tests/consumers.
#[allow(dead_code)]
fn _clearing_encode_note(out: &mut Vec<u8>) {
    write_uint(out, 1);
    write_int(out, COSE_ALG_ED25519);
    write_map_header(out, 0);
    write_bstr(out, &[]);
}
