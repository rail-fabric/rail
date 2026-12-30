// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency Rail SDK (SPEC-005 §3.5, SPEC-006 §3.6).
//!
//! Deterministic ActionEnvelope construction and offline receipt
//! verification (vendored `rail-verify` 0.2.3 modules), RAILJIT1/RAILRSP1
//! egress codecs, RAILCIP1 custodian IPC client, canonical JSON, and
//! ergonomic `fetch` / `call_tool` helpers.

#![forbid(unsafe_code)]

pub mod verify;
pub use verify::{cbor, clearing, ed25519, envelope, receipt, sha256, sha512};

pub mod egress;
pub mod ipc;
pub mod json;
pub mod middleware;
pub mod webhook;
pub use webhook::verify_webhook_signature;

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::egress::{EgressHeader, EgressRequest, EgressResponse, METHOD_GET, encode_request};
use crate::envelope::{MAX_PAYLOAD_SIZE, action_digest, build_envelope};
use crate::ipc::{
    CustodianFrame, FRAME_KIND_RESPONSE, OP_HEALTH, OP_JIT_CALL, SECRET_LEASE_SIZE, STATUS_DENIED,
    STATUS_OK,
};
use crate::json::{canonical_json, json_string, parse_json};
use crate::sha256::sha256;

pub use crate::ipc::CustodianFrame as IpcFrame;

/// Identifier (not a secret) of the credential registered by `rail exec`:
/// SHA-256("rail-exec-secret-v1")[:16].
pub const RAIL_EXEC_SECRET_ID: [u8; 16] = [
    0x2b, 0x46, 0x8d, 0x5c, 0x0d, 0x60, 0xfb, 0x20, 0x59, 0x57, 0xd3, 0x0d, 0x79, 0x5a, 0x5e, 0x74,
];

/// Stable error code and ASCII detail. Details never include payloads,
/// headers, or lease tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdkError {
    pub code: &'static str,
    pub detail: String,
}

impl SdkError {
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        SdkError {
            code,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for SdkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.detail.is_empty() {
            write!(f, "{}", self.code)
        } else {
            write!(f, "{}: {}", self.code, self.detail)
        }
    }
}

impl std::error::Error for SdkError {}

/// Returns the stable reason name for codes 0..=160, matching
/// `core/reason.go`. Unknown codes map to `UNKNOWN_REASON`.
pub fn reason_name(code: u16) -> &'static str {
    match code {
        0 => "OK",
        1 => "ESCROW_REQUIRED",
        100 => "MALFORMED",
        101 => "UNKNOWN_VERSION",
        102 => "UNKNOWN_KIND",
        103 => "UNKNOWN_OPCODE",
        104 => "UNKNOWN_FLAG",
        105 => "RESERVED_NONZERO",
        106 => "PAYLOAD_TOO_LARGE",
        107 => "ENVELOPE_TOO_LARGE",
        108 => "REQUEST_DIGEST_MISMATCH",
        109 => "STALE_EPOCH",
        110 => "AUTHORITY_EPOCH_MISMATCH",
        111 => "LEASE_EXPIRED",
        112 => "SEQUENCE_REPLAY",
        113 => "RESOURCE_NOT_ALLOWED",
        114 => "AMOUNT_INVALID",
        115 => "SPEND_LIMIT_EXCEEDED",
        116 => "RATE_LIMIT_EXCEEDED",
        117 => "POLICY_UNAVAILABLE",
        118 => "POLICY_HASH_MISMATCH",
        119 => "FENCING_REGRESSION",
        120 => "IDEMPOTENCY_CONFLICT",
        121 => "ESCROW_EXPIRED",
        122 => "ESCROW_INVALID",
        123 => "ALGORITHM_UNSUPPORTED",
        124 => "RECEIPT_MALFORMED",
        125 => "RECEIPT_SIGNATURE_INVALID",
        126 => "RECEIPT_ROOT_MISMATCH",
        127 => "RECEIPT_PROOF_INVALID",
        128 => "CHECKPOINT_INVALID",
        129 => "CHECKPOINT_NO_QUORUM",
        130 => "LOG_FORK",
        131 => "QUEUE_FULL",
        132 => "RESOURCE_EXHAUSTED",
        133 => "UNSUPPORTED_SUBSTRATE",
        134 => "CUSTODIAN_DENIED",
        135 => "SECRET_NOT_FOUND",
        136 => "SECRET_LEASE_EXPIRED",
        137 => "SECRET_LEASE_INVALID",
        138 => "SECRET_LEASE_REPLAYED",
        139 => "ATTESTATION_INVALID",
        140 => "ATTESTATION_EXPIRED",
        141 => "ATTESTATION_REPLAYED",
        142 => "SECRET_ROTATION_OVERDUE",
        143 => "EGRESS_REDIRECT_BLOCKED",
        144 => "EGRESS_HOST_DENIED",
        145 => "EGRESS_REQUEST_INVALID",
        146 => "EGRESS_FAILED",
        147 => "WAL_CORRUPT",
        148 => "WAL_TORN_TAIL",
        149 => "WAL_IO_ERROR",
        150 => "WITNESS_TIMEOUT",
        151 => "SELFTEST_FAILED",
        152 => "SECRET_LEAK_DETECTED",
        153 => "INDETERMINATE_HALT",
        154 => "ATTESTATION_REQUIRED",
        155 => "CAPABILITY_DENIED",
        156 => "HYBRID_REQUIRED",
        158 => "VELOCITY_TRIPPED",
        159 => "ESCROW_PENDING",
        160 => "DELEGATION_INVALID",
        _ => "UNKNOWN_REASON",
    }
}

/// Health snapshot decoded from the 8-byte custodian HEALTH payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Health {
    pub version: u8,
    pub memory_locked: bool,
    pub secrets: u16,
    pub leases: u16,
}

/// Options for `RailClient::fetch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchOptions {
    pub lease_token: [u8; SECRET_LEASE_SIZE],
    pub method: Option<u8>,
    pub headers: Vec<EgressHeader>,
    pub body: Vec<u8>,
    pub secret_id: Option<[u8; 16]>,
    pub idempotency_key: Option<[u8; 16]>,
    pub request_digest: Option<[u8; 32]>,
    pub request_id: Option<u64>,
}

impl Default for FetchOptions {
    fn default() -> Self {
        FetchOptions {
            lease_token: [0u8; SECRET_LEASE_SIZE],
            method: None,
            headers: Vec::new(),
            body: Vec::new(),
            secret_id: None,
            idempotency_key: None,
            request_digest: None,
            request_id: None,
        }
    }
}

impl FetchOptions {
    pub fn new(lease_token: [u8; SECRET_LEASE_SIZE]) -> Self {
        FetchOptions {
            lease_token,
            ..FetchOptions::default()
        }
    }
}

/// Options for `RailClient::call_tool` / `build_tool_call`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolOptions {
    pub resource_id: u64,
    pub opcode: Option<u8>,
    pub flags: Option<u16>,
    pub policy_epoch: Option<u64>,
    pub fencing_token: Option<u64>,
    pub sequence: Option<u64>,
    pub amount_minor: Option<i64>,
    pub idempotency_key: Option<[u8; 16]>,
}

impl ToolOptions {
    pub fn new(resource_id: u64) -> Self {
        ToolOptions {
            resource_id,
            opcode: None,
            flags: None,
            policy_epoch: None,
            fencing_token: None,
            sequence: None,
            amount_minor: None,
            idempotency_key: None,
        }
    }
}

/// Deterministic tool-call envelope and its action digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCall {
    pub envelope: Vec<u8>,
    pub action_digest: [u8; 32],
}

fn invalid(detail: &'static str) -> SdkError {
    SdkError::new("INVALID_ARGUMENT", detail)
}

fn egress_err(detail: &'static str) -> SdkError {
    SdkError::new("EGRESS_REQUEST_INVALID", detail)
}

fn is_zero16(b: &[u8; 16]) -> bool {
    b.iter().all(|&c| c == 0)
}

fn default_idempotency_key() -> [u8; 16] {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut seed = Vec::with_capacity(36);
    seed.extend_from_slice(b"RAIL-SDK-IDEM-V1");
    seed.extend_from_slice(&nanos.to_le_bytes());
    seed.extend_from_slice(&(std::process::id() as u64).to_le_bytes());
    seed.extend_from_slice(&n.to_le_bytes());
    let digest = sha256(&seed);
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[0..16]);
    if is_zero16(&key) {
        key[0] = 1;
    }
    key
}

/// Parses an `https://host[:port][/path][?query]` URL into validated
/// components. Rejects non-HTTPS schemes, credentials, fragments, and
/// invalid ports. The host is lowercased, matching WHATWG URL normalization.
pub fn parse_https_url(url: &str) -> Result<(String, u16, String), SdkError> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| egress_err("url scheme must be https"))?;
    if rest.contains('#') {
        return Err(egress_err("url fragment not allowed"));
    }
    let (authority, tail) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if authority.contains('@') {
        return Err(egress_err("url credentials are not allowed"));
    }
    let (host_part, port) = if authority.contains('[') || authority.contains(']') {
        (authority, 443u16)
    } else if let Some((h, p)) = authority.split_once(':') {
        if p.is_empty() || !p.bytes().all(|c| c.is_ascii_digit()) {
            return Err(egress_err("port"));
        }
        let port: u16 = p.parse().map_err(|_| egress_err("port"))?;
        if port == 0 {
            return Err(egress_err("port"));
        }
        (h, port)
    } else {
        (authority, 443u16)
    };
    let host = host_part.to_ascii_lowercase();
    egress::validate_host(&host)?;
    let path = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_string()
    };
    egress::validate_path(&path)?;
    Ok((host, port, path))
}

/// Builds the `JIT_CALL` payload (`lease_token || egressRequest`) and the
/// request id for a `fetch` call without performing I/O.
pub fn prepare_fetch(
    url: &str,
    opts: &FetchOptions,
    workload_id: [u8; 16],
    default_request_id: u64,
) -> Result<(Vec<u8>, u64), SdkError> {
    if is_zero16(&workload_id) {
        return Err(invalid("workloadId must be non-zero"));
    }
    let (host, port, path) = parse_https_url(url)?;
    let req = EgressRequest {
        method: opts.method.unwrap_or(METHOD_GET),
        scheme: 1,
        host,
        port,
        path,
        headers: opts.headers.clone(),
        body: opts.body.clone(),
        workload_id,
        secret_id: opts.secret_id.unwrap_or(RAIL_EXEC_SECRET_ID),
        idempotency_key: opts.idempotency_key.unwrap_or_else(default_idempotency_key),
        request_digest: opts.request_digest.unwrap_or_else(|| sha256(&opts.body)),
    };
    let encoded = encode_request(&req)?;
    if SECRET_LEASE_SIZE + encoded.len() > ipc::FRAME_MAX_PAYLOAD {
        return Err(egress_err("jit call payload too large"));
    }
    let mut payload = Vec::with_capacity(SECRET_LEASE_SIZE + encoded.len());
    payload.extend_from_slice(&opts.lease_token);
    payload.extend_from_slice(&encoded);
    let request_id = opts.request_id.unwrap_or(default_request_id);
    Ok((payload, request_id))
}

fn build_tool_call_with_sequence(
    name: &str,
    args_json: &str,
    workload_id: [u8; 16],
    opts: &ToolOptions,
    default_sequence: u64,
) -> Result<ToolCall, SdkError> {
    if name.is_empty() || name.len() > 256 {
        return Err(invalid("tool name must be a non-empty string"));
    }
    if is_zero16(&workload_id) {
        return Err(invalid("workloadId must be non-zero"));
    }
    if opts.resource_id == 0 {
        return Err(invalid("resourceId is required"));
    }
    let args = parse_json(args_json)?;
    let canonical_args = canonical_json(&args)?;
    let payload_str = format!(
        "{{\"tool\":{},\"arguments\":{}}}",
        json_string(name),
        canonical_args
    );
    let payload = payload_str.as_bytes();
    if payload.len() > MAX_PAYLOAD_SIZE {
        return Err(invalid("tool payload too large"));
    }
    let opcode = opts.opcode.unwrap_or(envelope::OPCODE_AUTHORIZE_MUTATION);
    let flags = opts.flags.unwrap_or(0);
    let policy_epoch = opts.policy_epoch.unwrap_or(1);
    let fencing_token = opts.fencing_token.unwrap_or(0);
    let amount_minor = opts.amount_minor.unwrap_or(0);
    let sequence = opts.sequence.unwrap_or(default_sequence);
    let idempotency_key = match opts.idempotency_key {
        Some(k) => {
            if is_zero16(&k) {
                return Err(invalid("idempotencyKey must be non-zero"));
            }
            k
        }
        None => {
            let provisional = build_envelope(
                opcode,
                flags,
                policy_epoch,
                fencing_token,
                sequence,
                amount_minor,
                workload_id,
                opts.resource_id,
                [0u8; 16],
                payload,
            )?;
            let digest = action_digest(&provisional);
            let mut key = [0u8; 16];
            key.copy_from_slice(&digest[0..16]);
            if is_zero16(&key) {
                key[0] = 1;
            }
            key
        }
    };
    let envelope = build_envelope(
        opcode,
        flags,
        policy_epoch,
        fencing_token,
        sequence,
        amount_minor,
        workload_id,
        opts.resource_id,
        idempotency_key,
        payload,
    )?;
    let digest = action_digest(&envelope);
    Ok(ToolCall {
        envelope,
        action_digest: digest,
    })
}

/// Builds a deterministic tool-call envelope. `args_json` is parsed and
/// re-encoded as canonical JSON. Without `opts.sequence` the sequence is 1.
pub fn build_tool_call(
    name: &str,
    args_json: &str,
    workload_id: [u8; 16],
    opts: &ToolOptions,
) -> Result<ToolCall, SdkError> {
    build_tool_call_with_sequence(name, args_json, workload_id, opts, 1)
}

/// Custodian IPC client bound to one workload id.
#[derive(Debug, Clone)]
pub struct RailClient {
    socket_path: String,
    workload_id: [u8; 16],
    timeout: Duration,
    next_request_id: u64,
    next_sequence: u64,
}

impl RailClient {
    /// Creates a client for `socket_path` and a non-zero workload id. On
    /// non-Unix targets this returns `SDK_UNSUPPORTED`.
    #[cfg(unix)]
    pub fn connect(socket_path: &str, workload_id: [u8; 16]) -> Result<Self, SdkError> {
        if socket_path.is_empty() {
            return Err(invalid("socketPath must be a non-empty string"));
        }
        if is_zero16(&workload_id) {
            return Err(invalid("workloadId must be non-zero"));
        }
        Ok(RailClient {
            socket_path: socket_path.to_string(),
            workload_id,
            timeout: Duration::from_millis(2000),
            next_request_id: 1,
            next_sequence: 1,
        })
    }

    #[cfg(not(unix))]
    pub fn connect(_socket_path: &str, _workload_id: [u8; 16]) -> Result<Self, SdkError> {
        Err(SdkError::new(
            "SDK_UNSUPPORTED",
            "custodian IPC requires a Unix socket",
        ))
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn workload_id(&self) -> [u8; 16] {
        self.workload_id
    }

    fn round_trip(
        &self,
        op: u8,
        request_id: u64,
        workload_id: [u8; 16],
        payload: &[u8],
    ) -> Result<CustodianFrame, SdkError> {
        let frame = ipc::encode_frame(&CustodianFrame {
            kind: ipc::FRAME_KIND_REQUEST,
            op,
            request_id,
            reason: 0,
            status: 0,
            workload_id,
            payload: payload.to_vec(),
        })?;
        let raw = ipc::round_trip(&self.socket_path, &frame, self.timeout)?;
        let resp = ipc::decode_frame(&raw)?;
        if resp.kind != FRAME_KIND_RESPONSE {
            return Err(SdkError::new("IPC_RESPONSE_INVALID", "response kind"));
        }
        if resp.op != op {
            return Err(SdkError::new("IPC_RESPONSE_INVALID", "response op"));
        }
        if resp.request_id != request_id {
            return Err(SdkError::new("IPC_RESPONSE_INVALID", "response request id"));
        }
        if resp.status == STATUS_DENIED {
            return Err(SdkError::new(
                reason_name(resp.reason),
                "custodian denied request",
            ));
        }
        if resp.status != STATUS_OK {
            return Err(SdkError::new("IPC_RESPONSE_INVALID", "response status"));
        }
        Ok(resp)
    }

    /// Sends a HEALTH request with the zero workload id and decodes the
    /// 8-byte payload.
    pub fn health(&mut self, request_id: u64) -> Result<Health, SdkError> {
        let resp = self.round_trip(OP_HEALTH, request_id, [0u8; 16], &[])?;
        if resp.payload.len() != 8 {
            return Err(SdkError::new(
                "IPC_RESPONSE_INVALID",
                "health response length",
            ));
        }
        let p = &resp.payload;
        Ok(Health {
            version: p[0],
            memory_locked: p[1] == 1,
            secrets: u16::from_le_bytes([p[2], p[3]]),
            leases: u16::from_le_bytes([p[4], p[5]]),
        })
    }

    /// Sends an arbitrary custodian op for this workload. Denials return an
    /// `SdkError` whose code is the stable reason name.
    pub fn call(
        &mut self,
        op: u8,
        request_id: u64,
        payload: &[u8],
    ) -> Result<CustodianFrame, SdkError> {
        self.round_trip(op, request_id, self.workload_id, payload)
    }

    /// Performs a JIT egress fetch through the custodian. The response body
    /// is returned redacted by the custodian; the lease token is never
    /// included in errors.
    pub fn fetch(&mut self, url: &str, opts: &FetchOptions) -> Result<EgressResponse, SdkError> {
        let default_id = self.next_request_id;
        let (payload, request_id) = prepare_fetch(url, opts, self.workload_id, default_id)?;
        if opts.request_id.is_none() {
            self.next_request_id = self.next_request_id.wrapping_add(1);
            if self.next_request_id == 0 {
                self.next_request_id = 1;
            }
        }
        let resp = self.call(OP_JIT_CALL, request_id, &payload)?;
        egress::decode_response(&resp.payload)
    }

    /// Builds a deterministic tool-call envelope with an auto-incrementing
    /// sequence starting at 1 when `opts.sequence` is unset.
    pub fn call_tool(
        &mut self,
        name: &str,
        args_json: &str,
        opts: &ToolOptions,
    ) -> Result<ToolCall, SdkError> {
        let seq = opts.sequence.unwrap_or(self.next_sequence);
        let out = build_tool_call_with_sequence(name, args_json, self.workload_id, opts, seq)?;
        if opts.sequence.is_none() {
            self.next_sequence = self.next_sequence.wrapping_add(1);
            if self.next_sequence == 0 {
                self.next_sequence = 1;
            }
        }
        Ok(out)
    }
}
