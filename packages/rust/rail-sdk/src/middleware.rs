// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//! SPEC-009 zero-dependency downstream clearing verifier for Rust services.
//!
//! `ClearingVerifier::verify_parts` accepts the request method, host, path,
//! header pairs, and body from any Rust HTTP framework (Tower/Axum/Actix/Hyper
//! adapters map directly to these parts) and verifies the Rail clearing
//! receipt, RFC 9530 Content-Digest, trust bundle, attestation level, escrow
//! approval, and replay window offline.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use crate::json::{JsonValue, canonical_json, parse_json};
use crate::verify::clearing::{
    CLEARING_MAX_CLOCK_SKEW_MS, CLEARING_RECEIPT_TTL_MS, ClearingStatement, VerifiedClearing,
    canonical_headers_digest, canonical_request_binding_digest, clearing_method_code,
    parse_clearing_receipt_header, parse_content_digest_header, verify_clearing_receipt,
};
use crate::verify::ed25519;
use crate::verify::sha256::sha256;

fn err(code: &'static str, detail: &'static str) -> SdkError {
    SdkError::new(code, detail)
}

use crate::SdkError;

/// Witness epoch parameters from a verified trust bundle.
#[derive(Debug, Clone)]
pub struct ClearingEpoch {
    pub quorum: usize,
    pub witness_public_keys: Vec<[u8; 32]>,
}

/// Verified trust bundle key material.
#[derive(Debug, Clone)]
pub struct ClearingTrust {
    pub log_public_key: [u8; 32],
    pub mldsa65_public_key: Option<Vec<u8>>,
    pub policy_hash: [u8; 32],
    pub credential_header: String,
    pub epochs: HashMap<u64, ClearingEpoch>,
    pub attestation_levels: HashSet<u8>,
    pub measurements: Vec<[u8; 32]>,
    pub escrow_required: bool,
    pub escrow_approvers: Vec<[u8; 32]>,
}

fn hex_decode(s: &str, expected_len: usize) -> Result<Vec<u8>, SdkError> {
    let b = s.as_bytes();
    if b.len() != expected_len * 2 {
        return Err(err("INVALID_ARGUMENT", "hex length"));
    }
    let mut out = Vec::with_capacity(expected_len);
    let mut i = 0;
    while i < b.len() {
        let hi = hex_val(b[i]).ok_or_else(|| err("INVALID_ARGUMENT", "hex digit"))?;
        let lo = hex_val(b[i + 1]).ok_or_else(|| err("INVALID_ARGUMENT", "hex digit"))?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn fixed32(s: &str, detail: &'static str) -> Result<[u8; 32], SdkError> {
    let v = hex_decode(s, 32).map_err(|_| err("INVALID_ARGUMENT", detail))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    Ok(out)
}

fn obj<'a>(v: &'a JsonValue, key: &str) -> Option<&'a JsonValue> {
    let JsonValue::Object(entries) = v else {
        return None;
    };
    entries.iter().find(|(k, _)| k == key).map(|(_, val)| val)
}

fn as_str(v: &JsonValue) -> Option<&str> {
    match v {
        JsonValue::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

fn as_u64(v: &JsonValue) -> Option<u64> {
    match v {
        JsonValue::UInt(u) => Some(*u),
        JsonValue::Int(i) if *i >= 0 => Some(*i as u64),
        _ => None,
    }
}

fn as_array(v: &JsonValue) -> Option<&Vec<JsonValue>> {
    match v {
        JsonValue::Array(items) => Some(items),
        _ => None,
    }
}

fn witness_config_hash(epoch: u64, pubs: &[[u8; 32]]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(12 + pubs.len() * 32);
    buf.extend_from_slice(b"RAIL-WITNESS-EPOCH-V1");
    buf.extend_from_slice(&epoch.to_le_bytes());
    buf.extend_from_slice(&(pubs.len() as u32).to_le_bytes());
    for p in pubs {
        buf.extend_from_slice(p);
    }
    sha256(&buf)
}

/// Verifies a signed trust bundle JSON document and extracts key material.
pub fn verify_trust_bundle(
    raw: &[u8],
    pinned_ed: Option<&[u8; 32]>,
    pinned_mldsa: Option<&[u8]>,
) -> Result<ClearingTrust, SdkError> {
    if raw.is_empty() || raw.len() > 64 * 1024 {
        return Err(err("INVALID_ARGUMENT", "trust bundle length"));
    }
    let text =
        std::str::from_utf8(raw).map_err(|_| err("INVALID_ARGUMENT", "trust bundle utf8"))?;
    let root = parse_json(text).map_err(|_| err("INVALID_ARGUMENT", "trust bundle JSON"))?;
    let JsonValue::Object(entries) = &root else {
        return Err(err("INVALID_ARGUMENT", "trust bundle object"));
    };
    if as_u64(obj(&root, "version").unwrap_or(&JsonValue::Null)) != Some(1) {
        return Err(err("INVALID_ARGUMENT", "trust bundle version"));
    }
    let log_hex = as_str(obj(&root, "log_public_key").unwrap_or(&JsonValue::Null))
        .ok_or_else(|| err("INVALID_ARGUMENT", "trust bundle log key"))?;
    let log_public_key = fixed32(log_hex, "trust bundle log key")?;
    if let Some(pin) = pinned_ed {
        if pin != &log_public_key {
            return Err(err(
                "RECEIPT_SIGNATURE_INVALID",
                "trust bundle log key mismatch",
            ));
        }
    }
    let sig_hex = as_str(obj(&root, "signature").unwrap_or(&JsonValue::Null))
        .ok_or_else(|| err("RECEIPT_SIGNATURE_INVALID", "trust bundle signature"))?;
    let sig = hex_decode(sig_hex, 64)
        .map_err(|_| err("RECEIPT_SIGNATURE_INVALID", "trust bundle signature"))?;
    let payload_entries: Vec<(String, JsonValue)> = entries
        .iter()
        .filter(|(k, _)| k != "signature" && k != "mldsa65_signature")
        .cloned()
        .collect();
    let payload = JsonValue::Object(payload_entries);
    let canon =
        canonical_json(&payload).map_err(|_| err("INVALID_ARGUMENT", "trust bundle canonical"))?;
    let mut signing = Vec::with_capacity(21 + canon.len());
    signing.extend_from_slice(b"RAIL-TRUST-BUNDLE-V1");
    signing.extend_from_slice(canon.as_bytes());
    if !ed25519::verify(&log_public_key, &signing, &sig) {
        return Err(err(
            "RECEIPT_SIGNATURE_INVALID",
            "trust bundle signature invalid",
        ));
    }
    let mldsa65_public_key = match obj(&root, "mldsa65_public_key").and_then(as_str) {
        Some(h) if !h.is_empty() => {
            let pk = hex_decode(h, 1952)
                .map_err(|_| err("INVALID_ARGUMENT", "trust bundle mldsa key"))?;
            if let Some(pin) = pinned_mldsa {
                if pin != pk.as_slice() {
                    return Err(err(
                        "RECEIPT_SIGNATURE_INVALID",
                        "trust bundle mldsa key mismatch",
                    ));
                }
            }
            let sig_hex = obj(&root, "mldsa65_signature")
                .and_then(as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    err(
                        "RECEIPT_SIGNATURE_INVALID",
                        "trust bundle mldsa signature missing",
                    )
                })?;
            let ml_sig = hex_decode(sig_hex, 3309)
                .map_err(|_| err("RECEIPT_SIGNATURE_INVALID", "trust bundle mldsa signature"))?;
            if !verify_mldsa(&pk, &signing, &ml_sig) {
                return Err(err(
                    "RECEIPT_SIGNATURE_INVALID",
                    "trust bundle mldsa signature invalid",
                ));
            }
            Some(pk)
        }
        _ => {
            if pinned_mldsa.is_some() {
                return Err(err(
                    "RECEIPT_SIGNATURE_INVALID",
                    "trust bundle mldsa key missing",
                ));
            }
            None
        }
    };
    let policy_hash = fixed32(
        as_str(obj(&root, "policy_hash").unwrap_or(&JsonValue::Null))
            .ok_or_else(|| err("INVALID_ARGUMENT", "trust bundle policy hash"))?,
        "trust bundle policy hash",
    )?;
    let credential_header = as_str(obj(&root, "credential_header").unwrap_or(&JsonValue::Null))
        .unwrap_or("authorization")
        .trim()
        .to_ascii_lowercase();
    if credential_header.is_empty() || credential_header.len() > 64 {
        return Err(err("INVALID_ARGUMENT", "trust bundle credential header"));
    }
    let epochs_val = obj(&root, "witness_epochs")
        .ok_or_else(|| err("INVALID_ARGUMENT", "trust bundle epochs"))?;
    let epochs_items =
        as_array(epochs_val).ok_or_else(|| err("INVALID_ARGUMENT", "trust bundle epochs"))?;
    if epochs_items.is_empty() {
        return Err(err("INVALID_ARGUMENT", "trust bundle epochs"));
    }
    let mut epochs = HashMap::new();
    let mut prev_epoch = 0u64;
    for e in epochs_items {
        let epoch = obj(e, "epoch")
            .and_then(as_u64)
            .ok_or_else(|| err("INVALID_ARGUMENT", "trust bundle epoch"))?;
        if epoch == 0 || epoch <= prev_epoch {
            return Err(err("INVALID_ARGUMENT", "trust bundle epoch order"));
        }
        prev_epoch = epoch;
        let quorum = obj(e, "quorum")
            .and_then(as_u64)
            .ok_or_else(|| err("INVALID_ARGUMENT", "trust bundle quorum"))?
            as usize;
        let keys_val = obj(e, "witness_public_keys")
            .and_then(as_array)
            .ok_or_else(|| err("INVALID_ARGUMENT", "trust bundle witness keys"))?;
        if keys_val.len() < 2 || keys_val.len() > 3 || quorum < 2 || quorum > keys_val.len() {
            return Err(err("INVALID_ARGUMENT", "trust bundle epoch quorum"));
        }
        let mut pubs = Vec::with_capacity(keys_val.len());
        for k in keys_val {
            let h = as_str(k).ok_or_else(|| err("INVALID_ARGUMENT", "trust bundle witness key"))?;
            let p = fixed32(h, "trust bundle witness key")?;
            if pubs.contains(&p) {
                return Err(err("INVALID_ARGUMENT", "trust bundle duplicate witness"));
            }
            pubs.push(p);
        }
        let want = witness_config_hash(epoch, &pubs);
        let got = fixed32(
            as_str(obj(e, "config_hash").unwrap_or(&JsonValue::Null))
                .ok_or_else(|| err("INVALID_ARGUMENT", "trust bundle config hash"))?,
            "trust bundle config hash",
        )?;
        if got != want {
            return Err(err("INVALID_ARGUMENT", "trust bundle config hash"));
        }
        epochs.insert(
            epoch,
            ClearingEpoch {
                quorum,
                witness_public_keys: pubs,
            },
        );
    }
    let mut attestation_levels = HashSet::new();
    let mut measurements = Vec::new();
    if let Some(att) = obj(&root, "attestation") {
        if let Some(levels) = obj(att, "levels").and_then(as_array) {
            for l in levels {
                match as_str(l) {
                    Some("software") => {
                        attestation_levels.insert(0);
                    }
                    Some("hardware") => {
                        attestation_levels.insert(1);
                    }
                    Some(_) => {
                        return Err(err("INVALID_ARGUMENT", "trust bundle attestation level"));
                    }
                    None => return Err(err("INVALID_ARGUMENT", "trust bundle attestation level")),
                }
            }
        }
        if let Some(ms) = obj(att, "measurements").and_then(as_array) {
            for m in ms {
                let h =
                    as_str(m).ok_or_else(|| err("INVALID_ARGUMENT", "trust bundle measurement"))?;
                measurements.push(fixed32(h, "trust bundle measurement")?);
            }
        }
    }
    let mut escrow_required = false;
    let mut escrow_approvers = Vec::new();
    if let Some(esc) = obj(&root, "escrow") {
        escrow_required = matches!(obj(esc, "required"), Some(JsonValue::Bool(true)));
        if let Some(list) = obj(esc, "approvers").and_then(as_array) {
            for a in list {
                let h =
                    as_str(a).ok_or_else(|| err("INVALID_ARGUMENT", "trust bundle approver"))?;
                escrow_approvers.push(fixed32(h, "trust bundle approver")?);
            }
        }
    }
    Ok(ClearingTrust {
        log_public_key,
        mldsa65_public_key,
        policy_hash,
        credential_header,
        epochs,
        attestation_levels,
        measurements,
        escrow_required,
        escrow_approvers,
    })
}

fn verify_mldsa(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if public.len() != 1952 || signature.len() != 3309 {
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

/// Verifier configuration.
#[derive(Debug, Clone)]
pub struct ClearingVerifierConfig {
    pub trust: ClearingTrust,
    pub require_hybrid: bool,
    pub allow_classical_downgrade: bool,
    pub require_hardware: bool,
    pub require_escrow: bool,
    /// Replay window in milliseconds. `None` uses 300,000 ms; negative values
    /// are represented by `Some(0)` which disables replay caching.
    pub replay_window_ms: Option<u64>,
}

struct ReplayEntry {
    binding: [u8; 32],
    receipt_id: [u8; 32],
    expires_ms: u64,
}

/// Thread-safe offline clearing verifier.
pub struct ClearingVerifier {
    cfg: ClearingVerifierConfig,
    replay: Mutex<HashMap<[u8; 16], ReplayEntry>>,
}

impl ClearingVerifier {
    pub fn new(cfg: ClearingVerifierConfig) -> Result<Self, SdkError> {
        if cfg.trust.log_public_key == [0u8; 32] {
            return Err(err("INVALID_ARGUMENT", "clearing trust key"));
        }
        Ok(Self {
            cfg,
            replay: Mutex::new(HashMap::new()),
        })
    }

    /// Verifies a request given framework-neutral parts.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_parts(
        &self,
        method: &str,
        host: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
        now_ms: u64,
    ) -> Result<VerifiedClearing, SdkError> {
        if body.len() > 16 * 1024 * 1024 {
            return Err(err("RESOURCE_EXHAUSTED", "request body too large"));
        }
        let find_header = |name: &str| -> Option<&str> {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        };
        let receipt_header = find_header("rail-clearing-receipt")
            .ok_or_else(|| err("RECEIPT_UNAVAILABLE", "clearing receipt header missing"))?;
        let digest_header = find_header("content-digest")
            .ok_or_else(|| err("RECEIPT_UNAVAILABLE", "content-digest header missing"))?;
        let receipt = parse_clearing_receipt_header(receipt_header)?;
        let need_hybrid = self.cfg.require_hybrid
            || (self.cfg.trust.mldsa65_public_key.is_some() && !self.cfg.allow_classical_downgrade);
        let verified = verify_clearing_receipt(
            &receipt,
            &self.cfg.trust.log_public_key,
            self.cfg.trust.mldsa65_public_key.as_deref(),
            need_hybrid,
        )?;
        let stmt = &verified.statement;
        if stmt.credential_header.to_ascii_lowercase() != self.cfg.trust.credential_header {
            return Err(err("CLEARING_DENIED", "credential header mismatch"));
        }
        let mc = clearing_method_code(method)?;
        let (host_name, port) = split_host_port(host, 443)?;
        let path_str = if path.is_empty() { "/" } else { path };
        let body_digest = sha256(body);
        let cd = parse_content_digest_header(digest_header)?;
        if cd != body_digest
            || stmt.content_digest != body_digest
            || stmt.body_len != body.len() as u64
        {
            return Err(err("CONTENT_DIGEST_INVALID", "content digest mismatch"));
        }
        if stmt.method != mc
            || stmt.port != port
            || !stmt.host.eq_ignore_ascii_case(&host_name)
            || stmt.path != path_str
        {
            return Err(err("CLEARING_DENIED", "request line mismatch"));
        }
        let hd = canonical_headers_digest(headers, &stmt.credential_header)?;
        if hd != stmt.headers_digest {
            return Err(err("CLEARING_DENIED", "headers mismatch"));
        }
        let binding = canonical_request_binding_digest(
            stmt.method,
            stmt.scheme,
            &stmt.host,
            stmt.port,
            &stmt.path,
            &hd,
            &body_digest,
            stmt.body_len,
        )?;
        if binding != stmt.request_binding_digest {
            return Err(err("CLEARING_DENIED", "request binding mismatch"));
        }
        if stmt.policy_hash != self.cfg.trust.policy_hash {
            return Err(err("POLICY_HASH_MISMATCH", "clearing policy hash mismatch"));
        }
        if !self.cfg.trust.attestation_levels.is_empty()
            && !self
                .cfg
                .trust
                .attestation_levels
                .contains(&stmt.attestation_level)
        {
            return Err(err("ATTESTATION_REQUIRED", "attestation level not trusted"));
        }
        if self.cfg.require_hardware && stmt.attestation_level < 1 {
            return Err(err("ATTESTATION_REQUIRED", "hardware attestation required"));
        }
        if !self.cfg.trust.measurements.is_empty()
            && !self
                .cfg
                .trust
                .measurements
                .iter()
                .any(|m| m == &stmt.attestation_measurement)
        {
            return Err(err("ATTESTATION_INVALID", "measurement not trusted"));
        }
        if self.cfg.require_escrow && stmt.escrow_approval_digest == [0u8; 32] {
            return Err(err("ESCROW_REQUIRED", "escrow approval required"));
        }
        self.check_lifetime(stmt, now_ms)?;
        self.check_replay(stmt, verified.receipt_id, now_ms)?;
        Ok(verified)
    }

    fn check_lifetime(&self, stmt: &ClearingStatement, now_ms: u64) -> Result<(), SdkError> {
        if stmt.issued_at_ms > now_ms.saturating_add(CLEARING_MAX_CLOCK_SKEW_MS) {
            return Err(err("RECEIPT_EXPIRED", "receipt issued in future"));
        }
        if now_ms > stmt.exp_ms {
            return Err(err("RECEIPT_EXPIRED", "receipt expired"));
        }
        let window = match self.cfg.replay_window_ms {
            None => CLEARING_RECEIPT_TTL_MS,
            Some(0) => return Ok(()),
            Some(w) => w,
        };
        if now_ms > stmt.issued_at_ms && now_ms - stmt.issued_at_ms > window {
            return Err(err("RECEIPT_EXPIRED", "receipt outside replay window"));
        }
        Ok(())
    }

    /// Convenience wrapper accepting any iterator of header name/value pairs.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_header_map<I>(
        &self,
        method: &str,
        host: &str,
        path: &str,
        headers: I,
        body: &[u8],
        now_ms: u64,
    ) -> Result<VerifiedClearing, SdkError>
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let pairs: Vec<(String, String)> = headers.into_iter().collect();
        self.verify_parts(method, host, path, &pairs, body, now_ms)
    }

    fn check_replay(
        &self,
        stmt: &ClearingStatement,
        receipt_id: [u8; 32],
        now_ms: u64,
    ) -> Result<(), SdkError> {
        let window = match self.cfg.replay_window_ms {
            None => 300_000u64,
            Some(0) => return Ok(()),
            Some(w) => w,
        };
        let mut guard = self
            .replay
            .lock()
            .map_err(|_| err("CLEARING_DENIED", "replay lock poisoned"))?;
        if guard.len() >= 8192 {
            guard.retain(|_, e| e.expires_ms > now_ms);
            if guard.len() >= 8192 {
                return Err(err("RESOURCE_EXHAUSTED", "replay cache full"));
            }
        }
        if let Some(e) = guard.get(&stmt.idempotency_key) {
            if e.expires_ms > now_ms {
                if e.binding != stmt.request_binding_digest || e.receipt_id != receipt_id {
                    return Err(err("IDEMPOTENCY_CONFLICT", "clearing idempotency conflict"));
                }
                return Err(err("REPLAY_DETECTED", "clearing receipt replay"));
            }
            guard.remove(&stmt.idempotency_key);
        }
        guard.insert(
            stmt.idempotency_key,
            ReplayEntry {
                binding: stmt.request_binding_digest,
                receipt_id,
                expires_ms: now_ms.saturating_add(window),
            },
        );
        Ok(())
    }
}

fn split_host_port(host: &str, default_port: u16) -> Result<(String, u16), SdkError> {
    let host = host.trim();
    if host.is_empty() || host.len() > 300 {
        return Err(err("CLEARING_DENIED", "clearing host"));
    }
    if host.starts_with('[') {
        return Err(err("CLEARING_DENIED", "clearing host form"));
    }
    if let Some(idx) = host.rfind(':') {
        if host[..idx].contains(':') {
            return Err(err("CLEARING_DENIED", "clearing host form"));
        }
        let p: u16 = host[idx + 1..]
            .parse()
            .map_err(|_| err("CLEARING_DENIED", "clearing host port"))?;
        if p == 0 {
            return Err(err("CLEARING_DENIED", "clearing host port"));
        }
        return Ok((host[..idx].to_ascii_lowercase(), p));
    }
    Ok((host.to_ascii_lowercase(), default_port))
}
