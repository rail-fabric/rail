// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//! Canonical receipt entries, RFC 9162 Merkle proofs, RFC 9942 COSE receipts,
//! and checkpoint bundles (SPEC-002/SPEC-003/SPEC-005).

use crate::SdkError;
use crate::cbor::{
    Decoder, write_array_header, write_bstr, write_int, write_map_header, write_null, write_tstr,
    write_uint,
};
use crate::ed25519;
use crate::sha256::sha256;

pub const RECEIPT_ENTRY_MAX_BYTES: usize = 256;
pub const RECEIPT_HARD_CAP_BYTES: usize = 65536;
pub const MAX_PROOF_HASHES: usize = 64;
pub const MAX_CHECKPOINT_BODY_SIZE: usize = 512;

pub const COSE_ALG_EDDSA: i64 = -8;
pub const COSE_ALG_ED25519: i64 = -19;
pub const COSE_HEADER_ALG: i64 = 1;
pub const COSE_HEADER_VDS: i64 = 395;
pub const COSE_HEADER_VDP: i64 = 396;
pub const VDS_RFC9162_SHA256: i64 = 1;
pub const VDP_INCLUSION: i64 = -1;
pub const VDP_CONSISTENCY: i64 = -2;
pub const COSE_TAG_SIGN1: u64 = 18;

/// Allowed COSE algorithm policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuitePolicy {
    pub allow_alg8: bool,
    pub allow_alg19: bool,
}

impl Default for SuitePolicy {
    fn default() -> Self {
        SuitePolicy {
            allow_alg8: true,
            allow_alg19: true,
        }
    }
}

impl SuitePolicy {
    pub fn allows(&self, alg: i64) -> bool {
        match alg {
            COSE_ALG_EDDSA => self.allow_alg8,
            COSE_ALG_ED25519 => self.allow_alg19,
            _ => false,
        }
    }
}

/// Canonical receipt entry (10-item CBOR array).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptEntry {
    pub prev_entry_hash: [u8; 32],
    pub sequence: u64,
    pub action_digest: [u8; 32],
    pub decision_digest: [u8; 32],
    pub policy_hash: [u8; 32],
    pub fencing_token: u64,
    pub idempotency_key: [u8; 16],
    pub authority_epoch: u64,
    pub outcome_code: u8,
}

fn receipt_err(detail: &str) -> SdkError {
    SdkError::new("RECEIPT_MALFORMED", detail)
}

fn fixed<const N: usize>(v: Vec<u8>) -> Result<[u8; N], SdkError> {
    if v.len() != N {
        return Err(receipt_err("fixed field length"));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&v);
    Ok(out)
}

/// Encodes a canonical 10-item receipt entry.
pub fn encode_receipt_entry(e: &ReceiptEntry) -> Result<Vec<u8>, SdkError> {
    if e.sequence == 0 || e.sequence > i64::MAX as u64 {
        return Err(SdkError::new("MALFORMED", "receipt sequence out of range"));
    }
    if e.outcome_code > 4 {
        return Err(SdkError::new("MALFORMED", "receipt outcome out of range"));
    }
    let mut out = Vec::with_capacity(RECEIPT_ENTRY_MAX_BYTES);
    write_array_header(&mut out, 10);
    write_uint(&mut out, 1);
    write_bstr(&mut out, &e.prev_entry_hash);
    write_uint(&mut out, e.sequence);
    write_bstr(&mut out, &e.action_digest);
    write_bstr(&mut out, &e.decision_digest);
    write_bstr(&mut out, &e.policy_hash);
    write_uint(&mut out, e.fencing_token);
    write_bstr(&mut out, &e.idempotency_key);
    write_uint(&mut out, e.authority_epoch);
    write_uint(&mut out, e.outcome_code as u64);
    if out.len() > RECEIPT_ENTRY_MAX_BYTES {
        return Err(SdkError::new(
            "RECEIPT_TOO_LARGE",
            "entry exceeds 256 bytes",
        ));
    }
    Ok(out)
}

/// Strictly decodes a canonical 10-item receipt entry.
pub fn decode_receipt_entry(b: &[u8]) -> Result<ReceiptEntry, SdkError> {
    if b.is_empty() || b.len() > RECEIPT_ENTRY_MAX_BYTES {
        return Err(receipt_err("receipt entry length"));
    }
    let mut d = Decoder::new(b);
    let n = d
        .array_len(10)
        .map_err(|_| receipt_err("receipt entry array"))?;
    if n != 10 {
        return Err(receipt_err("receipt entry array length"));
    }
    let ver = d.uint().map_err(|_| receipt_err("receipt entry version"))?;
    if ver != 1 {
        return Err(receipt_err("receipt entry version"));
    }
    let prev_entry_hash = fixed::<32>(d.bstr(32).map_err(|_| receipt_err("prev hash"))?)?;
    let sequence = d.uint().map_err(|_| receipt_err("sequence"))?;
    if sequence == 0 || sequence > i64::MAX as u64 {
        return Err(receipt_err("sequence range"));
    }
    let action_digest = fixed::<32>(d.bstr(32).map_err(|_| receipt_err("action digest"))?)?;
    let decision_digest = fixed::<32>(d.bstr(32).map_err(|_| receipt_err("decision digest"))?)?;
    let policy_hash = fixed::<32>(d.bstr(32).map_err(|_| receipt_err("policy hash"))?)?;
    let fencing_token = d.uint().map_err(|_| receipt_err("fencing token"))?;
    let idempotency_key = fixed::<16>(d.bstr(16).map_err(|_| receipt_err("idempotency key"))?)?;
    let authority_epoch = d.uint().map_err(|_| receipt_err("authority epoch"))?;
    let outcome = d.uint().map_err(|_| receipt_err("outcome"))?;
    if outcome > 4 {
        return Err(receipt_err("outcome range"));
    }
    d.finish().map_err(|_| receipt_err("trailing bytes"))?;
    Ok(ReceiptEntry {
        prev_entry_hash,
        sequence,
        action_digest,
        decision_digest,
        policy_hash,
        fencing_token,
        idempotency_key,
        authority_epoch,
        outcome_code: outcome as u8,
    })
}

/// SHA-256(0x00 || entry).
pub fn leaf_hash(entry: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(1 + entry.len());
    buf.push(0x00);
    buf.extend_from_slice(entry);
    sha256(&buf)
}

fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..65].copy_from_slice(right);
    sha256(&buf)
}

fn ceil_log2(n: u64) -> usize {
    if n <= 1 {
        0
    } else {
        (64 - (n - 1).leading_zeros()) as usize
    }
}

/// Recomputes the RFC 9162 root from a leaf hash and inclusion path.
pub fn compute_inclusion_root(
    leaf_hash: [u8; 32],
    leaf_index: u64,
    tree_size: u64,
    path: &[[u8; 32]],
) -> Result<[u8; 32], SdkError> {
    let proof_err = |d: &str| SdkError::new("RECEIPT_PROOF_INVALID", d);
    if tree_size == 0 || leaf_index >= tree_size {
        return Err(proof_err("inclusion index out of range"));
    }
    if path.len() > MAX_PROOF_HASHES || path.len() > ceil_log2(tree_size) + 1 {
        return Err(proof_err("inclusion path length invalid"));
    }
    let mut fn_ = leaf_index;
    let mut sn = tree_size - 1;
    let mut r = leaf_hash;
    for p in path {
        if sn == 0 {
            return Err(proof_err("inclusion path extra hashes"));
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = hash_node(p, &r);
            if fn_ & 1 == 0 {
                while fn_ & 1 == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            r = hash_node(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    if sn != 0 {
        return Err(proof_err("inclusion path incomplete"));
    }
    Ok(r)
}

/// Verifies an inclusion proof against a root.
pub fn verify_inclusion(
    leaf_hash: [u8; 32],
    leaf_index: u64,
    tree_size: u64,
    path: &[[u8; 32]],
    root: [u8; 32],
) -> Result<(), SdkError> {
    let got = compute_inclusion_root(leaf_hash, leaf_index, tree_size, path)?;
    if got != root {
        return Err(SdkError::new(
            "RECEIPT_ROOT_MISMATCH",
            "inclusion root mismatch",
        ));
    }
    Ok(())
}

/// Verifies an RFC 9162 consistency proof between two roots.
pub fn verify_consistency(
    old_size: u64,
    new_size: u64,
    old_root: [u8; 32],
    new_root: [u8; 32],
    path: &[[u8; 32]],
) -> Result<(), SdkError> {
    let proof_err = |d: &str| SdkError::new("RECEIPT_PROOF_INVALID", d);
    if old_size == 0 || new_size <= old_size {
        return Err(proof_err("consistency sizes invalid"));
    }
    if path.is_empty() {
        return Err(proof_err("consistency path empty"));
    }
    if path.len() > MAX_PROOF_HASHES || path.len() > ceil_log2(new_size) + 1 {
        return Err(proof_err("consistency path length invalid"));
    }
    let mut buf: Vec<[u8; 32]> = Vec::with_capacity(path.len() + 1);
    if old_size & (old_size - 1) == 0 {
        buf.push(old_root);
    }
    buf.extend_from_slice(path);
    if buf.is_empty() {
        return Err(proof_err("consistency path empty"));
    }
    let mut fn_ = old_size - 1;
    let mut sn = new_size - 1;
    while fn_ & 1 == 1 {
        fn_ >>= 1;
        sn >>= 1;
    }
    let mut fr = buf[0];
    let mut sr = buf[0];
    for i in 1..buf.len() {
        if sn == 0 {
            return Err(proof_err("consistency path extra hashes"));
        }
        let c = &buf[i];
        if fn_ & 1 == 1 || fn_ == sn {
            fr = hash_node(c, &fr);
            sr = hash_node(c, &sr);
            if fn_ & 1 == 0 {
                while fn_ & 1 == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            sr = hash_node(&sr, c);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    if fr != old_root || sr != new_root || sn != 0 {
        return Err(proof_err("consistency proof mismatch"));
    }
    Ok(())
}

fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + protected.len() + payload.len());
    write_array_header(&mut out, 4);
    write_tstr(&mut out, "Signature1");
    write_bstr(&mut out, protected);
    write_bstr(&mut out, &[]);
    write_bstr(&mut out, payload);
    out
}

#[derive(Debug, Clone)]
struct InclusionProof {
    tree_size: u64,
    leaf_index: u64,
    path: Vec<[u8; 32]>,
}

#[derive(Debug, Clone)]
struct ConsistencyProof {
    old_size: u64,
    new_size: u64,
    path: Vec<[u8; 32]>,
}

struct ParsedReceipt {
    protected: Vec<u8>,
    signature: [u8; 64],
    inclusion: Option<InclusionProof>,
    consistency: Option<ConsistencyProof>,
}

fn parse_path(d: &mut Decoder<'_>, min_len: usize) -> Result<Vec<[u8; 32]>, SdkError> {
    let pl = d
        .array_len(MAX_PROOF_HASHES)
        .map_err(|_| receipt_err("proof path array"))?;
    if pl < min_len {
        return Err(receipt_err("proof path empty"));
    }
    let mut path = Vec::with_capacity(pl);
    for _ in 0..pl {
        path.push(fixed::<32>(
            d.bstr(32).map_err(|_| receipt_err("proof hash"))?,
        )?);
    }
    Ok(path)
}

fn decode_receipt(b: &[u8], policy: SuitePolicy) -> Result<ParsedReceipt, SdkError> {
    if b.len() > RECEIPT_HARD_CAP_BYTES {
        return Err(SdkError::new(
            "RECEIPT_TOO_LARGE",
            "receipt exceeds hard cap",
        ));
    }
    let mut d = Decoder::new(b);
    d.tag(COSE_TAG_SIGN1)
        .map_err(|_| receipt_err("receipt tag"))?;
    let n = d.array_len(4).map_err(|_| receipt_err("receipt array"))?;
    if n != 4 {
        return Err(receipt_err("receipt array length"));
    }
    let prot = d.bstr(256).map_err(|_| receipt_err("receipt protected"))?;
    let mut pd = Decoder::new(&prot);
    let mn = pd
        .map_len(2)
        .map_err(|_| receipt_err("protected map length"))?;
    if mn != 2 {
        return Err(receipt_err("protected map length"));
    }
    let k1 = pd.int().map_err(|_| receipt_err("protected alg key"))?;
    if k1 != COSE_HEADER_ALG {
        return Err(receipt_err("protected alg key"));
    }
    let alg = pd.int().map_err(|_| receipt_err("protected alg value"))?;
    let k2 = pd.int().map_err(|_| receipt_err("protected vds key"))?;
    if k2 != COSE_HEADER_VDS {
        return Err(receipt_err("protected vds key"));
    }
    let vds = pd.int().map_err(|_| receipt_err("protected vds value"))?;
    pd.finish()
        .map_err(|_| receipt_err("protected trailing bytes"))?;
    if !policy.allows(alg) {
        return Err(SdkError::new(
            "ALGORITHM_UNSUPPORTED",
            "receipt alg not allowed",
        ));
    }
    if vds != VDS_RFC9162_SHA256 {
        return Err(receipt_err("receipt vds"));
    }
    let un = d
        .map_len(1)
        .map_err(|_| receipt_err("unprotected map length"))?;
    if un != 1 {
        return Err(receipt_err("unprotected map length"));
    }
    let uk = d.int().map_err(|_| receipt_err("unprotected key"))?;
    if uk != COSE_HEADER_VDP {
        return Err(receipt_err("unprotected key"));
    }
    let pm = d.map_len(1).map_err(|_| receipt_err("vdp map length"))?;
    if pm != 1 {
        return Err(receipt_err("vdp map length"));
    }
    let pt = d.int().map_err(|_| receipt_err("vdp proof type"))?;
    if pt != VDP_INCLUSION && pt != VDP_CONSISTENCY {
        return Err(receipt_err("vdp proof type"));
    }
    let an = d.array_len(1).map_err(|_| receipt_err("vdp proof array"))?;
    if an != 1 {
        return Err(receipt_err("vdp proof array"));
    }
    let content = d.bstr(4096).map_err(|_| receipt_err("vdp proof content"))?;
    d.null()
        .map_err(|_| receipt_err("receipt payload not detached null"))?;
    let sig = fixed::<64>(d.bstr(64).map_err(|_| receipt_err("receipt signature"))?)?;
    d.finish()
        .map_err(|_| receipt_err("receipt trailing bytes"))?;

    let mut parsed = ParsedReceipt {
        protected: prot,
        signature: sig,
        inclusion: None,
        consistency: None,
    };
    let mut cd = Decoder::new(&content);
    let cn = cd
        .array_len(3)
        .map_err(|_| receipt_err("proof content array"))?;
    if cn != 3 {
        return Err(receipt_err("proof content array length"));
    }
    if pt == VDP_INCLUSION {
        let tree_size = cd.uint().map_err(|_| receipt_err("inclusion tree size"))?;
        if tree_size == 0 || tree_size > i64::MAX as u64 {
            return Err(receipt_err("inclusion tree size"));
        }
        let leaf_index = cd.uint().map_err(|_| receipt_err("inclusion leaf index"))?;
        if leaf_index >= tree_size {
            return Err(receipt_err("inclusion leaf index"));
        }
        let path = parse_path(&mut cd, 0)?;
        cd.finish()
            .map_err(|_| receipt_err("inclusion trailing bytes"))?;
        parsed.inclusion = Some(InclusionProof {
            tree_size,
            leaf_index,
            path,
        });
    } else {
        let old_size = cd.uint().map_err(|_| receipt_err("consistency old size"))?;
        if old_size == 0 || old_size > i64::MAX as u64 {
            return Err(receipt_err("consistency old size"));
        }
        let new_size = cd.uint().map_err(|_| receipt_err("consistency new size"))?;
        if new_size <= old_size || new_size > i64::MAX as u64 {
            return Err(receipt_err("consistency new size"));
        }
        let path = parse_path(&mut cd, 1)?;
        cd.finish()
            .map_err(|_| receipt_err("consistency trailing bytes"))?;
        parsed.consistency = Some(ConsistencyProof {
            old_size,
            new_size,
            path,
        });
    }
    Ok(parsed)
}

/// Verifies a COSE_Sign1 inclusion receipt against an entry CBOR and public key.
/// Returns the recomputed root covered by the signature.
pub fn verify_inclusion_receipt(
    receipt_bytes: &[u8],
    entry_cbor: &[u8],
    public: &[u8; 32],
    policy: SuitePolicy,
) -> Result<[u8; 32], SdkError> {
    let pr = decode_receipt(receipt_bytes, policy)?;
    let inc = match pr.inclusion {
        Some(ref p) if pr.consistency.is_none() => p,
        _ => return Err(receipt_err("expected inclusion receipt")),
    };
    let leaf = leaf_hash(entry_cbor);
    let root = compute_inclusion_root(leaf, inc.leaf_index, inc.tree_size, &inc.path)?;
    let ss = sig_structure(&pr.protected, &root);
    if !ed25519::verify(public, &ss, &pr.signature) {
        return Err(SdkError::new(
            "RECEIPT_SIGNATURE_INVALID",
            "inclusion receipt signature invalid",
        ));
    }
    Ok(root)
}

/// Verifies a COSE_Sign1 consistency receipt between two roots.
pub fn verify_consistency_receipt(
    receipt_bytes: &[u8],
    old_root: [u8; 32],
    new_root: [u8; 32],
    public: &[u8; 32],
    policy: SuitePolicy,
) -> Result<(), SdkError> {
    let pr = decode_receipt(receipt_bytes, policy)?;
    let con = match pr.consistency {
        Some(ref p) if pr.inclusion.is_none() => p,
        _ => return Err(receipt_err("expected consistency receipt")),
    };
    let ss = sig_structure(&pr.protected, &new_root);
    if !ed25519::verify(public, &ss, &pr.signature) {
        return Err(SdkError::new(
            "RECEIPT_SIGNATURE_INVALID",
            "consistency receipt signature invalid",
        ));
    }
    verify_consistency(con.old_size, con.new_size, old_root, new_root, &con.path)
}

/// Decodes and validates a checkpoint body (5-item CBOR array).
pub fn decode_checkpoint_body(b: &[u8]) -> Result<(), SdkError> {
    let cp_err = |d: &str| SdkError::new("CHECKPOINT_INVALID", d);
    if b.is_empty() || b.len() > MAX_CHECKPOINT_BODY_SIZE {
        return Err(cp_err("checkpoint body length"));
    }
    let mut d = Decoder::new(b);
    let n = d
        .array_len(5)
        .map_err(|_| cp_err("checkpoint body array"))?;
    if n != 5 {
        return Err(cp_err("checkpoint body array length"));
    }
    let ver = d.uint().map_err(|_| cp_err("checkpoint version"))?;
    if ver != 1 {
        return Err(cp_err("checkpoint version"));
    }
    let ts = d.uint().map_err(|_| cp_err("checkpoint tree size"))?;
    if ts == 0 || ts > i64::MAX as u64 {
        return Err(cp_err("checkpoint tree size"));
    }
    let root = d.bstr(32).map_err(|_| cp_err("checkpoint root"))?;
    if root.len() != 32 {
        return Err(cp_err("checkpoint root length"));
    }
    let _timestamp = d.uint().map_err(|_| cp_err("checkpoint timestamp"))?;
    let prev = d.bstr(32).map_err(|_| cp_err("checkpoint prev hash"))?;
    if prev.len() != 32 {
        return Err(cp_err("checkpoint prev hash length"));
    }
    d.finish()
        .map_err(|_| cp_err("checkpoint trailing bytes"))?;
    Ok(())
}

fn verify_checkpoint_cose(
    sig_bytes: &[u8],
    expected_body: &[u8],
    public: &[u8; 32],
    policy: SuitePolicy,
) -> Result<(), SdkError> {
    let cp_err = |d: &str| SdkError::new("CHECKPOINT_INVALID", d);
    let mut d = Decoder::new(sig_bytes);
    d.tag(COSE_TAG_SIGN1)
        .map_err(|_| cp_err("checkpoint cose tag"))?;
    let n = d
        .array_len(4)
        .map_err(|_| cp_err("checkpoint cose array"))?;
    if n != 4 {
        return Err(cp_err("checkpoint cose array length"));
    }
    let prot = d
        .bstr(64)
        .map_err(|_| cp_err("checkpoint cose protected"))?;
    let mut pd = Decoder::new(&prot);
    let mn = pd
        .map_len(1)
        .map_err(|_| cp_err("checkpoint protected map"))?;
    if mn != 1 {
        return Err(cp_err("checkpoint protected map length"));
    }
    let k = pd.int().map_err(|_| cp_err("checkpoint protected key"))?;
    if k != COSE_HEADER_ALG {
        return Err(cp_err("checkpoint protected key"));
    }
    let alg = pd.int().map_err(|_| cp_err("checkpoint protected alg"))?;
    pd.finish()
        .map_err(|_| cp_err("checkpoint protected trailing"))?;
    if !policy.allows(alg) {
        return Err(SdkError::new(
            "ALGORITHM_UNSUPPORTED",
            "checkpoint alg not allowed",
        ));
    }
    let un = d.map_len(0).map_err(|_| cp_err("checkpoint unprotected"))?;
    if un != 0 {
        return Err(cp_err("checkpoint unprotected not empty"));
    }
    let payload = d
        .bstr(MAX_CHECKPOINT_BODY_SIZE)
        .map_err(|_| cp_err("checkpoint payload"))?;
    if payload != expected_body {
        return Err(cp_err("checkpoint payload mismatch"));
    }
    let sig = d.bstr(64).map_err(|_| cp_err("checkpoint signature"))?;
    if sig.len() != 64 {
        return Err(cp_err("checkpoint signature length"));
    }
    d.finish().map_err(|_| cp_err("checkpoint cose trailing"))?;
    let ss = sig_structure(&prot, expected_body);
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig);
    if !ed25519::verify(public, &ss, &sig_arr) {
        return Err(cp_err("checkpoint signature invalid"));
    }
    Ok(())
}

/// Verifies a checkpoint body and 2-of-3 witness bundle offline.
pub fn verify_checkpoint_bundle(
    bundle_raw: &[u8],
    body_raw: &[u8],
    log_public: &[u8; 32],
    witnesses: &[[u8; 32]],
    policy: SuitePolicy,
) -> Result<(), SdkError> {
    let cp_err = |d: &str| SdkError::new("CHECKPOINT_INVALID", d);
    decode_checkpoint_body(body_raw)?;
    if witnesses.is_empty() || witnesses.len() > 3 {
        return Err(cp_err("witness registry must hold 1..3 keys"));
    }
    if bundle_raw.len() > RECEIPT_HARD_CAP_BYTES {
        return Err(SdkError::new(
            "RECEIPT_TOO_LARGE",
            "checkpoint bundle too large",
        ));
    }
    let mut d = Decoder::new(bundle_raw);
    let n = d
        .array_len(2)
        .map_err(|_| cp_err("checkpoint bundle array"))?;
    if n != 2 {
        return Err(cp_err("checkpoint bundle array length"));
    }
    let log_sig = d
        .bstr(4096)
        .map_err(|_| cp_err("checkpoint log signature"))?;
    if log_sig.is_empty() {
        return Err(cp_err("checkpoint log signature"));
    }
    let wn = d
        .array_len(16)
        .map_err(|_| cp_err("checkpoint witness array"))?;
    if wn == 0 {
        return Err(cp_err("checkpoint witness array length"));
    }
    let mut witness_sigs = Vec::with_capacity(wn);
    for _ in 0..wn {
        let ws = d
            .bstr(4096)
            .map_err(|_| cp_err("checkpoint witness signature"))?;
        if ws.is_empty() {
            return Err(cp_err("checkpoint witness signature"));
        }
        witness_sigs.push(ws);
    }
    d.finish()
        .map_err(|_| cp_err("checkpoint bundle trailing bytes"))?;
    if let Err(e) = verify_checkpoint_cose(&log_sig, body_raw, log_public, policy) {
        if e.code == "ALGORITHM_UNSUPPORTED" {
            return Err(e);
        }
        return Err(cp_err("log signature invalid"));
    }
    let mut used = vec![false; witnesses.len()];
    let mut valid = 0usize;
    for ws in &witness_sigs {
        let mut matched: Option<usize> = None;
        for (ki, wp) in witnesses.iter().enumerate() {
            if verify_checkpoint_cose(ws, body_raw, wp, policy).is_ok() {
                matched = Some(ki);
                break;
            }
        }
        let Some(ki) = matched else {
            if let Err(e) = verify_checkpoint_cose(ws, body_raw, &witnesses[0], policy) {
                if e.code == "ALGORITHM_UNSUPPORTED" {
                    return Err(e);
                }
            }
            return Err(cp_err("unknown or invalid witness signature"));
        };
        if used[ki] {
            return Err(cp_err("duplicate witness key"));
        }
        used[ki] = true;
        valid += 1;
    }
    if valid < 2 {
        return Err(SdkError::new(
            "CHECKPOINT_NO_QUORUM",
            "fewer than two distinct witnesses",
        ));
    }
    Ok(())
}

// Keep the CBOR writer helpers referenced so the canonical encoding module is
// exercised by the SDK surface even when only verification is used.
#[allow(dead_code)]
fn _canonical_writer_surface(out: &mut Vec<u8>) {
    write_map_header(out, 0);
    write_int(out, -1);
    write_null(out);
}
