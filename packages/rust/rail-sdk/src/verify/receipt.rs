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
use std::collections::HashMap;

pub const RECEIPT_ENTRY_MAX_BYTES: usize = 256;
pub const RECEIPT_HARD_CAP_BYTES: usize = 65536;
pub const MAX_PROOF_HASHES: usize = 64;
pub const MAX_CHECKPOINT_BODY_SIZE: usize = 512;

pub const COSE_ALG_EDDSA: i64 = -8;
pub const COSE_ALG_ED25519: i64 = -19;
pub const COSE_ALG_MLDSA65: i64 = -49;
pub const HYBRID_RECEIPT_TAG: u64 = 399;
pub const MLDSA65_PUBLIC_BYTES: usize = 1952;
pub const MLDSA65_SIGNATURE_BYTES: usize = 3309;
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
    pub allow_alg49: bool,
    pub require_hybrid: bool,
}

impl Default for SuitePolicy {
    fn default() -> Self {
        SuitePolicy {
            allow_alg8: true,
            allow_alg19: true,
            allow_alg49: true,
            require_hybrid: false,
        }
    }
}

impl SuitePolicy {
    pub fn allows(&self, alg: i64) -> bool {
        match alg {
            COSE_ALG_EDDSA => self.allow_alg8,
            COSE_ALG_ED25519 => self.allow_alg19,
            COSE_ALG_MLDSA65 => self.allow_alg49,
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
    if e.outcome_code > 5 {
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
    if outcome > 5 {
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct InclusionProof {
    tree_size: u64,
    leaf_index: u64,
    path: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConsistencyProof {
    old_size: u64,
    new_size: u64,
    path: Vec<[u8; 32]>,
}

struct ParsedReceipt {
    alg: i64,
    protected: Vec<u8>,
    signature: Vec<u8>,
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
    let sig_raw = d
        .bstr(MLDSA65_SIGNATURE_BYTES)
        .map_err(|_| receipt_err("receipt signature"))?;
    let sig = if alg == COSE_ALG_MLDSA65 {
        if sig_raw.len() != MLDSA65_SIGNATURE_BYTES {
            return Err(receipt_err("receipt signature length"));
        }
        sig_raw
    } else {
        fixed::<64>(sig_raw)
            .map_err(|_| receipt_err("receipt signature"))?
            .to_vec()
    };
    d.finish()
        .map_err(|_| receipt_err("receipt trailing bytes"))?;

    let mut parsed = ParsedReceipt {
        alg,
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
    if policy.require_hybrid {
        return Err(SdkError::new("HYBRID_REQUIRED", "hybrid receipt required"));
    }
    if pr.alg == COSE_ALG_MLDSA65 {
        return Err(SdkError::new(
            "ALGORITHM_UNSUPPORTED",
            "single ML-DSA receipt requires hybrid verifier",
        ));
    }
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
    if policy.require_hybrid {
        return Err(SdkError::new("HYBRID_REQUIRED", "hybrid receipt required"));
    }
    if pr.alg == COSE_ALG_MLDSA65 {
        return Err(SdkError::new(
            "ALGORITHM_UNSUPPORTED",
            "single ML-DSA receipt requires hybrid verifier",
        ));
    }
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

/// Decodes a checkpoint body into (tree_size, root, prev_hash, epoch).
fn decode_checkpoint_fields(b: &[u8]) -> Result<(u64, [u8; 32], [u8; 32], u64), SdkError> {
    let cp_err = |d: &str| SdkError::new("CHECKPOINT_INVALID", d);
    if b.is_empty() || b.len() > MAX_CHECKPOINT_BODY_SIZE {
        return Err(cp_err("checkpoint body length"));
    }
    let mut d = Decoder::new(b);
    let n = d
        .array_len(6)
        .map_err(|_| cp_err("checkpoint body array"))?;
    if n != 5 && n != 6 {
        return Err(cp_err("checkpoint body array length"));
    }
    let ver = d.uint().map_err(|_| cp_err("checkpoint version"))?;
    if (n == 5 && ver != 1) || (n == 6 && ver != 2) {
        return Err(cp_err("checkpoint version"));
    }
    let ts = d.uint().map_err(|_| cp_err("checkpoint tree size"))?;
    if ts == 0 || ts > i64::MAX as u64 {
        return Err(cp_err("checkpoint tree size"));
    }
    let root_raw = d.bstr(32).map_err(|_| cp_err("checkpoint root"))?;
    if root_raw.len() != 32 {
        return Err(cp_err("checkpoint root length"));
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&root_raw);
    let _timestamp = d.uint().map_err(|_| cp_err("checkpoint timestamp"))?;
    let prev_raw = d.bstr(32).map_err(|_| cp_err("checkpoint prev hash"))?;
    if prev_raw.len() != 32 {
        return Err(cp_err("checkpoint prev hash length"));
    }
    let mut prev = [0u8; 32];
    prev.copy_from_slice(&prev_raw);
    let epoch = if n == 6 {
        let ep = d.uint().map_err(|_| cp_err("checkpoint body epoch"))?;
        if ep < 2 {
            return Err(cp_err("checkpoint body epoch"));
        }
        ep
    } else {
        1
    };
    d.finish()
        .map_err(|_| cp_err("checkpoint trailing bytes"))?;
    Ok((ts, root, prev, epoch))
}

/// Decodes and validates a checkpoint body (5- or 6-item CBOR array).
pub fn decode_checkpoint_body(b: &[u8]) -> Result<(), SdkError> {
    decode_checkpoint_fields(b).map(|_| ())
}

/// Verifies a set of checkpoint bundles and fails closed with
/// WITNESS_EQUIVOCATION when two valid checkpoints claim the same tree size
/// and epoch with conflicting roots or previous-checkpoint hashes.
pub fn verify_checkpoint_set(
    checkpoints: &[(&[u8], &[u8])],
    log_public: &[u8; 32],
    witnesses: &[[u8; 32]],
    policy: SuitePolicy,
) -> Result<(), SdkError> {
    if checkpoints.is_empty() {
        return Err(SdkError::new("CHECKPOINT_INVALID", "checkpoint set"));
    }
    let mut seen: HashMap<(u64, u64), ([u8; 32], [u8; 32])> = HashMap::new();
    for (body, bundle) in checkpoints {
        verify_checkpoint_bundle(bundle, body, log_public, witnesses, policy)?;
        let (ts, root, prev, epoch) = decode_checkpoint_fields(body)?;
        if let Some((prev_root, prev_prev)) = seen.get(&(ts, epoch)) {
            if prev_root != &root || prev_prev != &prev {
                return Err(SdkError::new(
                    "WITNESS_EQUIVOCATION",
                    "conflicting checkpoints at same tree size and epoch",
                ));
            }
        } else {
            seen.insert((ts, epoch), (root, prev));
        }
    }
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

/// Decodes a tag-399 hybrid receipt into its Ed25519 and ML-DSA-65 COSE_Sign1
/// members (SPEC-007 §3.4).
fn decode_hybrid_receipt(b: &[u8]) -> Result<(Vec<u8>, Vec<u8>), SdkError> {
    if b.len() > RECEIPT_HARD_CAP_BYTES {
        return Err(SdkError::new(
            "RECEIPT_TOO_LARGE",
            "hybrid receipt exceeds hard cap",
        ));
    }
    let mut d = Decoder::new(b);
    d.tag(HYBRID_RECEIPT_TAG)
        .map_err(|_| receipt_err("hybrid receipt tag"))?;
    let n = d
        .array_len(2)
        .map_err(|_| receipt_err("hybrid receipt array"))?;
    if n != 2 {
        return Err(receipt_err("hybrid receipt array"));
    }
    let ed = d.bstr(8192).map_err(|_| receipt_err("hybrid ed receipt"))?;
    if ed.is_empty() {
        return Err(receipt_err("hybrid ed receipt"));
    }
    let ml = d
        .bstr(16384)
        .map_err(|_| receipt_err("hybrid mldsa receipt"))?;
    if ml.is_empty() {
        return Err(receipt_err("hybrid mldsa receipt"));
    }
    d.finish()
        .map_err(|_| receipt_err("hybrid receipt trailing bytes"))?;
    Ok((ed, ml))
}

fn mldsa65_verify(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if public.len() != MLDSA65_PUBLIC_BYTES || signature.len() != MLDSA65_SIGNATURE_BYTES {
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

fn verify_hybrid_pair(
    receipt_bytes: &[u8],
    policy: SuitePolicy,
) -> Result<(ParsedReceipt, ParsedReceipt), SdkError> {
    let (ed_raw, ml_raw) = decode_hybrid_receipt(receipt_bytes)?;
    let ed = decode_receipt(&ed_raw, policy)?;
    let ml = decode_receipt(&ml_raw, policy)?;
    if (ed.alg != COSE_ALG_ED25519 && ed.alg != COSE_ALG_EDDSA) || ml.alg != COSE_ALG_MLDSA65 {
        return Err(SdkError::new(
            "ALGORITHM_UNSUPPORTED",
            "hybrid algorithm mismatch",
        ));
    }
    Ok((ed, ml))
}

/// Verifies a tag-399 hybrid inclusion receipt against both public keys.
/// Returns the recomputed root covered by both signatures.
pub fn verify_hybrid_inclusion_receipt(
    receipt_bytes: &[u8],
    entry_cbor: &[u8],
    ed_public: &[u8; 32],
    mldsa_public: &[u8],
    policy: SuitePolicy,
) -> Result<[u8; 32], SdkError> {
    let (ed, ml) = verify_hybrid_pair(receipt_bytes, policy)?;
    let (Some(ed_inc), None) = (&ed.inclusion, &ed.consistency) else {
        return Err(receipt_err("expected inclusion receipts"));
    };
    let (Some(ml_inc), None) = (&ml.inclusion, &ml.consistency) else {
        return Err(receipt_err("expected inclusion receipts"));
    };
    if ed_inc != ml_inc {
        return Err(receipt_err("hybrid proof mismatch"));
    }
    let leaf = leaf_hash(entry_cbor);
    let root = compute_inclusion_root(leaf, ed_inc.leaf_index, ed_inc.tree_size, &ed_inc.path)?;
    let ss_ed = sig_structure(&ed.protected, &root);
    if !ed25519::verify(ed_public, &ss_ed, &ed.signature) {
        return Err(SdkError::new(
            "RECEIPT_SIGNATURE_INVALID",
            "hybrid ed signature invalid",
        ));
    }
    let ss_ml = sig_structure(&ml.protected, &root);
    if !mldsa65_verify(mldsa_public, &ss_ml, &ml.signature) {
        return Err(SdkError::new(
            "RECEIPT_SIGNATURE_INVALID",
            "hybrid mldsa signature invalid",
        ));
    }
    Ok(root)
}

/// Verifies a tag-399 hybrid consistency receipt against both public keys.
pub fn verify_hybrid_consistency_receipt(
    receipt_bytes: &[u8],
    old_root: [u8; 32],
    new_root: [u8; 32],
    ed_public: &[u8; 32],
    mldsa_public: &[u8],
    policy: SuitePolicy,
) -> Result<(), SdkError> {
    let (ed, ml) = verify_hybrid_pair(receipt_bytes, policy)?;
    let (Some(ed_con), None) = (&ed.consistency, &ed.inclusion) else {
        return Err(receipt_err("expected consistency receipts"));
    };
    let (Some(ml_con), None) = (&ml.consistency, &ml.inclusion) else {
        return Err(receipt_err("expected consistency receipts"));
    };
    if ed_con != ml_con {
        return Err(receipt_err("hybrid proof mismatch"));
    }
    let ss_ed = sig_structure(&ed.protected, &new_root);
    if !ed25519::verify(ed_public, &ss_ed, &ed.signature) {
        return Err(SdkError::new(
            "RECEIPT_SIGNATURE_INVALID",
            "hybrid ed signature invalid",
        ));
    }
    let ss_ml = sig_structure(&ml.protected, &new_root);
    if !mldsa65_verify(mldsa_public, &ss_ml, &ml.signature) {
        return Err(SdkError::new(
            "RECEIPT_SIGNATURE_INVALID",
            "hybrid mldsa signature invalid",
        ));
    }
    verify_consistency(
        ed_con.old_size,
        ed_con.new_size,
        old_root,
        new_root,
        &ed_con.path,
    )
}

fn hash_node_memo(
    left: [u8; 32],
    right: [u8; 32],
    cache: &mut HashMap<([u8; 32], [u8; 32]), [u8; 32]>,
) -> [u8; 32] {
    if let Some(h) = cache.get(&(left, right)) {
        return *h;
    }
    let h = hash_node(&left, &right);
    cache.insert((left, right), h);
    h
}

fn compute_inclusion_root_memo(
    leaf_hash: [u8; 32],
    leaf_index: u64,
    tree_size: u64,
    path: &[[u8; 32]],
    cache: &mut HashMap<([u8; 32], [u8; 32]), [u8; 32]>,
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
            r = hash_node_memo(*p, r, cache);
            if fn_ & 1 == 0 {
                while fn_ & 1 == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            r = hash_node_memo(r, *p, cache);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    if sn != 0 {
        return Err(proof_err("inclusion path incomplete"));
    }
    Ok(r)
}

/// Verifies many inclusion receipts against one log key using a memoized
/// internal-node cache shared across the batch (SPEC-007 §3.4).
pub fn verify_inclusion_batch(
    entries: &[&[u8]],
    receipts: &[&[u8]],
    public: &[u8; 32],
    policy: SuitePolicy,
) -> Result<Vec<[u8; 32]>, SdkError> {
    if entries.len() != receipts.len() {
        return Err(SdkError::new("INVALID_ARGUMENT", "batch length mismatch"));
    }
    let mut cache: HashMap<([u8; 32], [u8; 32]), [u8; 32]> = HashMap::new();
    let mut roots = Vec::with_capacity(entries.len());
    for (entry, receipt) in entries.iter().zip(receipts.iter()) {
        let pr = decode_receipt(receipt, policy)?;
        if policy.require_hybrid {
            return Err(SdkError::new("HYBRID_REQUIRED", "hybrid receipt required"));
        }
        if pr.alg == COSE_ALG_MLDSA65 {
            return Err(SdkError::new(
                "ALGORITHM_UNSUPPORTED",
                "single ML-DSA receipt requires hybrid verifier",
            ));
        }
        let inc = match pr.inclusion {
            Some(ref p) if pr.consistency.is_none() => p,
            _ => return Err(receipt_err("expected inclusion receipt")),
        };
        let leaf = leaf_hash(entry);
        let root = compute_inclusion_root_memo(
            leaf,
            inc.leaf_index,
            inc.tree_size,
            &inc.path,
            &mut cache,
        )?;
        let ss = sig_structure(&pr.protected, &root);
        if !ed25519::verify(public, &ss, &pr.signature) {
            return Err(SdkError::new(
                "RECEIPT_SIGNATURE_INVALID",
                "inclusion receipt signature invalid",
            ));
        }
        roots.push(root);
    }
    Ok(roots)
}
