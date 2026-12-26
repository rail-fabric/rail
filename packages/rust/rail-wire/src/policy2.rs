// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//! Strict RAILPOL2 indexed policy arena codec (SPEC-007 section 3.5,
//! SPEC-013). Wire parity with the Go `core/policy2.go` implementation and
//! the Node.js `@rail-fabric/rail-wire` `policy2.js` codec.

use sha2::{Digest, Sha256};

use crate::WireError;

pub const POLICY2_HEADER_SIZE: usize = 96;
pub const POLICY2_INDEX_SIZE: usize = 16;
pub const POLICY2_RULE_SIZE: usize = 80;
pub const POLICY2_MAX_RULES: usize = 100_000;
pub const POLICY2_MAX_PATH_BYTES: usize = 28;
pub const POLICY2_HARD_CAP_BYTES: usize =
    POLICY2_HEADER_SIZE + POLICY2_MAX_RULES * (POLICY2_INDEX_SIZE + POLICY2_RULE_SIZE);
pub const POLICY2_MAX_LEASE_TTL: u64 = 60_000;
pub const POLICY2_DEFAULT_LEASE_TTL: u64 = 5_000;
pub const POLICY2_MAX_ESCROW: u64 = 86_400_000;
pub const POLICY2_DEFAULT_MAX_ESCROW: u64 = 900_000;
pub const POLICY2_MAX_STREAM_BODY: u32 = 16 * 1024 * 1024;
pub const POLICY2_RULE_FLAG_REQUIRE_ESCROW: u16 = 0x0001;
const POLICY2_PREFIX: &[u8] = b"RAIL-POLICY-V2";
const POLICY2_MAGIC: &[u8; 8] = b"RAILPOL2";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRule2 {
    pub resource_id: u64,
    pub allowed_ops: u16,
    pub flags: u16,
    pub max_amount_minor: i64,
    pub spend_limit_minor: i64,
    pub rate_limit: u64,
    pub escrow_threshold_minor: i64,
    pub allowed_methods: u32,
    pub max_body_bytes: u32,
    pub path_prefix: String,
}

impl PolicyRule2 {
    pub fn new(resource_id: u64) -> Self {
        PolicyRule2 {
            resource_id,
            allowed_ops: 0,
            flags: 0,
            max_amount_minor: 0,
            spend_limit_minor: 0,
            rate_limit: 0,
            escrow_threshold_minor: 0,
            allowed_methods: 0,
            max_body_bytes: 0,
            path_prefix: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy2IndexEntry {
    pub resource_id: u64,
    pub offset: u32,
    pub length: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPolicy2 {
    pub policy_epoch: u64,
    pub authority_epoch: u64,
    pub min_policy_epoch: u64,
    pub lease_ttl: u64,
    pub max_escrow_ticks: u64,
    pub default_allowed_ops: u16,
    pub rules: Vec<PolicyRule2>,
    pub index: Vec<Policy2IndexEntry>,
    pub hash: [u8; 32],
}

fn u16_le(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]])
}

fn u32_le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn u64_le(bytes: &[u8]) -> u64 {
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

/// SHA-256("RAIL-POLICY-V2" || policy bytes).
pub fn policy2_hash(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(POLICY2_PREFIX);
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn validate_path_prefix(path: &str) -> Result<(), WireError> {
    if path.len() > POLICY2_MAX_PATH_BYTES {
        return Err(WireError::Malformed("RAILPOL2 rule path"));
    }
    if path.is_empty() {
        return Ok(());
    }
    if !path.starts_with('/') {
        return Err(WireError::Malformed("RAILPOL2 rule path"));
    }
    for b in path.bytes() {
        if !(0x21..=0x7e).contains(&b) || b == b'#' || b == b'\\' || b == b'%' {
            return Err(WireError::Malformed("RAILPOL2 rule path byte"));
        }
    }
    if path.contains("..") {
        return Err(WireError::Malformed("RAILPOL2 rule path segment"));
    }
    Ok(())
}

fn validate_rule_fields(r: &PolicyRule2) -> Result<(), WireError> {
    if r.resource_id == 0 {
        return Err(WireError::Malformed("RAILPOL2 rule resource id"));
    }
    if r.allowed_ops & !0x0007 != 0 {
        return Err(WireError::Malformed("RAILPOL2 rule ops bits"));
    }
    if r.flags & !POLICY2_RULE_FLAG_REQUIRE_ESCROW != 0 {
        return Err(WireError::Malformed("RAILPOL2 rule flags"));
    }
    if r.max_amount_minor < 0
        || r.spend_limit_minor < 0
        || r.escrow_threshold_minor < 0
        || r.escrow_threshold_minor > r.max_amount_minor
    {
        return Err(WireError::Malformed("RAILPOL2 rule amounts"));
    }
    if r.allowed_methods & !0x3e != 0 {
        return Err(WireError::Malformed("RAILPOL2 rule methods"));
    }
    if r.max_body_bytes > POLICY2_MAX_STREAM_BODY {
        return Err(WireError::Malformed("RAILPOL2 rule body bound"));
    }
    validate_path_prefix(&r.path_prefix)
}

/// Build canonical RAILPOL2 bytes from strictly ascending rules.
pub fn encode_policy2(
    policy_epoch: u64,
    authority_epoch: u64,
    min_policy_epoch: u64,
    lease_ttl: u64,
    max_escrow_ticks: u64,
    default_allowed_ops: u16,
    rules: &[PolicyRule2],
) -> Result<Vec<u8>, WireError> {
    if rules.is_empty() || rules.len() > POLICY2_MAX_RULES {
        return Err(WireError::Malformed("RAILPOL2 rule count"));
    }
    let lease_ttl = if lease_ttl == 0 {
        POLICY2_DEFAULT_LEASE_TTL
    } else {
        lease_ttl
    };
    let max_escrow_ticks = if max_escrow_ticks == 0 {
        POLICY2_DEFAULT_MAX_ESCROW
    } else {
        max_escrow_ticks
    };
    if policy_epoch == 0 || authority_epoch == 0 {
        return Err(WireError::Malformed("RAILPOL2 epoch zero"));
    }
    if min_policy_epoch > policy_epoch {
        return Err(WireError::Malformed("RAILPOL2 min policy epoch"));
    }
    if lease_ttl == 0 || lease_ttl > POLICY2_MAX_LEASE_TTL {
        return Err(WireError::Malformed("RAILPOL2 lease ttl"));
    }
    if max_escrow_ticks == 0 || max_escrow_ticks > POLICY2_MAX_ESCROW {
        return Err(WireError::Malformed("RAILPOL2 max escrow"));
    }
    if default_allowed_ops & !0x0007 != 0 {
        return Err(WireError::Malformed("RAILPOL2 default ops bits"));
    }
    for (i, r) in rules.iter().enumerate() {
        if i > 0 && r.resource_id <= rules[i - 1].resource_id {
            return Err(WireError::Malformed(
                "RAILPOL2 rules not strictly ascending",
            ));
        }
        validate_rule_fields(r)?;
    }
    let total = POLICY2_HEADER_SIZE + rules.len() * (POLICY2_INDEX_SIZE + POLICY2_RULE_SIZE);
    let mut out = vec![0u8; total];
    out[0..8].copy_from_slice(POLICY2_MAGIC);
    out[8] = 1;
    out[9] = 1;
    out[12..16].copy_from_slice(&(rules.len() as u32).to_le_bytes());
    out[16..20].copy_from_slice(&(POLICY2_HEADER_SIZE as u32).to_le_bytes());
    let rules_off = POLICY2_HEADER_SIZE + rules.len() * POLICY2_INDEX_SIZE;
    out[20..24].copy_from_slice(&(rules_off as u32).to_le_bytes());
    out[24..32].copy_from_slice(&policy_epoch.to_le_bytes());
    out[32..40].copy_from_slice(&authority_epoch.to_le_bytes());
    out[40..48].copy_from_slice(&min_policy_epoch.to_le_bytes());
    out[48..56].copy_from_slice(&lease_ttl.to_le_bytes());
    out[56..64].copy_from_slice(&max_escrow_ticks.to_le_bytes());
    out[64..66].copy_from_slice(&default_allowed_ops.to_le_bytes());
    out[68..72].copy_from_slice(&(total as u32).to_le_bytes());
    for (i, r) in rules.iter().enumerate() {
        let ioff = POLICY2_HEADER_SIZE + i * POLICY2_INDEX_SIZE;
        out[ioff..ioff + 8].copy_from_slice(&r.resource_id.to_le_bytes());
        out[ioff + 8..ioff + 12]
            .copy_from_slice(&((rules_off + i * POLICY2_RULE_SIZE) as u32).to_le_bytes());
        out[ioff + 12..ioff + 16].copy_from_slice(&(POLICY2_RULE_SIZE as u32).to_le_bytes());
        let roff = rules_off + i * POLICY2_RULE_SIZE;
        out[roff..roff + 8].copy_from_slice(&r.resource_id.to_le_bytes());
        out[roff + 8..roff + 10].copy_from_slice(&r.allowed_ops.to_le_bytes());
        out[roff + 10..roff + 12].copy_from_slice(&r.flags.to_le_bytes());
        out[roff + 12..roff + 20].copy_from_slice(&r.max_amount_minor.to_le_bytes());
        out[roff + 20..roff + 28].copy_from_slice(&r.spend_limit_minor.to_le_bytes());
        out[roff + 28..roff + 36].copy_from_slice(&r.rate_limit.to_le_bytes());
        out[roff + 36..roff + 44].copy_from_slice(&r.escrow_threshold_minor.to_le_bytes());
        out[roff + 44..roff + 48].copy_from_slice(&r.allowed_methods.to_le_bytes());
        out[roff + 48..roff + 52].copy_from_slice(&r.max_body_bytes.to_le_bytes());
        out[roff + 52..roff + 52 + r.path_prefix.len()].copy_from_slice(r.path_prefix.as_bytes());
    }
    Ok(out)
}

/// Strictly decode and validate a RAILPOL2 arena.
pub fn decode_policy2(bytes: &[u8]) -> Result<CompiledPolicy2, WireError> {
    if bytes.len() > POLICY2_HARD_CAP_BYTES {
        return Err(WireError::ResourceExhausted("policy exceeds RAILPOL2 cap"));
    }
    if bytes.len() < POLICY2_HEADER_SIZE {
        return Err(WireError::Malformed("RAILPOL2 shorter than header"));
    }
    if &bytes[0..8] != POLICY2_MAGIC {
        return Err(WireError::Malformed("RAILPOL2 magic"));
    }
    if bytes[8] != 1 || bytes[9] != 1 {
        return Err(WireError::Malformed("RAILPOL2 version or kind"));
    }
    if u16_le(&bytes[10..12]) != 0 || u16_le(&bytes[66..68]) != 0 {
        return Err(WireError::Malformed("RAILPOL2 flags"));
    }
    let rule_count = u32_le(&bytes[12..16]) as usize;
    if rule_count == 0 || rule_count > POLICY2_MAX_RULES {
        return Err(WireError::Malformed("RAILPOL2 rule count"));
    }
    let index_off = u32_le(&bytes[16..20]) as usize;
    let rules_off = u32_le(&bytes[20..24]) as usize;
    let total = u32_le(&bytes[68..72]) as usize;
    if total != bytes.len() {
        return Err(WireError::Malformed("RAILPOL2 total length"));
    }
    let want_index = POLICY2_HEADER_SIZE;
    let want_rules = want_index + rule_count * POLICY2_INDEX_SIZE;
    if index_off != want_index
        || rules_off != want_rules
        || bytes.len() != want_rules + rule_count * POLICY2_RULE_SIZE
    {
        return Err(WireError::Malformed("RAILPOL2 section offsets"));
    }
    if bytes[72..96].iter().any(|&c| c != 0) {
        return Err(WireError::Malformed("RAILPOL2 reserved nonzero"));
    }
    let policy_epoch = u64_le(&bytes[24..32]);
    let authority_epoch = u64_le(&bytes[32..40]);
    let min_policy_epoch = u64_le(&bytes[40..48]);
    let lease_ttl = u64_le(&bytes[48..56]);
    let max_escrow_ticks = u64_le(&bytes[56..64]);
    let default_allowed_ops = u16_le(&bytes[64..66]);
    if policy_epoch == 0 || authority_epoch == 0 {
        return Err(WireError::Malformed("RAILPOL2 epoch zero"));
    }
    if min_policy_epoch > policy_epoch {
        return Err(WireError::Malformed("RAILPOL2 min policy epoch"));
    }
    if lease_ttl == 0 || lease_ttl > POLICY2_MAX_LEASE_TTL {
        return Err(WireError::Malformed("RAILPOL2 lease ttl"));
    }
    if max_escrow_ticks == 0 || max_escrow_ticks > POLICY2_MAX_ESCROW {
        return Err(WireError::Malformed("RAILPOL2 max escrow"));
    }
    if default_allowed_ops & !0x0007 != 0 {
        return Err(WireError::Malformed("RAILPOL2 default ops bits"));
    }
    let mut rules = Vec::with_capacity(rule_count);
    let mut index = Vec::with_capacity(rule_count);
    let mut prev = 0u64;
    for i in 0..rule_count {
        let ioff = want_index + i * POLICY2_INDEX_SIZE;
        let idx = Policy2IndexEntry {
            resource_id: u64_le(&bytes[ioff..ioff + 8]),
            offset: u32_le(&bytes[ioff + 8..ioff + 12]),
            length: u32_le(&bytes[ioff + 12..ioff + 16]),
        };
        let ro = want_rules + i * POLICY2_RULE_SIZE;
        if idx.offset as usize != ro || idx.length as usize != POLICY2_RULE_SIZE {
            return Err(WireError::Malformed("RAILPOL2 index entry"));
        }
        if i > 0 && idx.resource_id <= prev {
            return Err(WireError::Malformed("RAILPOL2 index not ascending"));
        }
        let rb = &bytes[ro..ro + POLICY2_RULE_SIZE];
        let resource_id = u64_le(&rb[0..8]);
        let allowed_ops = u16_le(&rb[8..10]);
        let flags = u16_le(&rb[10..12]);
        let max_amount_minor = i64::from_le_bytes(rb[12..20].try_into().unwrap());
        let spend_limit_minor = i64::from_le_bytes(rb[20..28].try_into().unwrap());
        let rate_limit = u64_le(&rb[28..36]);
        let escrow_threshold_minor = i64::from_le_bytes(rb[36..44].try_into().unwrap());
        let allowed_methods = u32_le(&rb[44..48]);
        let max_body_bytes = u32_le(&rb[48..52]);
        if resource_id != idx.resource_id || resource_id == 0 {
            return Err(WireError::Malformed("RAILPOL2 rule resource id"));
        }
        if allowed_ops & !0x0007 != 0 {
            return Err(WireError::Malformed("RAILPOL2 rule ops bits"));
        }
        if flags & !POLICY2_RULE_FLAG_REQUIRE_ESCROW != 0 {
            return Err(WireError::Malformed("RAILPOL2 rule flags"));
        }
        if max_amount_minor < 0
            || spend_limit_minor < 0
            || escrow_threshold_minor < 0
            || escrow_threshold_minor > max_amount_minor
        {
            return Err(WireError::Malformed("RAILPOL2 rule amounts"));
        }
        if allowed_methods & !0x3e != 0 {
            return Err(WireError::Malformed("RAILPOL2 rule methods"));
        }
        if max_body_bytes > POLICY2_MAX_STREAM_BODY {
            return Err(WireError::Malformed("RAILPOL2 rule body bound"));
        }
        let path_bytes = &rb[52..80];
        let end = path_bytes.iter().position(|&c| c == 0).unwrap_or(28);
        if path_bytes[end..].iter().any(|&c| c != 0) {
            return Err(WireError::Malformed("RAILPOL2 path padding"));
        }
        let path_prefix = if end == 0 {
            String::new()
        } else {
            if path_bytes[0] != b'/' {
                return Err(WireError::Malformed("RAILPOL2 path prefix"));
            }
            for &c in &path_bytes[..end] {
                if !(0x21..=0x7e).contains(&c) || c == b'#' || c == b'\\' || c == b'%' {
                    return Err(WireError::Malformed("RAILPOL2 path byte"));
                }
            }
            let s = std::str::from_utf8(&path_bytes[..end])
                .map_err(|_| WireError::Malformed("RAILPOL2 path byte"))?;
            if s.contains("..") {
                return Err(WireError::Malformed("RAILPOL2 path segment"));
            }
            s.to_string()
        };
        let rule = PolicyRule2 {
            resource_id,
            allowed_ops,
            flags,
            max_amount_minor,
            spend_limit_minor,
            rate_limit,
            escrow_threshold_minor,
            allowed_methods,
            max_body_bytes,
            path_prefix,
        };
        index.push(idx);
        rules.push(rule);
        prev = resource_id;
    }
    Ok(CompiledPolicy2 {
        policy_epoch,
        authority_epoch,
        min_policy_epoch,
        lease_ttl,
        max_escrow_ticks,
        default_allowed_ops,
        rules,
        index,
        hash: policy2_hash(bytes),
    })
}

/// Binary search for a rule by resource id.
pub fn lookup_policy2_rule(policy: &CompiledPolicy2, resource_id: u64) -> Option<&PolicyRule2> {
    policy
        .rules
        .binary_search_by_key(&resource_id, |r| r.resource_id)
        .ok()
        .map(|idx| &policy.rules[idx])
}
