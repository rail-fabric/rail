// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

use rail_wire::{
    POLICY2_HEADER_SIZE, POLICY2_RULE_FLAG_REQUIRE_ESCROW, POLICY2_RULE_SIZE, PolicyRule2,
    WireError, decode_policy2, encode_policy2, lookup_policy2_rule, policy2_hash,
};

// Reference fixture shared with Go core/policy2_test and Node policy2.test.js.
const FIXTURE_HASH: &str = "51b3ae78cdc6c333d1aeb8d40b42b6005d86d3e614763a2e2a02322745725f6e";

fn fixture_rules() -> Vec<PolicyRule2> {
    (1..=65u64)
        .map(|i| {
            let mut r = PolicyRule2::new(i);
            r.allowed_ops = 7;
            r.flags = if i % 2 == 0 {
                POLICY2_RULE_FLAG_REQUIRE_ESCROW
            } else {
                0
            };
            r.max_amount_minor = 1000 + i as i64;
            r.spend_limit_minor = 100_000;
            r.rate_limit = 100 + i;
            r.escrow_threshold_minor = 500;
            r.allowed_methods = 0x3e;
            r.max_body_bytes = 1024 * i as u32;
            r.path_prefix = format!("/v1/resource/{i}");
            r
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn policy2_fixture_matches_go_reference_hash() {
    let rules = fixture_rules();
    let bytes = encode_policy2(7, 3, 2, 5000, 900_000, 0, &rules).expect("encode");
    assert_eq!(
        bytes.len(),
        POLICY2_HEADER_SIZE + 65 * (16 + POLICY2_RULE_SIZE)
    );
    assert_eq!(&bytes[0..8], b"RAILPOL2");
    assert_eq!(hex(&policy2_hash(&bytes)), FIXTURE_HASH);
    let decoded = decode_policy2(&bytes).expect("decode");
    assert_eq!(decoded.rules.len(), 65);
    assert_eq!(decoded.policy_epoch, 7);
    assert_eq!(decoded.authority_epoch, 3);
    assert_eq!(decoded.min_policy_epoch, 2);
    assert_eq!(decoded.lease_ttl, 5000);
    assert_eq!(decoded.max_escrow_ticks, 900_000);
    assert_eq!(hex(&decoded.hash), FIXTURE_HASH);
    assert_eq!(decoded.rules[0].path_prefix, "/v1/resource/1");
    assert_eq!(decoded.rules[64].resource_id, 65);
    assert_eq!(decoded.rules[64].path_prefix, "/v1/resource/65");
    assert_eq!(decoded.rules[1].flags, POLICY2_RULE_FLAG_REQUIRE_ESCROW);
    assert_eq!(decoded.index.len(), 65);
    assert_eq!(
        lookup_policy2_rule(&decoded, 42).map(|r| r.path_prefix.as_str()),
        Some("/v1/resource/42")
    );
    assert!(lookup_policy2_rule(&decoded, 99).is_none());
}

#[test]
fn policy2_rejects_malformed_arenas() {
    let rules = fixture_rules();
    let base = encode_policy2(7, 3, 2, 5000, 900_000, 0, &rules).expect("encode");
    for pos in [
        0usize,
        8,
        9,
        10,
        12,
        16,
        20,
        68,
        72,
        96,
        112,
        base.len() - 1,
    ] {
        let mut bad = base.clone();
        bad[pos] ^= 1;
        assert!(decode_policy2(&bad).is_err(), "position {pos}");
    }
    assert!(decode_policy2(&base[..10]).is_err());
    let mut trailing = base.clone();
    trailing.push(0);
    assert!(decode_policy2(&trailing).is_err());
    assert!(matches!(decode_policy2(&[]), Err(WireError::Malformed(_))));
    let mut dup = rules.clone();
    dup[1].resource_id = 1;
    assert!(encode_policy2(7, 3, 2, 5000, 900_000, 0, &dup).is_err());
    let mut bad_ops = rules.clone();
    bad_ops[0].allowed_ops = 8;
    assert!(encode_policy2(7, 3, 2, 5000, 900_000, 0, &bad_ops).is_err());
    let mut bad_path = rules.clone();
    bad_path[0].path_prefix = "/v1/../etc".to_string();
    assert!(encode_policy2(7, 3, 2, 5000, 900_000, 0, &bad_path).is_err());
    let mut bad_amount = rules.clone();
    bad_amount[0].escrow_threshold_minor = 5000;
    assert!(encode_policy2(7, 3, 2, 5000, 900_000, 0, &bad_amount).is_err());
    let mut long_path = rules.clone();
    long_path[0].path_prefix = "/12345678901234567890123456789".to_string();
    assert!(encode_policy2(7, 3, 2, 5000, 900_000, 0, &long_path).is_err());
    assert!(encode_policy2(0, 3, 2, 5000, 900_000, 0, &rules).is_err());
    assert!(encode_policy2(7, 3, 2, 0, 900_000, 0, &rules).is_ok());
}
