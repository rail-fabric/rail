// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

use rail_sdk::envelope::{action_digest, parse_envelope};
use rail_sdk::json::{JsonValue, parse_json};
use rail_sdk::sha256::sha256;

fn get<'a>(v: &'a JsonValue, key: &str) -> &'a JsonValue {
    if let JsonValue::Object(entries) = v {
        for (k, val) in entries {
            if k == key {
                return val;
            }
        }
    }
    panic!("missing key {key}");
}

fn get_opt<'a>(v: &'a JsonValue, key: &str) -> Option<&'a JsonValue> {
    if let JsonValue::Object(entries) = v {
        for (k, val) in entries {
            if k == key {
                return Some(val);
            }
        }
    }
    None
}

fn s<'a>(v: &'a JsonValue, key: &str) -> &'a str {
    match get(v, key) {
        JsonValue::Str(x) => x,
        _ => panic!("not string {key}"),
    }
}

fn u(v: &JsonValue, key: &str) -> u64 {
    match get(v, key) {
        JsonValue::UInt(x) => *x,
        JsonValue::Int(x) => *x as u64,
        _ => panic!("not uint {key}"),
    }
}

fn from_hex(h: &str) -> Vec<u8> {
    let b = h.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks(2) {
        let hi = (pair[0] as char).to_digit(16).unwrap() as u8;
        let lo = (pair[1] as char).to_digit(16).unwrap() as u8;
        out.push((hi << 4) | lo);
    }
    out
}

fn to_hex(b: &[u8]) -> String {
    let mut s = String::new();
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

fn read_vector(name: &str) -> JsonValue {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../specs/vectors")
        .join(name);
    parse_json(&std::fs::read_to_string(path).expect("read vector")).expect("parse vector")
}

fn arr<'a>(v: &'a JsonValue, key: &str) -> &'a [JsonValue] {
    match get(v, key) {
        JsonValue::Array(items) => items,
        _ => panic!("not array {key}"),
    }
}

fn check_guard(
    rule: &JsonValue,
    content_type: &str,
    body: &str,
    canaries: &[String],
) -> Option<&'static str> {
    if let Some(v) = get_opt(rule, "max_request_bytes") {
        let max = match v {
            JsonValue::UInt(x) => *x,
            JsonValue::Int(x) => *x as u64,
            _ => 0,
        };
        if max > 0 && body.len() as u64 > max {
            return Some("max_request_bytes");
        }
    }
    if let Some(JsonValue::Str(list)) = get_opt(rule, "allowed_content_types")
        && !list.is_empty()
    {
        let ct = content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let allowed: Vec<String> = list
            .split(',')
            .map(|x| x.trim().to_ascii_lowercase())
            .collect();
        if ct.is_empty() || !allowed.contains(&ct) {
            return Some("allowed_content_types");
        }
    }
    if let Some(JsonValue::Str(pats)) = get_opt(rule, "deny_body_patterns")
        && !pats.is_empty()
    {
        for p in pats.split('\n') {
            if !p.is_empty() && body.contains(p) {
                return Some("deny_body_patterns");
            }
        }
    }
    for token in canaries {
        if !token.is_empty() && body.contains(token) {
            return Some("canary_token");
        }
    }
    None
}

#[test]
fn phase1_envelope_golden_vector() {
    let v = read_vector("phase1.json");
    let envv = get(&v, "envelope");
    let env = from_hex(s(envv, "hex"));
    let digest = action_digest(&env);
    assert_eq!(to_hex(&digest), s(envv, "action_digest"));
    let parsed = parse_envelope(&env).expect("parse envelope");
    assert_eq!(parsed.sequence, u(envv, "sequence"));
    assert_eq!(parsed.resource_id, u(envv, "resource_id"));
    assert_eq!(parsed.amount_minor as u64, u(envv, "amount_minor"));
    assert_eq!(parsed.payload, s(envv, "payload").as_bytes());
    let req = sha256(s(envv, "payload").as_bytes());
    assert_eq!(to_hex(&req), s(envv, "request_digest"));
}

#[test]
fn phase4_egress_guard_and_scrub_golden_vectors() {
    let v = read_vector("phase4.json");
    for tc in arr(&v, "egress_guard") {
        let name = s(tc, "name");
        let rule = get(tc, "rule");
        let ct = get(tc, "content_type").clone();
        let ct = if let JsonValue::Str(x) = ct {
            x
        } else {
            String::new()
        };
        let body = s(tc, "body");
        let mut canaries = Vec::new();
        if let Some(JsonValue::Array(items)) = get_opt(tc, "canary_tokens") {
            for it in items {
                if let JsonValue::Str(x) = it {
                    canaries.push(x.clone());
                }
            }
        }
        let got = check_guard(rule, &ct, body, &canaries);
        let expect = get(tc, "expect");
        let blocked = match get(expect, "blocked") {
            JsonValue::Bool(b) => *b,
            _ => panic!("blocked not bool"),
        };
        assert_eq!(got.is_some(), blocked, "{name}");
        if blocked && let Some(JsonValue::Str(detail)) = get_opt(expect, "detail") {
            assert_eq!(got.unwrap(), detail.as_str(), "{name}");
        }
    }
    for tc in arr(&v, "scrub") {
        let name = s(tc, "name");
        let mut out = s(tc, "input").to_string();
        if let JsonValue::Array(values) = get(tc, "values") {
            for val in values {
                if let JsonValue::Str(x) = val
                    && !x.is_empty()
                {
                    out = out.replace(x.as_str(), "[REDACTED]");
                }
            }
        }
        assert_eq!(out, s(tc, "output"), "{name}");
    }
}
