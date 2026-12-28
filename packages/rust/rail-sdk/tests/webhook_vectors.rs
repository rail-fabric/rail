// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

use rail_sdk::json::{JsonValue, parse_json};
use rail_sdk::verify_webhook_signature;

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

fn s<'a>(v: &'a JsonValue, key: &str) -> &'a str {
    if let JsonValue::Str(x) = get(v, key) {
        x
    } else {
        panic!("not string {key}");
    }
}

fn from_hex(h: &str) -> Vec<u8> {
    let b = h.as_bytes();
    assert!(b.len().is_multiple_of(2));
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks(2) {
        let hi = (pair[0] as char).to_digit(16).unwrap() as u8;
        let lo = (pair[1] as char).to_digit(16).unwrap() as u8;
        out.push((hi << 4) | lo);
    }
    out
}

#[test]
fn phase3_webhook_golden_vectors() {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../specs/vectors/phase3.json"
    ))
    .expect("read phase3 vectors");
    let root = parse_json(&raw).expect("parse vectors");
    let w = get(&root, "webhook");
    let secret = from_hex(s(w, "secret_hex"));
    let pub_vec = from_hex(s(w, "ed25519_pub_hex"));
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(&pub_vec);
    let timestamp = s(w, "timestamp");
    let body = s(w, "body").as_bytes();
    assert!(verify_webhook_signature(&secret, None, timestamp, body, s(w, "header_v1")).is_ok());
    assert!(
        verify_webhook_signature(
            &secret,
            Some(&pubkey),
            timestamp,
            body,
            s(w, "header_v1_ed25519")
        )
        .is_ok()
    );
    assert!(
        verify_webhook_signature(
            &[],
            Some(&pubkey),
            timestamp,
            body,
            s(w, "header_v1_ed25519")
        )
        .is_ok()
    );
    assert!(
        verify_webhook_signature(
            &secret,
            Some(&pubkey),
            timestamp,
            s(w, "tampered_body").as_bytes(),
            s(w, "header_v1_ed25519")
        )
        .is_err()
    );
    assert!(
        verify_webhook_signature(
            &secret,
            Some(&pubkey),
            s(w, "tampered_timestamp"),
            body,
            s(w, "header_v1_ed25519")
        )
        .is_err()
    );
    assert!(
        verify_webhook_signature(
            &secret,
            None,
            timestamp,
            body,
            s(w, "unknown_scheme_header")
        )
        .is_err()
    );
    assert!(
        verify_webhook_signature(&secret, Some(&pubkey), timestamp, body, s(w, "header_v1"))
            .is_err()
    );
    assert!(
        verify_webhook_signature(
            b"wrong-secret-0123456789abcdef",
            None,
            timestamp,
            body,
            s(w, "header_v1")
        )
        .is_err()
    );
}
