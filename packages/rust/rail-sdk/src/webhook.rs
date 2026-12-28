// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//! SPEC-026 signed outbound webhook verification.
//!
//! Header grammar: `v1=<64 hex hmac_sha256>[, ed25519=<128 hex>]`. Both
//! signatures cover `timestamp + "." + body`.

use crate::SdkError;
use crate::ed25519;
use sha2::{Digest, Sha256};

fn err(detail: &'static str) -> SdkError {
    SdkError::new("WEBHOOK_INVALID", detail)
}

fn signing_input(timestamp: &str, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(timestamp.len() + 1 + body.len());
    out.extend_from_slice(timestamp.as_bytes());
    out.push(b'.');
    out.extend_from_slice(body);
    out
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let out = outer.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

fn decode_hex(s: &str, len: usize) -> Option<Vec<u8>> {
    if s.len() != len * 2 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Verifies a `Rail-Webhook-Signature` header. `secret` empty skips HMAC;
/// `ed_public` `None` skips Ed25519; at least one verifier must be supplied.
pub fn verify_webhook_signature(
    secret: &[u8],
    ed_public: Option<&[u8; 32]>,
    timestamp: &str,
    body: &[u8],
    header: &str,
) -> Result<(), SdkError> {
    if timestamp.is_empty()
        || timestamp.len() > 32
        || !timestamp.bytes().all(|c| c.is_ascii_digit())
    {
        return Err(err("webhook timestamp"));
    }
    let header = header.trim();
    if header.is_empty() || header.len() > 512 {
        return Err(err("webhook signature header"));
    }
    if secret.is_empty() && ed_public.is_none() {
        return Err(err("webhook verification key required"));
    }
    let mut v1: Option<&str> = None;
    let mut ed_sig: Option<&str> = None;
    for raw_part in header.split(',') {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }
        let Some(eq) = part.find('=') else {
            return Err(err("webhook signature part"));
        };
        if eq == 0 {
            return Err(err("webhook signature part"));
        }
        let (k, v) = (&part[..eq], &part[eq + 1..]);
        match k {
            "v1" => {
                if v1.is_some() {
                    return Err(err("webhook duplicate v1"));
                }
                v1 = Some(v);
            }
            "ed25519" => {
                if ed_sig.is_some() {
                    return Err(err("webhook duplicate ed25519"));
                }
                ed_sig = Some(v);
            }
            _ => return Err(err("webhook unknown signature scheme")),
        }
    }
    let msg = signing_input(timestamp, body);
    if !secret.is_empty() {
        let Some(v1) = v1 else {
            return Err(err("webhook v1 missing"));
        };
        let Some(got) = decode_hex(v1, 32) else {
            return Err(err("webhook v1 encoding"));
        };
        let want = hmac_sha256(secret, &msg);
        if !constant_time_eq(&got, &want) {
            return Err(err("webhook v1 mismatch"));
        }
    }
    if let Some(pubkey) = ed_public {
        let Some(ed_sig) = ed_sig else {
            return Err(err("webhook ed25519 missing"));
        };
        let Some(sig) = decode_hex(ed_sig, 64) else {
            return Err(err("webhook ed25519 encoding"));
        };
        if !ed25519::verify(pubkey, &msg, &sig) {
            return Err(err("webhook ed25519 mismatch"));
        }
    } else if ed_sig.is_some() {
        return Err(err("webhook ed25519 key required"));
    }
    Ok(())
}
