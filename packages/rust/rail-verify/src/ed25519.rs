// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//! Ed25519 verification (RFC 8032) via the audited `ed25519-dalek` crate.
//! Verification only; no signing and no secret handling.

use ed25519_dalek::{Signature, VerifyingKey};

/// Verifies an Ed25519 signature with strict canonical checks.
pub fn verify(public: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    let Ok(sig_bytes) = <[u8; 64]>::try_from(signature) else {
        return false;
    };
    match VerifyingKey::from_bytes(public) {
        Ok(vk) => {
            let sig = Signature::from_bytes(&sig_bytes);
            vk.verify_strict(message, &sig).is_ok()
        }
        Err(_) => false,
    }
}
