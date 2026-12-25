// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency Rail verification SDK (SPEC-005 §3.5).
//!
//! Deterministic ActionEnvelope construction, canonical receipt-entry CBOR,
//! RFC 9162 Merkle proofs, RFC 9942 COSE receipt verification, checkpoint
//! bundles, and pure-Rust SHA-256/SHA-512/Ed25519 verification.

#![forbid(unsafe_code)]

pub mod cbor;
pub mod clearing;
pub mod ed25519;
pub mod envelope;
pub mod receipt;
pub mod sha256;
pub mod sha512;

use std::fmt;

/// Stable error code and ASCII detail. Details never include secret bytes.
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
