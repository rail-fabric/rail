// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//! Vendored rail-verify 0.1.3 modules (Apache-2.0, verbatim). The crate root
//! re-exports `cbor`, `ed25519`, `envelope`, `receipt`, `sha256`, and
//! `sha512` so the modules' `crate::` paths resolve unchanged.

pub mod cbor;
pub mod clearing;
pub mod ed25519;
pub mod envelope;
pub mod receipt;
pub mod sha256;
pub mod sha512;
