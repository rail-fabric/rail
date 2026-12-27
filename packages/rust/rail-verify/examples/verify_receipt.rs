// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//! Offline inclusion-receipt verifier example used by the enterprise E2E drill.
//! Usage: verify_receipt RECEIPT ENTRY PUB_HEX [MLDSA_PUB_HEX]

use rail_verify::receipt::{
    SuitePolicy, verify_hybrid_inclusion_receipt, verify_inclusion_receipt,
};

fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return Err("odd hex".to_string());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16).ok_or("hex")? as u8;
        let lo = (b[i + 1] as char).to_digit(16).ok_or("hex")? as u8;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 || args.len() > 5 {
        eprintln!("usage: verify_receipt RECEIPT ENTRY PUB_HEX [MLDSA_PUB_HEX]");
        std::process::exit(2);
    }
    let receipt = std::fs::read(&args[1]).expect("receipt");
    let entry = std::fs::read(&args[2]).expect("entry");
    let pub_vec = from_hex(&args[3]).expect("pub hex");
    if pub_vec.len() != 32 {
        eprintln!("VERIFY_FAILED: pub length");
        std::process::exit(2);
    }
    let mut pub_key = [0u8; 32];
    pub_key.copy_from_slice(&pub_vec);
    let policy = SuitePolicy {
        allow_alg8: false,
        allow_alg19: true,
        allow_alg49: true,
        require_hybrid: args.len() == 5,
    };
    let result = if args.len() == 5 {
        let ml = from_hex(&args[4]).expect("mldsa hex");
        verify_hybrid_inclusion_receipt(&receipt, &entry, &pub_key, &ml, policy)
    } else {
        verify_inclusion_receipt(&receipt, &entry, &pub_key, policy)
    };
    match result {
        Ok(root) => {
            let hex: String = root.iter().map(|b| format!("{b:02x}")).collect();
            println!("{hex}");
        }
        Err(e) => {
            eprintln!("VERIFY_FAILED: {e}");
            std::process::exit(2);
        }
    }
}
