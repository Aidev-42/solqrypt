//! M5.4.0 deterministic ML-DSA-65 corpus for compute-unit profiling (host only).
//!
//! `generate [count]` prints a JSON corpus. Key pairs come from FIPS 204
//! ML-DSA.KeyGen_internal with a seed xi, and signatures from the hedged signer with an
//! explicit 32-byte rnd (fips204 `keygen_from_seed` and `try_sign_with_seed`), so the
//! output depends only on the labels below. The secret keys exist only in this process
//! and are never printed. Every signature is verified before it is printed.
//!
//! `check` reads lines "<pk hex> <message hex> <signature hex>" and prints one line per
//! input, "1" if fips204 accepts it (empty context) and "0" otherwise. Inputs of the wrong
//! length are printed as "0".
//!
//! Test material only. Not for key generation or any use beyond this benchmark.
use std::io::{self, BufRead, Write};

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use sha3::digest::{ExtendableOutput, Update, XofReader};

const KEYGEN_LABEL: &[u8] = b"SolQrypt/M5.4.0/vector/keygen-xi/v1";
const SIGN_LABEL: &[u8] = b"SolQrypt/M5.4.0/vector/sign-rnd/v1";

fn derive(label: &[u8], index: u32) -> [u8; 32] {
    let mut shake = sha3::Shake256::default();
    shake.update(label);
    shake.update(&index.to_le_bytes());
    let mut out = [0u8; 32];
    shake.finalize_xof().read(&mut out);
    out
}

/// The 162-byte counter intent of experiments/sbf/stage.rs and the SDK test helper:
/// genesis 01.., program 02.., key account 03.., counter account 04.., increment 1.
fn intent(nonce: u64, expiry: u64) -> [u8; 162] {
    let mut message = [0u8; 162];
    message[..16].copy_from_slice(b"SolQrypt/counter");
    message[16] = 1;
    for (slot, value) in [17usize, 49, 81, 113].into_iter().zip([1u8, 2, 3, 4]) {
        message[slot..slot + 32].fill(value);
    }
    message[145] = 1;
    message[146..154].copy_from_slice(&nonce.to_le_bytes());
    message[154..162].copy_from_slice(&expiry.to_le_bytes());
    message
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

fn generate(count: u32) -> Result<(), String> {
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "{{\"format\":\"solqrypt-m540-corpus/1\",\"algorithm\":\"ML-DSA-65\",\"context\":\"\","
    )
    .map_err(|e| e.to_string())?;
    writeln!(
        out,
        "\"generator\":\"fips204 0.5.1 keygen_from_seed + try_sign_with_seed\","
    )
    .map_err(|e| e.to_string())?;
    writeln!(
        out,
        "\"keygenLabel\":\"{}\",\"signLabel\":\"{}\",\"vectors\":[",
        String::from_utf8_lossy(KEYGEN_LABEL),
        String::from_utf8_lossy(SIGN_LABEL)
    )
    .map_err(|e| e.to_string())?;
    for index in 0..count {
        let xi = derive(KEYGEN_LABEL, index);
        let rnd = derive(SIGN_LABEL, index);
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&xi);
        let nonce = u64::from(index);
        let expiry = 100 + u64::from(index);
        let message = intent(nonce, expiry);
        let signature = sk.try_sign_with_seed(&rnd, &message, &[])?;
        if !pk.verify(&message, &signature, &[]) {
            return Err(format!("vector {index} does not verify"));
        }
        let pk_bytes = pk.into_bytes();
        let comma = if index + 1 == count { "" } else { "," };
        writeln!(out, "{{\"id\":\"m540-v{index:02}\",\"index\":{index},\"nonce\":{nonce},\"expiry\":{expiry},\"key\":\"{}\",\"message\":\"{}\",\"signature\":\"{}\"}}{comma}",
            hex(&pk_bytes), hex(&message), hex(&signature)).map_err(|e| e.to_string())?;
    }
    writeln!(out, "]}}").map_err(|e| e.to_string())
}

fn check() -> Result<(), String> {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let parts: Vec<&str> = line.split_whitespace().collect();
        let verdict = match (
            parts.first().and_then(|p| unhex(p)),
            parts.get(1).and_then(|p| unhex(p)),
            parts.get(2).and_then(|p| unhex(p)),
        ) {
            (Some(pk), Some(message), Some(signature)) if parts.len() == 3 => {
                match (
                    <[u8; 1952]>::try_from(pk.as_slice()),
                    <[u8; 3309]>::try_from(signature.as_slice()),
                ) {
                    (Ok(pk), Ok(signature)) => match ml_dsa_65::PublicKey::try_from_bytes(pk) {
                        Ok(pk) => pk.verify(&message, &signature, &[]),
                        Err(_) => false,
                    },
                    _ => false,
                }
            }
            _ => false,
        };
        writeln!(out, "{}", u8::from(verdict)).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let result = match args.get(1).map(String::as_str) {
        Some("generate") => match args.get(2).map_or(Ok(25), |n| n.parse::<u32>()) {
            Ok(count) if count > 0 => generate(count),
            _ => Err("usage: m540-vectors generate [count > 0]".into()),
        },
        Some("check") => check(),
        _ => Err("usage: m540-vectors generate [count] | check".into()),
    };
    if let Err(error) = result {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}
