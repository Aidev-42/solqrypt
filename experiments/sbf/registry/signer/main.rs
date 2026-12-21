//! M5.5 synthetic test identities for the key registry experiment (host only).
//!
//! Key pairs are derived deterministically: xi = SHAKE256(KEYGEN_LABEL || set || 0x00 ||
//! u32le(index)), then FIPS 204 ML-DSA.KeyGen_internal (fips204 `keygen_from_seed`).
//! Signatures use the hedged signer with rnd = SHAKE256(SIGN_LABEL || set || 0x00 ||
//! u32le(index) || message || context), so every output is reproducible. Secret keys
//! exist only inside this process and are never printed. Test material only.
//!
//! Reads commands from standard input, one per line, and prints one result per line:
//!   pubkey <set> <index>                      -> public key (hex)
//!   sign <set> <index> <message-hex> [ctx]     -> signature (hex); ctx is hex, default empty
//!   verify <pk-hex> <message-hex> <sig-hex> [ctx] -> 1 or 0 (independent host check)
//! A malformed command prints "error" and the tool exits with status 1 at the end.
use std::io::{self, BufRead, Write};

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use sha3::digest::{ExtendableOutput, Update, XofReader};

const KEYGEN_LABEL: &[u8] = b"SolQrypt/M5.5/identity-xi/v1";
const SIGN_LABEL: &[u8] = b"SolQrypt/M5.5/sign-rnd/v1";

fn shake(parts: &[&[u8]]) -> [u8; 32] {
    let mut shake = sha3::Shake256::default();
    for part in parts {
        shake.update(part);
    }
    let mut out = [0u8; 32];
    shake.finalize_xof().read(&mut out);
    out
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

fn keypair(set: &str, index: u32) -> (ml_dsa_65::PublicKey, ml_dsa_65::PrivateKey) {
    let xi = shake(&[KEYGEN_LABEL, set.as_bytes(), &[0], &index.to_le_bytes()]);
    ml_dsa_65::KG::keygen_from_seed(&xi)
}

fn run(line: &str) -> Option<String> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    match parts.as_slice() {
        ["pubkey", set, index] => {
            let (pk, _) = keypair(set, index.parse().ok()?);
            Some(hex(&pk.into_bytes()))
        }
        ["sign", set, index, message, rest @ ..] if rest.len() <= 1 => {
            let index: u32 = index.parse().ok()?;
            let message = unhex(message)?;
            let ctx = match rest.first() {
                Some(c) => unhex(c)?,
                None => Vec::new(),
            };
            let (pk, sk) = keypair(set, index);
            let rnd = shake(&[
                SIGN_LABEL,
                set.as_bytes(),
                &[0],
                &index.to_le_bytes(),
                &message,
                &ctx,
            ]);
            let signature = sk.try_sign_with_seed(&rnd, &message, &ctx).ok()?;
            // Every signature is checked before it is printed.
            if !pk.verify(&message, &signature, &ctx) {
                return None;
            }
            Some(hex(&signature))
        }
        ["verify", pk, message, signature, rest @ ..] if rest.len() <= 1 => {
            let pk = <[u8; 1952]>::try_from(unhex(pk)?.as_slice()).ok()?;
            let message = unhex(message)?;
            let signature = <[u8; 3309]>::try_from(unhex(signature)?.as_slice()).ok()?;
            let ctx = match rest.first() {
                Some(c) => unhex(c)?,
                None => Vec::new(),
            };
            let verdict = match ml_dsa_65::PublicKey::try_from_bytes(pk) {
                Ok(pk) => pk.verify(&message, &signature, &ctx),
                Err(_) => false,
            };
            Some(if verdict { "1".into() } else { "0".into() })
        }
        _ => None,
    }
}

fn main() {
    let mut out = io::stdout().lock();
    let mut failed = false;
    for line in io::stdin().lock().lines() {
        let Ok(line) = line else {
            failed = true;
            break;
        };
        let result = run(&line).unwrap_or_else(|| {
            failed = true;
            "error".into()
        });
        if writeln!(out, "{result}").is_err() {
            failed = true;
            break;
        }
    }
    if failed {
        std::process::exit(1);
    }
}
