//! M5.4.1 additional deterministic ML-DSA-65 vectors (host only).
//!
//! `generate [keys] [messages]` prints a JSON document with two sets. Both reuse the key
//! pairs of the M5.4.0 corpus (same keygen label and index, so key k equals corpus key k):
//!
//! - `recurring`: for each of the first `keys` keys, `messages` intents with nonces
//!   0, 1, 2, ... and expiry 10,000, signed with an empty context. They are verified in
//!   sequence against one registration of the key (recurring verification).
//! - `context`: for each of the 25 corpus keys, the corpus intent of that index (nonce i,
//!   expiry 100 + i) signed with the non-empty context `CONTEXT`. Each signature verifies
//!   under that context and must not verify under the empty context used on chain.
//!
//! Secret keys exist only in this process and are never printed. Every signature is
//! checked before it is printed. Test material only.
use std::io::{self, Write};

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use sha3::digest::{ExtendableOutput, Update, XofReader};

/// Same label as experiments/sbf/profile/vectors (M5.4.0): identical key pairs.
const KEYGEN_LABEL: &[u8] = b"SolQrypt/M5.4.0/vector/keygen-xi/v1";
const RECURRING_LABEL: &[u8] = b"SolQrypt/M5.4.1/vector/recurring-rnd/v1";
const CONTEXT_LABEL: &[u8] = b"SolQrypt/M5.4.1/vector/context-rnd/v1";
const CONTEXT: &[u8] = b"SolQrypt/M5.4.1/context-test";
const CORPUS_KEYS: u32 = 25;
const RECURRING_EXPIRY: u64 = 10_000;

fn derive(label: &[u8], index: u32) -> [u8; 32] {
    let mut shake = sha3::Shake256::default();
    shake.update(label);
    shake.update(&index.to_le_bytes());
    let mut out = [0u8; 32];
    shake.finalize_xof().read(&mut out);
    out
}

/// The 162-byte counter intent of experiments/sbf/stage.rs (genesis 01.., program 02..,
/// key account 03.., counter account 04.., increment 1).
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

fn entry(
    id: &str,
    key: u32,
    nonce: u64,
    expiry: u64,
    pk: &[u8],
    message: &[u8],
    signature: &[u8],
) -> String {
    format!(
        "{{\"id\":\"{id}\",\"key\":{key},\"nonce\":{nonce},\"expiry\":{expiry},\"publicKey\":\"{}\",\"message\":\"{}\",\"signature\":\"{}\"}}",
        hex(pk),
        hex(message),
        hex(signature)
    )
}

fn generate(keys: u32, messages: u32) -> Result<(), String> {
    let mut recurring = Vec::new();
    let mut context = Vec::new();
    for key in 0..CORPUS_KEYS {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&derive(KEYGEN_LABEL, key));
        let pk_bytes = pk.clone().into_bytes();
        if key < keys {
            for index in 0..messages {
                let nonce = u64::from(index);
                let message = intent(nonce, RECURRING_EXPIRY);
                let rnd = derive(RECURRING_LABEL, key * 1000 + index);
                let signature = sk.try_sign_with_seed(&rnd, &message, &[])?;
                if !pk.verify(&message, &signature, &[]) {
                    return Err(format!("recurring {key}/{index} does not verify"));
                }
                let id = format!("m541-r{key:02}-{index:02}");
                recurring.push(entry(
                    &id,
                    key,
                    nonce,
                    RECURRING_EXPIRY,
                    &pk_bytes,
                    &message,
                    &signature,
                ));
            }
        }
        let nonce = u64::from(key);
        let expiry = 100 + u64::from(key);
        let message = intent(nonce, expiry);
        let signature = sk.try_sign_with_seed(&derive(CONTEXT_LABEL, key), &message, CONTEXT)?;
        if !pk.verify(&message, &signature, CONTEXT) || pk.verify(&message, &signature, &[]) {
            return Err(format!("context vector {key} has an unexpected verdict"));
        }
        let id = format!("m541-c{key:02}");
        context.push(entry(
            &id, key, nonce, expiry, &pk_bytes, &message, &signature,
        ));
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "{{\"format\":\"solqrypt-m541-vectors/1\",\"algorithm\":\"ML-DSA-65\",\"keygenLabel\":\"{}\",\"recurringLabel\":\"{}\",\"contextLabel\":\"{}\",\"context\":\"{}\",",
        String::from_utf8_lossy(KEYGEN_LABEL),
        String::from_utf8_lossy(RECURRING_LABEL),
        String::from_utf8_lossy(CONTEXT_LABEL),
        String::from_utf8_lossy(CONTEXT)
    )
    .map_err(|e| e.to_string())?;
    writeln!(out, "\"recurring\":[{}],", recurring.join(",\n")).map_err(|e| e.to_string())?;
    writeln!(out, "\"contextSigned\":[{}]}}", context.join(",\n")).map_err(|e| e.to_string())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let number = |i: usize, default: u32| args.get(i).map_or(Ok(default), |n| n.parse::<u32>());
    let result = match (args.get(1).map(String::as_str), number(2, 5), number(3, 10)) {
        (Some("generate"), Ok(keys), Ok(messages))
            if (1..=CORPUS_KEYS).contains(&keys) && (1..=999).contains(&messages) =>
        {
            generate(keys, messages)
        }
        _ => Err("usage: m541-vectors generate [keys 1..=25] [messages 1..=999]".into()),
    };
    if let Err(error) = result {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}
