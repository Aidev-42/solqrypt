// Verification only. Inputs are supplied by the caller, never used for key generation.
use fips204::{ml_dsa_65::PublicKey, traits::{SerDes, Verifier}};

#[inline(always)]
pub fn verify(key: &[u8; 1952], message: &[u8; 162], signature: &[u8; 3309]) -> bool {
    match PublicKey::try_from_bytes(*key) {
        Ok(pk) => pk.verify(message, signature, &[]),
        Err(_) => false,
    }
}
