//! Regression tests for the Keystore v1 on-disk format.
//!
//! The fixtures in `tests/fixtures/keystore-v1/` were written by the keystore
//! code as it existed before Milestone 2, and are checked in unchanged. They
//! are **test vectors, not secrets**: the keys were generated only for these
//! tests and protect nothing. If any of these tests fails, the on-disk format
//! has changed in a way that would lock users out of their existing files.

use solqrypt_backend_fips203::{MlKem768Backend, MlKem768Ciphertext, MlKem768PrivateKey};
use solqrypt_backend_fips204::{MlDsa65, MlDsa65PrivateKey, MlDsa65PublicKey, MlDsa65Signature};
use solqrypt_core::serialization::Decode;
use solqrypt_core::{
    AlgorithmId, Context, KemAlgorithm, KeyEncapsulation, PrivateKey, SignatureAlgorithm,
    SignatureScheme,
};
use solqrypt_keystore::{KeystoreError, open_private_key, peek_algorithm, seal_private_key};

const PASSWORD: &[u8] = b"solqrypt-keystore-v1-test-vector-password";
const MESSAGE: &[u8] = b"SolQrypt keystore v1 regression vector";
const CONTEXT: &[u8] = b"keystore-v1-fixture";

const ML_KEM_SQK: &str = include_str!("fixtures/keystore-v1/ml-kem-768.sqk.hex");
const ML_KEM_SEED: &str = include_str!("fixtures/keystore-v1/ml-kem-768.seed.hex");
const ML_KEM_CIPHERTEXT: &str = include_str!("fixtures/keystore-v1/ml-kem-768.ciphertext.hex");
const ML_KEM_SHARED_SECRET: &str =
    include_str!("fixtures/keystore-v1/ml-kem-768.shared-secret.hex");
const ML_DSA_SQK: &str = include_str!("fixtures/keystore-v1/ml-dsa-65.sqk.hex");
const ML_DSA_PUBLIC: &str = include_str!("fixtures/keystore-v1/ml-dsa-65.public.hex");
const ML_DSA_SIGNATURE: &str = include_str!("fixtures/keystore-v1/ml-dsa-65.signature.hex");

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.trim().bytes().collect();
    assert_eq!(digits.len() % 2, 0, "odd number of hex digits");
    let nibble = |digit: u8| match digit {
        b'0'..=b'9' => digit - b'0',
        b'a'..=b'f' => digit - b'a' + 10,
        _ => unreachable!("fixture contains a non-hex digit"),
    };
    digits
        .chunks_exact(2)
        .map(|pair| (nibble(pair[0]) << 4) | nibble(pair[1]))
        .collect()
}

#[test]
fn fixtures_use_the_documented_v1_header_layout() {
    for (file, algorithm_name) in [(ML_KEM_SQK, "ML-KEM-768"), (ML_DSA_SQK, "ML-DSA-65")] {
        let bytes = unhex(file);

        assert_eq!(&bytes[0..8], b"SQKSTORE");
        assert_eq!(&bytes[8..10], &[0, 1], "format version 1, big endian");
        assert_eq!(bytes[10], 1, "KDF identifier: Argon2id");
        assert_eq!(bytes[11], 1, "cipher identifier: AES-256-GCM");
        assert_eq!(usize::from(bytes[12]), algorithm_name.len());
        assert_eq!(
            &bytes[13..13 + algorithm_name.len()],
            algorithm_name.as_bytes()
        );
    }
}

#[test]
fn ml_kem_768_v1_keystore_opens_and_decapsulates() -> TestResult {
    let encrypted = unhex(ML_KEM_SQK);

    let key = open_private_key::<MlKem768PrivateKey>(&encrypted, PASSWORD)?;

    // The stored plaintext is the 64-byte seed, not the 2400-byte expanded key.
    let exported = key.export()?;
    assert_eq!(exported.len(), 64);
    assert_eq!(exported.expose_secret(), unhex(ML_KEM_SEED).as_slice());

    let ciphertext = MlKem768Ciphertext::decode(
        AlgorithmId::from(KemAlgorithm::MlKem768),
        &unhex(ML_KEM_CIPHERTEXT),
    )?;
    let shared_secret = MlKem768Backend::decapsulate(&key, &ciphertext)?;

    assert_eq!(
        shared_secret.expose_secret(),
        unhex(ML_KEM_SHARED_SECRET).as_slice()
    );

    Ok(())
}

#[test]
fn ml_dsa_65_v1_keystore_opens_and_signs() -> TestResult {
    let encrypted = unhex(ML_DSA_SQK);
    let algorithm = AlgorithmId::from(SignatureAlgorithm::MlDsa65);
    let context = Context::new(CONTEXT)?;

    let key = open_private_key::<MlDsa65PrivateKey>(&encrypted, PASSWORD)?;
    let public_key = MlDsa65PublicKey::decode(algorithm, &unhex(ML_DSA_PUBLIC))?;

    // The restored key must match the stored public key.
    let fresh = MlDsa65::sign(&key, MESSAGE, context)?;
    MlDsa65::verify(&public_key, MESSAGE, context, &fresh)?;

    // The signature written when the fixture was created must still verify.
    let stored = MlDsa65Signature::decode(algorithm, &unhex(ML_DSA_SIGNATURE))?;
    MlDsa65::verify(&public_key, MESSAGE, context, &stored)?;

    assert_eq!(key.export()?.len(), 4032);

    Ok(())
}

#[test]
fn v1_fixtures_report_their_algorithm_without_a_password() {
    assert_eq!(
        peek_algorithm(&unhex(ML_KEM_SQK)),
        Ok(AlgorithmId::from(KemAlgorithm::MlKem768))
    );
    assert_eq!(
        peek_algorithm(&unhex(ML_DSA_SQK)),
        Ok(AlgorithmId::from(SignatureAlgorithm::MlDsa65))
    );
}

#[test]
fn v1_fixtures_reject_the_wrong_password_and_the_wrong_key_type() {
    let kem_file = unhex(ML_KEM_SQK);

    assert!(matches!(
        open_private_key::<MlKem768PrivateKey>(&kem_file, b"not the right password"),
        Err(KeystoreError::AuthenticationFailed)
    ));
    assert!(matches!(
        open_private_key::<MlDsa65PrivateKey>(&kem_file, PASSWORD),
        Err(KeystoreError::InvalidPrivateKey)
    ));
}

#[test]
fn newly_sealed_ml_kem_keystores_keep_the_v1_layout() -> TestResult {
    let fixture = unhex(ML_KEM_SQK);
    let key = open_private_key::<MlKem768PrivateKey>(&fixture, PASSWORD)?;

    let resealed = seal_private_key(&key, PASSWORD)?;

    // Same size and same fixed header fields (up to and including the algorithm
    // name); only the random salt, nonce and ciphertext differ.
    assert_eq!(resealed.len(), fixture.len());
    assert_eq!(resealed[..23], fixture[..23]);
    assert_ne!(
        resealed, fixture,
        "salt and nonce must be fresh on every seal"
    );

    let reopened = open_private_key::<MlKem768PrivateKey>(&resealed, PASSWORD)?;
    assert_eq!(
        reopened.export()?.expose_secret(),
        key.export()?.expose_secret()
    );

    Ok(())
}

#[test]
fn newly_sealed_ml_dsa_keystores_keep_the_v1_layout() -> TestResult {
    let fixture = unhex(ML_DSA_SQK);
    let key = open_private_key::<MlDsa65PrivateKey>(&fixture, PASSWORD)?;

    let resealed = seal_private_key(&key, PASSWORD)?;

    assert_eq!(resealed.len(), fixture.len());
    assert_eq!(resealed[..22], fixture[..22]);

    Ok(())
}
