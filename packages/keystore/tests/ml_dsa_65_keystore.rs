//! End-to-end tests for the ML-DSA-65 keystore integration.

use solqrypt_backend_fips204::{MlDsa65, MlDsa65PrivateKey};
use solqrypt_core::{Context, SignatureScheme};
use solqrypt_keystore::{open_private_key, seal_private_key};

#[test]
fn encrypts_and_restores_real_ml_dsa_65_private_key() {
    let keypair = MlDsa65::generate_keypair().expect("key generation should succeed");

    let password = b"SolQrypt integration test password";
    let message = b"SolQrypt real ML-DSA-65 keystore integration test";
    let context = Context::new(b"solqrypt-keystore-test").expect("context should be valid");

    let encrypted = seal_private_key(&keypair.private, password)
        .expect("private key encryption should succeed");

    let recovered = open_private_key::<MlDsa65PrivateKey>(&encrypted, password)
        .expect("private key decryption should succeed");

    let signature = MlDsa65::sign(&recovered, message, context)
        .expect("signing with recovered key should succeed");

    assert_eq!(
        MlDsa65::verify(&keypair.public, message, context, &signature),
        Ok(()),
        "recovered private key must match the original public key"
    );
}
