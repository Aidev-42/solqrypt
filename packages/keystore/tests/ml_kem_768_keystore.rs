//! End-to-end tests for ML-KEM-768 keystore integration.

use solqrypt_backend_fips203::{MlKem768Backend, MlKem768PrivateKey};
use solqrypt_core::KeyEncapsulation;
use solqrypt_keystore::{open_private_key, seal_private_key};

#[test]
fn encrypts_and_restores_real_ml_kem_768_private_key() -> Result<(), Box<dyn std::error::Error>> {
    let keypair = MlKem768Backend::generate_keypair()?;

    let (ciphertext, sender_secret) = MlKem768Backend::encapsulate(&keypair.public)?;

    let password = b"SolQrypt ML-KEM-768 integration test password";

    let encrypted = seal_private_key(&keypair.private, password)?;

    let recovered = open_private_key::<MlKem768PrivateKey>(&encrypted, password)?;

    let receiver_secret = MlKem768Backend::decapsulate(&recovered, &ciphertext)?;

    assert_eq!(
        sender_secret.expose_secret(),
        receiver_secret.expose_secret(),
        "restored private key must recover the original shared secret"
    );

    assert_eq!(receiver_secret.len(), 32);

    Ok(())
}
