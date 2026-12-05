//! Integration tests for the ML-DSA-65 backend.

use solqrypt_core::serialization::{Decode, Encode};
use solqrypt_core::{Error, PrivateKey, SecretBytes, SignatureScheme};

use solqrypt_backend_fips204::{MlDsa65, MlDsa65PrivateKey, MlDsa65PublicKey};

#[test]
fn generates_keys_and_signs_messages() -> Result<(), Error> {
    let keypair = MlDsa65::generate_keypair()?;
    let message = b"SolQrypt ML-DSA-65 integration test";
    let context = solqrypt_core::Context::new(b"solqrypt-test")?;

    let signature = MlDsa65::sign(&keypair.private, message, context)?;

    assert_eq!(signature.as_bytes().len(), 3309);
    assert_eq!(
        MlDsa65::verify(&keypair.public, message, context, &signature),
        Ok(())
    );

    Ok(())
}

#[test]
fn rejects_modified_messages() -> Result<(), Error> {
    let keypair = MlDsa65::generate_keypair()?;
    let message = b"Original message";
    let context = solqrypt_core::Context::EMPTY;

    let signature = MlDsa65::sign(&keypair.private, message, context)?;

    assert_eq!(
        MlDsa65::verify(&keypair.public, b"Modified message", context, &signature),
        Err(Error::VerificationFailed)
    );

    Ok(())
}

#[test]
fn exports_and_imports_private_keys() -> Result<(), Error> {
    let keypair = MlDsa65::generate_keypair()?;
    let exported = keypair.private.export()?;

    assert_eq!(exported.len(), 4032);

    let imported = MlDsa65PrivateKey::import(keypair.private.algorithm(), &exported)?;

    let message = b"Imported private key test";
    let signature = MlDsa65::sign(&imported, message, solqrypt_core::Context::EMPTY)?;

    assert_eq!(
        MlDsa65::verify(
            &keypair.public,
            message,
            solqrypt_core::Context::EMPTY,
            &signature,
        ),
        Ok(())
    );

    Ok(())
}

#[test]
fn encodes_and_decodes_public_keys() -> Result<(), Error> {
    let keypair = MlDsa65::generate_keypair()?;
    let encoded = keypair.public.as_bytes();

    assert_eq!(encoded.len(), 1952);

    let decoded = MlDsa65PublicKey::decode(keypair.public.algorithm(), encoded)?;

    assert_eq!(decoded.as_bytes(), encoded);

    Ok(())
}

#[test]
fn rejects_invalid_public_key_lengths() {
    let result = MlDsa65PublicKey::decode(MlDsa65::ALGORITHM.into(), &[0_u8; 100]);

    assert!(matches!(result, Err(Error::InvalidLength { .. })));
}

#[test]
fn rejects_invalid_private_key_encoding() {
    let invalid_bytes = SecretBytes::new(vec![0xFF; 4032]);

    let result = MlDsa65PrivateKey::import(MlDsa65::ALGORITHM.into(), &invalid_bytes);

    assert!(matches!(result, Err(Error::InvalidEncoding)));
}
