//! Integration tests for the ML-DSA-44 backend.

use solqrypt_core::serialization::{Decode, Encode};
use solqrypt_core::{Error, PrivateKey, SecretBytes, SignatureScheme};

use solqrypt_backend_fips204::{MlDsa44, MlDsa44PrivateKey, MlDsa44PublicKey};

#[test]
fn generates_keys_and_signs_messages() -> Result<(), Error> {
    let keypair = MlDsa44::generate_keypair()?;
    let message = b"SolQrypt ML-DSA-44 integration test";
    let context = solqrypt_core::Context::new(b"solqrypt-test")?;

    let signature = MlDsa44::sign(&keypair.private, message, context)?;

    assert_eq!(signature.as_bytes().len(), 2420);
    assert_eq!(
        MlDsa44::verify(&keypair.public, message, context, &signature),
        Ok(())
    );

    Ok(())
}

#[test]
fn rejects_modified_messages() -> Result<(), Error> {
    let keypair = MlDsa44::generate_keypair()?;
    let message = b"Original message";
    let context = solqrypt_core::Context::EMPTY;

    let signature = MlDsa44::sign(&keypair.private, message, context)?;

    assert_eq!(
        MlDsa44::verify(&keypair.public, b"Modified message", context, &signature),
        Err(Error::VerificationFailed)
    );

    Ok(())
}

#[test]
fn exports_and_imports_private_keys() -> Result<(), Error> {
    let keypair = MlDsa44::generate_keypair()?;
    let exported = keypair.private.export()?;

    assert_eq!(exported.len(), 2560);

    let imported = MlDsa44PrivateKey::import(keypair.private.algorithm(), &exported)?;

    let message = b"Imported private key test";
    let signature = MlDsa44::sign(&imported, message, solqrypt_core::Context::EMPTY)?;

    assert_eq!(
        MlDsa44::verify(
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
    let keypair = MlDsa44::generate_keypair()?;
    let encoded = keypair.public.as_bytes();

    assert_eq!(encoded.len(), 1312);

    let decoded = MlDsa44PublicKey::decode(keypair.public.algorithm(), encoded)?;

    assert_eq!(decoded.as_bytes(), encoded);

    Ok(())
}

#[test]
fn rejects_invalid_public_key_lengths() {
    let result = MlDsa44PublicKey::decode(MlDsa44::ALGORITHM.into(), &[0_u8; 100]);

    assert!(matches!(result, Err(Error::InvalidLength { .. })));
}

#[test]
fn rejects_invalid_private_key_encoding() {
    let invalid_bytes = SecretBytes::new(vec![0xFF; 2560]);

    let result = MlDsa44PrivateKey::import(MlDsa44::ALGORITHM.into(), &invalid_bytes);

    assert!(matches!(result, Err(Error::InvalidEncoding)));
}

#[test]
fn rejects_cross_parameter_key_import_and_wrong_context() -> Result<(), Error> {
    use solqrypt_core::SignatureAlgorithm;
    let keypair = MlDsa44::generate_keypair()?;
    let other = SignatureAlgorithm::MlDsa65.into();
    let exported = keypair.private.export()?;
    assert!(matches!(
        MlDsa44PrivateKey::import(other, &exported),
        Err(Error::AlgorithmMismatch { .. })
    ));
    assert!(matches!(
        MlDsa44PublicKey::decode(other, keypair.public.as_bytes()),
        Err(Error::AlgorithmMismatch { .. })
    ));
    let message = b"Local conformance fixture";
    let first = solqrypt_core::Context::new(b"context A")?;
    let second = solqrypt_core::Context::new(b"context B")?;
    let signature = MlDsa44::sign(&keypair.private, message, first)?;
    assert_eq!(
        MlDsa44::verify(&keypair.public, message, second, &signature),
        Err(Error::VerificationFailed)
    );
    Ok(())
}
