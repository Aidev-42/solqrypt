//! Negative regression tests for all 12 SLH-DSA variants at the runtime facade.
//!
//! Every test runs the real backends. Nothing is mocked. The tests check the stable
//! error categories, not only that an operation fails. They add coverage only: they do
//! not change any cryptographic behavior.

use solqrypt_core::AlgorithmId;
use solqrypt_runtime::{ErrorCode, generate_key_pair, sign, verify};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const MESSAGE: &[u8] = b"SLH-DSA negative regression message";
const CONTEXT: &[u8] = b"negative-tests";

/// All 12 FIPS 205 variants, in registry order.
const VARIANTS: [&str; 12] = [
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-256f",
];

fn algorithm(name: &str) -> AlgorithmId {
    name.parse()
        .unwrap_or_else(|_| unreachable!("the test uses a registered algorithm name"))
}

fn code<T>(result: solqrypt_runtime::Result<T>) -> ErrorCode {
    match result {
        Err(error) => error.code(),
        Ok(_) => unreachable!("the operation should have failed"),
    }
}

/// The variant with the same sizes but the other hash family.
fn twin(name: &str) -> String {
    if name.contains("-SHA2-") {
        name.replace("-SHA2-", "-SHAKE-")
    } else {
        name.replace("-SHAKE-", "-SHA2-")
    }
}

#[test]
fn the_variant_list_matches_the_registry() {
    let registry: Vec<&str> = AlgorithmId::all()
        .map(AlgorithmId::name)
        .filter(|name| name.starts_with("SLH-DSA-"))
        .collect();

    assert_eq!(registry.len(), 12);
    for name in VARIANTS {
        assert!(registry.contains(&name), "{name} is not in the registry");
    }
}

#[test]
fn modified_message_and_signature_fail_verification() -> TestResult {
    for name in VARIANTS {
        let algorithm = algorithm(name);
        let (public_key, mut key) = generate_key_pair(algorithm)?;
        let signature = sign(&key, MESSAGE, CONTEXT)?;

        verify(algorithm, &public_key, MESSAGE, &signature, CONTEXT)?;

        assert_eq!(
            code(verify(
                algorithm,
                &public_key,
                b"SLH-DSA negative regression messagf",
                &signature,
                CONTEXT
            )),
            ErrorCode::VerificationFailed,
            "{name}: modified message"
        );
        assert_eq!(
            code(verify(algorithm, &public_key, b"", &signature, CONTEXT)),
            ErrorCode::VerificationFailed,
            "{name}: empty message"
        );
        assert_eq!(
            code(verify(
                algorithm,
                &public_key,
                MESSAGE,
                &signature,
                b"other-context"
            )),
            ErrorCode::VerificationFailed,
            "{name}: other context"
        );

        for index in [0, signature.len() / 2, signature.len() - 1] {
            let mut tampered = signature.clone();
            tampered[index] ^= 0x01;
            assert_eq!(
                code(verify(algorithm, &public_key, MESSAGE, &tampered, CONTEXT)),
                ErrorCode::VerificationFailed,
                "{name}: signature byte {index} modified"
            );
        }

        key.destroy();
    }

    Ok(())
}

#[test]
fn a_wrong_public_key_fails_verification() -> TestResult {
    for name in VARIANTS {
        let algorithm = algorithm(name);
        let (_public_key, mut key) = generate_key_pair(algorithm)?;
        let (other_public_key, mut other_key) = generate_key_pair(algorithm)?;
        let signature = sign(&key, MESSAGE, CONTEXT)?;

        assert_eq!(
            code(verify(
                algorithm,
                &other_public_key,
                MESSAGE,
                &signature,
                CONTEXT
            )),
            ErrorCode::VerificationFailed,
            "{name}"
        );

        key.destroy();
        other_key.destroy();
    }

    Ok(())
}

#[test]
fn truncated_and_extended_signatures_are_invalid_lengths() -> TestResult {
    for name in VARIANTS {
        let algorithm = algorithm(name);
        let (public_key, mut key) = generate_key_pair(algorithm)?;
        let signature = sign(&key, MESSAGE, CONTEXT)?;

        for truncated in [
            &signature[..0],
            &signature[..1],
            &signature[..signature.len() - 1],
        ] {
            assert_eq!(
                code(verify(algorithm, &public_key, MESSAGE, truncated, CONTEXT)),
                ErrorCode::InvalidLength,
                "{name}: signature of {} bytes",
                truncated.len()
            );
        }

        let mut extended = signature.clone();
        extended.push(0);
        assert_eq!(
            code(verify(algorithm, &public_key, MESSAGE, &extended, CONTEXT)),
            ErrorCode::InvalidLength,
            "{name}: extended signature"
        );

        key.destroy();
    }

    Ok(())
}

#[test]
fn public_keys_of_the_wrong_length_are_rejected() -> TestResult {
    for name in VARIANTS {
        let algorithm = algorithm(name);
        let (public_key, mut key) = generate_key_pair(algorithm)?;
        let signature = sign(&key, MESSAGE, CONTEXT)?;

        let mut extended = public_key.clone();
        extended.push(0);

        for invalid in [
            &public_key[..0],
            &public_key[1..],
            &public_key[..public_key.len() - 1],
            &extended[..],
        ] {
            assert_eq!(
                code(verify(algorithm, invalid, MESSAGE, &signature, CONTEXT)),
                ErrorCode::InvalidLength,
                "{name}: public key of {} bytes",
                invalid.len()
            );
        }

        key.destroy();
    }

    Ok(())
}

#[test]
fn contexts_longer_than_255_bytes_are_rejected() -> TestResult {
    for name in VARIANTS {
        let algorithm = algorithm(name);
        let (public_key, mut key) = generate_key_pair(algorithm)?;

        assert_eq!(
            code(sign(&key, MESSAGE, &[0; 256])),
            ErrorCode::ContextTooLong,
            "{name}: sign"
        );

        let signature = sign(&key, MESSAGE, &[7; 255])?;
        verify(algorithm, &public_key, MESSAGE, &signature, &[7; 255])?;
        assert_eq!(
            code(verify(
                algorithm,
                &public_key,
                MESSAGE,
                &signature,
                &[7; 256]
            )),
            ErrorCode::ContextTooLong,
            "{name}: verify"
        );

        key.destroy();
    }

    Ok(())
}

#[test]
fn verification_does_not_cross_variants() -> TestResult {
    for name in VARIANTS {
        let algorithm = algorithm(name);
        let (public_key, mut key) = generate_key_pair(algorithm)?;
        let signature = sign(&key, MESSAGE, CONTEXT)?;

        // The other hash family has identical sizes, so only verification can tell.
        assert_eq!(
            code(verify(
                self::algorithm(&twin(name)),
                &public_key,
                MESSAGE,
                &signature,
                CONTEXT
            )),
            ErrorCode::VerificationFailed,
            "{name} verified as its twin"
        );

        // Every variant with other sizes is rejected by the length checks.
        for other in VARIANTS {
            let same_sizes = other == name || other == twin(name);
            if same_sizes {
                continue;
            }
            let result = verify(
                self::algorithm(other),
                &public_key,
                MESSAGE,
                &signature,
                CONTEXT,
            );
            assert_eq!(
                code(result),
                ErrorCode::InvalidLength,
                "{name} verified as {other}"
            );
        }

        // A different algorithm family is also rejected.
        assert_eq!(
            code(verify(
                self::algorithm("ML-DSA-65"),
                &public_key,
                MESSAGE,
                &signature,
                CONTEXT
            )),
            ErrorCode::InvalidLength,
            "{name} verified as ML-DSA-65"
        );

        key.destroy();
    }

    Ok(())
}
