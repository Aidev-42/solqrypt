//! Integration tests for the shared runtime facade.
//!
//! Every test runs the real backends. Nothing is mocked or simulated.

use solqrypt_core::AlgorithmId;
use solqrypt_runtime::{
    ErrorCode, PrivateKeyHandle, SharedSecretHandle, capabilities, decapsulate, encapsulate,
    generate_key_pair, open_private_key, peek_keystore_algorithm, seal_private_key, self_test,
    sign, verify,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PASSWORD: &[u8] = b"correct horse battery staple, runtime tests";

const V1_ML_KEM_SQK: &str =
    include_str!("../../keystore/tests/fixtures/keystore-v1/ml-kem-768.sqk.hex");
const V1_ML_KEM_CIPHERTEXT: &str =
    include_str!("../../keystore/tests/fixtures/keystore-v1/ml-kem-768.ciphertext.hex");
const V1_ML_KEM_SHARED_SECRET: &str =
    include_str!("../../keystore/tests/fixtures/keystore-v1/ml-kem-768.shared-secret.hex");
const V1_V1_PASSWORD: &[u8] = b"solqrypt-keystore-v1-test-vector-password";
const V1_ML_DSA_SQK: &str =
    include_str!("../../keystore/tests/fixtures/keystore-v1/ml-dsa-65.sqk.hex");
const V1_ML_DSA_PUBLIC: &str =
    include_str!("../../keystore/tests/fixtures/keystore-v1/ml-dsa-65.public.hex");
const V1_ML_DSA_SIGNATURE: &str =
    include_str!("../../keystore/tests/fixtures/keystore-v1/ml-dsa-65.signature.hex");

fn algorithm(name: &str) -> AlgorithmId {
    name.parse()
        .unwrap_or_else(|_| unreachable!("the test uses a registered algorithm name"))
}

fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.trim().bytes().collect();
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

fn code<T>(result: solqrypt_runtime::Result<T>) -> ErrorCode {
    match result {
        Err(error) => error.code(),
        Ok(_) => unreachable!("the operation should have failed"),
    }
}

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn algorithm_names_are_parsed_exactly() {
    use solqrypt_runtime::parse_algorithm;

    for name in [
        "ML-DSA-65",
        "ML-DSA-44",
        "ML-KEM-768",
        "SLH-DSA-SHA2-128s",
        "SLH-DSA-SHAKE-128s",
    ] {
        assert_eq!(
            parse_algorithm(name).map(AlgorithmId::name),
            Ok(name),
            "{name}"
        );
    }

    for name in [
        "",
        "ml-dsa-65",
        "ML-DSA-65 ",
        "Ed25519",
        "ML-DSA-87",
        "__proto__",
    ] {
        assert_eq!(
            code(parse_algorithm(name)),
            ErrorCode::UnknownAlgorithm,
            "{name:?}"
        );
    }
}

#[test]
fn handles_are_send_and_sync() {
    assert_send_sync::<PrivateKeyHandle>();
    assert_send_sync::<SharedSecretHandle>();
}

#[test]
fn capabilities_report_exactly_the_linked_backends() {
    let all = capabilities();
    assert_eq!(all.len(), AlgorithmId::all().count());

    for capability in all {
        let expected = matches!(
            capability.algorithm.name(),
            "ML-DSA-65"
                | "ML-DSA-44"
                | "ML-KEM-768"
                | "SLH-DSA-SHA2-128s"
                | "SLH-DSA-SHAKE-128s"
                | "SLH-DSA-SHA2-128f"
                | "SLH-DSA-SHAKE-128f"
                | "SLH-DSA-SHA2-192s"
                | "SLH-DSA-SHAKE-192s"
                | "SLH-DSA-SHA2-192f"
                | "SLH-DSA-SHAKE-192f"
                | "SLH-DSA-SHA2-256s"
                | "SLH-DSA-SHAKE-256s"
                | "SLH-DSA-SHA2-256f"
                | "SLH-DSA-SHAKE-256f"
        );
        assert_eq!(capability.linked, expected, "{}", capability.algorithm);
    }
}

#[test]
fn self_test_passes_for_all_linked_algorithms() -> TestResult {
    for name in [
        "ML-DSA-65",
        "ML-DSA-44",
        "ML-KEM-768",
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
    ] {
        self_test(algorithm(name))?;
    }

    Ok(())
}

#[test]
fn ml_dsa_44_round_trip_and_keystore_preserve_algorithm() -> TestResult {
    let a44 = algorithm("ML-DSA-44");
    let a65 = algorithm("ML-DSA-65");
    let (public_key, mut key) = generate_key_pair(a44)?;
    let message = b"ML-DSA-44 runtime conformance";
    let context = b"local fixture";
    assert_eq!(public_key.len(), 1312);
    assert_eq!(key.algorithm(), a44);
    let mut signature = sign(&key, message, context)?;
    assert_eq!(signature.len(), 2420);
    verify(a44, &public_key, message, &signature, context)?;
    assert_eq!(
        code(verify(a44, &public_key, message, &signature, b"other")),
        ErrorCode::VerificationFailed
    );
    assert_eq!(
        code(verify(a44, &public_key, b"other", &signature, context)),
        ErrorCode::VerificationFailed
    );
    assert_eq!(
        code(verify(a65, &public_key, message, &signature, context)),
        ErrorCode::InvalidLength
    );
    assert_eq!(
        code(verify(
            a44,
            &public_key,
            message,
            &signature[..2419],
            context
        )),
        ErrorCode::InvalidLength
    );
    signature[0] ^= 1;
    assert_eq!(
        code(verify(a44, &public_key, message, &signature, context)),
        ErrorCode::VerificationFailed
    );
    let sealed = seal_private_key(&key, PASSWORD)?;
    assert_eq!(peek_keystore_algorithm(&sealed)?, a44);
    key.destroy();
    assert_eq!(
        code(sign(&key, message, context)),
        ErrorCode::HandleDestroyed
    );
    let mut reopened = open_private_key(&sealed, PASSWORD)?;
    assert_eq!(reopened.algorithm(), a44);
    let fresh = sign(&reopened, message, context)?;
    verify(a44, &public_key, message, &fresh, context)?;
    assert_eq!(
        code(open_private_key(&sealed, b"wrong password")),
        ErrorCode::KeystoreAuthenticationFailed
    );
    assert_eq!(
        code(decapsulate(&reopened, &[])),
        ErrorCode::AlgorithmMismatch
    );
    reopened.destroy();
    Ok(())
}

#[test]
fn slh_dsa_algorithms_round_trip_and_reject_modified_inputs() -> TestResult {
    let cases = [
        ("SLH-DSA-SHA2-128s", 32, 7856),
        ("SLH-DSA-SHAKE-128s", 32, 7856),
        ("SLH-DSA-SHA2-128f", 32, 17088),
        ("SLH-DSA-SHAKE-128f", 32, 17088),
        ("SLH-DSA-SHA2-192s", 48, 16224),
        ("SLH-DSA-SHAKE-192s", 48, 16224),
        ("SLH-DSA-SHA2-192f", 48, 35664),
        ("SLH-DSA-SHAKE-192f", 48, 35664),
        ("SLH-DSA-SHA2-256s", 64, 29792),
        ("SLH-DSA-SHAKE-256s", 64, 29792),
        ("SLH-DSA-SHA2-256f", 64, 49856),
        ("SLH-DSA-SHAKE-256f", 64, 49856),
    ];

    for (name, public_key_len, signature_len) in cases {
        let algorithm = algorithm(name);
        let (public_key, key) = generate_key_pair(algorithm)?;

        assert_eq!(public_key.len(), public_key_len, "{name}");
        assert_eq!(key.algorithm(), algorithm);

        let message = b"SLH-DSA runtime integration test";
        let signature = sign(&key, message, b"runtime-context")?;

        assert_eq!(signature.len(), signature_len, "{name}");

        verify(
            algorithm,
            &public_key,
            message,
            &signature,
            b"runtime-context",
        )?;

        assert_eq!(
            code(verify(
                algorithm,
                &public_key,
                b"modified message",
                &signature,
                b"runtime-context",
            )),
            ErrorCode::VerificationFailed,
            "{name}"
        );

        assert_eq!(
            code(verify(
                algorithm,
                &public_key,
                message,
                &signature,
                b"wrong-context",
            )),
            ErrorCode::VerificationFailed,
            "{name}"
        );
    }

    Ok(())
}

#[test]
fn signature_round_trip_with_registry_sizes() -> TestResult {
    let algorithm = algorithm("ML-DSA-65");
    let (public_key, key) = generate_key_pair(algorithm)?;
    assert_eq!(public_key.len(), 1952);
    assert_eq!(key.algorithm(), algorithm);

    let message = b"runtime signature test";
    let signature = sign(&key, message, b"ctx")?;
    assert_eq!(signature.len(), 3309);

    verify(algorithm, &public_key, message, &signature, b"ctx")?;

    Ok(())
}

#[test]
fn verification_rejects_modified_inputs() -> TestResult {
    let algorithm = algorithm("ML-DSA-65");
    let (public_key, key) = generate_key_pair(algorithm)?;
    let signature = sign(&key, b"original", b"ctx")?;

    assert_eq!(
        code(verify(
            algorithm,
            &public_key,
            b"modified",
            &signature,
            b"ctx"
        )),
        ErrorCode::VerificationFailed
    );
    assert_eq!(
        code(verify(
            algorithm,
            &public_key,
            b"original",
            &signature,
            b"other"
        )),
        ErrorCode::VerificationFailed
    );

    let mut tampered = signature.clone();
    tampered[0] ^= 1;
    assert_eq!(
        code(verify(
            algorithm,
            &public_key,
            b"original",
            &tampered,
            b"ctx"
        )),
        ErrorCode::VerificationFailed
    );

    let (other_public_key, _other_key) = generate_key_pair(algorithm)?;
    assert_eq!(
        code(verify(
            algorithm,
            &other_public_key,
            b"original",
            &signature,
            b"ctx"
        )),
        ErrorCode::VerificationFailed
    );

    Ok(())
}

#[test]
fn malformed_inputs_get_specific_errors() -> TestResult {
    let algorithm = algorithm("ML-DSA-65");
    let (public_key, key) = generate_key_pair(algorithm)?;
    let signature = sign(&key, b"m", b"")?;

    assert_eq!(
        code(verify(algorithm, &public_key[1..], b"m", &signature, b"")),
        ErrorCode::InvalidLength
    );
    assert_eq!(
        code(verify(algorithm, &public_key, b"m", &signature[1..], b"")),
        ErrorCode::InvalidLength
    );
    assert_eq!(code(sign(&key, b"m", &[0; 256])), ErrorCode::ContextTooLong);
    assert_eq!(
        code(verify(algorithm, &public_key, b"m", &signature, &[0; 256])),
        ErrorCode::ContextTooLong
    );
    // The maximum context length is accepted.
    sign(&key, b"m", &[0; 255])?;

    Ok(())
}

#[test]
fn operations_reject_keys_of_the_wrong_kind() -> TestResult {
    let (kem_public_key, kem_key) = generate_key_pair(algorithm("ML-KEM-768"))?;
    let (sig_public_key, sig_key) = generate_key_pair(algorithm("ML-DSA-65"))?;
    let (ciphertext, _secret) = encapsulate(algorithm("ML-KEM-768"), &kem_public_key)?;

    assert_eq!(
        code(sign(&kem_key, b"m", b"")),
        ErrorCode::AlgorithmMismatch
    );
    assert_eq!(
        code(decapsulate(&sig_key, &ciphertext)),
        ErrorCode::AlgorithmMismatch
    );
    assert_eq!(
        code(verify(
            algorithm("ML-KEM-768"),
            &kem_public_key,
            b"m",
            &[0; 3309],
            b""
        )),
        ErrorCode::AlgorithmMismatch
    );
    assert_eq!(
        code(encapsulate(algorithm("ML-DSA-65"), &sig_public_key)),
        ErrorCode::AlgorithmMismatch
    );

    Ok(())
}

#[test]
fn kem_round_trip_with_registry_sizes() -> TestResult {
    let algorithm = algorithm("ML-KEM-768");
    let (public_key, key) = generate_key_pair(algorithm)?;
    assert_eq!(public_key.len(), 1184);

    let (ciphertext, sent) = encapsulate(algorithm, &public_key)?;
    assert_eq!(ciphertext.len(), 1088);
    assert_eq!(sent.len(), 32);

    let received = decapsulate(&key, &ciphertext)?;
    assert_eq!(sent.expose()?, received.expose()?);

    Ok(())
}

#[test]
fn kem_uses_implicit_rejection_and_checks_lengths() -> TestResult {
    let algorithm = algorithm("ML-KEM-768");
    let (public_key, key) = generate_key_pair(algorithm)?;
    let (mut ciphertext, sent) = encapsulate(algorithm, &public_key)?;

    assert_eq!(
        code(decapsulate(&key, &ciphertext[1..])),
        ErrorCode::InvalidLength
    );
    assert_eq!(
        code(encapsulate(algorithm, &public_key[1..])),
        ErrorCode::InvalidLength
    );

    ciphertext[0] ^= 1;
    let rejected = decapsulate(&key, &ciphertext)?;
    assert_ne!(sent.expose()?, rejected.expose()?);

    Ok(())
}

#[test]
fn key_generation_is_not_deterministic() -> TestResult {
    for name in [
        "ML-DSA-65",
        "ML-KEM-768",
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
    ] {
        let (first, _first_key) = generate_key_pair(algorithm(name))?;
        let (second, _second_key) = generate_key_pair(algorithm(name))?;
        assert_ne!(first, second, "{name}");
    }

    Ok(())
}

#[test]
fn destroyed_private_key_handles_are_unusable() -> TestResult {
    let (public_key, mut key) = generate_key_pair(algorithm("ML-DSA-65"))?;
    assert!(!key.is_destroyed());

    key.destroy();
    key.destroy();

    assert!(key.is_destroyed());
    assert_eq!(key.algorithm(), algorithm("ML-DSA-65"));
    assert_eq!(code(sign(&key, b"m", b"")), ErrorCode::HandleDestroyed);
    assert_eq!(
        code(seal_private_key(&key, PASSWORD)),
        ErrorCode::HandleDestroyed
    );

    let (kem_public_key, mut kem_key) = generate_key_pair(algorithm("ML-KEM-768"))?;
    let (ciphertext, _secret) = encapsulate(algorithm("ML-KEM-768"), &kem_public_key)?;
    kem_key.destroy();
    assert_eq!(
        code(decapsulate(&kem_key, &ciphertext)),
        ErrorCode::HandleDestroyed
    );

    for name in [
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
    ] {
        let (_, mut slh_key) = generate_key_pair(algorithm(name))?;
        assert!(!slh_key.is_destroyed(), "{name}");

        slh_key.destroy();
        slh_key.destroy();

        assert!(slh_key.is_destroyed(), "{name}");
        assert_eq!(slh_key.algorithm(), algorithm(name));
        assert_eq!(
            code(sign(&slh_key, b"m", b"")),
            ErrorCode::HandleDestroyed,
            "{name}"
        );
        assert_eq!(
            code(seal_private_key(&slh_key, PASSWORD)),
            ErrorCode::HandleDestroyed,
            "{name}"
        );
    }

    // Public operations do not depend on the private key.
    let (_other_public_key, other_key) = generate_key_pair(algorithm("ML-DSA-65"))?;
    let signature = sign(&other_key, b"m", b"")?;
    assert_eq!(
        code(verify(
            algorithm("ML-DSA-65"),
            &public_key,
            b"m",
            &signature,
            b""
        )),
        ErrorCode::VerificationFailed
    );

    Ok(())
}

#[test]
fn destroyed_shared_secrets_cannot_be_read() -> TestResult {
    let algorithm = algorithm("ML-KEM-768");
    let (public_key, _key) = generate_key_pair(algorithm)?;
    let (_ciphertext, mut secret) = encapsulate(algorithm, &public_key)?;

    assert_eq!(secret.expose()?.len(), 32);
    assert!(!secret.is_destroyed());

    secret.destroy();
    secret.destroy();

    assert!(secret.is_destroyed());
    assert!(secret.is_empty());
    assert_eq!(secret.len(), 0);
    assert_eq!(code(secret.expose()), ErrorCode::HandleDestroyed);

    Ok(())
}

#[test]
fn debug_output_never_shows_secret_material() -> TestResult {
    let algorithm = algorithm("ML-KEM-768");
    let (public_key, key) = generate_key_pair(algorithm)?;
    let (_ciphertext, secret) = encapsulate(algorithm, &public_key)?;

    let key_debug = format!("{key:?}");
    let secret_debug = format!("{secret:?}");

    assert!(key_debug.contains("[REDACTED]"));
    assert!(secret_debug.contains("[REDACTED]"));
    assert!(!secret_debug.contains(&format!("{:?}", secret.expose()?)));

    Ok(())
}

#[test]
fn keystore_round_trip_restores_working_keys() -> TestResult {
    let sig_algorithm = algorithm("ML-DSA-65");
    let (public_key, key) = generate_key_pair(sig_algorithm)?;
    let sealed = seal_private_key(&key, PASSWORD)?;

    assert_eq!(peek_keystore_algorithm(&sealed)?, sig_algorithm);
    let reopened = open_private_key(&sealed, PASSWORD)?;
    assert_eq!(reopened.algorithm(), sig_algorithm);

    let signature = sign(&reopened, b"after reopening", b"")?;
    verify(
        sig_algorithm,
        &public_key,
        b"after reopening",
        &signature,
        b"",
    )?;

    for name in [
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
    ] {
        let slh_algorithm = algorithm(name);
        let (slh_public_key, slh_key) = generate_key_pair(slh_algorithm)?;
        let sealed = seal_private_key(&slh_key, PASSWORD)?;

        assert_eq!(peek_keystore_algorithm(&sealed)?, slh_algorithm);

        let reopened = open_private_key(&sealed, PASSWORD)?;
        assert_eq!(reopened.algorithm(), slh_algorithm);

        let message = b"SLH-DSA keystore round-trip";
        let signature = sign(&reopened, message, b"")?;

        verify(slh_algorithm, &slh_public_key, message, &signature, b"")?;
    }

    let kem_algorithm = algorithm("ML-KEM-768");
    let (kem_public_key, kem_key) = generate_key_pair(kem_algorithm)?;
    let (ciphertext, sent) = encapsulate(kem_algorithm, &kem_public_key)?;

    let sealed = seal_private_key(&kem_key, PASSWORD)?;
    assert_eq!(peek_keystore_algorithm(&sealed)?, kem_algorithm);
    // seed (64) + tag (16) + 55-byte header with a 10-byte algorithm name.
    assert_eq!(sealed.len(), 135);

    let reopened = open_private_key(&sealed, PASSWORD)?;
    assert_eq!(
        decapsulate(&reopened, &ciphertext)?.expose()?,
        sent.expose()?
    );

    Ok(())
}

#[test]
fn keystore_errors_do_not_leak_inputs() -> TestResult {
    let (_public_key, key) = generate_key_pair(algorithm("ML-KEM-768"))?;
    let sealed = seal_private_key(&key, PASSWORD)?;

    let wrong = b"this wrong password must never be echoed";
    let error = open_private_key(&sealed, wrong).expect_err("a wrong password must fail");
    assert_eq!(error.code(), ErrorCode::KeystoreAuthenticationFailed);
    assert!(!error.to_string().contains("echoed"));

    let mut tampered = sealed.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert_eq!(
        code(open_private_key(&tampered, PASSWORD)),
        ErrorCode::KeystoreAuthenticationFailed
    );

    assert_eq!(
        code(open_private_key(&sealed, b"")),
        ErrorCode::InvalidPassword
    );
    assert_eq!(
        code(open_private_key(&sealed[..20], PASSWORD)),
        ErrorCode::KeystoreInvalidFormat
    );
    assert_eq!(
        code(seal_private_key(&key, &vec![b'a'; 1025])),
        ErrorCode::InvalidPassword
    );
    assert_eq!(
        code(peek_keystore_algorithm(b"not a keystore")),
        ErrorCode::KeystoreInvalidFormat
    );

    Ok(())
}

#[test]
fn keystore_v1_fixtures_written_before_milestone_2_still_open() -> TestResult {
    let kem = open_private_key(&unhex(V1_ML_KEM_SQK), V1_V1_PASSWORD)?;
    let secret = decapsulate(&kem, &unhex(V1_ML_KEM_CIPHERTEXT))?;
    assert_eq!(secret.expose()?, unhex(V1_ML_KEM_SHARED_SECRET).as_slice());

    let dsa = open_private_key(&unhex(V1_ML_DSA_SQK), V1_V1_PASSWORD)?;
    let public_key = unhex(V1_ML_DSA_PUBLIC);
    let dsa_algorithm = algorithm("ML-DSA-65");

    let fresh = sign(&dsa, b"fresh message", b"")?;
    verify(dsa_algorithm, &public_key, b"fresh message", &fresh, b"")?;

    verify(
        dsa_algorithm,
        &public_key,
        b"SolQrypt keystore v1 regression vector",
        &unhex(V1_ML_DSA_SIGNATURE),
        b"keystore-v1-fixture",
    )?;

    Ok(())
}

#[test]
fn error_codes_are_stable_strings() {
    let samples = [
        (ErrorCode::UnknownAlgorithm, "UNKNOWN_ALGORITHM"),
        (ErrorCode::InvalidLength, "INVALID_LENGTH"),
        (ErrorCode::UnsupportedObject, "UNSUPPORTED_OBJECT"),
        (ErrorCode::InvalidEncoding, "INVALID_ENCODING"),
        (ErrorCode::AlgorithmMismatch, "ALGORITHM_MISMATCH"),
        (ErrorCode::ContextTooLong, "CONTEXT_TOO_LONG"),
        (ErrorCode::VerificationFailed, "VERIFICATION_FAILED"),
        (ErrorCode::RandomnessUnavailable, "RANDOMNESS_UNAVAILABLE"),
        (ErrorCode::Backend, "BACKEND"),
        (ErrorCode::HandleDestroyed, "HANDLE_DESTROYED"),
        (
            ErrorCode::AlgorithmNotImplemented,
            "ALGORITHM_NOT_IMPLEMENTED",
        ),
        (ErrorCode::KeystoreInvalidFormat, "KEYSTORE_INVALID_FORMAT"),
        (
            ErrorCode::KeystoreUnsupportedVersion,
            "KEYSTORE_UNSUPPORTED_VERSION",
        ),
        (
            ErrorCode::KeystoreUnsupportedAlgorithm,
            "KEYSTORE_UNSUPPORTED_ALGORITHM",
        ),
        (
            ErrorCode::KeystoreAuthenticationFailed,
            "KEYSTORE_AUTHENTICATION_FAILED",
        ),
        (ErrorCode::InvalidPassword, "INVALID_PASSWORD"),
        (
            ErrorCode::KeystoreInvalidPrivateKey,
            "KEYSTORE_INVALID_PRIVATE_KEY",
        ),
        (ErrorCode::KeyDerivationFailed, "KEY_DERIVATION_FAILED"),
    ];

    for (code, text) in samples {
        assert_eq!(code.as_str(), text);
        assert_eq!(code.to_string(), text);
    }
}
