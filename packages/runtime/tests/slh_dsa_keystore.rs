//! Keystore v1 regression tests for all 12 SLH-DSA variants.
//!
//! The fixtures in `../../keystore/tests/fixtures/keystore-v1/slh-dsa-*` are TEST-ONLY
//! vectors. They were generated once with throwaway keys and a published test password.
//! They protect nothing and must never be used in production. See the README in that
//! directory. The tests do not change the Keystore v1 format; they check that files in
//! that format keep opening.

use solqrypt_backend_fips205::{
    SlhDsaSha2_128fPrivateKey, SlhDsaSha2_128sPrivateKey, SlhDsaSha2_192fPrivateKey,
    SlhDsaSha2_192sPrivateKey, SlhDsaSha2_256fPrivateKey, SlhDsaSha2_256sPrivateKey,
    SlhDsaShake128fPrivateKey, SlhDsaShake128sPrivateKey, SlhDsaShake192fPrivateKey,
    SlhDsaShake192sPrivateKey, SlhDsaShake256fPrivateKey, SlhDsaShake256sPrivateKey,
};
use solqrypt_core::AlgorithmId;
use solqrypt_keystore::{KeystoreError, open_private_key as open_typed};
use solqrypt_runtime::{
    ErrorCode, generate_key_pair, open_private_key, peek_keystore_algorithm, seal_private_key,
    sign, verify,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Test-only password of the fixtures. Never use it for real keys.
const FIXTURE_PASSWORD: &[u8] = b"solqrypt-keystore-v1-test-vector-password";
const MESSAGE: &[u8] = b"SLH-DSA keystore regression";

/// Registry name and fixture stem, in registry order.
const FIXTURES: [(&str, &str); 12] = [
    ("SLH-DSA-SHA2-128s", "slh-dsa-sha2-128s"),
    ("SLH-DSA-SHAKE-128s", "slh-dsa-shake-128s"),
    ("SLH-DSA-SHA2-128f", "slh-dsa-sha2-128f"),
    ("SLH-DSA-SHAKE-128f", "slh-dsa-shake-128f"),
    ("SLH-DSA-SHA2-192s", "slh-dsa-sha2-192s"),
    ("SLH-DSA-SHAKE-192s", "slh-dsa-shake-192s"),
    ("SLH-DSA-SHA2-192f", "slh-dsa-sha2-192f"),
    ("SLH-DSA-SHAKE-192f", "slh-dsa-shake-192f"),
    ("SLH-DSA-SHA2-256s", "slh-dsa-sha2-256s"),
    ("SLH-DSA-SHAKE-256s", "slh-dsa-shake-256s"),
    ("SLH-DSA-SHA2-256f", "slh-dsa-sha2-256f"),
    ("SLH-DSA-SHAKE-256f", "slh-dsa-shake-256f"),
];

macro_rules! fixture {
    ($stem:literal, $kind:literal) => {
        include_str!(concat!(
            "../../keystore/tests/fixtures/keystore-v1/",
            $stem,
            ".",
            $kind,
            ".hex"
        ))
    };
}

fn fixture_hex(stem: &str, kind: &str) -> &'static str {
    macro_rules! table {
        ($($stem:literal),+ $(,)?) => {
            match (stem, kind) {
                $(
                    ($stem, "sqk") => fixture!($stem, "sqk"),
                    ($stem, "public") => fixture!($stem, "public"),
                )+
                _ => unreachable!("unknown fixture"),
            }
        };
    }
    table!(
        "slh-dsa-sha2-128s",
        "slh-dsa-shake-128s",
        "slh-dsa-sha2-128f",
        "slh-dsa-shake-128f",
        "slh-dsa-sha2-192s",
        "slh-dsa-shake-192s",
        "slh-dsa-sha2-192f",
        "slh-dsa-shake-192f",
        "slh-dsa-sha2-256s",
        "slh-dsa-shake-256s",
        "slh-dsa-sha2-256f",
        "slh-dsa-shake-256f",
    )
}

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

fn sealed(stem: &str) -> Vec<u8> {
    unhex(fixture_hex(stem, "sqk"))
}

fn open_as<K: solqrypt_core::PrivateKey>(sealed: &[u8]) -> Result<(), KeystoreError> {
    open_typed::<K>(sealed, FIXTURE_PASSWORD).map(|_| ())
}

/// Opens the file as the other hash family with identical key sizes.
fn open_as_twin(name: &str, sealed: &[u8]) -> Result<(), KeystoreError> {
    match name {
        "SLH-DSA-SHA2-128s" => open_as::<SlhDsaShake128sPrivateKey>(sealed),
        "SLH-DSA-SHAKE-128s" => open_as::<SlhDsaSha2_128sPrivateKey>(sealed),
        "SLH-DSA-SHA2-128f" => open_as::<SlhDsaShake128fPrivateKey>(sealed),
        "SLH-DSA-SHAKE-128f" => open_as::<SlhDsaSha2_128fPrivateKey>(sealed),
        "SLH-DSA-SHA2-192s" => open_as::<SlhDsaShake192sPrivateKey>(sealed),
        "SLH-DSA-SHAKE-192s" => open_as::<SlhDsaSha2_192sPrivateKey>(sealed),
        "SLH-DSA-SHA2-192f" => open_as::<SlhDsaShake192fPrivateKey>(sealed),
        "SLH-DSA-SHAKE-192f" => open_as::<SlhDsaSha2_192fPrivateKey>(sealed),
        "SLH-DSA-SHA2-256s" => open_as::<SlhDsaShake256sPrivateKey>(sealed),
        "SLH-DSA-SHAKE-256s" => open_as::<SlhDsaSha2_256sPrivateKey>(sealed),
        "SLH-DSA-SHA2-256f" => open_as::<SlhDsaShake256fPrivateKey>(sealed),
        "SLH-DSA-SHAKE-256f" => open_as::<SlhDsaSha2_256fPrivateKey>(sealed),
        _ => unreachable!("unknown variant"),
    }
}

/// Opens the file as a variant with different key sizes.
fn open_as_other_size(name: &str, sealed: &[u8]) -> Result<(), KeystoreError> {
    match name {
        "SLH-DSA-SHA2-128s" => open_as::<SlhDsaSha2_192sPrivateKey>(sealed),
        "SLH-DSA-SHAKE-128s" => open_as::<SlhDsaShake192sPrivateKey>(sealed),
        "SLH-DSA-SHA2-128f" => open_as::<SlhDsaSha2_192fPrivateKey>(sealed),
        "SLH-DSA-SHAKE-128f" => open_as::<SlhDsaShake192fPrivateKey>(sealed),
        "SLH-DSA-SHA2-192s" => open_as::<SlhDsaSha2_256sPrivateKey>(sealed),
        "SLH-DSA-SHAKE-192s" => open_as::<SlhDsaShake256sPrivateKey>(sealed),
        "SLH-DSA-SHA2-192f" => open_as::<SlhDsaSha2_256fPrivateKey>(sealed),
        "SLH-DSA-SHAKE-192f" => open_as::<SlhDsaShake256fPrivateKey>(sealed),
        "SLH-DSA-SHA2-256s" => open_as::<SlhDsaSha2_128sPrivateKey>(sealed),
        "SLH-DSA-SHAKE-256s" => open_as::<SlhDsaShake128sPrivateKey>(sealed),
        "SLH-DSA-SHA2-256f" => open_as::<SlhDsaSha2_128fPrivateKey>(sealed),
        "SLH-DSA-SHAKE-256f" => open_as::<SlhDsaShake128fPrivateKey>(sealed),
        _ => unreachable!("unknown variant"),
    }
}

#[test]
fn fixtures_use_the_documented_v1_header_layout() {
    for (name, stem) in FIXTURES {
        let bytes = sealed(stem);

        assert_eq!(&bytes[0..8], b"SQKSTORE", "{name}");
        assert_eq!(
            &bytes[8..10],
            &[0, 1],
            "{name}: format version 1, big endian"
        );
        assert_eq!(bytes[10], 1, "{name}: KDF identifier: Argon2id");
        assert_eq!(bytes[11], 1, "{name}: cipher identifier: AES-256-GCM");
        assert_eq!(usize::from(bytes[12]), name.len(), "{name}");
        assert_eq!(&bytes[13..13 + name.len()], name.as_bytes(), "{name}");
    }
}

#[test]
fn fixtures_report_their_algorithm_without_a_password() -> TestResult {
    for (name, stem) in FIXTURES {
        assert_eq!(
            peek_keystore_algorithm(&sealed(stem))?,
            algorithm(name),
            "{name}"
        );
    }

    Ok(())
}

#[test]
fn fixtures_open_and_sign_with_their_stored_public_key() -> TestResult {
    for (name, stem) in FIXTURES {
        let algorithm = algorithm(name);
        let public_key = unhex(fixture_hex(stem, "public"));
        let mut key = open_private_key(&sealed(stem), FIXTURE_PASSWORD)?;

        assert_eq!(key.algorithm(), algorithm, "{name}");

        let signature = sign(&key, MESSAGE, b"")?;
        verify(algorithm, &public_key, MESSAGE, &signature, b"")?;

        key.destroy();
    }

    Ok(())
}

#[test]
fn newly_sealed_keystores_keep_the_fixture_layout() -> TestResult {
    for (name, stem) in FIXTURES {
        let algorithm = algorithm(name);
        let (public_key, mut key) = generate_key_pair(algorithm)?;
        let fresh = seal_private_key(&key, FIXTURE_PASSWORD)?;
        let fixture = sealed(stem);

        // Magic, version, KDF, cipher, name length and name are identical.
        let header_len = 13 + name.len();
        assert_eq!(fresh[..header_len], fixture[..header_len], "{name}");
        assert_eq!(fresh.len(), fixture.len(), "{name}: file size");

        let mut reopened = open_private_key(&fresh, FIXTURE_PASSWORD)?;
        let signature = sign(&reopened, MESSAGE, b"")?;
        verify(algorithm, &public_key, MESSAGE, &signature, b"")?;

        key.destroy();
        reopened.destroy();
    }

    Ok(())
}

#[test]
fn the_wrong_password_fails_authentication() {
    for (name, stem) in FIXTURES {
        let file = sealed(stem);

        assert_eq!(
            code(open_private_key(&file, b"not the right password")),
            ErrorCode::KeystoreAuthenticationFailed,
            "{name}"
        );
        assert_eq!(
            code(open_private_key(&file, b"")),
            ErrorCode::InvalidPassword,
            "{name}"
        );
    }
}

#[test]
fn modified_files_fail_authentication() {
    for (name, stem) in FIXTURES {
        let file = sealed(stem);
        let header_len = 13 + name.len();

        // The last byte is part of the authentication tag, the one after the header is
        // the first byte of the salt, which feeds the key derivation.
        for index in [file.len() - 1, file.len() - 17, header_len] {
            let mut tampered = file.clone();
            tampered[index] ^= 0x01;
            assert_eq!(
                code(open_private_key(&tampered, FIXTURE_PASSWORD)),
                ErrorCode::KeystoreAuthenticationFailed,
                "{name}: byte {index} modified"
            );
        }

        // The header is authenticated: renaming the algorithm to a sibling of the same
        // name length must be detected even though the payload would fit.
        let mut renamed = file.clone();
        let last_name_byte = header_len - 1;
        renamed[last_name_byte] = if renamed[last_name_byte] == b's' {
            b'f'
        } else {
            b's'
        };
        assert_eq!(
            code(open_private_key(&renamed, FIXTURE_PASSWORD)),
            ErrorCode::KeystoreAuthenticationFailed,
            "{name}: renamed algorithm"
        );
    }
}

#[test]
fn truncated_files_are_rejected() {
    for (name, stem) in FIXTURES {
        let file = sealed(stem);

        for length in [0, 8, 20, 13 + name.len()] {
            assert_eq!(
                code(open_private_key(&file[..length], FIXTURE_PASSWORD)),
                ErrorCode::KeystoreInvalidFormat,
                "{name}: {length} bytes"
            );
        }
    }
}

#[test]
fn mismatched_algorithms_are_rejected() {
    for (name, stem) in FIXTURES {
        let file = sealed(stem);

        assert!(
            matches!(
                open_as_twin(name, &file),
                Err(KeystoreError::InvalidPrivateKey)
            ),
            "{name}: opened as its twin"
        );
        assert!(
            matches!(
                open_as_other_size(name, &file),
                Err(KeystoreError::InvalidPrivateKey)
            ),
            "{name}: opened with other key sizes"
        );
    }
}
