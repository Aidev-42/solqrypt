//! Encrypted private-key storage using Argon2id and AES-256-GCM.
//!
//! This crate provides authenticated encryption, bounded input parsing,
//! and password-based key derivation for private-key persistence.

use std::{str, str::FromStr};

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};
use solqrypt_core::{AlgorithmId, PrivateKey, SecretBytes};
use thiserror::Error;
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"SQKSTORE";
const FORMAT_VERSION: u16 = 1;
const KDF_ARGON2ID: u8 = 1;
const CIPHER_AES256_GCM: u8 = 1;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;

const ARGON2_MEMORY_KIB: u32 = 65_536;
const ARGON2_ITERATIONS: u32 = 3;
const ARGON2_PARALLELISM: u32 = 1;

const MAX_PASSWORD_LEN: usize = 1024;
const MAX_ALGORITHM_NAME_LEN: usize = 64;
const MAX_PLAINTEXT_LEN: usize = 1024 * 1024;
const MAX_FILE_SIZE: usize = MAX_PLAINTEXT_LEN + 256 + TAG_LEN;

/// Errors returned by the encrypted keystore.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum KeystoreError {
    /// The encrypted file is malformed or truncated.
    #[error("Invalid keystore format")]
    InvalidFormat,

    /// The file uses an unsupported format version.
    #[error("Unsupported keystore version")]
    UnsupportedVersion,

    /// The file declares an unsupported key algorithm.
    #[error("Unsupported key algorithm")]
    UnsupportedAlgorithm,

    /// The password is invalid, or authentication failed.
    #[error("Keystore authentication failed")]
    AuthenticationFailed,

    /// The password does not meet the accepted input limits.
    #[error("Invalid password input")]
    InvalidPassword,

    /// The encrypted private key could not be imported.
    #[error("Invalid private key")]
    InvalidPrivateKey,

    /// The operating system random number generator failed.
    #[error("Secure randomness unavailable")]
    RandomnessUnavailable,

    /// Key derivation failed.
    #[error("Key derivation failed")]
    KeyDerivationFailed,
}

/// Encrypts a private key into a versioned binary keystore.
///
/// The password is borrowed and is not modified. The caller remains
/// responsible for protecting and clearing its password buffer.
///
/// # Errors
///
/// Returns an error if random generation, key export, key derivation,
/// encryption, or input validation fails.
pub fn seal_private_key<K: PrivateKey>(key: &K, password: &[u8]) -> Result<Vec<u8>, KeystoreError> {
    validate_password(password)?;

    let plaintext = key.export().map_err(|_| KeystoreError::InvalidPrivateKey)?;

    if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT_LEN {
        return Err(KeystoreError::InvalidPrivateKey);
    }

    let algorithm_name = key.algorithm().name();
    let algorithm_bytes = algorithm_name.as_bytes();

    if algorithm_bytes.is_empty() || algorithm_bytes.len() > MAX_ALGORITHM_NAME_LEN {
        return Err(KeystoreError::UnsupportedAlgorithm);
    }

    let algorithm_len =
        u8::try_from(algorithm_bytes.len()).map_err(|_| KeystoreError::UnsupportedAlgorithm)?;

    let mut salt = [0_u8; SALT_LEN];
    let mut nonce_bytes = [0_u8; NONCE_LEN];

    getrandom::getrandom(&mut salt).map_err(|_| KeystoreError::RandomnessUnavailable)?;

    getrandom::getrandom(&mut nonce_bytes).map_err(|_| KeystoreError::RandomnessUnavailable)?;

    let derived_key = derive_key(password, &salt)?;

    let ciphertext_len = plaintext
        .len()
        .checked_add(TAG_LEN)
        .ok_or(KeystoreError::InvalidFormat)?;

    let ciphertext_len_u32 =
        u32::try_from(ciphertext_len).map_err(|_| KeystoreError::InvalidFormat)?;

    let mut header =
        Vec::with_capacity(8 + 2 + 1 + 1 + 1 + algorithm_bytes.len() + SALT_LEN + NONCE_LEN + 4);

    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    header.push(KDF_ARGON2ID);
    header.push(CIPHER_AES256_GCM);
    header.push(algorithm_len);
    header.extend_from_slice(algorithm_bytes);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce_bytes);
    header.extend_from_slice(&ciphertext_len_u32.to_be_bytes());

    let cipher =
        Aes256Gcm::new_from_slice(&*derived_key).map_err(|_| KeystoreError::InvalidFormat)?;

    let nonce = Nonce::from(nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.expose_secret(),
                aad: &header,
            },
        )
        .map_err(|_| KeystoreError::AuthenticationFailed)?;

    if ciphertext.len() != ciphertext_len {
        return Err(KeystoreError::InvalidFormat);
    }

    let total_len = header
        .len()
        .checked_add(ciphertext.len())
        .ok_or(KeystoreError::InvalidFormat)?;

    if total_len > MAX_FILE_SIZE {
        return Err(KeystoreError::InvalidFormat);
    }

    let mut output = Vec::with_capacity(total_len);
    output.extend_from_slice(&header);
    output.extend_from_slice(&ciphertext);

    Ok(output)
}

/// Decrypts a keystore and imports its private key.
///
/// The requested key type must support the algorithm stored in the file.
/// A wrong password and modified ciphertext both return the same
/// authentication error.
///
/// # Errors
///
/// Returns an error if the file is malformed, unsupported, cannot be
/// authenticated, or cannot be imported by the requested key type.
pub fn open_private_key<K: PrivateKey>(
    encrypted: &[u8],
    password: &[u8],
) -> Result<K, KeystoreError> {
    validate_password(password)?;

    let parsed = parse_keystore(encrypted)?;
    let derived_key = derive_key(password, parsed.salt)?;

    let cipher =
        Aes256Gcm::new_from_slice(&*derived_key).map_err(|_| KeystoreError::InvalidFormat)?;

    let nonce_bytes: [u8; NONCE_LEN] = parsed
        .nonce
        .try_into()
        .map_err(|_| KeystoreError::InvalidFormat)?;

    let nonce = Nonce::from(nonce_bytes);

    let mut plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: parsed.ciphertext,
                    aad: parsed.header,
                },
            )
            .map_err(|_| KeystoreError::AuthenticationFailed)?,
    );

    if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT_LEN {
        return Err(KeystoreError::InvalidPrivateKey);
    }

    let secret = SecretBytes::new(core::mem::take(&mut *plaintext));

    K::import(parsed.algorithm, &secret).map_err(|_| KeystoreError::InvalidPrivateKey)
}

/// Reads the algorithm declared by a keystore without decrypting it.
///
/// This validates the structure of the file (magic, version, identifiers and
/// lengths) but **does not authenticate it**: no password is involved, so the
/// returned value must be treated as a routing hint only. The same header is
/// authenticated as associated data when the file is opened with
/// [`open_private_key`], which fails if the header was altered.
///
/// # Errors
///
/// Returns an error if the file is malformed, uses an unsupported version, or
/// declares an unknown algorithm.
pub fn peek_algorithm(encrypted: &[u8]) -> Result<AlgorithmId, KeystoreError> {
    Ok(parse_keystore(encrypted)?.algorithm)
}

fn validate_password(password: &[u8]) -> Result<(), KeystoreError> {
    if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
        return Err(KeystoreError::InvalidPassword);
    }

    Ok(())
}

fn derive_key(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, KeystoreError> {
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        Some(KEY_LEN),
    )
    .map_err(|_| KeystoreError::KeyDerivationFailed)?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut output = Zeroizing::new([0_u8; KEY_LEN]);

    argon2
        .hash_password_into(password, salt, &mut *output)
        .map_err(|_| KeystoreError::KeyDerivationFailed)?;

    Ok(output)
}

struct ParsedKeystore<'a> {
    algorithm: AlgorithmId,
    salt: &'a [u8],
    nonce: &'a [u8],
    header: &'a [u8],
    ciphertext: &'a [u8],
}

fn read_bytes<'a>(
    input: &'a [u8],
    offset: &mut usize,
    length: usize,
) -> Result<&'a [u8], KeystoreError> {
    let end = offset
        .checked_add(length)
        .ok_or(KeystoreError::InvalidFormat)?;

    let result = input
        .get(*offset..end)
        .ok_or(KeystoreError::InvalidFormat)?;

    *offset = end;
    Ok(result)
}

fn parse_keystore(encrypted: &[u8]) -> Result<ParsedKeystore<'_>, KeystoreError> {
    if encrypted.len() > MAX_FILE_SIZE {
        return Err(KeystoreError::InvalidFormat);
    }

    let mut offset = 0;

    if read_bytes(encrypted, &mut offset, MAGIC.len())? != MAGIC {
        return Err(KeystoreError::InvalidFormat);
    }

    let version_bytes: [u8; 2] = read_bytes(encrypted, &mut offset, 2)?
        .try_into()
        .map_err(|_| KeystoreError::InvalidFormat)?;

    let version = u16::from_be_bytes(version_bytes);

    if version != FORMAT_VERSION {
        return Err(KeystoreError::UnsupportedVersion);
    }

    let kdf_id = read_bytes(encrypted, &mut offset, 1)?[0];
    let cipher_id = read_bytes(encrypted, &mut offset, 1)?[0];

    if kdf_id != KDF_ARGON2ID || cipher_id != CIPHER_AES256_GCM {
        return Err(KeystoreError::InvalidFormat);
    }

    let algorithm_len = usize::from(read_bytes(encrypted, &mut offset, 1)?[0]);

    if algorithm_len == 0 || algorithm_len > MAX_ALGORITHM_NAME_LEN {
        return Err(KeystoreError::InvalidFormat);
    }

    let algorithm_name = str::from_utf8(read_bytes(encrypted, &mut offset, algorithm_len)?)
        .map_err(|_| KeystoreError::InvalidFormat)?;

    let algorithm =
        AlgorithmId::from_str(algorithm_name).map_err(|_| KeystoreError::UnsupportedAlgorithm)?;

    let salt = read_bytes(encrypted, &mut offset, SALT_LEN)?;
    let nonce = read_bytes(encrypted, &mut offset, NONCE_LEN)?;

    let ciphertext_len_bytes: [u8; 4] = read_bytes(encrypted, &mut offset, 4)?
        .try_into()
        .map_err(|_| KeystoreError::InvalidFormat)?;

    let ciphertext_len = usize::try_from(u32::from_be_bytes(ciphertext_len_bytes))
        .map_err(|_| KeystoreError::InvalidFormat)?;

    if !(TAG_LEN..=MAX_PLAINTEXT_LEN + TAG_LEN).contains(&ciphertext_len)
        || ciphertext_len != encrypted.len().saturating_sub(offset)
    {
        return Err(KeystoreError::InvalidFormat);
    }

    let header = encrypted
        .get(..offset)
        .ok_or(KeystoreError::InvalidFormat)?;

    let ciphertext = encrypted
        .get(offset..)
        .ok_or(KeystoreError::InvalidFormat)?;

    Ok(ParsedKeystore {
        algorithm,
        salt,
        nonce,
        header,
        ciphertext,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use solqrypt_core::SignatureAlgorithm;
    use zeroize::Zeroize;

    struct TestPrivateKey(Vec<u8>);

    impl Zeroize for TestPrivateKey {
        fn zeroize(&mut self) {
            self.0.zeroize();
        }
    }

    impl zeroize::ZeroizeOnDrop for TestPrivateKey {}

    impl Drop for TestPrivateKey {
        fn drop(&mut self) {
            self.zeroize();
        }
    }

    impl PrivateKey for TestPrivateKey {
        fn algorithm(&self) -> AlgorithmId {
            AlgorithmId::Signature(SignatureAlgorithm::MlDsa65)
        }

        fn export(&self) -> solqrypt_core::Result<SecretBytes> {
            Ok(SecretBytes::new(self.0.clone()))
        }

        fn import(_algorithm: AlgorithmId, bytes: &SecretBytes) -> solqrypt_core::Result<Self> {
            Ok(Self(bytes.expose_secret().to_vec()))
        }
    }

    #[test]
    fn encrypts_and_decrypts_private_key() {
        let original = TestPrivateKey(vec![7_u8; 128]);
        let encrypted = seal_private_key(&original, b"correct horse battery staple")
            .expect("encryption should succeed");

        let recovered =
            open_private_key::<TestPrivateKey>(&encrypted, b"correct horse battery staple")
                .expect("decryption should succeed");

        assert_eq!(original.0, recovered.0);
    }

    #[test]
    fn rejects_wrong_password() {
        let original = TestPrivateKey(vec![9_u8; 128]);
        let encrypted =
            seal_private_key(&original, b"correct password").expect("encryption should succeed");

        let result = open_private_key::<TestPrivateKey>(&encrypted, b"wrong password");

        assert!(matches!(result, Err(KeystoreError::AuthenticationFailed)));
    }

    #[test]
    fn rejects_modified_ciphertext() {
        let original = TestPrivateKey(vec![3_u8; 128]);
        let mut encrypted =
            seal_private_key(&original, b"test password").expect("encryption should succeed");

        let last_index = encrypted.len() - 1;
        encrypted[last_index] ^= 0x01;

        let result = open_private_key::<TestPrivateKey>(&encrypted, b"test password");

        assert!(matches!(result, Err(KeystoreError::AuthenticationFailed)));
    }

    #[test]
    fn rejects_unsupported_version() {
        let original = TestPrivateKey(vec![5_u8; 128]);
        let mut encrypted =
            seal_private_key(&original, b"test password").expect("encryption should succeed");

        encrypted[9] = 2;

        let result = open_private_key::<TestPrivateKey>(&encrypted, b"test password");

        assert!(matches!(result, Err(KeystoreError::UnsupportedVersion)));
    }

    #[test]
    fn rejects_truncated_file() {
        let original = TestPrivateKey(vec![5_u8; 128]);
        let mut encrypted =
            seal_private_key(&original, b"test password").expect("encryption should succeed");

        encrypted.pop();

        let result = open_private_key::<TestPrivateKey>(&encrypted, b"test password");

        assert!(matches!(result, Err(KeystoreError::InvalidFormat)));
    }

    #[test]
    fn peeks_the_declared_algorithm_without_a_password() {
        let original = TestPrivateKey(vec![1_u8; 128]);
        let encrypted =
            seal_private_key(&original, b"test password").expect("encryption should succeed");

        assert_eq!(
            peek_algorithm(&encrypted),
            Ok(AlgorithmId::Signature(SignatureAlgorithm::MlDsa65))
        );
    }

    #[test]
    fn peek_rejects_malformed_input() {
        assert_eq!(peek_algorithm(&[]), Err(KeystoreError::InvalidFormat));
        assert_eq!(
            peek_algorithm(b"NOTAKEYSTORE-----"),
            Err(KeystoreError::InvalidFormat)
        );

        let original = TestPrivateKey(vec![1_u8; 128]);
        let mut encrypted =
            seal_private_key(&original, b"test password").expect("encryption should succeed");
        encrypted.pop();

        assert_eq!(
            peek_algorithm(&encrypted),
            Err(KeystoreError::InvalidFormat)
        );
    }

    #[test]
    fn peek_reports_unsupported_versions() {
        let original = TestPrivateKey(vec![1_u8; 128]);
        let mut encrypted =
            seal_private_key(&original, b"test password").expect("encryption should succeed");
        encrypted[9] = 2;

        assert_eq!(
            peek_algorithm(&encrypted),
            Err(KeystoreError::UnsupportedVersion)
        );
    }
}
