//! Serialization boundaries.
//!
//! Only raw, fixed-length encodings as defined by the FIPS standards are
//! modelled. A self-describing container format (carrying the algorithm
//! identifier alongside the bytes) is intentionally not defined yet.
//!
//! Secret objects do not implement [`Encode`]; they move through
//! [`SecretBytes`](crate::secret::SecretBytes) so that export is explicit.

use core::fmt;

use crate::algorithm::AlgorithmId;
use crate::error::{Error, Result};

/// Kinds of encoded cryptographic objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ObjectKind {
    /// Public key, or ML-KEM encapsulation key.
    PublicKey,
    /// Private key, or ML-KEM decapsulation key.
    PrivateKey,
    /// Digital signature.
    Signature,
    /// KEM ciphertext.
    Ciphertext,
    /// KEM shared secret.
    SharedSecret,
}

impl fmt::Display for ObjectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PublicKey => "public key",
            Self::PrivateKey => "private key",
            Self::Signature => "signature",
            Self::Ciphertext => "ciphertext",
            Self::SharedSecret => "shared secret",
        })
    }
}

/// A public object with a canonical byte encoding.
pub trait Encode {
    /// Algorithm the object belongs to.
    fn algorithm(&self) -> AlgorithmId;

    /// Canonical encoding.
    fn as_bytes(&self) -> &[u8];
}

/// A public object that can be parsed from its canonical encoding.
pub trait Decode: Sized {
    /// Parses `bytes` as an object of `algorithm`.
    ///
    /// # Errors
    ///
    /// Implementations must reject unsupported algorithms, wrong lengths and
    /// invalid encodings. A length check alone is not sufficient validation.
    fn decode(algorithm: AlgorithmId, bytes: &[u8]) -> Result<Self>;
}

/// Returns the encoded length of an object, or `None` if the algorithm has no
/// object of that kind.
#[must_use]
pub const fn expected_len(algorithm: AlgorithmId, object: ObjectKind) -> Option<usize> {
    match algorithm {
        AlgorithmId::Signature(algorithm) => {
            let sizes = algorithm.sizes();
            match object {
                ObjectKind::PublicKey => Some(sizes.public_key),
                ObjectKind::PrivateKey => Some(sizes.private_key),
                ObjectKind::Signature => Some(sizes.signature),
                ObjectKind::Ciphertext | ObjectKind::SharedSecret => None,
            }
        }
        AlgorithmId::Kem(algorithm) => {
            let sizes = algorithm.sizes();
            match object {
                ObjectKind::PublicKey => Some(sizes.public_key),
                ObjectKind::PrivateKey => Some(sizes.private_key),
                ObjectKind::Ciphertext => Some(sizes.ciphertext),
                ObjectKind::SharedSecret => Some(sizes.shared_secret),
                ObjectKind::Signature => None,
            }
        }
    }
}

/// Checks that `bytes` has the length required for an object.
///
/// This is a precondition for decoding, **not** proof that the encoding is valid.
///
/// # Errors
///
/// [`Error::UnsupportedObject`] or [`Error::InvalidLength`].
pub fn validate_len(algorithm: AlgorithmId, object: ObjectKind, bytes: &[u8]) -> Result<()> {
    let expected =
        expected_len(algorithm, object).ok_or(Error::UnsupportedObject { algorithm, object })?;
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(Error::InvalidLength {
            algorithm,
            object,
            expected,
            actual: bytes.len(),
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::algorithm::{KemAlgorithm, SignatureAlgorithm};

    #[test]
    fn accepts_only_the_exact_length() {
        let algorithm = AlgorithmId::from(SignatureAlgorithm::MlDsa65);
        assert!(validate_len(algorithm, ObjectKind::PublicKey, &vec![0; 1952]).is_ok());
        for actual in [0, 1951, 1953] {
            assert_eq!(
                validate_len(algorithm, ObjectKind::PublicKey, &vec![0; actual]),
                Err(Error::InvalidLength {
                    algorithm,
                    object: ObjectKind::PublicKey,
                    expected: 1952,
                    actual,
                })
            );
        }
    }

    #[test]
    fn rejects_objects_the_algorithm_does_not_have() {
        let kem = AlgorithmId::from(KemAlgorithm::MlKem768);
        let signature = AlgorithmId::from(SignatureAlgorithm::MlDsa65);
        for (algorithm, object) in [
            (kem, ObjectKind::Signature),
            (signature, ObjectKind::Ciphertext),
            (signature, ObjectKind::SharedSecret),
        ] {
            assert_eq!(
                validate_len(algorithm, object, &[]),
                Err(Error::UnsupportedObject { algorithm, object })
            );
        }
    }
}
