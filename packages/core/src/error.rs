//! Error handling.
//!
//! Errors carry only public metadata (algorithm identifiers, lengths). They
//! must never carry key material, messages or other caller input.

use crate::algorithm::AlgorithmId;
use crate::serialization::ObjectKind;

/// Convenience alias used across `SolQrypt` crates.
pub type Result<T> = core::result::Result<T, Error>;

/// Errors returned by `SolQrypt` interfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The algorithm name is not recognised.
    #[error("unknown algorithm")]
    UnknownAlgorithm,

    /// An encoded object has the wrong length.
    #[error("invalid {object} length for {algorithm}: expected {expected} bytes, got {actual}")]
    InvalidLength {
        /// Algorithm the object belongs to.
        algorithm: AlgorithmId,
        /// Kind of object.
        object: ObjectKind,
        /// Required length.
        expected: usize,
        /// Supplied length.
        actual: usize,
    },

    /// The algorithm has no object of the requested kind.
    #[error("{algorithm} has no {object}")]
    UnsupportedObject {
        /// Algorithm queried.
        algorithm: AlgorithmId,
        /// Kind of object.
        object: ObjectKind,
    },

    /// The bytes have the right length but are not a valid encoding.
    #[error("invalid encoding")]
    InvalidEncoding,

    /// An object belongs to a different algorithm than the operation.
    #[error("algorithm mismatch: expected {expected}, got {actual}")]
    AlgorithmMismatch {
        /// Algorithm required by the operation.
        expected: AlgorithmId,
        /// Algorithm of the supplied object.
        actual: AlgorithmId,
    },

    /// The signing context exceeds the limit set by FIPS 204 and FIPS 205.
    #[error("context is {actual} bytes; the maximum is 255")]
    ContextTooLong {
        /// Supplied length.
        actual: usize,
    },

    /// A signature did not verify. Deliberately carries no further detail.
    #[error("signature verification failed")]
    VerificationFailed,

    /// A secure source of randomness was not available.
    #[error("secure randomness unavailable")]
    RandomnessUnavailable,

    /// The underlying cryptographic library reported a failure.
    #[error("cryptographic backend failure")]
    Backend,
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;
    use crate::algorithm::SignatureAlgorithm;

    #[test]
    fn length_error_message_is_descriptive() {
        let error = Error::InvalidLength {
            algorithm: SignatureAlgorithm::MlDsa65.into(),
            object: ObjectKind::Signature,
            expected: 3309,
            actual: 1,
        };
        assert_eq!(
            error.to_string(),
            "invalid signature length for ML-DSA-65: expected 3309 bytes, got 1"
        );
    }

    #[test]
    fn implements_the_standard_error_trait() {
        fn assert_error<E: core::error::Error + Send + Sync + 'static>() {}
        assert_error::<Error>();
    }
}
