//! Errors with stable, machine-readable codes.

use core::fmt;

use solqrypt_core::Error as CoreError;
use solqrypt_keystore::KeystoreError;

/// Convenience alias for results returned by this crate.
pub type Result<T> = core::result::Result<T, RuntimeError>;

/// Stable error codes.
///
/// [`ErrorCode::as_str`] returns the identifier used by every binding; the
/// TypeScript SDK exposes the same strings as `SolQryptErrorCode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCode {
    /// The algorithm name is not recognised.
    UnknownAlgorithm,
    /// An encoded object has the wrong length.
    InvalidLength,
    /// The algorithm has no object of the requested kind.
    UnsupportedObject,
    /// The bytes have the right length but are not a valid encoding.
    InvalidEncoding,
    /// An object or handle belongs to a different algorithm than the operation.
    AlgorithmMismatch,
    /// The signing context exceeds 255 bytes.
    ContextTooLong,
    /// A signature did not verify.
    VerificationFailed,
    /// A secure source of randomness was not available.
    RandomnessUnavailable,
    /// The underlying cryptographic library reported a failure.
    Backend,
    /// The handle was destroyed and can no longer be used.
    HandleDestroyed,
    /// The algorithm is known but has no backend in this build.
    AlgorithmNotImplemented,
    /// The keystore file is malformed or truncated.
    KeystoreInvalidFormat,
    /// The keystore file uses an unsupported format version.
    KeystoreUnsupportedVersion,
    /// The keystore file declares an unsupported key algorithm.
    KeystoreUnsupportedAlgorithm,
    /// The password is wrong or the keystore was modified.
    KeystoreAuthenticationFailed,
    /// The password does not meet the accepted input limits.
    InvalidPassword,
    /// The decrypted key could not be imported.
    KeystoreInvalidPrivateKey,
    /// Password-based key derivation failed.
    KeyDerivationFailed,
}

impl ErrorCode {
    /// The stable identifier of the code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownAlgorithm => "UNKNOWN_ALGORITHM",
            Self::InvalidLength => "INVALID_LENGTH",
            Self::UnsupportedObject => "UNSUPPORTED_OBJECT",
            Self::InvalidEncoding => "INVALID_ENCODING",
            Self::AlgorithmMismatch => "ALGORITHM_MISMATCH",
            Self::ContextTooLong => "CONTEXT_TOO_LONG",
            Self::VerificationFailed => "VERIFICATION_FAILED",
            Self::RandomnessUnavailable => "RANDOMNESS_UNAVAILABLE",
            Self::Backend => "BACKEND",
            Self::HandleDestroyed => "HANDLE_DESTROYED",
            Self::AlgorithmNotImplemented => "ALGORITHM_NOT_IMPLEMENTED",
            Self::KeystoreInvalidFormat => "KEYSTORE_INVALID_FORMAT",
            Self::KeystoreUnsupportedVersion => "KEYSTORE_UNSUPPORTED_VERSION",
            Self::KeystoreUnsupportedAlgorithm => "KEYSTORE_UNSUPPORTED_ALGORITHM",
            Self::KeystoreAuthenticationFailed => "KEYSTORE_AUTHENTICATION_FAILED",
            Self::InvalidPassword => "INVALID_PASSWORD",
            Self::KeystoreInvalidPrivateKey => "KEYSTORE_INVALID_PRIVATE_KEY",
            Self::KeyDerivationFailed => "KEY_DERIVATION_FAILED",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// An error returned by this crate.
///
/// The message is fixed text or public metadata (algorithm names and lengths).
/// It never contains key material, passwords, messages or other caller input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeError {
    code: ErrorCode,
    message: String,
}

impl RuntimeError {
    pub(crate) fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// The stable error code.
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    /// A human-readable description without sensitive data.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for RuntimeError {}

impl From<CoreError> for RuntimeError {
    fn from(error: CoreError) -> Self {
        let code = match error {
            CoreError::UnknownAlgorithm => ErrorCode::UnknownAlgorithm,
            CoreError::InvalidLength { .. } => ErrorCode::InvalidLength,
            CoreError::UnsupportedObject { .. } => ErrorCode::UnsupportedObject,
            CoreError::InvalidEncoding => ErrorCode::InvalidEncoding,
            CoreError::AlgorithmMismatch { .. } => ErrorCode::AlgorithmMismatch,
            CoreError::ContextTooLong { .. } => ErrorCode::ContextTooLong,
            CoreError::VerificationFailed => ErrorCode::VerificationFailed,
            CoreError::RandomnessUnavailable => ErrorCode::RandomnessUnavailable,
            // `Error::Backend` and any variant added in the future.
            _ => ErrorCode::Backend,
        };

        // Core errors carry only public metadata, by contract.
        Self::new(code, error.to_string())
    }
}

impl From<KeystoreError> for RuntimeError {
    fn from(error: KeystoreError) -> Self {
        let code = match error {
            KeystoreError::InvalidFormat => ErrorCode::KeystoreInvalidFormat,
            KeystoreError::UnsupportedVersion => ErrorCode::KeystoreUnsupportedVersion,
            KeystoreError::UnsupportedAlgorithm => ErrorCode::KeystoreUnsupportedAlgorithm,
            KeystoreError::AuthenticationFailed => ErrorCode::KeystoreAuthenticationFailed,
            KeystoreError::InvalidPassword => ErrorCode::InvalidPassword,
            KeystoreError::InvalidPrivateKey => ErrorCode::KeystoreInvalidPrivateKey,
            KeystoreError::RandomnessUnavailable => ErrorCode::RandomnessUnavailable,
            KeystoreError::KeyDerivationFailed => ErrorCode::KeyDerivationFailed,
        };

        Self::new(code, error.to_string())
    }
}
