//! Digital signature interface, shaped after FIPS 204 and FIPS 205.

use core::fmt;

use crate::algorithm::SignatureAlgorithm;
use crate::error::{Error, Result};
use crate::keys::{KeyPair, PrivateKey, PublicKey};
use crate::serialization::Encode;

/// Domain-separation context of at most 255 bytes, as defined by FIPS 204 and
/// FIPS 205. It is not secret.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Context<'a>(&'a [u8]);

impl<'a> Context<'a> {
    /// Maximum context length in bytes.
    pub const MAX_LEN: usize = 255;

    /// The empty context.
    pub const EMPTY: Context<'static> = Context(&[]);

    /// Validates and wraps a context.
    ///
    /// # Errors
    ///
    /// [`Error::ContextTooLong`] if `bytes` exceeds [`Self::MAX_LEN`].
    pub const fn new(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() > Self::MAX_LEN {
            Err(Error::ContextTooLong {
                actual: bytes.len(),
            })
        } else {
            Ok(Self(bytes))
        }
    }

    /// The context bytes.
    #[must_use]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.0
    }
}

/// A digital signature scheme for one parameter set.
///
/// No type in this crate implements this trait.
pub trait SignatureScheme {
    /// Parameter set implemented.
    const ALGORITHM: SignatureAlgorithm;

    /// Public key type.
    type PublicKey: PublicKey;
    /// Private key type.
    type PrivateKey: PrivateKey;
    /// Signature type.
    type Signature: Encode + Clone + fmt::Debug + Send + Sync;

    /// Generates a key pair using a cryptographically secure random source.
    ///
    /// # Errors
    ///
    /// [`Error::RandomnessUnavailable`] or [`Error::Backend`].
    fn generate_keypair() -> Result<KeyPair<Self::PublicKey, Self::PrivateKey>>;

    /// Signs `message` under `context`.
    ///
    /// # Errors
    ///
    /// [`Error::RandomnessUnavailable`] or [`Error::Backend`].
    fn sign(
        private_key: &Self::PrivateKey,
        message: &[u8],
        context: Context<'_>,
    ) -> Result<Self::Signature>;

    /// Verifies a signature. Success is `Ok(())`; there is no boolean to ignore.
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if the signature is not valid.
    fn verify(
        public_key: &Self::PublicKey,
        message: &[u8],
        context: Context<'_>,
        signature: &Self::Signature,
    ) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_length_is_bounded() {
        let bytes = [7_u8; 256];
        assert_eq!(
            Context::new(&bytes[..255]).map(|c| c.as_bytes().len()),
            Ok(255)
        );
        assert_eq!(
            Context::new(&bytes),
            Err(Error::ContextTooLong { actual: 256 })
        );
        assert!(Context::EMPTY.as_bytes().is_empty());
        assert_eq!(Context::default(), Context::EMPTY);
    }
}
