//! Key-encapsulation interface, shaped after FIPS 203.

use core::fmt;

use crate::algorithm::KemAlgorithm;
use crate::error::Result;
use crate::keys::{KeyPair, PrivateKey, PublicKey};
use crate::secret::SecretBytes;
use crate::serialization::{Decode, Encode};

/// A key-encapsulation mechanism for one parameter set.
///
/// A KEM establishes a shared secret. It neither signs nor encrypts messages,
/// and on its own it does not authenticate either party.
///
/// No type in this crate implements this trait.
pub trait KeyEncapsulation {
    /// Parameter set implemented.
    const ALGORITHM: KemAlgorithm;

    /// Encapsulation key type.
    type PublicKey: PublicKey;
    /// Decapsulation key type.
    type PrivateKey: PrivateKey;
    /// Ciphertext type.
    type Ciphertext: Encode + Decode + Clone + fmt::Debug + Send + Sync;

    /// Generates a key pair using a cryptographically secure random source.
    ///
    /// # Errors
    ///
    /// Fails if randomness is unavailable or the backend fails.
    fn generate_keypair() -> Result<KeyPair<Self::PublicKey, Self::PrivateKey>>;

    /// Produces a ciphertext and the shared secret it encapsulates.
    ///
    /// # Errors
    ///
    /// Fails if the key is rejected, randomness is unavailable or the backend fails.
    fn encapsulate(public_key: &Self::PublicKey) -> Result<(Self::Ciphertext, SecretBytes)>;

    /// Recovers the shared secret.
    ///
    /// ML-KEM uses *implicit rejection*: a modified ciphertext of the correct
    /// length yields an unrelated secret, not an error. Success therefore says
    /// nothing about the authenticity of the ciphertext.
    ///
    /// # Errors
    ///
    /// Fails on malformed input or backend failure.
    fn decapsulate(
        private_key: &Self::PrivateKey,
        ciphertext: &Self::Ciphertext,
    ) -> Result<SecretBytes>;
}
