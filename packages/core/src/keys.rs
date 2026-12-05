//! Public and private key interfaces.

use core::fmt;

use zeroize::ZeroizeOnDrop;

use crate::algorithm::AlgorithmId;
use crate::error::Result;
use crate::secret::SecretBytes;
use crate::serialization::{Decode, Encode};

/// A public key.
pub trait PublicKey: Encode + Decode + Clone + fmt::Debug + Send + Sync {}

/// A private key.
///
/// Implementations must wipe their memory on drop. The trait requires neither
/// `Clone` nor `Debug`, and offers no borrowing accessor to the raw bytes.
pub trait PrivateKey: ZeroizeOnDrop + Sized + Send + Sync {
    /// Algorithm the key belongs to.
    fn algorithm(&self) -> AlgorithmId;

    /// Exports the key into a wiping, redacted container.
    ///
    /// # Errors
    ///
    /// Backends whose keys cannot be exported (for example hardware-held keys)
    /// must return an error.
    fn export(&self) -> Result<SecretBytes>;

    /// Imports a previously exported key.
    ///
    /// # Errors
    ///
    /// Implementations must reject unsupported algorithms, wrong lengths and
    /// invalid encodings.
    fn import(algorithm: AlgorithmId, bytes: &SecretBytes) -> Result<Self>;
}

/// A matching public and private key.
pub struct KeyPair<P, S> {
    /// Public half.
    pub public: P,
    /// Private half.
    pub private: S,
}

impl<P: PublicKey, S: PrivateKey> fmt::Debug for KeyPair<P, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("public", &self.public)
            .field("private", &"[REDACTED]")
            .finish()
    }
}
