//! Opaque handles for secret material.

use core::fmt;

use solqrypt_backend_fips203::MlKem768PrivateKey;
use solqrypt_backend_fips204::{MlDsa44PrivateKey, MlDsa65PrivateKey};
use solqrypt_backend_fips205::{
    SlhDsaSha2_128fPrivateKey, SlhDsaSha2_128sPrivateKey, SlhDsaSha2_192fPrivateKey,
    SlhDsaSha2_192sPrivateKey, SlhDsaSha2_256fPrivateKey, SlhDsaSha2_256sPrivateKey,
    SlhDsaShake128fPrivateKey, SlhDsaShake128sPrivateKey, SlhDsaShake192fPrivateKey,
    SlhDsaShake192sPrivateKey, SlhDsaShake256fPrivateKey, SlhDsaShake256sPrivateKey,
};
use solqrypt_core::{AlgorithmId, SecretBytes};

use crate::error::{ErrorCode, Result, RuntimeError};

/// The concrete private key behind a handle.
///
/// The ML-DSA keys are boxed because their expanded representations are large,
/// which would otherwise be copied each time a handle is moved. Dropping the
/// box drops, and therefore wipes, the key before the memory is released.
pub(crate) enum KeyMaterial {
    MlDsa65(Box<MlDsa65PrivateKey>),
    MlDsa44(Box<MlDsa44PrivateKey>),
    MlKem768(MlKem768PrivateKey),
    SlhDsaSha2_128s(SlhDsaSha2_128sPrivateKey),
    SlhDsaShake128s(SlhDsaShake128sPrivateKey),
    SlhDsaSha2_128f(SlhDsaSha2_128fPrivateKey),
    SlhDsaShake128f(SlhDsaShake128fPrivateKey),
    SlhDsaSha2_192s(SlhDsaSha2_192sPrivateKey),
    SlhDsaShake192s(SlhDsaShake192sPrivateKey),
    SlhDsaSha2_192f(SlhDsaSha2_192fPrivateKey),
    SlhDsaShake192f(SlhDsaShake192fPrivateKey),
    SlhDsaSha2_256s(SlhDsaSha2_256sPrivateKey),
    SlhDsaShake256s(SlhDsaShake256sPrivateKey),
    SlhDsaSha2_256f(SlhDsaSha2_256fPrivateKey),
    SlhDsaShake256f(SlhDsaShake256fPrivateKey),
}

/// Opaque handle to a private key held in Rust-owned memory.
///
/// The key bytes cannot be read through this type. [`Self::destroy`] drops the
/// key immediately, which wipes it; dropping the handle does the same.
pub struct PrivateKeyHandle {
    algorithm: AlgorithmId,
    key: Option<KeyMaterial>,
}

impl PrivateKeyHandle {
    pub(crate) const fn new(algorithm: AlgorithmId, key: KeyMaterial) -> Self {
        Self {
            algorithm,
            key: Some(key),
        }
    }

    /// The algorithm the key belongs to. Still available after destruction.
    #[must_use]
    pub const fn algorithm(&self) -> AlgorithmId {
        self.algorithm
    }

    /// Whether [`Self::destroy`] has been called.
    #[must_use]
    pub const fn is_destroyed(&self) -> bool {
        self.key.is_none()
    }

    /// Wipes and releases the key. Calling it again has no effect.
    pub fn destroy(&mut self) {
        self.key = None;
    }

    pub(crate) fn material(&self) -> Result<&KeyMaterial> {
        self.key.as_ref().ok_or_else(|| {
            RuntimeError::new(
                ErrorCode::HandleDestroyed,
                "the private key handle has been destroyed",
            )
        })
    }
}

impl fmt::Debug for PrivateKeyHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PrivateKeyHandle")
            .field("algorithm", &self.algorithm)
            .field("destroyed", &self.is_destroyed())
            .field("private_material", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Opaque handle to a KEM shared secret held in Rust-owned memory.
///
/// Reading the bytes is explicit through [`Self::expose`]. Whatever a caller
/// copies out of the returned slice is no longer protected by this crate.
pub struct SharedSecretHandle {
    secret: Option<SecretBytes>,
}

impl SharedSecretHandle {
    pub(crate) const fn new(secret: SecretBytes) -> Self {
        Self {
            secret: Some(secret),
        }
    }

    /// Length of the secret in bytes. Zero after destruction.
    #[must_use]
    pub fn len(&self) -> usize {
        self.secret.as_ref().map_or(0, SecretBytes::len)
    }

    /// Whether the handle holds no secret bytes, because it was destroyed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.secret.is_none()
    }

    /// Whether [`Self::destroy`] has been called.
    #[must_use]
    pub const fn is_destroyed(&self) -> bool {
        self.secret.is_none()
    }

    /// Grants read access to the secret bytes.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::HandleDestroyed`] if the handle was destroyed.
    pub fn expose(&self) -> Result<&[u8]> {
        self.secret
            .as_ref()
            .map(SecretBytes::expose_secret)
            .ok_or_else(|| {
                RuntimeError::new(
                    ErrorCode::HandleDestroyed,
                    "the shared secret handle has been destroyed",
                )
            })
    }

    /// Wipes and releases the secret. Calling it again has no effect.
    pub fn destroy(&mut self) {
        self.secret = None;
    }
}

impl fmt::Debug for SharedSecretHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SharedSecretHandle")
            .field("destroyed", &self.is_destroyed())
            .field("secret", &"[REDACTED]")
            .finish()
    }
}
