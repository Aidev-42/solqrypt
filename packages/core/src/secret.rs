//! Containment of secret material.

use alloc::vec::Vec;
use core::fmt;

use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Owned secret bytes that are wiped on drop and never printed.
///
/// Deliberately implements neither `Clone`, `PartialEq` nor `Display`:
/// copies should be rare and comparisons must be constant-time.
///
/// Wiping is best-effort. It cannot erase copies made before the buffer was
/// handed over, nor copies made by the operating system (swap, core dumps).
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Takes ownership of `bytes` without copying them.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Grants read access to the secret. Call sites should be easy to audit.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.0
    }

    /// Length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

impl ZeroizeOnDrop for SecretBytes {}

#[cfg(test)]
mod tests {
    use alloc::{format, vec};

    use super::*;

    #[test]
    fn debug_output_is_redacted() {
        let secret = SecretBytes::new(vec![0xAB; 4]);
        assert_eq!(format!("{secret:?}"), "SecretBytes([REDACTED])");
        assert_eq!(format!("{secret:#?}"), "SecretBytes([REDACTED])");
    }

    #[test]
    fn exposes_the_original_bytes_on_request() {
        let secret = SecretBytes::new(vec![1, 2, 3]);
        assert_eq!(secret.expose_secret(), [1, 2, 3]);
        assert_eq!(secret.len(), 3);
        assert!(!secret.is_empty());
        assert!(SecretBytes::new(vec![]).is_empty());
    }
}
