//! Algorithm identification.
//!
//! Signature and key-encapsulation algorithms are separate types, so a KEM can
//! never be passed where a signature algorithm is required. Listing an
//! algorithm here does **not** mean it is implemented.

use core::fmt;
use core::str::FromStr;

use crate::error::Error;

/// The NIST standard that defines an algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Standard {
    /// FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism.
    Fips203,
    /// FIPS 204: Module-Lattice-Based Digital Signature Algorithm.
    Fips204,
    /// FIPS 205: Stateless Hash-Based Digital Signature Algorithm.
    Fips205,
}

/// Encoded sizes, in bytes, of the objects of a signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureSizes {
    /// Public key length.
    pub public_key: usize,
    /// Private key length.
    pub private_key: usize,
    /// Signature length.
    pub signature: usize,
}

/// Encoded sizes, in bytes, of the objects of a key-encapsulation mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KemSizes {
    /// Encapsulation (public) key length.
    pub public_key: usize,
    /// Canonical private key length: the 64-byte seed `d || z` of FIPS 203
    /// (Section 3.3, `ML-KEM.KeyGen_internal`). This is the only private key
    /// form that `SolQrypt` exports, imports and stores.
    pub private_key: usize,
    /// Length of the expanded decapsulation key defined by FIPS 203 (`dk`).
    ///
    /// **Informational only.** `SolQrypt` neither exports nor imports this
    /// form: the seed is smaller, is sufficient to rebuild the key, and avoids
    /// accepting an expanded key whose internal consistency cannot be checked
    /// against a seed.
    pub expanded_private_key: usize,
    /// Ciphertext length.
    pub ciphertext: usize,
    /// Shared secret length.
    pub shared_secret: usize,
}

/// Identifiers of digital signature parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureAlgorithm {
    /// ML-DSA-65 (FIPS 204).
    MlDsa65,
    /// SLH-DSA-SHA2-128s (FIPS 205).
    SlhDsaSha2_128s,
    /// SLH-DSA-SHAKE-128s (FIPS 205).
    SlhDsaShake128s,
    /// SLH-DSA-SHA2-128f (FIPS 205).
    SlhDsaSha2_128f,
    /// SLH-DSA-SHAKE-128f (FIPS 205).
    SlhDsaShake128f,
    /// SLH-DSA-SHA2-192s (FIPS 205).
    SlhDsaSha2_192s,
    /// SLH-DSA-SHAKE-192s (FIPS 205).
    SlhDsaShake192s,
    /// SLH-DSA-SHA2-192f (FIPS 205).
    SlhDsaSha2_192f,
    /// SLH-DSA-SHAKE-192f (FIPS 205).
    SlhDsaShake192f,
    /// SLH-DSA-SHA2-256s (FIPS 205).
    SlhDsaSha2_256s,
    /// SLH-DSA-SHAKE-256s (FIPS 205).
    SlhDsaShake256s,
    /// SLH-DSA-SHA2-256f (FIPS 205).
    SlhDsaSha2_256f,
    /// SLH-DSA-SHAKE-256f (FIPS 205).
    SlhDsaShake256f,
    /// ML-DSA-44 (FIPS 204).
    MlDsa44,
}

impl SignatureAlgorithm {
    /// Every signature algorithm known to this version.
    pub const ALL: &'static [Self] = &[
        Self::MlDsa65,
        Self::MlDsa44,
        Self::SlhDsaSha2_128s,
        Self::SlhDsaShake128s,
        Self::SlhDsaSha2_128f,
        Self::SlhDsaShake128f,
        Self::SlhDsaSha2_192s,
        Self::SlhDsaShake192s,
        Self::SlhDsaSha2_192f,
        Self::SlhDsaShake192f,
        Self::SlhDsaSha2_256s,
        Self::SlhDsaShake256s,
        Self::SlhDsaSha2_256f,
        Self::SlhDsaShake256f,
    ];

    /// Canonical name, as written in the defining standard.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa44 => "ML-DSA-44",
            Self::SlhDsaSha2_128s => "SLH-DSA-SHA2-128s",
            Self::SlhDsaShake128s => "SLH-DSA-SHAKE-128s",
            Self::SlhDsaSha2_128f => "SLH-DSA-SHA2-128f",
            Self::SlhDsaShake128f => "SLH-DSA-SHAKE-128f",
            Self::SlhDsaSha2_192s => "SLH-DSA-SHA2-192s",
            Self::SlhDsaShake192s => "SLH-DSA-SHAKE-192s",
            Self::SlhDsaSha2_192f => "SLH-DSA-SHA2-192f",
            Self::SlhDsaShake192f => "SLH-DSA-SHAKE-192f",
            Self::SlhDsaSha2_256s => "SLH-DSA-SHA2-256s",
            Self::SlhDsaShake256s => "SLH-DSA-SHAKE-256s",
            Self::SlhDsaSha2_256f => "SLH-DSA-SHA2-256f",
            Self::SlhDsaShake256f => "SLH-DSA-SHAKE-256f",
        }
    }

    /// Defining standard.
    #[must_use]
    pub const fn standard(self) -> Standard {
        match self {
            Self::MlDsa65 | Self::MlDsa44 => Standard::Fips204,
            Self::SlhDsaSha2_128s
            | Self::SlhDsaShake128s
            | Self::SlhDsaSha2_128f
            | Self::SlhDsaShake128f
            | Self::SlhDsaSha2_192s
            | Self::SlhDsaShake192s
            | Self::SlhDsaSha2_192f
            | Self::SlhDsaShake192f
            | Self::SlhDsaSha2_256s
            | Self::SlhDsaShake256s
            | Self::SlhDsaSha2_256f
            | Self::SlhDsaShake256f => Standard::Fips205,
        }
    }

    /// Encoded object sizes defined by the standard.
    #[must_use]
    pub const fn sizes(self) -> SignatureSizes {
        match self {
            Self::MlDsa65 => SignatureSizes {
                public_key: 1952,
                private_key: 4032,
                signature: 3309,
            },
            Self::MlDsa44 => SignatureSizes {
                public_key: 1312,
                private_key: 2560,
                signature: 2420,
            },
            Self::SlhDsaSha2_128s | Self::SlhDsaShake128s => SignatureSizes {
                public_key: 32,
                private_key: 64,
                signature: 7856,
            },
            Self::SlhDsaSha2_128f | Self::SlhDsaShake128f => SignatureSizes {
                public_key: 32,
                private_key: 64,
                signature: 17088,
            },
            Self::SlhDsaSha2_192s | Self::SlhDsaShake192s => SignatureSizes {
                public_key: 48,
                private_key: 96,
                signature: 16224,
            },
            Self::SlhDsaSha2_192f | Self::SlhDsaShake192f => SignatureSizes {
                public_key: 48,
                private_key: 96,
                signature: 35664,
            },
            Self::SlhDsaSha2_256s | Self::SlhDsaShake256s => SignatureSizes {
                public_key: 64,
                private_key: 128,
                signature: 29792,
            },
            Self::SlhDsaSha2_256f | Self::SlhDsaShake256f => SignatureSizes {
                public_key: 64,
                private_key: 128,
                signature: 49856,
            },
        }
    }
}

/// Identifiers of key-encapsulation parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KemAlgorithm {
    /// ML-KEM-768 (FIPS 203).
    MlKem768,
}

impl KemAlgorithm {
    /// Every key-encapsulation algorithm known to this version.
    pub const ALL: &'static [Self] = &[Self::MlKem768];

    /// Canonical name, as written in the defining standard.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlKem768 => "ML-KEM-768",
        }
    }

    /// Defining standard.
    #[must_use]
    pub const fn standard(self) -> Standard {
        match self {
            Self::MlKem768 => Standard::Fips203,
        }
    }

    /// Encoded object sizes defined by the standard.
    #[must_use]
    pub const fn sizes(self) -> KemSizes {
        match self {
            Self::MlKem768 => KemSizes {
                public_key: 1184,
                private_key: 64,
                expanded_private_key: 2400,
                ciphertext: 1088,
                shared_secret: 32,
            },
        }
    }
}

/// Any algorithm identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlgorithmId {
    /// A digital signature algorithm.
    Signature(SignatureAlgorithm),
    /// A key-encapsulation mechanism.
    Kem(KemAlgorithm),
}

impl AlgorithmId {
    /// Iterates over every known algorithm, signatures first.
    pub fn all() -> impl Iterator<Item = Self> {
        let signatures = SignatureAlgorithm::ALL.iter().copied().map(Self::Signature);
        let kems = KemAlgorithm::ALL.iter().copied().map(Self::Kem);
        signatures.chain(kems)
    }

    /// Canonical name, as written in the defining standard.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Signature(algorithm) => algorithm.name(),
            Self::Kem(algorithm) => algorithm.name(),
        }
    }

    /// Defining standard.
    #[must_use]
    pub const fn standard(self) -> Standard {
        match self {
            Self::Signature(algorithm) => algorithm.standard(),
            Self::Kem(algorithm) => algorithm.standard(),
        }
    }
}

impl From<SignatureAlgorithm> for AlgorithmId {
    fn from(algorithm: SignatureAlgorithm) -> Self {
        Self::Signature(algorithm)
    }
}

impl From<KemAlgorithm> for AlgorithmId {
    fn from(algorithm: KemAlgorithm) -> Self {
        Self::Kem(algorithm)
    }
}

/// Parsing is exact and case-sensitive: there are no aliases.
impl FromStr for AlgorithmId {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::all()
            .find(|algorithm| algorithm.name() == name)
            .ok_or(Error::UnknownAlgorithm)
    }
}

impl fmt::Display for SignatureAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl fmt::Display for KemAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl fmt::Display for AlgorithmId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_and_round_trip() {
        for algorithm in AlgorithmId::all() {
            assert_eq!(algorithm.name().parse::<AlgorithmId>(), Ok(algorithm));
            let matches = AlgorithmId::all()
                .filter(|other| other.name() == algorithm.name())
                .count();
            assert_eq!(matches, 1);
        }
    }

    #[test]
    fn parsing_rejects_unknown_and_inexact_names() {
        for name in ["", "ml-dsa-65", "ML-DSA-65 ", "Ed25519", "ML-DSA"] {
            assert_eq!(name.parse::<AlgorithmId>(), Err(Error::UnknownAlgorithm));
        }
    }

    #[test]
    fn standards_match_algorithm_families() {
        assert_eq!(SignatureAlgorithm::MlDsa65.standard(), Standard::Fips204);
        assert_eq!(SignatureAlgorithm::MlDsa44.standard(), Standard::Fips204);
        assert_eq!(
            SignatureAlgorithm::SlhDsaSha2_128s.standard(),
            Standard::Fips205
        );
        assert_eq!(
            SignatureAlgorithm::SlhDsaShake128s.standard(),
            Standard::Fips205
        );
        assert_eq!(KemAlgorithm::MlKem768.standard(), Standard::Fips203);
    }
}
