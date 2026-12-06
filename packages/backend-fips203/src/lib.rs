//! FIPS 203 ML-KEM-768 cryptographic backend for SolQrypt.
//!
//! This crate provides the ML-KEM-768 key encapsulation implementation
//! used by the SolQrypt cryptographic workspace.

use core::fmt;

use getrandom::{SysRng, rand_core::TryRng};
use ml_kem::{
    B32, Decapsulate, DecapsulationKey, EncapsulationKey, Generate, Key, KeyExport, MlKem768, Seed,
    kem::Ciphertext,
};
use solqrypt_core::{
    AlgorithmId, Error, KemAlgorithm, KeyEncapsulation, KeyPair, PrivateKey, PublicKey, Result,
    SecretBytes,
    serialization::{Decode, Encode, ObjectKind, validate_len},
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

const PUBLIC_KEY_LENGTH: usize = 1184;
const PRIVATE_SEED_LENGTH: usize = 64;

type MlKem768DecapsulationKey = DecapsulationKey<MlKem768>;
type MlKem768EncapsulationKey = EncapsulationKey<MlKem768>;
type RawMlKem768Ciphertext = Ciphertext<MlKem768>;

/// ML-KEM-768 public encapsulation key.
#[derive(Clone)]
pub struct MlKem768PublicKey {
    inner: MlKem768EncapsulationKey,
    encoded: [u8; PUBLIC_KEY_LENGTH],
}

impl fmt::Debug for MlKem768PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlKem768PublicKey")
            .field("algorithm", &KemAlgorithm::MlKem768)
            .field("length", &PUBLIC_KEY_LENGTH)
            .finish()
    }
}

impl Encode for MlKem768PublicKey {
    fn algorithm(&self) -> AlgorithmId {
        AlgorithmId::from(KemAlgorithm::MlKem768)
    }

    fn as_bytes(&self) -> &[u8] {
        &self.encoded
    }
}

impl Decode for MlKem768PublicKey {
    fn decode(algorithm: AlgorithmId, bytes: &[u8]) -> Result<Self> {
        let expected = AlgorithmId::from(KemAlgorithm::MlKem768);

        if algorithm != expected {
            return Err(Error::AlgorithmMismatch {
                expected,
                actual: algorithm,
            });
        }

        validate_len(algorithm, ObjectKind::PublicKey, bytes)?;

        let encoded =
            Key::<MlKem768EncapsulationKey>::try_from(bytes).map_err(|_| Error::InvalidEncoding)?;

        let inner = MlKem768EncapsulationKey::new(&encoded).map_err(|_| Error::InvalidEncoding)?;

        let mut encoded_bytes = [0_u8; PUBLIC_KEY_LENGTH];
        encoded_bytes.copy_from_slice(encoded.as_slice());

        Ok(Self {
            inner,
            encoded: encoded_bytes,
        })
    }
}

impl PublicKey for MlKem768PublicKey {}

/// ML-KEM-768 private decapsulation key.
///
/// The underlying ML-KEM key is zeroized when this wrapper is dropped.
pub struct MlKem768PrivateKey {
    inner: MlKem768DecapsulationKey,
}

impl fmt::Debug for MlKem768PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlKem768PrivateKey")
            .field("algorithm", &KemAlgorithm::MlKem768)
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

impl ZeroizeOnDrop for MlKem768PrivateKey {}

impl PrivateKey for MlKem768PrivateKey {
    fn algorithm(&self) -> AlgorithmId {
        AlgorithmId::from(KemAlgorithm::MlKem768)
    }

    fn export(&self) -> Result<SecretBytes> {
        let seed = self.inner.to_seed().ok_or(Error::Backend)?;
        let seed = Zeroizing::new(seed);

        Ok(SecretBytes::new(seed.as_slice().to_vec()))
    }

    fn import(algorithm: AlgorithmId, bytes: &SecretBytes) -> Result<Self> {
        let expected = AlgorithmId::from(KemAlgorithm::MlKem768);

        if algorithm != expected {
            return Err(Error::AlgorithmMismatch {
                expected,
                actual: algorithm,
            });
        }

        if bytes.len() != PRIVATE_SEED_LENGTH {
            return Err(Error::InvalidLength {
                algorithm,
                object: ObjectKind::PrivateKey,
                expected: PRIVATE_SEED_LENGTH,
                actual: bytes.len(),
            });
        }

        let seed = Seed::try_from(bytes.expose_secret()).map_err(|_| Error::InvalidEncoding)?;

        Ok(Self {
            inner: MlKem768DecapsulationKey::from_seed(seed),
        })
    }
}

/// ML-KEM-768 ciphertext.
#[derive(Clone, Debug)]
pub struct MlKem768Ciphertext {
    inner: RawMlKem768Ciphertext,
}

impl Encode for MlKem768Ciphertext {
    fn algorithm(&self) -> AlgorithmId {
        AlgorithmId::from(KemAlgorithm::MlKem768)
    }

    fn as_bytes(&self) -> &[u8] {
        self.inner.as_slice()
    }
}

impl Decode for MlKem768Ciphertext {
    fn decode(algorithm: AlgorithmId, bytes: &[u8]) -> Result<Self> {
        let expected = AlgorithmId::from(KemAlgorithm::MlKem768);

        if algorithm != expected {
            return Err(Error::AlgorithmMismatch {
                expected,
                actual: algorithm,
            });
        }

        validate_len(algorithm, ObjectKind::Ciphertext, bytes)?;

        let inner = RawMlKem768Ciphertext::try_from(bytes).map_err(|_| Error::InvalidEncoding)?;

        Ok(Self { inner })
    }
}

/// FIPS 203 ML-KEM-768 implementation.
#[derive(Debug)]
pub struct MlKem768Backend;

impl KeyEncapsulation for MlKem768Backend {
    const ALGORITHM: KemAlgorithm = KemAlgorithm::MlKem768;

    type PublicKey = MlKem768PublicKey;
    type PrivateKey = MlKem768PrivateKey;
    type Ciphertext = MlKem768Ciphertext;

    fn generate_keypair() -> Result<KeyPair<Self::PublicKey, Self::PrivateKey>> {
        let mut rng = SysRng;

        let private = <MlKem768DecapsulationKey as Generate>::try_generate_from_rng(&mut rng)
            .map_err(|_| Error::RandomnessUnavailable)?;

        let public_inner = private.encapsulation_key().clone();
        let encoded_key = public_inner.to_bytes();

        let mut encoded = [0_u8; PUBLIC_KEY_LENGTH];
        encoded.copy_from_slice(encoded_key.as_slice());

        let public = MlKem768PublicKey {
            inner: public_inner,
            encoded,
        };

        Ok(KeyPair {
            public,
            private: MlKem768PrivateKey { inner: private },
        })
    }

    fn encapsulate(public_key: &Self::PublicKey) -> Result<(Self::Ciphertext, SecretBytes)> {
        let mut rng = SysRng;
        let mut random_bytes = Zeroizing::new([0_u8; 32]);

        rng.try_fill_bytes(&mut *random_bytes)
            .map_err(|_| Error::RandomnessUnavailable)?;

        let randomness = B32::try_from(random_bytes.as_slice()).map_err(|_| Error::Backend)?;

        let randomness = Zeroizing::new(randomness);

        let (ciphertext, shared_secret) = public_key.inner.encapsulate_deterministic(&randomness);
        let shared_secret = Zeroizing::new(shared_secret);

        Ok((
            MlKem768Ciphertext { inner: ciphertext },
            SecretBytes::new(shared_secret.as_slice().to_vec()),
        ))
    }

    fn decapsulate(
        private_key: &Self::PrivateKey,
        ciphertext: &Self::Ciphertext,
    ) -> Result<SecretBytes> {
        let shared_secret = private_key.inner.decapsulate(&ciphertext.inner);
        let shared_secret = Zeroizing::new(shared_secret);

        Ok(SecretBytes::new(shared_secret.as_slice().to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn algorithm() -> AlgorithmId {
        AlgorithmId::from(KemAlgorithm::MlKem768)
    }

    #[test]
    fn encapsulation_and_decapsulation_produce_matching_secrets()
    -> core::result::Result<(), Box<dyn std::error::Error>> {
        let keypair = MlKem768Backend::generate_keypair()?;

        let (ciphertext, sender_secret) = MlKem768Backend::encapsulate(&keypair.public)?;

        let receiver_secret = MlKem768Backend::decapsulate(&keypair.private, &ciphertext)?;

        assert_eq!(
            sender_secret.expose_secret(),
            receiver_secret.expose_secret()
        );
        assert_eq!(sender_secret.len(), 32);

        Ok(())
    }

    #[test]
    fn private_key_export_and_import_preserve_decapsulation()
    -> core::result::Result<(), Box<dyn std::error::Error>> {
        let keypair = MlKem768Backend::generate_keypair()?;

        let (ciphertext, sender_secret) = MlKem768Backend::encapsulate(&keypair.public)?;

        let exported = keypair.private.export()?;
        assert_eq!(exported.len(), 64);

        let imported = MlKem768PrivateKey::import(algorithm(), &exported)?;

        let receiver_secret = MlKem768Backend::decapsulate(&imported, &ciphertext)?;

        assert_eq!(
            sender_secret.expose_secret(),
            receiver_secret.expose_secret()
        );

        Ok(())
    }

    #[test]
    fn public_key_encoding_roundtrip() -> core::result::Result<(), Box<dyn std::error::Error>> {
        let keypair = MlKem768Backend::generate_keypair()?;

        let encoded = keypair.public.as_bytes();

        assert_eq!(encoded.len(), 1184);

        let decoded = MlKem768PublicKey::decode(algorithm(), encoded)?;

        assert_eq!(keypair.public.as_bytes(), decoded.as_bytes());

        Ok(())
    }

    #[test]
    fn modified_ciphertext_uses_implicit_rejection()
    -> core::result::Result<(), Box<dyn std::error::Error>> {
        let keypair = MlKem768Backend::generate_keypair()?;

        let (ciphertext, sender_secret) = MlKem768Backend::encapsulate(&keypair.public)?;

        let mut modified_bytes = ciphertext.as_bytes().to_vec();
        modified_bytes[0] ^= 0x01;

        let modified_ciphertext = MlKem768Ciphertext::decode(algorithm(), &modified_bytes)?;

        let rejected_secret = MlKem768Backend::decapsulate(&keypair.private, &modified_ciphertext)?;

        assert_ne!(
            sender_secret.expose_secret(),
            rejected_secret.expose_secret()
        );

        Ok(())
    }

    #[test]
    fn ciphertext_decoder_rejects_invalid_length() {
        let result = MlKem768Ciphertext::decode(algorithm(), &[0_u8; 100]);

        assert!(result.is_err());
    }

    #[test]
    fn private_key_import_rejects_invalid_seed_length() {
        let invalid_seed = SecretBytes::new(vec![0_u8; 32]);

        let result = MlKem768PrivateKey::import(algorithm(), &invalid_seed);

        assert!(result.is_err());
    }

    #[test]
    fn exported_private_key_is_the_seed_declared_by_the_registry()
    -> core::result::Result<(), Box<dyn std::error::Error>> {
        use solqrypt_core::serialization::expected_len;

        let keypair = MlKem768Backend::generate_keypair()?;
        let exported = keypair.private.export()?;

        assert_eq!(
            expected_len(algorithm(), ObjectKind::PrivateKey),
            Some(exported.len())
        );
        assert_eq!(exported.len(), 64);

        Ok(())
    }

    #[test]
    fn private_key_import_rejects_the_expanded_decapsulation_key_form() {
        use solqrypt_core::serialization::expected_len;

        let expanded_length = expected_len(algorithm(), ObjectKind::ExpandedPrivateKey);
        assert_eq!(expanded_length, Some(2400));

        let expanded_form = SecretBytes::new(vec![0_u8; 2400]);
        let result = MlKem768PrivateKey::import(algorithm(), &expanded_form);

        assert!(matches!(
            result,
            Err(Error::InvalidLength {
                expected: 64,
                actual: 2400,
                ..
            })
        ));
    }

    #[test]
    fn private_key_import_rejects_other_algorithms() {
        let seed = SecretBytes::new(vec![0_u8; 64]);
        let other = AlgorithmId::Signature(solqrypt_core::SignatureAlgorithm::MlDsa65);

        assert!(matches!(
            MlKem768PrivateKey::import(other, &seed),
            Err(Error::AlgorithmMismatch { .. })
        ));
    }
}
