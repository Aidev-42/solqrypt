//! FIPS 204 ML-DSA-44 and ML-DSA-65 cryptographic backends for SolQrypt.

mod ml_dsa_44;
pub use ml_dsa_44::{MlDsa44, MlDsa44PrivateKey, MlDsa44PublicKey, MlDsa44Signature};

use core::fmt;

use fips204::ml_dsa_65::{KG, PrivateKey as FipsPrivateKey, PublicKey as FipsPublicKey};
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use solqrypt_core::serialization::{Decode, Encode, ObjectKind, validate_len};
use solqrypt_core::{
    AlgorithmId, Context, Error, KeyPair, PrivateKey, PublicKey, Result, SecretBytes,
    SignatureAlgorithm, SignatureScheme,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const PUBLIC_KEY_LEN: usize = 1952;
const PRIVATE_KEY_LEN: usize = 4032;
const SIGNATURE_LEN: usize = 3309;

fn algorithm_id() -> AlgorithmId {
    SignatureAlgorithm::MlDsa65.into()
}

/// ML-DSA-65 public key.
#[derive(Clone)]
pub struct MlDsa65PublicKey {
    inner: FipsPublicKey,
    encoded: [u8; PUBLIC_KEY_LEN],
}

impl fmt::Debug for MlDsa65PublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MlDsa65PublicKey")
            .field("algorithm", &algorithm_id())
            .field("encoded_length", &self.encoded.len())
            .finish_non_exhaustive()
    }
}

impl Encode for MlDsa65PublicKey {
    fn algorithm(&self) -> AlgorithmId {
        algorithm_id()
    }

    fn as_bytes(&self) -> &[u8] {
        &self.encoded
    }
}

impl Decode for MlDsa65PublicKey {
    fn decode(algorithm: AlgorithmId, bytes: &[u8]) -> Result<Self> {
        if algorithm != algorithm_id() {
            return Err(Error::AlgorithmMismatch {
                expected: algorithm_id(),
                actual: algorithm,
            });
        }

        validate_len(algorithm, ObjectKind::PublicKey, bytes)?;

        let mut encoded = [0_u8; PUBLIC_KEY_LEN];
        encoded.copy_from_slice(bytes);

        let inner = FipsPublicKey::try_from_bytes(encoded).map_err(|_| Error::InvalidEncoding)?;

        Ok(Self { inner, encoded })
    }
}

impl PublicKey for MlDsa65PublicKey {}

/// ML-DSA-65 private key.
///
/// The underlying key is zeroized when this wrapper is dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlDsa65PrivateKey(FipsPrivateKey);

impl fmt::Debug for MlDsa65PrivateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MlDsa65PrivateKey")
            .field("algorithm", &algorithm_id())
            .field("private_material", &"[REDACTED]")
            .finish()
    }
}

impl PrivateKey for MlDsa65PrivateKey {
    fn algorithm(&self) -> AlgorithmId {
        algorithm_id()
    }

    fn export(&self) -> Result<SecretBytes> {
        let encoded = Zeroizing::new(self.0.clone().into_bytes());
        Ok(SecretBytes::new(encoded.to_vec()))
    }

    fn import(algorithm: AlgorithmId, bytes: &SecretBytes) -> Result<Self> {
        if algorithm != algorithm_id() {
            return Err(Error::AlgorithmMismatch {
                expected: algorithm_id(),
                actual: algorithm,
            });
        }

        validate_len(algorithm, ObjectKind::PrivateKey, bytes.expose_secret())?;

        let mut encoded = Zeroizing::new([0_u8; PRIVATE_KEY_LEN]);
        encoded.copy_from_slice(bytes.expose_secret());

        let inner = FipsPrivateKey::try_from_bytes(*encoded).map_err(|_| Error::InvalidEncoding)?;

        Ok(Self(inner))
    }
}

/// ML-DSA-65 signature.
#[derive(Clone, Debug)]
pub struct MlDsa65Signature([u8; SIGNATURE_LEN]);

impl Encode for MlDsa65Signature {
    fn algorithm(&self) -> AlgorithmId {
        algorithm_id()
    }

    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Decode for MlDsa65Signature {
    fn decode(algorithm: AlgorithmId, bytes: &[u8]) -> Result<Self> {
        if algorithm != algorithm_id() {
            return Err(Error::AlgorithmMismatch {
                expected: algorithm_id(),
                actual: algorithm,
            });
        }

        validate_len(algorithm, ObjectKind::Signature, bytes)?;

        let mut encoded = [0_u8; SIGNATURE_LEN];
        encoded.copy_from_slice(bytes);

        // Any byte string of the right length is a well-formed encoding at this
        // layer. Whether it is a valid signature is decided by `verify`.
        Ok(Self(encoded))
    }
}

/// FIPS 204 ML-DSA-65 signature scheme.
#[derive(Clone, Copy, Debug, Default)]
pub struct MlDsa65;

impl SignatureScheme for MlDsa65 {
    const ALGORITHM: SignatureAlgorithm = SignatureAlgorithm::MlDsa65;

    type PublicKey = MlDsa65PublicKey;
    type PrivateKey = MlDsa65PrivateKey;
    type Signature = MlDsa65Signature;

    fn generate_keypair() -> Result<KeyPair<Self::PublicKey, Self::PrivateKey>> {
        let (public_key, private_key) = KG::try_keygen().map_err(|_| Error::Backend)?;

        let encoded = public_key.clone().into_bytes();

        Ok(KeyPair {
            public: MlDsa65PublicKey {
                inner: public_key,
                encoded,
            },
            private: MlDsa65PrivateKey(private_key),
        })
    }

    fn sign(
        private_key: &Self::PrivateKey,
        message: &[u8],
        context: Context<'_>,
    ) -> Result<Self::Signature> {
        let signature = private_key
            .0
            .try_sign(message, context.as_bytes())
            .map_err(|_| Error::Backend)?;

        Ok(MlDsa65Signature(signature))
    }

    fn verify(
        public_key: &Self::PublicKey,
        message: &[u8],
        context: Context<'_>,
        signature: &Self::Signature,
    ) -> Result<()> {
        if public_key
            .inner
            .verify(message, &signature.0, context.as_bytes())
        {
            Ok(())
        } else {
            Err(Error::VerificationFailed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use solqrypt_core::Context;

    #[test]
    fn rejects_modified_signature() -> Result<()> {
        let keypair = MlDsa65::generate_keypair()?;
        let message = b"Signature tampering test";
        let context = Context::EMPTY;

        let mut signature = MlDsa65::sign(&keypair.private, message, context)?;
        signature.0[0] ^= 1;

        assert_eq!(
            MlDsa65::verify(&keypair.public, message, context, &signature),
            Err(Error::VerificationFailed)
        );

        Ok(())
    }

    #[test]
    fn signature_decoding_round_trips_and_verifies() -> Result<()> {
        let keypair = MlDsa65::generate_keypair()?;
        let message = b"Signature decoding test";
        let signature = MlDsa65::sign(&keypair.private, message, Context::EMPTY)?;

        let decoded = MlDsa65Signature::decode(algorithm_id(), signature.as_bytes())?;

        assert_eq!(decoded.as_bytes(), signature.as_bytes());
        assert_eq!(
            MlDsa65::verify(&keypair.public, message, Context::EMPTY, &decoded),
            Ok(())
        );

        Ok(())
    }

    #[test]
    fn signature_decoding_rejects_wrong_length_and_algorithm() {
        for length in [0, 3308, 3310] {
            assert!(matches!(
                MlDsa65Signature::decode(algorithm_id(), &vec![0_u8; length]),
                Err(Error::InvalidLength { expected: 3309, .. })
            ));
        }

        let other = AlgorithmId::Signature(SignatureAlgorithm::SlhDsaSha2_128s);
        assert!(matches!(
            MlDsa65Signature::decode(other, &[0_u8; SIGNATURE_LEN]),
            Err(Error::AlgorithmMismatch { .. })
        ));
    }

    #[test]
    fn arbitrary_signature_bytes_decode_but_fail_verification() -> Result<()> {
        let keypair = MlDsa65::generate_keypair()?;
        let forged = MlDsa65Signature::decode(algorithm_id(), &[0_u8; SIGNATURE_LEN])?;

        assert_eq!(
            MlDsa65::verify(&keypair.public, b"message", Context::EMPTY, &forged),
            Err(Error::VerificationFailed)
        );

        Ok(())
    }
}
