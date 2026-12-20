//! FIPS 205 SLH-DSA cryptographic backends for SolQrypt.

use core::fmt;

use fips205::traits::{SerDes, Signer, Verifier};
use solqrypt_core::serialization::{Decode, Encode, ObjectKind, validate_len};
use solqrypt_core::{
    AlgorithmId, Context, Error, KeyPair, PrivateKey, PublicKey, Result, SecretBytes,
    SignatureAlgorithm, SignatureScheme,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

macro_rules! define_slh_dsa_backend {
    (
        $backend:ident,
        $scheme:ident,
        $public_key:ident,
        $private_key:ident,
        $signature:ident,
        $algorithm_id:ident,
        $algorithm:ident
    ) => {
        use fips205::$backend;

        fn $algorithm_id() -> AlgorithmId {
            SignatureAlgorithm::$algorithm.into()
        }

        /// SLH-DSA public key.
        #[derive(Clone)]
        pub struct $public_key {
            inner: $backend::PublicKey,
            encoded: [u8; $backend::PK_LEN],
        }

        impl fmt::Debug for $public_key {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter
                    .debug_struct(stringify!($public_key))
                    .field("algorithm", &$algorithm_id())
                    .field("encoded_length", &self.encoded.len())
                    .finish_non_exhaustive()
            }
        }

        impl Encode for $public_key {
            fn algorithm(&self) -> AlgorithmId {
                $algorithm_id()
            }

            fn as_bytes(&self) -> &[u8] {
                &self.encoded
            }
        }

        impl Decode for $public_key {
            fn decode(algorithm: AlgorithmId, bytes: &[u8]) -> Result<Self> {
                if algorithm != $algorithm_id() {
                    return Err(Error::AlgorithmMismatch {
                        expected: $algorithm_id(),
                        actual: algorithm,
                    });
                }

                validate_len(algorithm, ObjectKind::PublicKey, bytes)?;

                let mut encoded = [0_u8; $backend::PK_LEN];
                encoded.copy_from_slice(bytes);
                let inner = $backend::PublicKey::try_from_bytes(encoded)
                    .map_err(|_| Error::InvalidEncoding)?;

                Ok(Self { inner, encoded })
            }
        }

        impl PublicKey for $public_key {}

        /// SLH-DSA private key.
        ///
        /// The underlying key is zeroized when this wrapper is dropped.
        #[derive(Zeroize, ZeroizeOnDrop)]
        pub struct $private_key($backend::PrivateKey);

        impl fmt::Debug for $private_key {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter
                    .debug_struct(stringify!($private_key))
                    .field("algorithm", &$algorithm_id())
                    .field("private_material", &"[REDACTED]")
                    .finish()
            }
        }

        impl PrivateKey for $private_key {
            fn algorithm(&self) -> AlgorithmId {
                $algorithm_id()
            }

            fn export(&self) -> Result<SecretBytes> {
                let encoded = Zeroizing::new(self.0.clone().into_bytes());
                Ok(SecretBytes::new(encoded.to_vec()))
            }

            fn import(algorithm: AlgorithmId, bytes: &SecretBytes) -> Result<Self> {
                if algorithm != $algorithm_id() {
                    return Err(Error::AlgorithmMismatch {
                        expected: $algorithm_id(),
                        actual: algorithm,
                    });
                }

                validate_len(algorithm, ObjectKind::PrivateKey, bytes.expose_secret())?;

                let mut encoded = Zeroizing::new([0_u8; $backend::SK_LEN]);
                encoded.copy_from_slice(bytes.expose_secret());
                let inner = $backend::PrivateKey::try_from_bytes(*encoded)
                    .map_err(|_| Error::InvalidEncoding)?;

                Ok(Self(inner))
            }
        }

        /// SLH-DSA signature.
        #[derive(Clone, Debug)]
        pub struct $signature(Box<[u8; $backend::SIG_LEN]>);

        impl Encode for $signature {
            fn algorithm(&self) -> AlgorithmId {
                $algorithm_id()
            }

            fn as_bytes(&self) -> &[u8] {
                &self.0[..]
            }
        }

        impl Decode for $signature {
            fn decode(algorithm: AlgorithmId, bytes: &[u8]) -> Result<Self> {
                if algorithm != $algorithm_id() {
                    return Err(Error::AlgorithmMismatch {
                        expected: $algorithm_id(),
                        actual: algorithm,
                    });
                }

                validate_len(algorithm, ObjectKind::Signature, bytes)?;

                let encoded = bytes.to_vec().into_boxed_slice();
                let encoded = encoded.try_into().map_err(|_| Error::InvalidEncoding)?;

                // Signature validity is determined by verification, not decoding.
                Ok(Self(encoded))
            }
        }

        /// FIPS 205 SLH-DSA signature scheme.
        #[derive(Clone, Copy, Debug, Default)]
        pub struct $scheme;

        impl SignatureScheme for $scheme {
            const ALGORITHM: SignatureAlgorithm = SignatureAlgorithm::$algorithm;

            type PublicKey = $public_key;
            type PrivateKey = $private_key;
            type Signature = $signature;

            fn generate_keypair() -> Result<KeyPair<Self::PublicKey, Self::PrivateKey>> {
                let (public_key, private_key) =
                    $backend::try_keygen().map_err(|_| Error::RandomnessUnavailable)?;

                let encoded = public_key.clone().into_bytes();

                Ok(KeyPair {
                    public: $public_key {
                        inner: public_key,
                        encoded,
                    },
                    private: $private_key(private_key),
                })
            }

            fn sign(
                private_key: &Self::PrivateKey,
                message: &[u8],
                context: Context<'_>,
            ) -> Result<Self::Signature> {
                let signature = private_key
                    .0
                    .try_sign(message, context.as_bytes(), true)
                    .map_err(|_| Error::Backend)?;

                Ok($signature(Box::new(signature)))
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
    };
}

define_slh_dsa_backend!(
    slh_dsa_sha2_128s,
    SlhDsaSha2_128s,
    SlhDsaSha2_128sPublicKey,
    SlhDsaSha2_128sPrivateKey,
    SlhDsaSha2_128sSignature,
    slh_dsa_sha2_128s_algorithm_id,
    SlhDsaSha2_128s
);

define_slh_dsa_backend!(
    slh_dsa_shake_128s,
    SlhDsaShake128s,
    SlhDsaShake128sPublicKey,
    SlhDsaShake128sPrivateKey,
    SlhDsaShake128sSignature,
    slh_dsa_shake_128s_algorithm_id,
    SlhDsaShake128s
);

define_slh_dsa_backend!(
    slh_dsa_sha2_128f,
    SlhDsaSha2_128f,
    SlhDsaSha2_128fPublicKey,
    SlhDsaSha2_128fPrivateKey,
    SlhDsaSha2_128fSignature,
    slh_dsa_sha2_128f_algorithm_id,
    SlhDsaSha2_128f
);

define_slh_dsa_backend!(
    slh_dsa_shake_128f,
    SlhDsaShake128f,
    SlhDsaShake128fPublicKey,
    SlhDsaShake128fPrivateKey,
    SlhDsaShake128fSignature,
    slh_dsa_shake_128f_algorithm_id,
    SlhDsaShake128f
);

define_slh_dsa_backend!(
    slh_dsa_sha2_192s,
    SlhDsaSha2_192s,
    SlhDsaSha2_192sPublicKey,
    SlhDsaSha2_192sPrivateKey,
    SlhDsaSha2_192sSignature,
    slh_dsa_sha2_192s_algorithm_id,
    SlhDsaSha2_192s
);

define_slh_dsa_backend!(
    slh_dsa_shake_192s,
    SlhDsaShake192s,
    SlhDsaShake192sPublicKey,
    SlhDsaShake192sPrivateKey,
    SlhDsaShake192sSignature,
    slh_dsa_shake_192s_algorithm_id,
    SlhDsaShake192s
);

define_slh_dsa_backend!(
    slh_dsa_sha2_192f,
    SlhDsaSha2_192f,
    SlhDsaSha2_192fPublicKey,
    SlhDsaSha2_192fPrivateKey,
    SlhDsaSha2_192fSignature,
    slh_dsa_sha2_192f_algorithm_id,
    SlhDsaSha2_192f
);

define_slh_dsa_backend!(
    slh_dsa_shake_192f,
    SlhDsaShake192f,
    SlhDsaShake192fPublicKey,
    SlhDsaShake192fPrivateKey,
    SlhDsaShake192fSignature,
    slh_dsa_shake_192f_algorithm_id,
    SlhDsaShake192f
);

define_slh_dsa_backend!(
    slh_dsa_sha2_256s,
    SlhDsaSha2_256s,
    SlhDsaSha2_256sPublicKey,
    SlhDsaSha2_256sPrivateKey,
    SlhDsaSha2_256sSignature,
    slh_dsa_sha2_256s_algorithm_id,
    SlhDsaSha2_256s
);

define_slh_dsa_backend!(
    slh_dsa_shake_256s,
    SlhDsaShake256s,
    SlhDsaShake256sPublicKey,
    SlhDsaShake256sPrivateKey,
    SlhDsaShake256sSignature,
    slh_dsa_shake_256s_algorithm_id,
    SlhDsaShake256s
);

define_slh_dsa_backend!(
    slh_dsa_sha2_256f,
    SlhDsaSha2_256f,
    SlhDsaSha2_256fPublicKey,
    SlhDsaSha2_256fPrivateKey,
    SlhDsaSha2_256fSignature,
    slh_dsa_sha2_256f_algorithm_id,
    SlhDsaSha2_256f
);

define_slh_dsa_backend!(
    slh_dsa_shake_256f,
    SlhDsaShake256f,
    SlhDsaShake256fPublicKey,
    SlhDsaShake256fPrivateKey,
    SlhDsaShake256fSignature,
    slh_dsa_shake_256f_algorithm_id,
    SlhDsaShake256f
);
#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip<S: SignatureScheme>() -> Result<()> {
        let keypair = S::generate_keypair()?;
        let public_key = <S::PublicKey as Decode>::decode(
            AlgorithmId::from(S::ALGORITHM),
            keypair.public.as_bytes(),
        )?;
        let exported = keypair.private.export()?;
        let private_key =
            <S::PrivateKey as PrivateKey>::import(AlgorithmId::from(S::ALGORITHM), &exported)?;
        let message = b"SLH-DSA backend round-trip test";
        let context = Context::new(b"SolQrypt test")?;
        let signature = S::sign(&private_key, message, context)?;

        assert_eq!(S::verify(&public_key, message, context, &signature), Ok(()));
        assert_eq!(
            S::verify(&public_key, b"modified message", context, &signature),
            Err(Error::VerificationFailed)
        );

        Ok(())
    }

    #[test]
    fn sha2_128s_round_trip_and_rejects_modified_message() -> Result<()> {
        round_trip::<SlhDsaSha2_128s>()
    }

    #[test]
    fn shake_128s_round_trip_and_rejects_modified_message() -> Result<()> {
        round_trip::<SlhDsaShake128s>()
    }

    #[test]
    fn signature_decoding_checks_length_and_algorithm() {
        for length in [0, 7855, 7857] {
            assert!(matches!(
                SlhDsaSha2_128sSignature::decode(
                    SignatureAlgorithm::SlhDsaSha2_128s.into(),
                    &vec![0_u8; length]
                ),
                Err(Error::InvalidLength { expected: 7856, .. })
            ));
        }

        assert!(matches!(
            SlhDsaSha2_128sSignature::decode(
                SignatureAlgorithm::SlhDsaShake128s.into(),
                &[0_u8; 7856]
            ),
            Err(Error::AlgorithmMismatch { .. })
        ));
    }
}
