//! Cryptographic operations, dispatched to the backends and the keystore.

use solqrypt_backend_fips203::{
    MlKem768Backend, MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey,
};
use solqrypt_backend_fips204::{
    MlDsa44, MlDsa44PrivateKey, MlDsa44PublicKey, MlDsa44Signature, MlDsa65, MlDsa65PrivateKey,
    MlDsa65PublicKey, MlDsa65Signature,
};
use solqrypt_backend_fips205::{
    SlhDsaSha2_128f, SlhDsaSha2_128fPrivateKey, SlhDsaSha2_128fPublicKey, SlhDsaSha2_128fSignature,
    SlhDsaSha2_128s, SlhDsaSha2_128sPrivateKey, SlhDsaSha2_128sPublicKey, SlhDsaSha2_128sSignature,
    SlhDsaSha2_192f, SlhDsaSha2_192fPrivateKey, SlhDsaSha2_192fPublicKey, SlhDsaSha2_192fSignature,
    SlhDsaSha2_192s, SlhDsaSha2_192sPrivateKey, SlhDsaSha2_192sPublicKey, SlhDsaSha2_192sSignature,
    SlhDsaSha2_256f, SlhDsaSha2_256fPrivateKey, SlhDsaSha2_256fPublicKey, SlhDsaSha2_256fSignature,
    SlhDsaSha2_256s, SlhDsaSha2_256sPrivateKey, SlhDsaSha2_256sPublicKey, SlhDsaSha2_256sSignature,
    SlhDsaShake128f, SlhDsaShake128fPrivateKey, SlhDsaShake128fPublicKey, SlhDsaShake128fSignature,
    SlhDsaShake128s, SlhDsaShake128sPrivateKey, SlhDsaShake128sPublicKey, SlhDsaShake128sSignature,
    SlhDsaShake192f, SlhDsaShake192fPrivateKey, SlhDsaShake192fPublicKey, SlhDsaShake192fSignature,
    SlhDsaShake192s, SlhDsaShake192sPrivateKey, SlhDsaShake192sPublicKey, SlhDsaShake192sSignature,
    SlhDsaShake256f, SlhDsaShake256fPrivateKey, SlhDsaShake256fPublicKey, SlhDsaShake256fSignature,
    SlhDsaShake256s, SlhDsaShake256sPrivateKey, SlhDsaShake256sPublicKey, SlhDsaShake256sSignature,
};
use solqrypt_core::serialization::{Decode, Encode};
use solqrypt_core::{
    AlgorithmId, Context, KemAlgorithm, KeyEncapsulation, KeyPair, SignatureAlgorithm,
    SignatureScheme,
};
use solqrypt_keystore as keystore;

use crate::error::{ErrorCode, Result, RuntimeError};
use crate::handle::{KeyMaterial, PrivateKeyHandle, SharedSecretHandle};

pub(crate) fn not_implemented(algorithm: AlgorithmId) -> RuntimeError {
    RuntimeError::new(
        ErrorCode::AlgorithmNotImplemented,
        format!("{algorithm} is not implemented in this build"),
    )
}

fn wrong_operation(message: &str) -> RuntimeError {
    RuntimeError::new(ErrorCode::AlgorithmMismatch, message)
}

/// Parses a canonical algorithm name such as `ML-DSA-65`.
///
/// Parsing is exact and case-sensitive; there are no aliases.
///
/// # Errors
///
/// [`ErrorCode::UnknownAlgorithm`] if the name is not in the registry.
pub fn parse_algorithm(name: &str) -> Result<AlgorithmId> {
    Ok(name.parse::<AlgorithmId>()?)
}

macro_rules! generate_slh_dsa_key_pair {
    ($backend:ty, $variant:ident, $algorithm:expr) => {{
        let KeyPair { public, private } = <$backend>::generate_keypair()?;
        Ok((
            public.as_bytes().to_vec(),
            PrivateKeyHandle::new($algorithm, KeyMaterial::$variant(private)),
        ))
    }};
}

macro_rules! verify_slh_dsa {
    ($backend:ty, $public_key:ty, $signature_type:ty, $algorithm:expr, $public_key_bytes:expr, $message:expr, $context:expr, $signature_bytes:expr) => {{
        let public_key = <$public_key>::decode($algorithm, $public_key_bytes)?;
        let signature = <$signature_type>::decode($algorithm, $signature_bytes)?;
        Ok(<$backend>::verify(
            &public_key,
            $message,
            $context,
            &signature,
        )?)
    }};
}
/// Generates a key pair, returning the encoded public key and a private key handle.
///
/// # Errors
///
/// [`ErrorCode::AlgorithmNotImplemented`] for algorithms without a backend,
/// [`ErrorCode::RandomnessUnavailable`] or [`ErrorCode::Backend`] on failure.
pub fn generate_key_pair(algorithm: AlgorithmId) -> Result<(Vec<u8>, PrivateKeyHandle)> {
    match algorithm {
        AlgorithmId::Signature(SignatureAlgorithm::MlDsa65) => {
            let KeyPair { public, private } = MlDsa65::generate_keypair()?;
            Ok((
                public.as_bytes().to_vec(),
                PrivateKeyHandle::new(algorithm, KeyMaterial::MlDsa65(Box::new(private))),
            ))
        }
        AlgorithmId::Signature(SignatureAlgorithm::MlDsa44) => {
            let KeyPair { public, private } = MlDsa44::generate_keypair()?;
            Ok((
                public.as_bytes().to_vec(),
                PrivateKeyHandle::new(algorithm, KeyMaterial::MlDsa44(Box::new(private))),
            ))
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaSha2_128s) => {
            generate_slh_dsa_key_pair!(SlhDsaSha2_128s, SlhDsaSha2_128s, algorithm)
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaShake128s) => {
            generate_slh_dsa_key_pair!(SlhDsaShake128s, SlhDsaShake128s, algorithm)
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaSha2_128f) => {
            generate_slh_dsa_key_pair!(SlhDsaSha2_128f, SlhDsaSha2_128f, algorithm)
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaShake128f) => {
            generate_slh_dsa_key_pair!(SlhDsaShake128f, SlhDsaShake128f, algorithm)
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaSha2_192s) => {
            generate_slh_dsa_key_pair!(SlhDsaSha2_192s, SlhDsaSha2_192s, algorithm)
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaShake192s) => {
            generate_slh_dsa_key_pair!(SlhDsaShake192s, SlhDsaShake192s, algorithm)
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaSha2_192f) => {
            generate_slh_dsa_key_pair!(SlhDsaSha2_192f, SlhDsaSha2_192f, algorithm)
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaShake192f) => {
            generate_slh_dsa_key_pair!(SlhDsaShake192f, SlhDsaShake192f, algorithm)
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaSha2_256s) => {
            generate_slh_dsa_key_pair!(SlhDsaSha2_256s, SlhDsaSha2_256s, algorithm)
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaShake256s) => {
            generate_slh_dsa_key_pair!(SlhDsaShake256s, SlhDsaShake256s, algorithm)
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaSha2_256f) => {
            generate_slh_dsa_key_pair!(SlhDsaSha2_256f, SlhDsaSha2_256f, algorithm)
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaShake256f) => {
            generate_slh_dsa_key_pair!(SlhDsaShake256f, SlhDsaShake256f, algorithm)
        }
        AlgorithmId::Kem(KemAlgorithm::MlKem768) => {
            let KeyPair { public, private } = MlKem768Backend::generate_keypair()?;
            Ok((
                public.as_bytes().to_vec(),
                PrivateKeyHandle::new(algorithm, KeyMaterial::MlKem768(private)),
            ))
        }
        AlgorithmId::Signature(_) | AlgorithmId::Kem(_) => Err(not_implemented(algorithm)),
    }
}

/// Signs `message` under `context` (at most 255 bytes).
///
/// # Errors
///
/// [`ErrorCode::HandleDestroyed`], [`ErrorCode::AlgorithmMismatch`] if the key
/// is not a signature key, [`ErrorCode::ContextTooLong`], or a backend failure.
pub fn sign(key: &PrivateKeyHandle, message: &[u8], context: &[u8]) -> Result<Vec<u8>> {
    let material = key.material()?;
    let context = Context::new(context)?;

    match material {
        KeyMaterial::MlDsa65(private) => {
            let signature = MlDsa65::sign(private, message, context)?;
            Ok(signature.as_bytes().to_vec())
        }
        KeyMaterial::MlDsa44(private) => {
            let signature = MlDsa44::sign(private, message, context)?;
            Ok(signature.as_bytes().to_vec())
        }
        KeyMaterial::SlhDsaSha2_128s(private) => {
            let signature = SlhDsaSha2_128s::sign(private, message, context)?;
            Ok(signature.as_bytes().to_vec())
        }
        KeyMaterial::SlhDsaShake128s(private) => {
            let signature = SlhDsaShake128s::sign(private, message, context)?;
            Ok(signature.as_bytes().to_vec())
        }
        KeyMaterial::SlhDsaSha2_128f(private) => {
            let signature = SlhDsaSha2_128f::sign(private, message, context)?;
            Ok(signature.as_bytes().to_vec())
        }
        KeyMaterial::SlhDsaShake128f(private) => {
            let signature = SlhDsaShake128f::sign(private, message, context)?;
            Ok(signature.as_bytes().to_vec())
        }
        KeyMaterial::SlhDsaSha2_192s(private) => {
            let signature = SlhDsaSha2_192s::sign(private, message, context)?;
            Ok(signature.as_bytes().to_vec())
        }
        KeyMaterial::SlhDsaShake192s(private) => {
            let signature = SlhDsaShake192s::sign(private, message, context)?;
            Ok(signature.as_bytes().to_vec())
        }
        KeyMaterial::SlhDsaSha2_192f(private) => {
            let signature = SlhDsaSha2_192f::sign(private, message, context)?;
            Ok(signature.as_bytes().to_vec())
        }
        KeyMaterial::SlhDsaShake192f(private) => {
            let signature = SlhDsaShake192f::sign(private, message, context)?;
            Ok(signature.as_bytes().to_vec())
        }
        KeyMaterial::SlhDsaSha2_256s(private) => {
            let signature = SlhDsaSha2_256s::sign(private, message, context)?;
            Ok(signature.as_bytes().to_vec())
        }
        KeyMaterial::SlhDsaShake256s(private) => {
            let signature = SlhDsaShake256s::sign(private, message, context)?;
            Ok(signature.as_bytes().to_vec())
        }
        KeyMaterial::SlhDsaSha2_256f(private) => {
            let signature = SlhDsaSha2_256f::sign(private, message, context)?;
            Ok(signature.as_bytes().to_vec())
        }
        KeyMaterial::SlhDsaShake256f(private) => {
            let signature = SlhDsaShake256f::sign(private, message, context)?;
            Ok(signature.as_bytes().to_vec())
        }
        KeyMaterial::MlKem768(_) => Err(wrong_operation("signing requires a signature key")),
    }
}

fn verify_slh_dsa_128(
    algorithm: AlgorithmId,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: Context<'_>,
) -> Result<()> {
    match algorithm {
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaSha2_128s) => verify_slh_dsa!(
            SlhDsaSha2_128s,
            SlhDsaSha2_128sPublicKey,
            SlhDsaSha2_128sSignature,
            algorithm,
            public_key,
            message,
            context,
            signature
        ),
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaShake128s) => verify_slh_dsa!(
            SlhDsaShake128s,
            SlhDsaShake128sPublicKey,
            SlhDsaShake128sSignature,
            algorithm,
            public_key,
            message,
            context,
            signature
        ),
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaSha2_128f) => verify_slh_dsa!(
            SlhDsaSha2_128f,
            SlhDsaSha2_128fPublicKey,
            SlhDsaSha2_128fSignature,
            algorithm,
            public_key,
            message,
            context,
            signature
        ),
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaShake128f) => verify_slh_dsa!(
            SlhDsaShake128f,
            SlhDsaShake128fPublicKey,
            SlhDsaShake128fSignature,
            algorithm,
            public_key,
            message,
            context,
            signature
        ),
        _ => Err(not_implemented(algorithm)),
    }
}

fn verify_slh_dsa_192(
    algorithm: AlgorithmId,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: Context<'_>,
) -> Result<()> {
    match algorithm {
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaSha2_192s) => verify_slh_dsa!(
            SlhDsaSha2_192s,
            SlhDsaSha2_192sPublicKey,
            SlhDsaSha2_192sSignature,
            algorithm,
            public_key,
            message,
            context,
            signature
        ),
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaShake192s) => verify_slh_dsa!(
            SlhDsaShake192s,
            SlhDsaShake192sPublicKey,
            SlhDsaShake192sSignature,
            algorithm,
            public_key,
            message,
            context,
            signature
        ),
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaSha2_192f) => verify_slh_dsa!(
            SlhDsaSha2_192f,
            SlhDsaSha2_192fPublicKey,
            SlhDsaSha2_192fSignature,
            algorithm,
            public_key,
            message,
            context,
            signature
        ),
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaShake192f) => verify_slh_dsa!(
            SlhDsaShake192f,
            SlhDsaShake192fPublicKey,
            SlhDsaShake192fSignature,
            algorithm,
            public_key,
            message,
            context,
            signature
        ),
        _ => Err(not_implemented(algorithm)),
    }
}

fn verify_slh_dsa_256(
    algorithm: AlgorithmId,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: Context<'_>,
) -> Result<()> {
    match algorithm {
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaSha2_256s) => verify_slh_dsa!(
            SlhDsaSha2_256s,
            SlhDsaSha2_256sPublicKey,
            SlhDsaSha2_256sSignature,
            algorithm,
            public_key,
            message,
            context,
            signature
        ),
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaShake256s) => verify_slh_dsa!(
            SlhDsaShake256s,
            SlhDsaShake256sPublicKey,
            SlhDsaShake256sSignature,
            algorithm,
            public_key,
            message,
            context,
            signature
        ),
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaSha2_256f) => verify_slh_dsa!(
            SlhDsaSha2_256f,
            SlhDsaSha2_256fPublicKey,
            SlhDsaSha2_256fSignature,
            algorithm,
            public_key,
            message,
            context,
            signature
        ),
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaShake256f) => verify_slh_dsa!(
            SlhDsaShake256f,
            SlhDsaShake256fPublicKey,
            SlhDsaShake256fSignature,
            algorithm,
            public_key,
            message,
            context,
            signature
        ),
        _ => Err(not_implemented(algorithm)),
    }
}

fn verify_slh_dsa(
    algorithm: AlgorithmId,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: Context<'_>,
) -> Result<()> {
    match algorithm {
        AlgorithmId::Signature(
            SignatureAlgorithm::SlhDsaSha2_128s
            | SignatureAlgorithm::SlhDsaShake128s
            | SignatureAlgorithm::SlhDsaSha2_128f
            | SignatureAlgorithm::SlhDsaShake128f,
        ) => verify_slh_dsa_128(algorithm, public_key, message, signature, context),

        AlgorithmId::Signature(
            SignatureAlgorithm::SlhDsaSha2_192s
            | SignatureAlgorithm::SlhDsaShake192s
            | SignatureAlgorithm::SlhDsaSha2_192f
            | SignatureAlgorithm::SlhDsaShake192f,
        ) => verify_slh_dsa_192(algorithm, public_key, message, signature, context),

        AlgorithmId::Signature(
            SignatureAlgorithm::SlhDsaSha2_256s
            | SignatureAlgorithm::SlhDsaShake256s
            | SignatureAlgorithm::SlhDsaSha2_256f
            | SignatureAlgorithm::SlhDsaShake256f,
        ) => verify_slh_dsa_256(algorithm, public_key, message, signature, context),

        _ => Err(not_implemented(algorithm)),
    }
}

/// Verifies a signature. Returns `Ok(())` only if it is valid.
///
/// # Errors
///
/// [`ErrorCode::VerificationFailed`] for an invalid signature, and encoding,
/// length, algorithm or context errors for malformed input.
pub fn verify(
    algorithm: AlgorithmId,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<()> {
    let context = Context::new(context)?;

    match algorithm {
        AlgorithmId::Signature(SignatureAlgorithm::MlDsa65) => {
            let public_key = MlDsa65PublicKey::decode(algorithm, public_key)?;
            let signature = MlDsa65Signature::decode(algorithm, signature)?;
            Ok(MlDsa65::verify(&public_key, message, context, &signature)?)
        }
        AlgorithmId::Signature(SignatureAlgorithm::MlDsa44) => {
            let public_key = MlDsa44PublicKey::decode(algorithm, public_key)?;
            let signature = MlDsa44Signature::decode(algorithm, signature)?;
            Ok(MlDsa44::verify(&public_key, message, context, &signature)?)
        }
        AlgorithmId::Signature(
            SignatureAlgorithm::SlhDsaSha2_128s
            | SignatureAlgorithm::SlhDsaShake128s
            | SignatureAlgorithm::SlhDsaSha2_128f
            | SignatureAlgorithm::SlhDsaShake128f
            | SignatureAlgorithm::SlhDsaSha2_192s
            | SignatureAlgorithm::SlhDsaShake192s
            | SignatureAlgorithm::SlhDsaSha2_192f
            | SignatureAlgorithm::SlhDsaShake192f
            | SignatureAlgorithm::SlhDsaSha2_256s
            | SignatureAlgorithm::SlhDsaShake256s
            | SignatureAlgorithm::SlhDsaSha2_256f
            | SignatureAlgorithm::SlhDsaShake256f,
        ) => verify_slh_dsa(algorithm, public_key, message, signature, context),

        AlgorithmId::Kem(_) => Err(wrong_operation(
            "verification requires a signature algorithm",
        )),
        AlgorithmId::Signature(_) => Err(not_implemented(algorithm)),
    }
}
/// Encapsulates a fresh shared secret to `public_key`.
///
/// # Errors
///
/// Encoding, length or algorithm errors for malformed input, or a randomness
/// or backend failure.
pub fn encapsulate(
    algorithm: AlgorithmId,
    public_key: &[u8],
) -> Result<(Vec<u8>, SharedSecretHandle)> {
    match algorithm {
        AlgorithmId::Kem(KemAlgorithm::MlKem768) => {
            let public_key = MlKem768PublicKey::decode(algorithm, public_key)?;
            let (ciphertext, secret) = MlKem768Backend::encapsulate(&public_key)?;
            Ok((
                ciphertext.as_bytes().to_vec(),
                SharedSecretHandle::new(secret),
            ))
        }
        AlgorithmId::Signature(_) => Err(wrong_operation("encapsulation requires a KEM algorithm")),
        AlgorithmId::Kem(_) => Err(not_implemented(algorithm)),
    }
}

/// Recovers the shared secret from `ciphertext`.
///
/// ML-KEM uses implicit rejection: a modified ciphertext of the correct length
/// yields an unrelated secret rather than an error.
///
/// # Errors
///
/// [`ErrorCode::HandleDestroyed`], [`ErrorCode::AlgorithmMismatch`] if the key
/// is not a KEM key, or length and encoding errors for the ciphertext.
pub fn decapsulate(key: &PrivateKeyHandle, ciphertext: &[u8]) -> Result<SharedSecretHandle> {
    match key.material()? {
        KeyMaterial::MlKem768(private) => {
            let ciphertext = MlKem768Ciphertext::decode(key.algorithm(), ciphertext)?;
            let secret = MlKem768Backend::decapsulate(private, &ciphertext)?;
            Ok(SharedSecretHandle::new(secret))
        }
        KeyMaterial::MlDsa65(_)
        | KeyMaterial::MlDsa44(_)
        | KeyMaterial::SlhDsaSha2_128s(_)
        | KeyMaterial::SlhDsaShake128s(_)
        | KeyMaterial::SlhDsaSha2_128f(_)
        | KeyMaterial::SlhDsaShake128f(_)
        | KeyMaterial::SlhDsaSha2_192s(_)
        | KeyMaterial::SlhDsaShake192s(_)
        | KeyMaterial::SlhDsaSha2_192f(_)
        | KeyMaterial::SlhDsaShake192f(_)
        | KeyMaterial::SlhDsaSha2_256s(_)
        | KeyMaterial::SlhDsaShake256s(_)
        | KeyMaterial::SlhDsaSha2_256f(_)
        | KeyMaterial::SlhDsaShake256f(_) => {
            Err(wrong_operation("decapsulation requires a KEM key"))
        }
    }
}

/// Encrypts a private key into a Keystore v1 file.
///
/// # Errors
///
/// [`ErrorCode::HandleDestroyed`], [`ErrorCode::InvalidPassword`] and the
/// other keystore errors.
pub fn seal_private_key(key: &PrivateKeyHandle, password: &[u8]) -> Result<Vec<u8>> {
    let sealed = match key.material()? {
        KeyMaterial::MlDsa65(private) => keystore::seal_private_key(private.as_ref(), password),
        KeyMaterial::MlDsa44(private) => keystore::seal_private_key(private.as_ref(), password),
        KeyMaterial::MlKem768(private) => keystore::seal_private_key(private, password),
        KeyMaterial::SlhDsaSha2_128s(private) => keystore::seal_private_key(private, password),
        KeyMaterial::SlhDsaShake128s(private) => keystore::seal_private_key(private, password),
        KeyMaterial::SlhDsaSha2_128f(private) => keystore::seal_private_key(private, password),
        KeyMaterial::SlhDsaShake128f(private) => keystore::seal_private_key(private, password),
        KeyMaterial::SlhDsaSha2_192s(private) => keystore::seal_private_key(private, password),
        KeyMaterial::SlhDsaShake192s(private) => keystore::seal_private_key(private, password),
        KeyMaterial::SlhDsaSha2_192f(private) => keystore::seal_private_key(private, password),
        KeyMaterial::SlhDsaShake192f(private) => keystore::seal_private_key(private, password),
        KeyMaterial::SlhDsaSha2_256s(private) => keystore::seal_private_key(private, password),
        KeyMaterial::SlhDsaShake256s(private) => keystore::seal_private_key(private, password),
        KeyMaterial::SlhDsaSha2_256f(private) => keystore::seal_private_key(private, password),
        KeyMaterial::SlhDsaShake256f(private) => keystore::seal_private_key(private, password),
    };

    Ok(sealed?)
}

/// Decrypts a Keystore v1 file into a private key handle.
///
/// The algorithm is read from the file header, which is authenticated when the
/// file is decrypted.
///
/// # Errors
///
/// [`ErrorCode::KeystoreAuthenticationFailed`] for a wrong password or a
/// modified file, and the other keystore errors for malformed input.
pub fn open_private_key(encrypted: &[u8], password: &[u8]) -> Result<PrivateKeyHandle> {
    let algorithm = keystore::peek_algorithm(encrypted)?;

    let material = match algorithm {
        AlgorithmId::Signature(SignatureAlgorithm::MlDsa65) => KeyMaterial::MlDsa65(Box::new(
            keystore::open_private_key::<MlDsa65PrivateKey>(encrypted, password)?,
        )),
        AlgorithmId::Signature(SignatureAlgorithm::MlDsa44) => KeyMaterial::MlDsa44(Box::new(
            keystore::open_private_key::<MlDsa44PrivateKey>(encrypted, password)?,
        )),
        AlgorithmId::Kem(KemAlgorithm::MlKem768) => KeyMaterial::MlKem768(
            keystore::open_private_key::<MlKem768PrivateKey>(encrypted, password)?,
        ),
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaSha2_128s) => {
            KeyMaterial::SlhDsaSha2_128s(keystore::open_private_key::<SlhDsaSha2_128sPrivateKey>(
                encrypted, password,
            )?)
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaShake128s) => {
            KeyMaterial::SlhDsaShake128s(keystore::open_private_key::<SlhDsaShake128sPrivateKey>(
                encrypted, password,
            )?)
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaSha2_128f) => {
            KeyMaterial::SlhDsaSha2_128f(keystore::open_private_key::<SlhDsaSha2_128fPrivateKey>(
                encrypted, password,
            )?)
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaShake128f) => {
            KeyMaterial::SlhDsaShake128f(keystore::open_private_key::<SlhDsaShake128fPrivateKey>(
                encrypted, password,
            )?)
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaSha2_192s) => {
            KeyMaterial::SlhDsaSha2_192s(keystore::open_private_key::<SlhDsaSha2_192sPrivateKey>(
                encrypted, password,
            )?)
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaShake192s) => {
            KeyMaterial::SlhDsaShake192s(keystore::open_private_key::<SlhDsaShake192sPrivateKey>(
                encrypted, password,
            )?)
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaSha2_192f) => {
            KeyMaterial::SlhDsaSha2_192f(keystore::open_private_key::<SlhDsaSha2_192fPrivateKey>(
                encrypted, password,
            )?)
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaShake192f) => {
            KeyMaterial::SlhDsaShake192f(keystore::open_private_key::<SlhDsaShake192fPrivateKey>(
                encrypted, password,
            )?)
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaSha2_256s) => {
            KeyMaterial::SlhDsaSha2_256s(keystore::open_private_key::<SlhDsaSha2_256sPrivateKey>(
                encrypted, password,
            )?)
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaShake256s) => {
            KeyMaterial::SlhDsaShake256s(keystore::open_private_key::<SlhDsaShake256sPrivateKey>(
                encrypted, password,
            )?)
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaSha2_256f) => {
            KeyMaterial::SlhDsaSha2_256f(keystore::open_private_key::<SlhDsaSha2_256fPrivateKey>(
                encrypted, password,
            )?)
        }
        AlgorithmId::Signature(SignatureAlgorithm::SlhDsaShake256f) => {
            KeyMaterial::SlhDsaShake256f(keystore::open_private_key::<SlhDsaShake256fPrivateKey>(
                encrypted, password,
            )?)
        }
        AlgorithmId::Signature(_) | AlgorithmId::Kem(_) => {
            return Err(not_implemented(algorithm));
        }
    };

    Ok(PrivateKeyHandle::new(algorithm, material))
}

/// Reads the algorithm declared by a keystore file without decrypting it.
///
/// The result is not authenticated; see [`solqrypt_keystore::peek_algorithm`].
///
/// # Errors
///
/// Keystore format errors.
pub fn peek_keystore_algorithm(encrypted: &[u8]) -> Result<AlgorithmId> {
    Ok(keystore::peek_algorithm(encrypted)?)
}
