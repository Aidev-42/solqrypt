//! What this build can do, and a check that it does it.

use solqrypt_backend_fips203::MlKem768Backend;
use solqrypt_backend_fips204::{MlDsa44, MlDsa65};
use solqrypt_backend_fips205::{
    SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaSha2_192f, SlhDsaSha2_192s, SlhDsaSha2_256f,
    SlhDsaSha2_256s, SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s,
    SlhDsaShake256f, SlhDsaShake256s,
};
use solqrypt_core::{AlgorithmId, KeyEncapsulation, SignatureScheme};

use crate::error::{ErrorCode, Result, RuntimeError};
use crate::operations::{
    decapsulate, encapsulate, generate_key_pair, not_implemented, sign, verify,
};

/// Availability of one algorithm in this build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capability {
    /// The algorithm.
    pub algorithm: AlgorithmId,
    /// Whether a cryptographic backend for it is linked into this build.
    ///
    /// This says nothing about whether the host can actually run it; use
    /// [`self_test`] for that.
    pub linked: bool,
}

fn is_linked(algorithm: AlgorithmId) -> bool {
    match algorithm {
        AlgorithmId::Signature(signature) => {
            signature == <MlDsa65 as SignatureScheme>::ALGORITHM
                || signature == <MlDsa44 as SignatureScheme>::ALGORITHM
                || signature == <SlhDsaSha2_128s as SignatureScheme>::ALGORITHM
                || signature == <SlhDsaShake128s as SignatureScheme>::ALGORITHM
                || signature == <SlhDsaSha2_128f as SignatureScheme>::ALGORITHM
                || signature == <SlhDsaShake128f as SignatureScheme>::ALGORITHM
                || signature == <SlhDsaSha2_192s as SignatureScheme>::ALGORITHM
                || signature == <SlhDsaShake192s as SignatureScheme>::ALGORITHM
                || signature == <SlhDsaSha2_192f as SignatureScheme>::ALGORITHM
                || signature == <SlhDsaShake192f as SignatureScheme>::ALGORITHM
                || signature == <SlhDsaSha2_256s as SignatureScheme>::ALGORITHM
                || signature == <SlhDsaShake256s as SignatureScheme>::ALGORITHM
                || signature == <SlhDsaSha2_256f as SignatureScheme>::ALGORITHM
                || signature == <SlhDsaShake256f as SignatureScheme>::ALGORITHM
        }
        AlgorithmId::Kem(kem) => kem == <MlKem768Backend as KeyEncapsulation>::ALGORITHM,
    }
}

/// Lists every algorithm known to `SolQrypt` and whether it is linked.
#[must_use]
pub fn capabilities() -> Vec<Capability> {
    AlgorithmId::all()
        .map(|algorithm| Capability {
            algorithm,
            linked: is_linked(algorithm),
        })
        .collect()
}

fn self_test_failure(message: &str) -> RuntimeError {
    RuntimeError::new(ErrorCode::Backend, message)
}

/// Runs a real round trip through the backend to prove it works on this host.
///
/// For a signature algorithm it generates a key, signs, verifies, and checks
/// that a modified message is rejected. For a KEM it generates a key,
/// encapsulates, decapsulates and checks that both secrets match. Nothing is
/// simulated: the check uses the same code and the same randomness source as
/// production calls, so it also detects a missing source of randomness.
///
/// # Errors
///
/// [`ErrorCode::AlgorithmNotImplemented`] if the algorithm is not linked, the
/// underlying error if an operation fails, or [`ErrorCode::Backend`] if the
/// results are inconsistent.
pub fn self_test(algorithm: AlgorithmId) -> Result<()> {
    if !is_linked(algorithm) {
        return Err(not_implemented(algorithm));
    }

    let (public_key, mut private_key) = generate_key_pair(algorithm)?;

    let outcome = match algorithm {
        AlgorithmId::Signature(_) => {
            let message = b"SolQrypt self-test";
            sign(&private_key, message, b"").and_then(|signature| {
                verify(algorithm, &public_key, message, &signature, b"")?;

                match verify(
                    algorithm,
                    &public_key,
                    b"SolQrypt self-test!",
                    &signature,
                    b"",
                ) {
                    Err(error) if error.code() == ErrorCode::VerificationFailed => Ok(()),
                    _ => Err(self_test_failure("a modified message was not rejected")),
                }
            })
        }
        AlgorithmId::Kem(_) => {
            encapsulate(algorithm, &public_key).and_then(|(ciphertext, sent)| {
                let received = decapsulate(&private_key, &ciphertext)?;
                if sent.expose()? == received.expose()? {
                    Ok(())
                } else {
                    Err(self_test_failure("the shared secrets do not match"))
                }
            })
        }
    };

    private_key.destroy();
    outcome
}
