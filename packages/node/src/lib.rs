//! Node.js native addon for `SolQrypt`.
//!
//! This crate is a thin adapter. Every operation is a call into
//! [`solqrypt_runtime`], which holds the one shared implementation; nothing
//! here performs cryptography, parses key material or makes security decisions.
//!
//! # Errors
//!
//! Every failure is thrown as a JavaScript `Error` whose message starts with
//! the stable code of [`solqrypt_runtime::ErrorCode`], followed by a colon and
//! a space (for example `VERIFICATION_FAILED: signature verification failed`).
//! The TypeScript SDK converts these into `SolQryptError`. Messages contain no
//! key material, passwords or caller input.
//!
//! # Secrets
//!
//! Private keys and shared secrets live in Rust-owned memory behind opaque
//! classes. Passwords are copied into a wiped buffer for the duration of the
//! call. Bytes returned to JavaScript are copies that Rust can no longer wipe.

// The items of this crate are called from JavaScript, never from Rust:
// * Node-API arguments are owned values by design, because `#[napi]` generates the
//   conversion code and cannot accept references for most types.
// * `#[must_use]` has no meaning across the JavaScript boundary.
// * Failure modes are described once in the crate documentation, because every
//   function throws the same coded errors.
#![allow(
    clippy::needless_pass_by_value,
    clippy::must_use_candidate,
    clippy::missing_errors_doc
)]

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use napi::bindgen_prelude::{AsyncTask, Buffer, BufferSlice, Uint8Array};
use napi::{Env, Error, Result, Status, Task};
use napi_derive::napi;
use solqrypt_runtime as runtime;
use zeroize::Zeroizing;

// IMPORTANT: every `#[napi]` function must be written with a return type whose last
// path segment is literally `Result` (as imported above). The macro recognises
// fallible functions by that name only; behind a type alias such as `type R<T> =
// napi::Result<T>` it would not throw, and would hand the error object back to
// JavaScript as an ordinary return value. `sdk/typescript/test` checks that failures
// really throw.

fn js_error(error: &runtime::RuntimeError) -> Error {
    Error::new(
        Status::GenericFailure,
        format!("{}: {}", error.code(), error.message()),
    )
}

fn parse_algorithm(name: &str) -> Result<solqrypt_core::AlgorithmId> {
    runtime::parse_algorithm(name).map_err(|error| js_error(&error))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A poisoned lock only means another thread panicked while holding it.
    // Handles stay safe to use or destroy, so recover instead of failing.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// An opaque private key held in Rust memory.
#[napi]
#[derive(Debug)]
pub struct NativePrivateKey {
    handle: Arc<Mutex<runtime::PrivateKeyHandle>>,
}

#[napi]
impl NativePrivateKey {
    /// Canonical name of the key's algorithm.
    #[napi(getter)]
    pub fn algorithm(&self) -> String {
        lock(&self.handle).algorithm().name().to_owned()
    }

    /// Whether the key has been destroyed.
    #[napi(getter)]
    pub fn is_destroyed(&self) -> bool {
        lock(&self.handle).is_destroyed()
    }

    /// Wipes and releases the key. Safe to call more than once.
    ///
    /// If a keystore operation on this key is still running, this waits for it
    /// to finish.
    #[napi]
    pub fn destroy(&self) {
        lock(&self.handle).destroy();
    }

    /// Signs a message under a context of at most 255 bytes.
    #[napi]
    pub fn sign(&self, message: Uint8Array, context: Uint8Array) -> Result<Buffer> {
        let signature = runtime::sign(&lock(&self.handle), &message, &context)
            .map_err(|error| js_error(&error))?;
        Ok(Buffer::from(signature))
    }

    /// Recovers the shared secret from a KEM ciphertext.
    #[napi]
    pub fn decapsulate(&self, ciphertext: Uint8Array) -> Result<NativeSharedSecret> {
        let handle = runtime::decapsulate(&lock(&self.handle), &ciphertext)
            .map_err(|error| js_error(&error))?;
        Ok(NativeSharedSecret { handle })
    }

    /// Encrypts the key into a Keystore v1 file on a worker thread.
    #[napi]
    pub fn seal(&self, password: Uint8Array) -> AsyncTask<SealTask> {
        AsyncTask::new(SealTask {
            handle: Arc::clone(&self.handle),
            password: Zeroizing::new(password.to_vec()),
        })
    }
}

/// An opaque KEM shared secret held in Rust memory.
#[napi]
#[derive(Debug)]
pub struct NativeSharedSecret {
    handle: runtime::SharedSecretHandle,
}

#[napi]
impl NativeSharedSecret {
    /// Whether the secret has been destroyed.
    #[napi(getter)]
    pub fn is_destroyed(&self) -> bool {
        self.handle.is_destroyed()
    }

    /// Returns a copy of the secret bytes.
    ///
    /// The copy lives in memory managed by JavaScript and cannot be wiped by Rust.
    #[napi]
    pub fn expose<'env>(&self, env: &'env Env) -> Result<BufferSlice<'env>> {
        let bytes = self.handle.expose().map_err(|error| js_error(&error))?;
        BufferSlice::copy_from(env, bytes)
    }

    /// Wipes and releases the secret. Safe to call more than once.
    #[napi]
    pub fn destroy(&mut self) {
        self.handle.destroy();
    }
}

/// A freshly generated key pair.
#[napi]
#[derive(Debug)]
pub struct NativeKeyPair {
    public_key: Vec<u8>,
    private_key: Option<runtime::PrivateKeyHandle>,
}

#[napi]
impl NativeKeyPair {
    /// The encoded public key.
    #[napi(getter)]
    pub fn public_key(&self) -> Buffer {
        Buffer::from(self.public_key.clone())
    }

    /// Moves the private key out. It can be taken only once.
    #[napi]
    pub fn take_private_key(&mut self) -> Result<NativePrivateKey> {
        let handle = self.private_key.take().ok_or_else(|| {
            Error::new(
                Status::GenericFailure,
                "HANDLE_DESTROYED: the private key was already taken",
            )
        })?;

        Ok(NativePrivateKey {
            handle: Arc::new(Mutex::new(handle)),
        })
    }
}

/// The result of a KEM encapsulation.
#[napi]
#[derive(Debug)]
pub struct NativeEncapsulation {
    ciphertext: Vec<u8>,
    shared_secret: Option<runtime::SharedSecretHandle>,
}

#[napi]
impl NativeEncapsulation {
    /// The encoded ciphertext.
    #[napi(getter)]
    pub fn ciphertext(&self) -> Buffer {
        Buffer::from(self.ciphertext.clone())
    }

    /// Moves the shared secret out. It can be taken only once.
    #[napi]
    pub fn take_shared_secret(&mut self) -> Result<NativeSharedSecret> {
        let handle = self.shared_secret.take().ok_or_else(|| {
            Error::new(
                Status::GenericFailure,
                "HANDLE_DESTROYED: the shared secret was already taken",
            )
        })?;

        Ok(NativeSharedSecret { handle })
    }
}

/// Keystore encryption on a worker thread.
pub struct SealTask {
    handle: Arc<Mutex<runtime::PrivateKeyHandle>>,
    password: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for SealTask {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SealTask")
            .field("password", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl Task for SealTask {
    type Output = Vec<u8>;
    type JsValue = Buffer;

    fn compute(&mut self) -> Result<Self::Output> {
        runtime::seal_private_key(&lock(&self.handle), &self.password)
            .map_err(|error| js_error(&error))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(Buffer::from(output))
    }
}

/// Keystore decryption on a worker thread.
pub struct OpenTask {
    encrypted: Vec<u8>,
    password: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for OpenTask {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OpenTask")
            .field("password", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl Task for OpenTask {
    type Output = runtime::PrivateKeyHandle;
    type JsValue = NativePrivateKey;

    fn compute(&mut self) -> Result<Self::Output> {
        runtime::open_private_key(&self.encrypted, &self.password).map_err(|error| js_error(&error))
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
        Ok(NativePrivateKey {
            handle: Arc::new(Mutex::new(output)),
        })
    }
}

/// Availability of one algorithm in this build.
#[napi(object)]
#[derive(Debug)]
pub struct NativeCapability {
    /// Canonical algorithm name.
    pub algorithm: String,
    /// Whether a cryptographic backend is linked into this addon.
    pub linked: bool,
}

/// Lists every known algorithm and whether it is linked into this addon.
#[napi]
pub fn capabilities() -> Vec<NativeCapability> {
    runtime::capabilities()
        .into_iter()
        .map(|capability| NativeCapability {
            algorithm: capability.algorithm.name().to_owned(),
            linked: capability.linked,
        })
        .collect()
}

/// Runs a real keygen, sign/verify or encapsulate/decapsulate round trip.
#[napi]
pub fn self_test(algorithm: String) -> Result<()> {
    let algorithm = parse_algorithm(&algorithm)?;
    runtime::self_test(algorithm).map_err(|error| js_error(&error))
}

/// Generates a key pair.
#[napi]
pub fn generate_key_pair(algorithm: String) -> Result<NativeKeyPair> {
    let algorithm = parse_algorithm(&algorithm)?;
    let (public_key, private_key) =
        runtime::generate_key_pair(algorithm).map_err(|error| js_error(&error))?;

    Ok(NativeKeyPair {
        public_key,
        private_key: Some(private_key),
    })
}

/// Verifies a signature. Throws `VERIFICATION_FAILED` if it is not valid.
#[napi]
pub fn verify(
    algorithm: String,
    public_key: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array,
    context: Uint8Array,
) -> Result<()> {
    let algorithm = parse_algorithm(&algorithm)?;
    runtime::verify(algorithm, &public_key, &message, &signature, &context)
        .map_err(|error| js_error(&error))
}

/// Encapsulates a fresh shared secret to a public key.
#[napi]
pub fn encapsulate(algorithm: String, public_key: Uint8Array) -> Result<NativeEncapsulation> {
    let algorithm = parse_algorithm(&algorithm)?;
    let (ciphertext, shared_secret) =
        runtime::encapsulate(algorithm, &public_key).map_err(|error| js_error(&error))?;

    Ok(NativeEncapsulation {
        ciphertext,
        shared_secret: Some(shared_secret),
    })
}

/// Decrypts a Keystore v1 file on a worker thread.
#[napi]
pub fn open_private_key(encrypted: Uint8Array, password: Uint8Array) -> AsyncTask<OpenTask> {
    AsyncTask::new(OpenTask {
        encrypted: encrypted.to_vec(),
        password: Zeroizing::new(password.to_vec()),
    })
}

/// Reads the algorithm a keystore file declares, without decrypting it.
#[napi]
pub fn peek_keystore_algorithm(encrypted: Uint8Array) -> Result<String> {
    runtime::peek_keystore_algorithm(&encrypted)
        .map(|algorithm| algorithm.name().to_owned())
        .map_err(|error| js_error(&error))
}

/// Version of this addon, which must match the TypeScript SDK package version.
#[napi]
pub fn native_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}
