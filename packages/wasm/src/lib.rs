//! WebAssembly module for `SolQrypt`.
//!
//! This crate is a thin adapter. Every operation is a call into
//! [`solqrypt_runtime`], which holds the one shared implementation; nothing
//! here performs cryptography, parses key material or makes security decisions.
//! It mirrors the Node.js addon (`packages/node`) function for function.
//!
//! # Errors
//!
//! Every failure is thrown as a JavaScript `Error` whose message starts with
//! the stable code of [`solqrypt_runtime::ErrorCode`], followed by a colon and
//! a space (for example `VERIFICATION_FAILED: signature verification failed`).
//! The TypeScript SDK converts these into `SolQryptError`. Messages contain no
//! key material, passwords or caller input.
//!
//! # Secrets and memory
//!
//! Private keys and shared secrets live in Rust-owned memory behind opaque
//! classes. Passwords are taken as owned vectors and wiped when the call ends,
//! because a borrowed slice would leave an unwiped copy in linear memory.
//!
//! WebAssembly linear memory is never returned to the host and cannot be wiped
//! from JavaScript. Wiping covers the key material owned by the backends and by
//! the runtime; it does not cover transient values inside the module, copies
//! made by JavaScript, or the garbage collector.

// The items of this crate are called from JavaScript, never from Rust:
// * wasm-bindgen arguments are owned values by design.
// * `#[must_use]` has no meaning across the JavaScript boundary.
// * Failure modes are described once in the crate documentation, because every
//   function throws the same coded errors.
#![allow(
    clippy::needless_pass_by_value,
    clippy::must_use_candidate,
    clippy::missing_errors_doc
)]

use js_sys::{Array, Object, Reflect, Uint8Array};
use solqrypt_runtime as runtime;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

fn js_error(error: &runtime::RuntimeError) -> JsError {
    JsError::new(&format!("{}: {}", error.code(), error.message()))
}

fn parse_algorithm(name: &str) -> Result<solqrypt_core::AlgorithmId, JsError> {
    runtime::parse_algorithm(name).map_err(|error| js_error(&error))
}

fn to_uint8_array(bytes: &[u8]) -> Uint8Array {
    Uint8Array::from(bytes)
}

/// An opaque private key held in WebAssembly memory.
#[wasm_bindgen(js_name = WasmPrivateKey)]
#[derive(Debug)]
pub struct WasmPrivateKey {
    handle: runtime::PrivateKeyHandle,
}

#[wasm_bindgen(js_class = WasmPrivateKey)]
impl WasmPrivateKey {
    /// Canonical name of the key's algorithm.
    #[wasm_bindgen(getter)]
    pub fn algorithm(&self) -> String {
        self.handle.algorithm().name().to_owned()
    }

    /// Whether the key has been destroyed.
    #[wasm_bindgen(getter, js_name = isDestroyed)]
    pub fn is_destroyed(&self) -> bool {
        self.handle.is_destroyed()
    }

    /// Wipes and releases the key. Safe to call more than once.
    pub fn destroy(&mut self) {
        self.handle.destroy();
    }

    /// Signs a message under a context of at most 255 bytes.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Uint8Array, JsError> {
        runtime::sign(&self.handle, message, context)
            .map(|signature| to_uint8_array(&signature))
            .map_err(|error| js_error(&error))
    }

    /// Recovers the shared secret from a KEM ciphertext.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<WasmSharedSecret, JsError> {
        runtime::decapsulate(&self.handle, ciphertext)
            .map(|handle| WasmSharedSecret { handle })
            .map_err(|error| js_error(&error))
    }

    /// Encrypts the key into a Keystore v1 file.
    ///
    /// Argon2id takes a noticeable amount of time and memory (64 MiB) and runs on
    /// the calling thread: call this from a Web Worker to keep a page responsive.
    pub fn seal(&self, password: Vec<u8>) -> Result<Uint8Array, JsError> {
        let password = Zeroizing::new(password);
        runtime::seal_private_key(&self.handle, &password)
            .map(|encrypted| to_uint8_array(&encrypted))
            .map_err(|error| js_error(&error))
    }
}

/// An opaque KEM shared secret held in WebAssembly memory.
#[wasm_bindgen(js_name = WasmSharedSecret)]
#[derive(Debug)]
pub struct WasmSharedSecret {
    handle: runtime::SharedSecretHandle,
}

#[wasm_bindgen(js_class = WasmSharedSecret)]
impl WasmSharedSecret {
    /// Whether the secret has been destroyed.
    #[wasm_bindgen(getter, js_name = isDestroyed)]
    pub fn is_destroyed(&self) -> bool {
        self.handle.is_destroyed()
    }

    /// Returns a copy of the secret bytes.
    ///
    /// The copy is made straight from the secret into a JavaScript array, with no
    /// intermediate buffer in WebAssembly memory. It lives in memory managed by
    /// JavaScript and cannot be wiped by Rust.
    pub fn expose(&self) -> Result<Uint8Array, JsError> {
        self.handle
            .expose()
            .map(to_uint8_array)
            .map_err(|error| js_error(&error))
    }

    /// Wipes and releases the secret. Safe to call more than once.
    pub fn destroy(&mut self) {
        self.handle.destroy();
    }
}

/// A freshly generated key pair.
#[wasm_bindgen(js_name = WasmKeyPair)]
#[derive(Debug)]
pub struct WasmKeyPair {
    public_key: Vec<u8>,
    private_key: Option<runtime::PrivateKeyHandle>,
}

#[wasm_bindgen(js_class = WasmKeyPair)]
impl WasmKeyPair {
    /// The encoded public key.
    #[wasm_bindgen(getter, js_name = publicKey)]
    pub fn public_key(&self) -> Uint8Array {
        to_uint8_array(&self.public_key)
    }

    /// Moves the private key out. It can be taken only once.
    #[wasm_bindgen(js_name = takePrivateKey)]
    pub fn take_private_key(&mut self) -> Result<WasmPrivateKey, JsError> {
        self.private_key
            .take()
            .map(|handle| WasmPrivateKey { handle })
            .ok_or_else(|| JsError::new("HANDLE_DESTROYED: the private key was already taken"))
    }
}

/// The result of a KEM encapsulation.
#[wasm_bindgen(js_name = WasmEncapsulation)]
#[derive(Debug)]
pub struct WasmEncapsulation {
    ciphertext: Vec<u8>,
    shared_secret: Option<runtime::SharedSecretHandle>,
}

#[wasm_bindgen(js_class = WasmEncapsulation)]
impl WasmEncapsulation {
    /// The encoded ciphertext.
    #[wasm_bindgen(getter)]
    pub fn ciphertext(&self) -> Uint8Array {
        to_uint8_array(&self.ciphertext)
    }

    /// Moves the shared secret out. It can be taken only once.
    #[wasm_bindgen(js_name = takeSharedSecret)]
    pub fn take_shared_secret(&mut self) -> Result<WasmSharedSecret, JsError> {
        self.shared_secret
            .take()
            .map(|handle| WasmSharedSecret { handle })
            .ok_or_else(|| JsError::new("HANDLE_DESTROYED: the shared secret was already taken"))
    }
}

/// Lists every known algorithm and whether it is linked into this module.
///
/// Returns an array of `{ algorithm: string, linked: boolean }` objects.
#[wasm_bindgen]
pub fn capabilities() -> Result<Array, JsValue> {
    let list = Array::new();

    for capability in runtime::capabilities() {
        let entry = Object::new();
        Reflect::set(
            &entry,
            &JsValue::from_str("algorithm"),
            &JsValue::from_str(capability.algorithm.name()),
        )?;
        Reflect::set(
            &entry,
            &JsValue::from_str("linked"),
            &JsValue::from_bool(capability.linked),
        )?;
        list.push(&entry);
    }

    Ok(list)
}

/// Runs a real keygen, sign/verify or encapsulate/decapsulate round trip.
#[wasm_bindgen(js_name = selfTest)]
pub fn self_test(algorithm: &str) -> Result<(), JsError> {
    let algorithm = parse_algorithm(algorithm)?;
    runtime::self_test(algorithm).map_err(|error| js_error(&error))
}

/// Generates a key pair.
#[wasm_bindgen(js_name = generateKeyPair)]
pub fn generate_key_pair(algorithm: &str) -> Result<WasmKeyPair, JsError> {
    let algorithm = parse_algorithm(algorithm)?;
    let (public_key, private_key) =
        runtime::generate_key_pair(algorithm).map_err(|error| js_error(&error))?;

    Ok(WasmKeyPair {
        public_key,
        private_key: Some(private_key),
    })
}

/// Verifies a signature. Throws `VERIFICATION_FAILED` if it is not valid.
#[wasm_bindgen]
pub fn verify(
    algorithm: &str,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), JsError> {
    let algorithm = parse_algorithm(algorithm)?;
    runtime::verify(algorithm, public_key, message, signature, context)
        .map_err(|error| js_error(&error))
}

/// Encapsulates a fresh shared secret to a public key.
#[wasm_bindgen]
pub fn encapsulate(algorithm: &str, public_key: &[u8]) -> Result<WasmEncapsulation, JsError> {
    let algorithm = parse_algorithm(algorithm)?;
    let (ciphertext, shared_secret) =
        runtime::encapsulate(algorithm, public_key).map_err(|error| js_error(&error))?;

    Ok(WasmEncapsulation {
        ciphertext,
        shared_secret: Some(shared_secret),
    })
}

/// Decrypts a Keystore v1 file.
///
/// Argon2id takes a noticeable amount of time and memory (64 MiB) and runs on
/// the calling thread: call this from a Web Worker to keep a page responsive.
#[wasm_bindgen(js_name = openPrivateKey)]
pub fn open_private_key(encrypted: &[u8], password: Vec<u8>) -> Result<WasmPrivateKey, JsError> {
    let password = Zeroizing::new(password);
    runtime::open_private_key(encrypted, &password)
        .map(|handle| WasmPrivateKey { handle })
        .map_err(|error| js_error(&error))
}

/// Reads the algorithm a keystore file declares, without decrypting it.
#[wasm_bindgen(js_name = peekKeystoreAlgorithm)]
pub fn peek_keystore_algorithm(encrypted: &[u8]) -> Result<String, JsError> {
    runtime::peek_keystore_algorithm(encrypted)
        .map(|algorithm| algorithm.name().to_owned())
        .map_err(|error| js_error(&error))
}

/// Version of this module, which must match the TypeScript SDK package version.
#[wasm_bindgen(js_name = wasmVersion)]
pub fn wasm_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}
