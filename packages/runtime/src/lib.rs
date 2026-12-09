//! Runtime-agnostic cryptographic facade for `SolQrypt`.
//!
//! This crate is the **single Rust implementation** behind every language
//! binding. The Node.js addon and the WebAssembly module are thin adapters
//! that only translate between this API and the host runtime; they contain no
//! cryptographic logic of their own. It performs no cryptography itself either:
//! every operation is dispatched to the FIPS 203, FIPS 204 and FIPS 205 backends
//! and to the keystore.
//!
//! # Handles
//!
//! Private keys never leave Rust memory. Callers receive an opaque
//! [`PrivateKeyHandle`] and must call [`PrivateKeyHandle::destroy`] when done
//! (dropping the handle has the same effect). Persisting a key goes through
//! [`seal_private_key`], which produces an encrypted Keystore v1 file.
//!
//! ML-KEM shared secrets are returned as a [`SharedSecretHandle`]. Reading the
//! bytes with [`SharedSecretHandle::expose`] is explicit, and any copy a caller
//! makes from the returned slice is outside the control of this crate.
//!
//! # Zeroization
//!
//! Wiping is best effort. It covers the key material owned by the backends and
//! by [`SecretBytes`](solqrypt_core::SecretBytes). It cannot cover copies made
//! by a host runtime (for example a JavaScript `Uint8Array`), transient values
//! on the stack, swap, or core dumps. In WebAssembly, linear memory is never
//! returned to the operating system.
//!
//! This crate contains no `unsafe` code and performs no I/O.

mod capability;
mod error;
mod handle;
mod operations;

pub use capability::{Capability, capabilities, self_test};
pub use error::{ErrorCode, Result, RuntimeError};
pub use handle::{PrivateKeyHandle, SharedSecretHandle};
pub use operations::{
    decapsulate, encapsulate, generate_key_pair, open_private_key, parse_algorithm,
    peek_keystore_algorithm, seal_private_key, sign, verify,
};
