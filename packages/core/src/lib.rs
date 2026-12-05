//! Core types and interfaces for `SolQrypt`.
//!
//! **This crate contains no cryptographic implementations.** It defines the
//! boundaries that future backends, built on established libraries, must
//! satisfy. Nothing here can generate keys, sign, verify or encapsulate.
//!
//! | Module | Responsibility |
//! |---|---|
//! | [`algorithm`] | Algorithm identification and FIPS parameter sizes |
//! | [`keys`] | Public and private key interfaces |
//! | [`signature`] | Digital signature interface (FIPS 204, FIPS 205) |
//! | [`kem`] | Key-encapsulation interface (FIPS 203) |
//! | [`serialization`] | Byte encoding traits and length validation |
//! | [`secret`] | Container for secret material |
//! | [`error`] | Shared error type |

#![no_std]

extern crate alloc;

pub mod algorithm;
pub mod error;
pub mod kem;
pub mod keys;
pub mod secret;
pub mod serialization;
pub mod signature;

pub use algorithm::{AlgorithmId, KemAlgorithm, SignatureAlgorithm, Standard};
pub use error::{Error, Result};
pub use kem::KeyEncapsulation;
pub use keys::{KeyPair, PrivateKey, PublicKey};
pub use secret::SecretBytes;
pub use serialization::{Decode, Encode, ObjectKind};
pub use signature::{Context, SignatureScheme};
