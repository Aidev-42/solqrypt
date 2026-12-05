//! Solana integration boundary.
//!
//! This crate currently records runtime limits only. It does not build, sign or
//! send transactions, connect to any cluster, or verify anything on-chain.
//! It has no dependency on the Solana SDK yet.

#![no_std]

pub mod limits;
