//! The NMT ecosystem's cryptography standard, as code (STANDARD.md is the same standard in words).
//!
//! Two parts need code of their own because they are compositions of standard primitives:
//! - [`kem`]: MLKEM1024-P384, the CFRG hybrid KEM, for every key exchange.
//! - [`sig`]: ML-DSA-87 and SLH-DSA-SHA2-256s together, for every long-lived identity key.
//!
//! [`password`] fixes the one Argon2id parameter set. The rest of the standard (hash, MAC, KDF, AEAD, randomness)
//! names a primitive and a library and needs no wrapper; STANDARD.md lists them. A product upgrades by taking a newer copy of this crate.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod kem;
pub mod password;
pub mod sig;

/// The standard's version. A product records which version a stored key or message was made under, so a later
/// version can add a primitive without making an old one unreadable.
pub const STANDARD_VERSION: u32 = 1;
