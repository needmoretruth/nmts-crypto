//! The one Argon2id parameter set for every secret derived from something a person types (STANDARD.md section 1b).
//!
//! A product calls the `argon2` crate itself with these numbers; this module only fixes them, so that NMTS, NMT
//! Account and the games cannot drift apart again. A stored hash carries the parameters it was made with (the PHC
//! string), so a product moving up verifies an old hash with its own numbers and rehashes with these at the next
//! successful sign-in, with nothing asked of the person.

/// Memory, in KiB: 64 MiB (RFC 9106 section 4, second recommended option).
pub const ARGON2ID_MEMORY_KIB: u32 = 64 * 1024;
/// Passes over that memory.
pub const ARGON2ID_PASSES: u32 = 3;
/// Lanes. One, because a browser's WebAssembly runs one thread; the work per hash is the same as four lanes.
pub const ARGON2ID_LANES: u32 = 1;
/// Output length in bytes (a 256-bit key or verifier).
pub const ARGON2ID_OUTPUT_LEN: usize = 32;
/// Salt length in bytes, from the operating system's generator, one per secret.
pub const ARGON2ID_SALT_LEN: usize = 16;
