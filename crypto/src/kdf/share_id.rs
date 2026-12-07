//! Share identities: the seeds behind every public code an account publishes (NCF-4 §5.1).
//!
//! Every identity, number 0 included, hangs off one parent that hangs off the account PRK, the
//! shape the wallets have (§1.3):
//!
//! ```text
//! shareIdRoot        = HKDF-Expand(PRK, "nmts/v3/share-id-root", 32)
//! R(N)               = HKDF-Expand(shareIdRoot, "nmts/v4/share-id/" || dec(N), 32)   // N >= 0
//! shareKemSeed(N)    = HKDF-Expand(R(N), "nmts/v4/share-kem",  32)
//! shareAuthSecret(N) = HKDF-Expand(R(N), "nmts/v4/share-auth", 32)
//! shareSigSeed(N)    = HKDF-Expand(R(N), "nmts/v4/share-sig",  32)
//! ```
//!
//! The parent is the value a browser keeps. It does not keep `PRK` after sign-in, and a person
//! makes a new public code whenever they like, long after the NMTS key was typed, so the next
//! number must come from something already in memory. Held alone, `shareIdRoot` grants share
//! identities and nothing else: not `dataKey`, not a wallet, not the login proof. `R(N)` held alone
//! grants identity `N` only, because HKDF-Expand is one-way.
//!
//! The parent keeps its NCF-3 label because it is part of the §1 derivation chain and changing it
//! would change nothing else. The NCF-3 per-identity labels are retired with NCF-3 sharing and are
//! listed in NCF-3 §2.4 so no future label reuses them.

use core::fmt;

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::kdf::{SHARE_AUTH_SECRET_LEN, SHARE_KEM_SEED_LEN, SHARE_SIG_SEED_LEN};

/// HKDF `info` label for the parent of every share identity. It hangs off the account PRK for the
/// reason the wallet root does: held alone it yields share identities and nothing else.
pub const INFO_SHARE_ID_ROOT: &[u8] = b"nmts/v3/share-id-root";

/// HKDF `info` prefix for the root of identity `N`: the full label is `nmts/v4/share-id/N` with `N`
/// in decimal ASCII, no padding, the wallets' rule. It covers every number including 0, so one rule
/// serves all and the browser needs nothing beyond the parent it already keeps.
pub const INFO_SHARE_ID_PREFIX: &str = "nmts/v4/share-id/";
/// The MLKEM1024-P384 seed under `R(N)`.
pub const INFO_SHARE_KEM: &[u8] = b"nmts/v4/share-kem";
/// The X25519 sender-authentication scalar under `R(N)`.
pub const INFO_SHARE_AUTH: &[u8] = b"nmts/v4/share-auth";
/// The composite signing seed (ML-DSA-87 and SLH-DSA-SHA2-256s, kit `sig`) under `R(N)`.
pub const INFO_SHARE_SIG: &[u8] = b"nmts/v4/share-sig";

/// Byte length of `shareIdRoot`, and of every identity root `R(N)`.
pub const SHARE_ID_ROOT_LEN: usize = 32;

/// The three secrets of one share identity: what [`crate::share::public_key_at`] builds a bundle
/// from and what [`crate::share::unwrap_as`] opens with. Zeroized on drop.
pub struct ShareSeeds {
    /// The MLKEM1024-P384 decapsulation-key seed.
    pub kem: Zeroizing<[u8; SHARE_KEM_SEED_LEN]>,
    /// The X25519 sender-authentication scalar.
    pub auth: Zeroizing<[u8; SHARE_AUTH_SECRET_LEN]>,
    /// The composite signing seed. Its verification key, with the identity's number, is the root
    /// the address fingerprints.
    pub sig: Zeroizing<[u8; SHARE_SIG_SEED_LEN]>,
}

impl fmt::Debug for ShareSeeds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareSeeds")
            .field("kem", &"<redacted>")
            .field("auth", &"<redacted>")
            .field("sig", &"<redacted>")
            .finish()
    }
}

/// The three seeds of share identity number `index`, any number including 0, from the 32-byte
/// `shareIdRoot`.
pub fn share_seeds_from_root(share_id_root: &[u8; SHARE_ID_ROOT_LEN], index: u32) -> ShareSeeds {
    let info = format!("{INFO_SHARE_ID_PREFIX}{index}");
    // from_prk cannot fail for a 32-byte PRK, and expand cannot fail for a 32-byte output.
    let parent = Hkdf::<Sha256>::from_prk(share_id_root).expect("share-id root is 32 bytes");
    let mut sub_root = Zeroizing::new([0u8; SHARE_ID_ROOT_LEN]);
    parent
        .expand(info.as_bytes(), &mut *sub_root)
        .expect("HKDF expand length within bounds");
    let hk = Hkdf::<Sha256>::from_prk(&*sub_root).expect("an identity root is 32 bytes");
    let mut seeds = ShareSeeds {
        kem: Zeroizing::new([0u8; SHARE_KEM_SEED_LEN]),
        auth: Zeroizing::new([0u8; SHARE_AUTH_SECRET_LEN]),
        sig: Zeroizing::new([0u8; SHARE_SIG_SEED_LEN]),
    };
    hk.expand(INFO_SHARE_KEM, &mut *seeds.kem)
        .expect("HKDF expand length within bounds");
    hk.expand(INFO_SHARE_AUTH, &mut *seeds.auth)
        .expect("HKDF expand length within bounds");
    hk.expand(INFO_SHARE_SIG, &mut *seeds.sig)
        .expect("HKDF expand length within bounds");
    seeds
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codes::ACCOUNT_CODE_BYTES;
    use crate::kdf::derive_from_bytes;

    #[test]
    fn identities_are_unrelated_to_each_other_and_follow_the_documented_labels() {
        let k = derive_from_bytes(&[9u8; ACCOUNT_CODE_BYTES]).expect("derivation");
        let all: Vec<ShareSeeds> = [0u32, 1, 2, 10]
            .iter()
            .map(|&i| share_seeds_from_root(&k.share_id_root, i))
            .collect();
        for (i, a) in all.iter().enumerate() {
            for b in all.iter().skip(i + 1) {
                assert_ne!(*a.kem, *b.kem);
                assert_ne!(*a.auth, *b.auth);
                assert_ne!(*a.sig, *b.sig);
            }
            // Three labels under one root give three different values.
            assert_ne!(*a.kem, *a.auth);
            assert_ne!(*a.auth, *a.sig);
        }

        // An independent HKDF over the documented labels: R(0), then the signing seed under it.
        let parent = Hkdf::<Sha256>::from_prk(&k.share_id_root[..]).expect("32 bytes");
        let mut r0 = [0u8; 32];
        parent
            .expand(b"nmts/v4/share-id/0", &mut r0)
            .expect("expand");
        let mut sig0 = [0u8; 32];
        Hkdf::<Sha256>::from_prk(&r0)
            .expect("32 bytes")
            .expand(b"nmts/v4/share-sig", &mut sig0)
            .expect("expand");
        assert_eq!(*all[0].sig, sig0);
    }
}
