//! MLKEM1024-P384: the ecosystem's key encapsulation (STANDARD.md, "Key exchange").
//!
//! This is the CFRG instance of that name, exactly as draft-irtf-cfrg-concrete-hybrid-kems (section
//! "MLKEM1024-P384") defines it on the CG framework of draft-irtf-cfrg-hybrid-kems: ML-KEM-1024 (FIPS 203) and the
//! P-384 group, a 32-byte seed expanded with SHAKE-256, and the C2PRI combiner
//! `SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384")`. Nothing here is our own design: the expansion, the
//! scalar sampling, the order of the bytes and the label are the draft's, and `tests/kem.rs` holds this code to the
//! draft's published vectors byte for byte. The primitives themselves are RustCrypto's (`ml-kem`, `p384`, `sha3`).
//!
//! Sizes: seed (the private key) 32, encapsulation key 1665 (1568 + 97), ciphertext 1665 (1568 + 97), secret 32.

use ml_kem::{
    kem::{Decapsulate, KeyExport},
    DecapsulationKey as PqDecapsulationKey, EncapsulationKey as PqEncapsulationKey, MlKem1024, B32,
};
use p384::{
    elliptic_curve::{
        ecdh,
        sec1::{FromSec1Point, Sec1Point, ToSec1Point},
        NonZeroScalar,
    },
    AffinePoint, NistP384, ProjectivePoint,
};
use sha3::{
    digest::{Digest, ExtendableOutput, Update, XofReader},
    Sha3_256, Shake256,
};
use zeroize::{Zeroize, Zeroizing};

/// The private key: one 32-byte seed, from which both halves are derived (the draft's "shared seed" key form).
pub const SEED_LEN: usize = 32;
/// ML-KEM-1024 encapsulation key.
pub const PQ_EK_LEN: usize = 1568;
/// ML-KEM-1024 ciphertext.
pub const PQ_CT_LEN: usize = 1568;
/// An uncompressed SEC1 P-384 point (`0x04 || x || y`).
pub const T_ELEMENT_LEN: usize = 97;
/// Encapsulation (public) key: `ek_PQ || ek_T`.
pub const ENCAPSULATION_KEY_LEN: usize = PQ_EK_LEN + T_ELEMENT_LEN;
/// Ciphertext: `ct_PQ || ct_T`.
pub const CIPHERTEXT_LEN: usize = PQ_CT_LEN + T_ELEMENT_LEN;
/// Shared secret.
pub const SHARED_SECRET_LEN: usize = 32;
/// The randomness one encapsulation consumes: the ML-KEM message `m` (32) then the P-384 ephemeral seed (48).
pub const ENCAPS_RANDOMNESS_LEN: usize = 32 + T_SEED_LEN;

const PQ_SEED_LEN: usize = 64;
const T_SEED_LEN: usize = 48;
const LABEL: &[u8] = b"MLKEM1024-P384";

/// Why an operation refused. Deliberately coarse: a caller learns "not a key" or "not a ciphertext", nothing finer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KemError {
    /// The encapsulation key is not 1665 bytes, its ML-KEM half fails the FIPS 203 modulus check, or its P-384 half
    /// is not an uncompressed point on the curve.
    BadEncapsulationKey,
    /// The ciphertext is not 1665 bytes or its P-384 half is not an uncompressed point on the curve.
    BadCiphertext,
    /// The operating system gave no randomness.
    Randomness,
    /// The seed expanded to a P-384 scalar that is zero or not below the group order (probability below 2^-192).
    Rejected,
}

/// The decapsulation side, expanded from its seed once and kept for repeated use.
pub struct DecapsulationKey {
    pq: PqDecapsulationKey<MlKem1024>,
    t: NonZeroScalar<NistP384>,
    ek: [u8; ENCAPSULATION_KEY_LEN],
}

impl DecapsulationKey {
    /// `expandDecapsKeyG`: SHAKE-256 the seed to 112 bytes; the first 64 are ML-KEM's `d || z`, the last 48 the P-384
    /// scalar, read big-endian and refused when zero or not below the order.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Result<Self, KemError> {
        let mut full = Zeroizing::new([0u8; PQ_SEED_LEN + T_SEED_LEN]);
        let mut xof = Shake256::default();
        xof.update(seed);
        xof.finalize_xof().read(&mut full[..]);

        let mut pq_seed = ml_kem::Seed::default();
        pq_seed.copy_from_slice(&full[..PQ_SEED_LEN]);
        let pq = PqDecapsulationKey::<MlKem1024>::from_seed(pq_seed);
        pq_seed.zeroize();

        let t = random_scalar(&full[PQ_SEED_LEN..])?;
        let ek_t = (ProjectivePoint::GENERATOR * *t).to_affine().to_sec1_point(false);

        let mut ek = [0u8; ENCAPSULATION_KEY_LEN];
        ek[..PQ_EK_LEN].copy_from_slice(&pq.encapsulation_key().to_bytes());
        ek[PQ_EK_LEN..].copy_from_slice(ek_t.as_bytes());
        Ok(Self { pq, t, ek })
    }

    /// The public half (`DecapsToEncaps`).
    pub fn encapsulation_key(&self) -> &[u8; ENCAPSULATION_KEY_LEN] {
        &self.ek
    }

    /// `Decaps`. ML-KEM's implicit rejection means a tampered ML-KEM half still yields a (wrong) secret; the caller's
    /// AEAD is what refuses it. A P-384 half that is not a point on the curve is refused here.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>, KemError> {
        if ct.len() != CIPHERTEXT_LEN {
            return Err(KemError::BadCiphertext);
        }
        let ct_pq = ml_kem::Ciphertext::<MlKem1024>::try_from(&ct[..PQ_CT_LEN])
            .map_err(|_| KemError::BadCiphertext)?;
        let ct_t = &ct[PQ_CT_LEN..];
        let point = parse_point(ct_t).ok_or(KemError::BadCiphertext)?;
        let ss_pq = Zeroizing::new(self.pq.decapsulate(&ct_pq));
        let ss_t = ecdh::diffie_hellman(self.t, point);
        Ok(combine(&ss_pq, ss_t.raw_secret_bytes(), ct_t, &self.ek[PQ_EK_LEN..]))
    }
}

/// `Encaps` with randomness from the operating system.
pub fn encapsulate(
    ek: &[u8],
) -> Result<([u8; CIPHERTEXT_LEN], Zeroizing<[u8; SHARED_SECRET_LEN]>), KemError> {
    let mut randomness = Zeroizing::new([0u8; ENCAPS_RANDOMNESS_LEN]);
    getrandom::getrandom(&mut randomness[..]).map_err(|_| KemError::Randomness)?;
    encapsulate_inner(ek, &randomness)
}

/// `Encaps` with given randomness: the known-answer tests and a product's own conformance vectors only.
#[cfg(any(test, feature = "vectors"))]
pub fn encapsulate_deterministic(
    ek: &[u8],
    randomness: &[u8; ENCAPS_RANDOMNESS_LEN],
) -> Result<([u8; CIPHERTEXT_LEN], Zeroizing<[u8; SHARED_SECRET_LEN]>), KemError> {
    encapsulate_inner(ek, randomness)
}

/// Check an encapsulation key without encapsulating: what a server does before it publishes a key for others.
pub fn check_encapsulation_key(ek: &[u8]) -> Result<(), KemError> {
    split_ek(ek).map(|_| ())
}

fn split_ek(ek: &[u8]) -> Result<(PqEncapsulationKey<MlKem1024>, AffinePoint), KemError> {
    if ek.len() != ENCAPSULATION_KEY_LEN {
        return Err(KemError::BadEncapsulationKey);
    }
    let pq_bytes = ml_kem::Key::<PqEncapsulationKey<MlKem1024>>::try_from(&ek[..PQ_EK_LEN])
        .map_err(|_| KemError::BadEncapsulationKey)?;
    let pq = PqEncapsulationKey::<MlKem1024>::new(&pq_bytes).map_err(|_| KemError::BadEncapsulationKey)?;
    let t = parse_point(&ek[PQ_EK_LEN..]).ok_or(KemError::BadEncapsulationKey)?;
    Ok((pq, t))
}

fn encapsulate_inner(
    ek: &[u8],
    randomness: &[u8; ENCAPS_RANDOMNESS_LEN],
) -> Result<([u8; CIPHERTEXT_LEN], Zeroizing<[u8; SHARED_SECRET_LEN]>), KemError> {
    let (ek_pq, ek_t) = split_ek(ek)?;
    let mut m = B32::default();
    m.copy_from_slice(&randomness[..32]);
    let (ct_pq, ss_pq) = ek_pq.encapsulate_deterministic(&m);
    m.zeroize();
    let ss_pq = Zeroizing::new(ss_pq);

    let sk_e = random_scalar(&randomness[32..])?;
    let ct_t = (ProjectivePoint::GENERATOR * *sk_e).to_affine().to_sec1_point(false);
    let ss_t = ecdh::diffie_hellman(sk_e, ek_t);

    let mut ct = [0u8; CIPHERTEXT_LEN];
    ct[..PQ_CT_LEN].copy_from_slice(&ct_pq);
    ct[PQ_CT_LEN..].copy_from_slice(ct_t.as_bytes());
    let ss = combine(&ss_pq, ss_t.raw_secret_bytes(), ct_t.as_bytes(), &ek[PQ_EK_LEN..]);
    Ok((ct, ss))
}

/// `RandomScalar` for P-384: with Nseed = Nscalar = 48 there is exactly one candidate, so a zero or out-of-range
/// value fails rather than reading further (the draft's loop ends at the seed's end).
fn random_scalar(seed: &[u8]) -> Result<NonZeroScalar<NistP384>, KemError> {
    let mut repr = p384::FieldBytes::default();
    repr.copy_from_slice(seed);
    let scalar = NonZeroScalar::<NistP384>::from_repr(repr);
    repr.zeroize();
    Option::from(scalar).ok_or(KemError::Rejected)
}

/// Only the 97-byte uncompressed form is accepted: the draft fixes Nelem = 97, and a compressed or identity
/// encoding would be a second spelling of a key.
fn parse_point(bytes: &[u8]) -> Option<AffinePoint> {
    if bytes.len() != T_ELEMENT_LEN || bytes[0] != 0x04 {
        return None;
    }
    let encoded = Sec1Point::<NistP384>::from_bytes(bytes).ok()?;
    Option::from(AffinePoint::from_sec1_point(&encoded))
}

/// `C2PRICombiner(ss_PQ, ss_T, ct_T, ek_T, label) = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label)`.
fn combine(ss_pq: &[u8], ss_t: &[u8], ct_t: &[u8], ek_t: &[u8]) -> Zeroizing<[u8; SHARED_SECRET_LEN]> {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, ss_pq);
    Digest::update(&mut h, ss_t);
    Digest::update(&mut h, ct_t);
    Digest::update(&mut h, ek_t);
    Digest::update(&mut h, LABEL);
    let mut out = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
    out.copy_from_slice(&h.finalize());
    out
}
