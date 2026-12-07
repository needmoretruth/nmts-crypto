//! The identity signature: ML-DSA-87 and SLH-DSA-SHA2-256s together, both required (STANDARD.md, "Signatures").
//!
//! An identity key lives for years and anchors an address others will trust, so it is signed by two schemes from
//! different families: ML-DSA-87 (FIPS 204, module lattices, SHAKE) and SLH-DSA-SHA2-256s (FIPS 205, nothing but a
//! hash, and a SHA-2 one). A forger has to break both, so a future break of lattices, or of either hash family,
//! does not by itself forge an identity. Both are NIST category 5.
//!
//! The composition follows the shape of the IETF LAMPS composite signatures (draft-ietf-lamps-pq-composite-sigs):
//! each component signs the same message representative
//! `M' = PREFIX || LABEL || len(ctx) || ctx || M` with its FIPS context string set to `LABEL`, and a composite
//! verifies only when both components do. The prefix and label make a component signature useless outside this
//! composite (it cannot be stripped off and passed as a plain ML-DSA or SLH-DSA signature on `M`). Unlike the
//! draft, `M` is not pre-hashed: a pre-hash would put one hash function under both halves and undo the reason for
//! having two families.
//!
//! Both components sign deterministically (ML-DSA's deterministic variant; SLH-DSA with `opt_rand = PK.seed`, FIPS
//! 205's deterministic variant), so one seed and one message always give the same bytes: a product can rebuild
//! and compare a published identity rather than store it.
//!
//! Sizes: seed 32, public key 2656 (2592 + 64), signature 34419 (4627 + 29792).

use alloc::{boxed::Box, vec::Vec};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa87, Signature, VerifyingKey};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use slh_dsa::{Sha2_256s, SigningKey as SlhSigningKey, VerifyingKey as SlhVerifyingKey};
use zeroize::{Zeroize, Zeroizing};

/// One secret from which both components' keys are derived.
pub const SEED_LEN: usize = 32;
/// ML-DSA-87 public key.
pub const ML_DSA_PUBLIC_LEN: usize = 2592;
/// SLH-DSA-SHA2-256s public key (`PK.seed || PK.root`).
pub const SLH_DSA_PUBLIC_LEN: usize = 64;
/// Composite public key: the ML-DSA key then the SLH-DSA key.
pub const PUBLIC_KEY_LEN: usize = ML_DSA_PUBLIC_LEN + SLH_DSA_PUBLIC_LEN;
/// ML-DSA-87 signature.
pub const ML_DSA_SIGNATURE_LEN: usize = 4627;
/// SLH-DSA-SHA2-256s signature.
pub const SLH_DSA_SIGNATURE_LEN: usize = 29792;
/// Composite signature: the ML-DSA signature then the SLH-DSA signature.
pub const SIGNATURE_LEN: usize = ML_DSA_SIGNATURE_LEN + SLH_DSA_SIGNATURE_LEN;
/// Longest context a caller may pass (one length byte).
pub const MAX_CONTEXT_LEN: usize = 255;

const PREFIX: &[u8] = b"NMTCompositeSignatures2026";
const LABEL: &[u8] = b"NMT-MLDSA87-SLHDSA-SHA2-256s";
const SEED_EXPANSION: &[u8] = b"NMT-MLDSA87-SLHDSA-SHA2-256s keygen";

/// Why a signature was refused. One variant on purpose: which half failed is not information a caller should act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigError {
    /// Wrong length, a half that does not decode, a context over 255 bytes, or a half that does not verify.
    Invalid,
}

/// A composite signing key.
pub struct SigningKey {
    ml_dsa: ExpandedSigningKey<MlDsa87>,
    slh_dsa: SlhSigningKey<Sha2_256s>,
    public: [u8; PUBLIC_KEY_LEN],
}

impl SigningKey {
    /// Both components from one secret: SHAKE-256 over a fixed label and the seed gives 128 bytes, the ML-DSA-87
    /// seed `xi` (32) then SLH-DSA's `SK.seed`, `SK.prf` and `PK.seed` (32 each), each fed to that scheme's FIPS
    /// key generation from seed (ML-DSA.KeyGen_internal, slh_keygen_internal).
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        let mut wide = Zeroizing::new([0u8; 128]);
        let mut xof = Shake256::default();
        xof.update(SEED_EXPANSION);
        xof.update(seed);
        xof.finalize_xof().read(&mut wide[..]);

        let mut xi = ml_dsa::Seed::default();
        xi.copy_from_slice(&wide[..32]);
        let ml_dsa = ExpandedSigningKey::<MlDsa87>::from_seed(&xi);
        xi.zeroize();
        let slh_dsa = SlhSigningKey::<Sha2_256s>::slh_keygen_internal(&wide[32..64], &wide[64..96], &wide[96..128]);

        let mut public = [0u8; PUBLIC_KEY_LEN];
        public[..ML_DSA_PUBLIC_LEN].copy_from_slice(&ml_dsa.verifying_key().encode());
        public[ML_DSA_PUBLIC_LEN..].copy_from_slice(&slh_dsa.as_ref().to_bytes());
        Self { ml_dsa, slh_dsa, public }
    }

    /// The composite public key.
    pub fn public_key(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.public
    }

    /// Sign `message` under `ctx` (a product's domain label, at most 255 bytes). Deterministic.
    pub fn sign(&self, message: &[u8], ctx: &[u8]) -> Result<Box<[u8; SIGNATURE_LEN]>, SigError> {
        let representative = representative(message, ctx)?;
        let ml = self
            .ml_dsa
            .sign_deterministic(&representative, LABEL)
            .map_err(|_| SigError::Invalid)?;
        let slh = self
            .slh_dsa
            .try_sign_with_context(&representative, LABEL, None)
            .map_err(|_| SigError::Invalid)?;
        let mut out = Box::new([0u8; SIGNATURE_LEN]);
        out[..ML_DSA_SIGNATURE_LEN].copy_from_slice(&ml.encode());
        out[ML_DSA_SIGNATURE_LEN..].copy_from_slice(&slh.to_bytes());
        Ok(out)
    }
}

/// Verify a composite signature: both halves must verify, or it is refused.
pub fn verify(public_key: &[u8], message: &[u8], ctx: &[u8], signature: &[u8]) -> Result<(), SigError> {
    if public_key.len() != PUBLIC_KEY_LEN || signature.len() != SIGNATURE_LEN {
        return Err(SigError::Invalid);
    }
    let representative = representative(message, ctx)?;

    let ml_vk_bytes: &EncodedVerifyingKey<MlDsa87> =
        public_key[..ML_DSA_PUBLIC_LEN].try_into().map_err(|_| SigError::Invalid)?;
    let ml_sig_bytes: &EncodedSignature<MlDsa87> =
        signature[..ML_DSA_SIGNATURE_LEN].try_into().map_err(|_| SigError::Invalid)?;
    let ml_sig = Signature::<MlDsa87>::decode(ml_sig_bytes).ok_or(SigError::Invalid)?;
    let ml_ok = VerifyingKey::<MlDsa87>::decode(ml_vk_bytes).verify_with_context(&representative, LABEL, &ml_sig);

    let slh_vk = SlhVerifyingKey::<Sha2_256s>::try_from(&public_key[ML_DSA_PUBLIC_LEN..])
        .map_err(|_| SigError::Invalid)?;
    let slh_sig = slh_dsa::Signature::<Sha2_256s>::try_from(&signature[ML_DSA_SIGNATURE_LEN..])
        .map_err(|_| SigError::Invalid)?;
    let slh_ok = slh_vk.try_verify_with_context(&representative, LABEL, &slh_sig).is_ok();

    if ml_ok && slh_ok {
        Ok(())
    } else {
        Err(SigError::Invalid)
    }
}

/// `M' = PREFIX || LABEL || len(ctx) || ctx || M`.
fn representative(message: &[u8], ctx: &[u8]) -> Result<Vec<u8>, SigError> {
    let ctx_len = u8::try_from(ctx.len()).map_err(|_| SigError::Invalid)?;
    let mut out = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + ctx.len() + message.len());
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(LABEL);
    out.push(ctx_len);
    out.extend_from_slice(ctx);
    out.extend_from_slice(message);
    Ok(out)
}
