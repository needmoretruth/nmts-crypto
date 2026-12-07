//! Private sharing (NCF-4 §5): share identities, addresses and envelopes, the only share format there is.
//!
//! Its own file because `lib.rs` has a size ceiling (`check:size`). Names and shapes are what
//! `deploy/wasm-conformance-share.mjs` judges.
//!
//! Every identity number, 0 included, comes from `share_id_root` (`kdf_derive` bytes 288..320), so a browser that kept
//! that root at sign-in can build, publish and open with any of its identities without the NMTS key. An identity's
//! three secret seeds cross this boundary as one 96-byte value, `kem(32) || auth(32) || sig(32)`, and stay inside the
//! crypto worker, like the `kdf_derive` regions they come from.
//!
//! Sizes (NCF-4 §5.2, §5.3): an identity is 38,781 bytes (`version 0x02 || derivation_index(4) || composite pk(2656)
//! || key_epoch(4) || MLKEM1024-P384 ek(1665) || X25519(32) || composite signature(34419)`), an envelope 1,801
//! (`sender_address(32) || ct(1665) || sealed DEK(104)`), an address 32.
//!
//! The index is taken as given. Seeds from one number under another number's index build a bundle that verifies and
//! an address nobody else computes, and an envelope opened under the wrong number fails exactly like one meant for
//! somebody else.

use nmts_crypto::{kdf, share};
use wasm_bindgen::{prelude::*, JsError};

use crate::convert::{canonical_item_id, fixed, js_int_u32};

/// Length of the [`share_id_seeds`] output: `kem(32) || auth(32) || sig(32)`.
pub const SHARE_ID_SEEDS_LEN: usize = 96;

fn err(e: impl ToString) -> JsError {
    JsError::new(&e.to_string())
}

fn seeds(all: &[u8]) -> Result<kdf::ShareSeeds, JsError> {
    let all: [u8; SHARE_ID_SEEDS_LEN] = fixed(all, "share_id_seeds")?;
    let part = |at: usize| -> [u8; 32] { core::array::from_fn(|i| all[at + i]) };
    Ok(kdf::ShareSeeds {
        kem: zeroize::Zeroizing::new(part(0)),
        auth: zeroize::Zeroizing::new(part(32)),
        sig: zeroize::Zeroizing::new(part(64)),
    })
}

fn payload<'a>(item_id: &'a str, name: &'a [u8], hash: &'a [u8]) -> share::SharePayload<'a> {
    share::SharePayload {
        item_id: item_id.as_bytes(),
        name_ct: name,
        content_hash_ct: hash,
    }
}

/// The 96 secret bytes of share identity `index` (any number, 0 included) from the 32-byte `share_id_root`.
#[wasm_bindgen]
pub fn share_id_seeds(share_id_root: &[u8], index: f64) -> Result<Vec<u8>, JsError> {
    let root: [u8; 32] = fixed(share_id_root, "share_id_root")?;
    let s = kdf::share_seeds_from_root(&root, js_int_u32(index, "index")?);
    let mut out = Vec::with_capacity(SHARE_ID_SEEDS_LEN);
    out.extend_from_slice(&s.kem[..]);
    out.extend_from_slice(&s.auth[..]);
    out.extend_from_slice(&s.sig[..]);
    Ok(out)
}

/// The 38,781-byte public share identity `index`. Makes the two-family signature (a third of a second natively, more
/// in a browser), so callers build it once per number and keep it. Deterministic in every byte: a second device
/// builds the same bundle, which lets the server hold one per code first-writer-wins.
#[wasm_bindgen]
pub fn share_public_key_at(share_id_seeds: &[u8], index: f64) -> Result<Vec<u8>, JsError> {
    Ok(
        share::public_key_at(&seeds(share_id_seeds)?, js_int_u32(index, "index")?)
            .to_bytes()
            .to_vec(),
    )
}

/// The 32-byte address of identity `index` from its 32-byte signing seed (two key generations, no signature).
#[wasm_bindgen]
pub fn share_address_at(share_sig_seed: &[u8], index: f64) -> Result<Vec<u8>, JsError> {
    let sig: [u8; 32] = fixed(share_sig_seed, "share_sig_seed")?;
    Ok(share::address_at(&sig, js_int_u32(index, "index")?)
        .as_bytes()
        .to_vec())
}

/// The 32-byte address a published identity fingerprints to, after parsing the whole bundle: an identity whose
/// self-signature fails, whose version is unknown or whose keys are malformed has no address and throws.
#[wasm_bindgen]
pub fn share_address_of(recipient_public: &[u8]) -> Result<Vec<u8>, JsError> {
    let pk = share::SharePublicKey::from_bytes(recipient_public).map_err(err)?;
    Ok(pk.address().as_bytes().to_vec())
}

/// The sender address an envelope claims, so the caller knows whose identity to fetch. A claim until the unwrap
/// succeeds: the address is bound into the wrapping key.
#[wasm_bindgen]
pub fn share_claimed_sender(envelope: &[u8]) -> Result<Vec<u8>, JsError> {
    share::claimed_sender(envelope)
        .map(|a| a.as_bytes().to_vec())
        .map_err(err)
}

/// Wrap a file DEK for one recipient, sending as our identity `sender_index`.
///
/// `recipient_public` came from the server and `recipient_address` from the person the sender means: the bundle is
/// refused unless its root fingerprints to that address and its self-signature verifies (NCF-4 §5.2). The last three
/// arguments are the row the envelope will be stored in, hashed into the wrapping key (§5.3), so this runs after the
/// name and digest are sealed. Fresh randomness per call. Returns the 1,801-byte envelope.
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn share_wrap_dek_as(
    sender_seeds: &[u8],
    sender_index: f64,
    recipient_public: &[u8],
    recipient_address: &[u8],
    dek: &[u8],
    item_id: &str,
    name_share_ct: &[u8],
    content_hash_share_ct: &[u8],
) -> Result<Vec<u8>, JsError> {
    let recipient = share::SharePublicKey::from_bytes(recipient_public).map_err(err)?;
    let addr: [u8; share::SHARE_ADDRESS_LEN] = fixed(recipient_address, "recipient_address")?;
    let d: [u8; 32] = fixed(dek, "dek")?;
    let id = canonical_item_id(item_id);
    let n = js_int_u32(sender_index, "sender_index")?;
    let row = payload(&id, name_share_ct, content_hash_share_ct);
    share::wrap_as(
        &seeds(sender_seeds)?,
        n,
        &recipient,
        &share::ShareAddress(addr),
        &d,
        &row,
    )
    .map_err(err)
}

/// Open an envelope as our identity `index`; `sender_public` is the identity the server gave for the envelope's
/// claimed sender. Every failure (someone else's envelope, a wrong number, a forged sender, a rewritten row) is the
/// same refusal. Returns the 32-byte DEK.
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn share_unwrap_dek_as(
    own_seeds: &[u8],
    index: f64,
    sender_public: &[u8],
    envelope: &[u8],
    item_id: &str,
    name_share_ct: &[u8],
    content_hash_share_ct: &[u8],
) -> Result<Vec<u8>, JsError> {
    let sender = share::SharePublicKey::from_bytes(sender_public).map_err(err)?;
    let id = canonical_item_id(item_id);
    let n = js_int_u32(index, "index")?;
    let row = payload(&id, name_share_ct, content_hash_share_ct);
    let dek = share::unwrap_as(&seeds(own_seeds)?, n, &sender, envelope, &row).map_err(err)?;
    Ok(dek[..].to_vec())
}
