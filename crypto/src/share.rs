//! Private person-to-person sharing (NCF-4 §5), the only share format there is.
//!
//! The owner of a file holds its DEK. To let one other account open that file, and nobody else, the server included,
//! the DEK travels encrypted to that recipient. This module is that transport, built on the NMT kit's top-grade
//! standard (`nmt-crypto`, `STANDARD.md`): the identity is signed by ML-DSA-87 and SLH-DSA-SHA2-256s, both of which
//! must verify, and the key exchange is MLKEM1024-P384. NCF-3's sharing (ML-DSA-44, X-Wing, 16-byte addresses) was
//! removed outright on 2026-12-05: no share or share link had ever been made under it, so no address had been handed
//! to anyone (owner, nmt/web ledger A243).
//!
//! ```text
//! identity = 0x02 || derivation_index(4) || composite pk(2656)      // root = bytes 1..2661
//!                 || key_epoch(4) = 0 || MLKEM1024-P384 ek(1665) || X25519 pk(32)
//!                 || composite signature(34419) over every byte before it, context "nmts/v4/identity-bundle"
//! address  = SHA-256("nmts/v4/share-address" || root)                // 32 bytes
//!
//! (ct, ss_kem) = MLKEM1024-P384.Encaps(recipient ek)
//! ss_auth      = X25519(sender auth secret, recipient X25519 pk)
//! wrap_key     = HKDF-SHA256(ikm = ss_kem || ss_auth,
//!                info = "nmts/v4/share-wrap" || sender_address || ct || recipient_root || payload_cmt, 32)
//! envelope     = sender_address(32) || ct(1665) || E(wrap_key, "nmts/v4/share-wrap", DEK)(104)   // 1,801 bytes
//! ```
//!
//! Why each piece is there:
//! - The address is a fingerprint of the identity root, so a sender checks the bundle the server hands over against
//!   the address the recipient gave out, and a substituted key is refused before anything is encrypted to it (NCF-3
//!   defect A1). It is the whole SHA-256 output, 32 bytes, because a person relies on it to name the right recipient:
//!   at 16 bytes a second preimage was 2^128 classical work and 2^64 for a quantum search, the bottom category, while
//!   every other part of NCF-4 is at the top one. At 32 bytes it is 2^256 and 2^128.
//! - The self-signature binds every key after the root to the root, so the address pins the whole bundle. Both
//!   signatures are deterministic, so one account code builds the same bundle on every device and the server's
//!   first-writer-wins row never conflicts with the account's own second device.
//! - Sender authentication is the static-static X25519 term inside the wrapping key rather than a signature, so it
//!   proves the sender to the recipient only and leaves no transferable receipt (NCF-4 §5.5). A quantum attacker
//!   could later forge the sender of an envelope it never saw opened, not read it: confidentiality rests on
//!   MLKEM1024-P384.
//! - The row the envelope sits in (item id, sealed name, sealed digest) is hashed into the wrapping key, so a server
//!   and a co-recipient together cannot leave a genuine envelope beside a rewritten name or digest (NCF-3 defect A6).
//!   The fields are length-prefixed, because a plain concatenation of variable-length fields is ambiguous.
//! - There is no algorithm field and no fallback: an envelope that does not open is refused, never retried by
//!   another construction, because a fallback is a downgrade.
//!
//! The server learns the recipient's public identity and opaque envelope bytes. It cannot derive the shared secret
//! and cannot lie about which key belongs to an address; it can still refuse to answer. Every seed comes from the
//! account code (NCF-4 §5.1), so a recipient who signs in on any device still opens shares received years earlier.

use hkdf::Hkdf;
use nmt_crypto::{kem, sig};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::codes::{self, CodeError};
use crate::kdf::ShareSeeds;
use crate::wrap::{self, WrapError, DEK_LEN, WRAPPED_DEK_LEN};

/// The identity layout version NCF-4 writes, and the only one this build parses. NCF-3's `0x01` is refused like any
/// other unknown version: a reader that falls back to an older layout can be talked into using a retired key.
pub const SHARE_IDENTITY_VERSION: u8 = 0x02;
/// The composite verification key (ML-DSA-87 2592 + SLH-DSA-SHA2-256s 64).
pub const SHARE_SIG_PUBLIC_LEN: usize = sig::PUBLIC_KEY_LEN;
/// The composite self-signature (ML-DSA-87 4627 + SLH-DSA-SHA2-256s 29792).
pub const SHARE_SELF_SIG_LEN: usize = sig::SIGNATURE_LEN;
/// The MLKEM1024-P384 encapsulation key.
pub const SHARE_KEM_PUBLIC_LEN: usize = kem::ENCAPSULATION_KEY_LEN;
/// The X25519 sender-authentication public key.
pub const SHARE_AUTH_PUBLIC_LEN: usize = 32;
/// The MLKEM1024-P384 ciphertext.
pub const KEM_CIPHERTEXT_LEN: usize = kem::CIPHERTEXT_LEN;

const COUNTER_LEN: usize = 4;
const OFF_DERIVATION_INDEX: usize = 1;
const OFF_PK_SIG: usize = OFF_DERIVATION_INDEX + COUNTER_LEN;
const OFF_KEY_EPOCH: usize = OFF_PK_SIG + SHARE_SIG_PUBLIC_LEN;
const OFF_PK_KEM: usize = OFF_KEY_EPOCH + COUNTER_LEN;
const OFF_PK_AUTH: usize = OFF_PK_KEM + SHARE_KEM_PUBLIC_LEN;

/// The root the address fingerprints: `derivation_index(4) || pk_sig(2656)`. The version byte sits in front of it so
/// a reader can find the layout before it knows anything else.
pub const SHARE_ROOT_LEN: usize = COUNTER_LEN + SHARE_SIG_PUBLIC_LEN;
/// What the self-signature covers: every byte before it.
pub const SHARE_SIGNED_LEN: usize = OFF_PK_AUTH + SHARE_AUTH_PUBLIC_LEN;
/// A published identity: 38,781 bytes.
pub const SHARE_PUBLIC_LEN: usize = SHARE_SIGNED_LEN + SHARE_SELF_SIG_LEN;
/// A share address: the whole SHA-256 output (see the module docs for why not 16).
pub const SHARE_ADDRESS_LEN: usize = 32;
/// Crockford data symbols in an address, before the check symbol (`ceil(256 / 5)`).
pub const SHARE_ADDRESS_SYMBOLS: usize = 52;
/// An envelope: `sender_address(32) || ct(1665) || sealed DEK(104)`, 1,801 bytes.
pub const SHARE_ENVELOPE_LEN: usize = SHARE_ADDRESS_LEN + KEM_CIPHERTEXT_LEN + WRAPPED_DEK_LEN;

/// Display grouping of an address: nine groups of six, the last of five with the check symbol. Six symbols are short
/// enough to hold in mind while comparing two copies group by group, nine groups wrap into an even three-by-three
/// block on a phone, and the shape is unlike the account code's eight groups of four, which matters because pasting
/// an account code where an address belongs would hand over the login secret.
const SHARE_ADDRESS_GROUP: usize = 6;

/// HKDF info prefix and AEAD AAD of a wrapped DEK.
pub const AAD_SHARE_WRAP: &[u8] = b"nmts/v4/share-wrap";
/// Hash domain of the address.
pub const HASH_SHARE_ADDRESS: &[u8] = b"nmts/v4/share-address";
/// Hash domain of the payload commitment. It keeps NCF-3's label because the commitment is NCF-3 §5.3's, unchanged.
pub const HASH_SHARE_PAYLOAD: &[u8] = b"nmts/v3/share-payload";
/// Signature context of the identity self-signature.
pub const SIG_CTX_IDENTITY_BUNDLE: &[u8] = b"nmts/v4/identity-bundle";

/// Errors from parsing identities and addresses, and from wrapping and unwrapping.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ShareError {
    /// The envelope was not exactly [`SHARE_ENVELOPE_LEN`] bytes.
    #[error("share envelope has wrong length")]
    BadEnvelopeLength,
    /// An identity was not exactly [`SHARE_PUBLIC_LEN`] bytes, or one of its keys did not decode.
    #[error("share public key is not valid")]
    BadPublicKey,
    /// The envelope did not open: not this recipient's, a wrong number, a forged sender, or a rewritten row. One
    /// error for all of them, because telling them apart would tell an attacker which guess got further.
    #[error("share could not be opened")]
    Auth,
    /// A typed address was malformed: wrong length, unknown symbol, or a failed check symbol.
    #[error("share address is not valid: {0}")]
    BadAddress(CodeError),
    /// The identity the server returned does not fingerprint to the address it was asked for. Only a substituted
    /// key, a typo that passed the check symbol, or corruption reaches this, so it is never retried past.
    #[error("public key does not match the share address")]
    AddressMismatch,
    /// A [`SharePayload`] field was empty. An empty digest is a share whose body cannot be checked, and an empty id
    /// or name lets two rows commit to the same value, so all three are required here rather than in a screen.
    #[error("share payload field is empty: {0}")]
    EmptyPayloadField(&'static str),
    /// A [`SharePayload`] field did not fit the `u32` length prefix; a truncated length would be a collision.
    #[error("share payload field is too long: {0}")]
    PayloadFieldTooLong(&'static str),
    /// The self-signature does not verify under the key in the identity's own root, so none of its keys may be used.
    #[error("share identity self-signature is not valid")]
    BadSelfSignature,
    /// The identity claims a layout version this build does not parse.
    #[error("share identity version {0} is not supported")]
    UnknownIdentityVersion(u8),
}

impl From<WrapError> for ShareError {
    fn from(_: WrapError) -> Self {
        ShareError::Auth
    }
}

/// The three columns stored beside an envelope, as the recipient will receive them. Both sides build this from bytes
/// they already hold: the sender from what it is about to send, the recipient from what the inbox returned.
///
/// `item_id` must be spelled the same on both sides; `crypto-wasm` lowercases it, and a Rust caller passes the
/// lowercase hyphenated form the API serialises.
#[derive(Debug, Clone, Copy)]
pub struct SharePayload<'a> {
    /// The NMTS item id of the shared file, ASCII.
    pub item_id: &'a [u8],
    /// The item name sealed under the file DEK.
    pub name_ct: &'a [u8],
    /// The whole-file content digest sealed under the file DEK.
    pub content_hash_ct: &'a [u8],
}

impl SharePayload<'_> {
    /// `SHA-256("nmts/v3/share-payload" || u32be(len) || field ...)` over the three fields in order.
    pub fn commitment(&self) -> Result<[u8; 32], ShareError> {
        let mut hasher = Sha256::new();
        hasher.update(HASH_SHARE_PAYLOAD);
        for (name, field) in [
            ("item_id", self.item_id),
            ("name_ct", self.name_ct),
            ("content_hash_ct", self.content_hash_ct),
        ] {
            if field.is_empty() {
                return Err(ShareError::EmptyPayloadField(name));
            }
            let len =
                u32::try_from(field.len()).map_err(|_| ShareError::PayloadFieldTooLong(name))?;
            hasher.update(len.to_be_bytes());
            hasher.update(field);
        }
        Ok(hasher.finalize().into())
    }
}

/// The address a person hands out to be shared with, in its typed form a Crockford string with a check symbol, so
/// a mistyped character is refused locally instead of resolving to nobody or to somebody else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareAddress(pub [u8; SHARE_ADDRESS_LEN]);

impl ShareAddress {
    /// The raw 32 bytes the server stores and indexes.
    pub fn as_bytes(&self) -> &[u8; SHARE_ADDRESS_LEN] {
        &self.0
    }

    /// The display form: nine dash-separated groups, `XXXXXX-…-XXXXC` (53 symbols, check symbol last).
    pub fn display(&self) -> String {
        codes::encode_checked_grouped(&self.0, SHARE_ADDRESS_GROUP)
    }

    /// Parse a typed or pasted address (any spacing, case or dashes), verifying the check symbol.
    pub fn parse(input: &str) -> Result<Self, ShareError> {
        let bytes = codes::parse_checked(input, SHARE_ADDRESS_SYMBOLS, SHARE_ADDRESS_LEN)
            .map_err(ShareError::BadAddress)?;
        let mut out = [0u8; SHARE_ADDRESS_LEN];
        out.copy_from_slice(&bytes);
        Ok(Self(out))
    }
}

/// Whether an X25519 public key is of small order, so that every agreement with it yields the all-zero secret and
/// the sender-authentication term would prove nothing. Asked of the curve rather than of a table: a clamped scalar is a
/// multiple of the cofactor, so agreeing with any scalar at all gives zero exactly for the small-order points, in
/// every encoding, the high-bit spellings included. NCF-3 used a hand-typed table whose high-bit rows were wrong
/// values (found 2026-12-05 by `low_order_points_in_every_spelling_are_refused`), which let five spellings through.
fn is_low_order_x25519(pk: &[u8; SHARE_AUTH_PUBLIC_LEN]) -> bool {
    !x25519_dalek::StaticSecret::from([1u8; 32])
        .diffie_hellman(&x25519_dalek::PublicKey::from(*pk))
        .was_contributory()
}

/// A parsed, verified identity: what the server stores and hands to senders. Public, and identifies an account only
/// to someone already given its address.
#[derive(Clone)]
pub struct SharePublicKey {
    raw: Vec<u8>,
    auth: x25519_dalek::PublicKey,
}

impl SharePublicKey {
    /// Parse and verify in NCF-4 §5.2's order: exact length, version `0x02`, the composite self-signature under the
    /// key in the root, the KEM key (the FIPS 203 modulus check and an uncompressed P-384 point), and an X25519 key
    /// that is not low-order. The address check is the caller's: these bytes carry no expected address.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ShareError> {
        if bytes.len() != SHARE_PUBLIC_LEN {
            return Err(ShareError::BadPublicKey);
        }
        if bytes[0] != SHARE_IDENTITY_VERSION {
            return Err(ShareError::UnknownIdentityVersion(bytes[0]));
        }
        sig::verify(
            &bytes[OFF_PK_SIG..OFF_KEY_EPOCH],
            &bytes[..SHARE_SIGNED_LEN],
            SIG_CTX_IDENTITY_BUNDLE,
            &bytes[SHARE_SIGNED_LEN..],
        )
        .map_err(|_| ShareError::BadSelfSignature)?;
        kem::check_encapsulation_key(&bytes[OFF_PK_KEM..OFF_PK_AUTH])
            .map_err(|_| ShareError::BadPublicKey)?;
        let auth_bytes: [u8; SHARE_AUTH_PUBLIC_LEN] = bytes[OFF_PK_AUTH..SHARE_SIGNED_LEN]
            .try_into()
            .map_err(|_| ShareError::BadPublicKey)?;
        if is_low_order_x25519(&auth_bytes) {
            return Err(ShareError::BadPublicKey);
        }
        Ok(Self {
            raw: bytes.to_vec(),
            auth: x25519_dalek::PublicKey::from(auth_bytes),
        })
    }

    /// The published bytes.
    pub fn to_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// `derivation_index || pk_sig`: what the address fingerprints and what a wrapping key binds a recipient to.
    pub fn root(&self) -> &[u8] {
        &self.raw[OFF_DERIVATION_INDEX..OFF_KEY_EPOCH]
    }

    /// The identity's number.
    pub fn derivation_index(&self) -> u32 {
        u32::from_be_bytes(
            self.raw[OFF_DERIVATION_INDEX..OFF_PK_SIG]
                .try_into()
                .unwrap_or([0xff; 4]),
        )
    }

    /// The address this identity's root fingerprints to.
    pub fn address(&self) -> ShareAddress {
        address_of_root(self.root())
    }

    fn kem_key(&self) -> &[u8] {
        &self.raw[OFF_PK_KEM..OFF_PK_AUTH]
    }
}

impl core::fmt::Debug for SharePublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("SharePublicKey")
            .field(&self.address().display())
            .finish()
    }
}

/// `SHA-256("nmts/v4/share-address" || root)`.
pub fn address_of_root(root: &[u8]) -> ShareAddress {
    ShareAddress(
        Sha256::new()
            .chain_update(HASH_SHARE_ADDRESS)
            .chain_update(root)
            .finalize()
            .into(),
    )
}

fn root_of(sig_key: &sig::SigningKey, index: u32) -> Vec<u8> {
    let mut root = Vec::with_capacity(SHARE_ROOT_LEN);
    root.extend_from_slice(&index.to_be_bytes());
    root.extend_from_slice(sig_key.public_key());
    root
}

/// The address of identity `index` from its signing seed: two key generations, no signature, so a screen can show
/// an address without paying for the bundle.
pub fn address_at(sig_seed: &[u8; 32], index: u32) -> ShareAddress {
    address_of_root(&root_of(&sig::SigningKey::from_seed(sig_seed), index))
}

/// The published identity number `index` from its three seeds (`kdf::share_seeds_from_root`). Deterministic in every
/// byte, signatures included, so a second device rebuilds the same bundle.
pub fn public_key_at(seeds: &ShareSeeds, index: u32) -> SharePublicKey {
    let sig_key = sig::SigningKey::from_seed(&seeds.sig);
    let kem_key =
        kem::DecapsulationKey::from_seed(&seeds.kem).unwrap_or_else(|_| unreachable_seed());
    let auth = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*seeds.auth));
    let mut raw = Vec::with_capacity(SHARE_PUBLIC_LEN);
    raw.push(SHARE_IDENTITY_VERSION);
    raw.extend_from_slice(&root_of(&sig_key, index));
    raw.extend_from_slice(&0u32.to_be_bytes());
    raw.extend_from_slice(kem_key.encapsulation_key());
    raw.extend_from_slice(auth.as_bytes());
    let signature = sig_key
        .sign(&raw, SIG_CTX_IDENTITY_BUNDLE)
        .expect("the identity-bundle context is a fixed 23-byte constant");
    raw.extend_from_slice(signature.as_slice());
    SharePublicKey { raw, auth }
}

/// [`public_key_at`] from the three seeds as separate values (tests, tools and the server's own fixtures).
pub fn public_key(
    kem_seed: &[u8; 32],
    auth_secret: &[u8; 32],
    sig_seed: &[u8; 32],
    index: u32,
) -> SharePublicKey {
    let seeds = ShareSeeds {
        kem: Zeroizing::new(*kem_seed),
        auth: Zeroizing::new(*auth_secret),
        sig: Zeroizing::new(*sig_seed),
    };
    public_key_at(&seeds, index)
}

/// A seed whose P-384 half is zero or not below the group order: probability below 2^-192 per seed (kit `kem`).
fn unreachable_seed() -> ! {
    panic!("share KEM seed expanded to an invalid P-384 scalar (probability below 2^-192)")
}

/// Check that an identity the server handed over belongs to `address`. Every wrap goes through this.
pub fn verify_address(key: &SharePublicKey, address: &ShareAddress) -> Result<(), ShareError> {
    if &key.address() == address {
        Ok(())
    } else {
        Err(ShareError::AddressMismatch)
    }
}

/// The wrapping key: HKDF-SHA256 over `ss_kem || ss_auth`, info
/// `"nmts/v4/share-wrap" || sender_address || ct || recipient_root || payload_commitment`. The recipient's root, not
/// its whole bundle, because the recipient rebuilds this from its own seeds and cannot know which bundle the sender
/// read; the exact KEM key is bound through `ct`, the exact X25519 key through `ss_auth`.
fn wrap_key(
    ss_kem: &[u8; 32],
    ss_auth: &[u8; 32],
    sender: &ShareAddress,
    ct: &[u8],
    recipient_root: &[u8],
    payload_commitment: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ss_kem);
    ikm[32..].copy_from_slice(ss_auth);
    let mut info = Vec::with_capacity(
        AAD_SHARE_WRAP.len() + SHARE_ADDRESS_LEN + ct.len() + recipient_root.len() + 32,
    );
    info.extend_from_slice(AAD_SHARE_WRAP);
    info.extend_from_slice(sender.as_bytes());
    info.extend_from_slice(ct);
    info.extend_from_slice(recipient_root);
    info.extend_from_slice(payload_commitment);
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(b""), &*ikm)
        .expand(&info, &mut *key)
        .expect("HKDF expand length within bounds");
    key
}

/// Wrap a DEK to `recipient`, sending as the caller's identity `sender_index`. The recipient is checked against the
/// address the sender was given before anything is encrypted to it, and `payload` must be the row actually sent, so
/// the name and digest are sealed before this runs. Fresh OS randomness for the encapsulation and the nonce, so two
/// shares of one file to one person do not look alike to the server.
pub fn wrap_as(
    sender: &ShareSeeds,
    sender_index: u32,
    recipient: &SharePublicKey,
    address: &ShareAddress,
    dek: &[u8; DEK_LEN],
    payload: &SharePayload<'_>,
) -> Result<Vec<u8>, ShareError> {
    let (ct, ss) = kem::encapsulate(recipient.kem_key()).map_err(|_| ShareError::BadPublicKey)?;
    let nonce = crate::rng::OsRng::bytes::<{ wrap::ENVELOPE_NONCE_LEN }>();
    seal(
        sender,
        sender_index,
        recipient,
        address,
        dek,
        payload,
        &ct,
        &ss,
        &nonce,
    )
}

/// [`wrap_as`] with given randomness, for the committed vectors only (the `vectors` feature, which turns on the
/// kit's). Never in a shipped build: a reused encapsulation or nonce gives the server bytes it can correlate.
#[cfg(feature = "vectors")]
#[allow(clippy::too_many_arguments)]
pub fn wrap_as_with_randomness(
    sender: &ShareSeeds,
    sender_index: u32,
    recipient: &SharePublicKey,
    address: &ShareAddress,
    dek: &[u8; DEK_LEN],
    payload: &SharePayload<'_>,
    kem_randomness: &[u8; kem::ENCAPS_RANDOMNESS_LEN],
    nonce: &[u8; wrap::ENVELOPE_NONCE_LEN],
) -> Result<Vec<u8>, ShareError> {
    let (ct, ss) = kem::encapsulate_deterministic(recipient.kem_key(), kem_randomness)
        .map_err(|_| ShareError::BadPublicKey)?;
    seal(
        sender,
        sender_index,
        recipient,
        address,
        dek,
        payload,
        &ct,
        &ss,
        nonce,
    )
}

#[allow(clippy::too_many_arguments)]
fn seal(
    sender: &ShareSeeds,
    sender_index: u32,
    recipient: &SharePublicKey,
    address: &ShareAddress,
    dek: &[u8; DEK_LEN],
    payload: &SharePayload<'_>,
    ct: &[u8; KEM_CIPHERTEXT_LEN],
    ss_kem: &[u8; 32],
    nonce: &[u8; wrap::ENVELOPE_NONCE_LEN],
) -> Result<Vec<u8>, ShareError> {
    verify_address(recipient, address)?;
    let commitment = payload.commitment()?;
    let sender_address = address_at(&sender.sig, sender_index);
    let ss_auth = Zeroizing::new(
        x25519_dalek::StaticSecret::from(*sender.auth)
            .diffie_hellman(&recipient.auth)
            .to_bytes(),
    );
    let key = wrap_key(
        ss_kem,
        &ss_auth,
        &sender_address,
        ct,
        recipient.root(),
        &commitment,
    );
    let mut out = Vec::with_capacity(SHARE_ENVELOPE_LEN);
    out.extend_from_slice(sender_address.as_bytes());
    out.extend_from_slice(ct);
    out.extend_from_slice(&wrap::seal_inner(&key, nonce, AAD_SHARE_WRAP, dek));
    debug_assert_eq!(out.len(), SHARE_ENVELOPE_LEN);
    Ok(out)
}

/// Open an envelope as our identity `index`. `sender` is the identity fetched for the envelope's claimed sender and
/// must fingerprint to that address. Opening is the authentication: a wrong sender changes `ss_auth` and a rewritten
/// row changes the commitment, so "it opened", "the claimed sender sent it" and "with these columns" are one fact.
/// Every failure is [`ShareError::Auth`] or a length refusal, and nothing retries another construction.
pub fn unwrap_as(
    own: &ShareSeeds,
    index: u32,
    sender: &SharePublicKey,
    envelope: &[u8],
    payload: &SharePayload<'_>,
) -> Result<Zeroizing<[u8; DEK_LEN]>, ShareError> {
    let claimed = claimed_sender(envelope)?;
    let commitment = payload.commitment()?;
    verify_address(sender, &claimed)?;
    let (ct, sealed) = envelope[SHARE_ADDRESS_LEN..].split_at(KEM_CIPHERTEXT_LEN);
    let dk = kem::DecapsulationKey::from_seed(&own.kem).map_err(|_| ShareError::Auth)?;
    let ss_kem = dk.decapsulate(ct).map_err(|_| ShareError::Auth)?;
    let ss_auth = Zeroizing::new(
        x25519_dalek::StaticSecret::from(*own.auth)
            .diffie_hellman(&sender.auth)
            .to_bytes(),
    );
    let our_root = root_of(&sig::SigningKey::from_seed(&own.sig), index);
    let key = wrap_key(&ss_kem, &ss_auth, &claimed, ct, &our_root, &commitment);
    let dek = Zeroizing::new(wrap::open(&key, AAD_SHARE_WRAP, sealed)?);
    let out: [u8; DEK_LEN] = dek.as_slice().try_into().map_err(|_| ShareError::Auth)?;
    Ok(Zeroizing::new(out))
}

/// The sender address an envelope claims, without opening it: a claim until [`unwrap_as`] succeeds.
pub fn claimed_sender(envelope: &[u8]) -> Result<ShareAddress, ShareError> {
    if envelope.len() != SHARE_ENVELOPE_LEN {
        return Err(ShareError::BadEnvelopeLength);
    }
    let mut addr = [0u8; SHARE_ADDRESS_LEN];
    addr.copy_from_slice(&envelope[..SHARE_ADDRESS_LEN]);
    Ok(ShareAddress(addr))
}

#[cfg(test)]
#[path = "share_tests.rs"]
mod tests;
