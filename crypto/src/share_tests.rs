//! NCF-4 §5 behaviour: identities parse and refuse, addresses display and parse, and envelopes open only for their
//! recipient. The pinned bytes live in `tests/vectors_ncf4.rs`.
use super::*;
use crate::codes::{AccountCode, ACCOUNT_CODE_BYTES};
use crate::kdf::{derive_from_bytes, share_seeds_from_root};

fn seeds(code: u8, index: u32) -> ShareSeeds {
    let keys = derive_from_bytes(&[code; ACCOUNT_CODE_BYTES]).expect("derivation");
    share_seeds_from_root(&keys.share_id_root, index)
}

fn row() -> SharePayload<'static> {
    SharePayload {
        item_id: b"item-1",
        name_ct: b"name ciphertext",
        content_hash_ct: b"hash ciphertext",
    }
}

#[test]
fn identity_has_the_documented_layout_and_parses() {
    let s = seeds(1, 0);
    let id = public_key_at(&s, 0);
    assert_eq!(id.to_bytes().len(), SHARE_PUBLIC_LEN);
    assert_eq!(SHARE_PUBLIC_LEN, 38_781);
    assert_eq!(SHARE_ENVELOPE_LEN, 1_801);
    assert_eq!(id.to_bytes()[0], SHARE_IDENTITY_VERSION);
    let parsed = SharePublicKey::from_bytes(id.to_bytes()).expect("parses");
    assert_eq!(parsed.address(), address_at(&s.sig, 0));
    assert_eq!(parsed.derivation_index(), 0);
    // Deterministic, signatures included: a second device rebuilds the same bytes.
    assert_eq!(public_key_at(&s, 0).to_bytes(), id.to_bytes());
    // The number is in the root, so the same seeds under another number are another address.
    assert_ne!(address_at(&s.sig, 1), parsed.address());
}

#[test]
fn identity_refuses_every_tampered_part() {
    let id = public_key_at(&seeds(2, 3), 3);
    let bytes = id.to_bytes();
    for at in [
        OFF_PK_SIG + 5,
        OFF_KEY_EPOCH,
        OFF_PK_KEM + 7,
        OFF_PK_AUTH + 1,
        SHARE_SIGNED_LEN + 9,
        SHARE_PUBLIC_LEN - 1,
    ] {
        let mut bad = bytes.to_vec();
        bad[at] ^= 1;
        assert!(SharePublicKey::from_bytes(&bad).is_err(), "flip at {at}");
    }
    assert_eq!(
        SharePublicKey::from_bytes(&bytes[1..]).unwrap_err(),
        ShareError::BadPublicKey
    );
    let mut v3_byte = bytes.to_vec();
    v3_byte[0] = 0x01;
    assert_eq!(
        SharePublicKey::from_bytes(&v3_byte).unwrap_err(),
        ShareError::UnknownIdentityVersion(1)
    );
}

#[test]
fn low_order_points_in_every_spelling_are_refused() {
    // The small-order points of Curve25519 as RFC 7748 lists them for libsodium's blocklist: 0, 1, the two points of
    // order 8, and p-1, p, p+1 (non-canonical spellings of order-1, -2 and -4 points). X25519 ignores bit 255, so
    // each also has a spelling with that bit set.
    let mut canonical: Vec<[u8; 32]> = vec![[0; 32], {
        let mut one = [0u8; 32];
        one[0] = 1;
        one
    }];
    for h in [
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    ] {
        let bytes: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).expect("hex"))
            .collect();
        canonical.push(bytes.try_into().expect("32"));
    }
    for first in [0xec, 0xed, 0xee] {
        let mut v = [0xffu8; 32];
        v[0] = first;
        v[31] = 0x7f;
        canonical.push(v);
    }
    for point in canonical {
        let mut high = point;
        high[31] |= 0x80;
        assert!(is_low_order_x25519(&point), "{point:02x?}");
        assert!(is_low_order_x25519(&high), "{high:02x?}");
    }
    assert!(!is_low_order_x25519(&[5u8; 32]));
    let real = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([9u8; 32]));
    assert!(!is_low_order_x25519(real.as_bytes()));
}

#[test]
fn address_is_the_whole_hash_and_reads_back() {
    let id = public_key_at(&seeds(3, 0), 0);
    let full: [u8; 32] = Sha256::new()
        .chain_update(b"nmts/v4/share-address")
        .chain_update(id.root())
        .finalize()
        .into();
    assert_eq!(id.address().as_bytes(), &full);

    let shown = id.address().display();
    let groups: Vec<&str> = shown.split('-').collect();
    assert_eq!(groups.len(), 9, "{shown}");
    assert!(groups[..8].iter().all(|g| g.len() == 6), "{shown}");
    assert_eq!(groups[8].len(), 5, "{shown}");
    assert_eq!(ShareAddress::parse(&shown).expect("parses"), id.address());
    assert_eq!(
        ShareAddress::parse(&shown.to_lowercase().replace('-', " ")).expect("sloppy input"),
        id.address()
    );
    // One wrong symbol is refused locally, before any lookup.
    let first = shown.chars().next().expect("non-empty");
    let typo = format!("{}{}", if first == '7' { '8' } else { '7' }, &shown[1..]);
    assert!(ShareAddress::parse(&typo).is_err());
    // An account code is not an address, and an address is not an account code.
    let code = AccountCode::generate().display();
    assert!(ShareAddress::parse(&code).is_err());
    assert!(AccountCode::parse(&shown).is_err());
}

#[test]
fn envelope_opens_for_its_recipient_only() {
    let (alice, bob, carol) = (seeds(5, 0), seeds(6, 2), seeds(7, 0));
    let alice_id = public_key_at(&alice, 0);
    let bob_id = public_key_at(&bob, 2);
    let dek = [9u8; DEK_LEN];
    let env = wrap_as(&alice, 0, &bob_id, &bob_id.address(), &dek, &row()).expect("wrap");
    assert_eq!(env.len(), SHARE_ENVELOPE_LEN);
    assert_eq!(claimed_sender(&env).expect("sender"), alice_id.address());
    assert_eq!(
        *unwrap_as(&bob, 2, &alice_id, &env, &row()).expect("opens"),
        dek
    );
    // Two wraps of one DEK to one person do not look alike.
    assert_ne!(
        wrap_as(&alice, 0, &bob_id, &bob_id.address(), &dek, &row()).expect("wrap"),
        env
    );

    // Another person, the same person under another number, another row, another claimed sender.
    assert_eq!(
        unwrap_as(&carol, 0, &alice_id, &env, &row()).unwrap_err(),
        ShareError::Auth
    );
    assert_eq!(
        unwrap_as(&bob, 0, &alice_id, &env, &row()).unwrap_err(),
        ShareError::Auth
    );
    let other_row = SharePayload {
        item_id: b"item-2",
        ..row()
    };
    assert_eq!(
        unwrap_as(&bob, 2, &alice_id, &env, &other_row).unwrap_err(),
        ShareError::Auth
    );
    let carol_id = public_key_at(&carol, 0);
    assert_eq!(
        unwrap_as(&bob, 2, &carol_id, &env, &row()).unwrap_err(),
        ShareError::AddressMismatch
    );
    // A sender address restamped to Carol's, with Carol's identity offered: the fingerprint check passes and the
    // envelope still refuses, because the address is inside the wrapping key.
    let mut restamped = env.clone();
    restamped[..SHARE_ADDRESS_LEN].copy_from_slice(carol_id.address().as_bytes());
    assert_eq!(
        unwrap_as(&bob, 2, &carol_id, &restamped, &row()).unwrap_err(),
        ShareError::Auth
    );
    // A wrong address given to the sender stops the wrap before anything is encrypted.
    assert_eq!(
        wrap_as(&alice, 0, &bob_id, &carol_id.address(), &dek, &row()).unwrap_err(),
        ShareError::AddressMismatch
    );
    for at in [
        0,
        SHARE_ADDRESS_LEN + 3,
        SHARE_ADDRESS_LEN + KEM_CIPHERTEXT_LEN - 1,
        SHARE_ENVELOPE_LEN - 1,
    ] {
        let mut bad = env.clone();
        bad[at] ^= 1;
        assert!(
            unwrap_as(&bob, 2, &alice_id, &bad, &row()).is_err(),
            "flip at {at}"
        );
    }
    assert_eq!(
        unwrap_as(&bob, 2, &alice_id, &env[1..], &row()).unwrap_err(),
        ShareError::BadEnvelopeLength
    );
    assert_eq!(
        claimed_sender(&env[1..]).unwrap_err(),
        ShareError::BadEnvelopeLength
    );
    // An empty field is refused where the envelope is built.
    let empty = SharePayload {
        content_hash_ct: b"",
        ..row()
    };
    assert_eq!(
        wrap_as(&alice, 0, &bob_id, &bob_id.address(), &dek, &empty).unwrap_err(),
        ShareError::EmptyPayloadField("content_hash_ct")
    );
}

#[test]
fn payload_commitment_length_prefixes_stop_reflowing() {
    let a = SharePayload {
        item_id: b"ab",
        name_ct: b"cd",
        content_hash_ct: b"e",
    }
    .commitment()
    .expect("a");
    let b = SharePayload {
        item_id: b"a",
        name_ct: b"bcd",
        content_hash_ct: b"e",
    }
    .commitment()
    .expect("b");
    assert_ne!(a, b);
}
