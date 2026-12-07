//! Conformance fixture for NCF-4 §5 — `tests/vectors/ncf4.json`.
//!
//! It pins, for the `fixed_pattern` account of `ncf3.json`: the NCF-4 seeds of identities 0 and 1 (checked against an
//! independent HKDF), identity 0's 38,781 bytes in full and identity 1's digest, both addresses (checked against an
//! independent SHA-256), and one NCF-4 envelope at fixed randomness that opens for its recipient and is refused for the
//! same account under another number.
//!
//! * Regenerate: `cargo test --release --features vectors --test vectors_ncf4 gen_ncf4_fixture -- --ignored`
//! * Verify: `ncf4_fixture_reproducible` (byte equality) and `ncf4_fixture_holds` (walks the committed JSON).
#![cfg(feature = "vectors")]

use hkdf::Hkdf;
use nmts_crypto::kdf::{self, share_seeds_from_root, DerivedKeys};
use nmts_crypto::share::{self, ShareAddress, ShareError, SharePayload, SharePublicKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

const ACCOUNT_LABEL: &str = "fixed_pattern";
const SENDER_INDEX: u32 = 3;
const RECIPIENT_INDEX: u32 = 1;

fn ramp<const N: usize>(base: u8) -> [u8; N] {
    core::array::from_fn(|i| base.wrapping_add(i as u8))
}
fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("vectors")
}
fn fixture_path() -> PathBuf {
    dir().join("ncf4.json")
}
fn s(v: &Value) -> &str {
    v.as_str().expect("string")
}
fn h32(v: &Value) -> [u8; 32] {
    hex::decode(s(v)).expect("hex")[..]
        .try_into()
        .expect("32 bytes")
}

fn account() -> ([u8; 20], DerivedKeys) {
    let doc: Value =
        serde_json::from_str(&std::fs::read_to_string(dir().join("ncf3.json")).expect("ncf3.json"))
            .expect("json");
    let entry = doc["kdf"]
        .as_array()
        .expect("kdf")
        .iter()
        .find(|v| v["label"] == ACCOUNT_LABEL)
        .expect("label")
        .clone();
    let code: [u8; 20] = hex::decode(s(&entry["code_bytes_hex"])).expect("hex")[..]
        .try_into()
        .expect("20");
    (code, kdf::derive_from_bytes(&code).expect("derivation"))
}

/// `R4(N)` and its three seeds by HKDF calls written out here, not through the crate.
fn seeds_independently(share_id_root: &[u8; 32], index: u32) -> [[u8; 32]; 4] {
    let mut r = [0u8; 32];
    Hkdf::<Sha256>::from_prk(share_id_root)
        .expect("prk")
        .expand(format!("nmts/v4/share-id/{index}").as_bytes(), &mut r)
        .expect("expand");
    let hk = Hkdf::<Sha256>::from_prk(&r).expect("prk");
    let mut out = [r, [0; 32], [0; 32], [0; 32]];
    for (slot, label) in out[1..].iter_mut().zip([
        &b"nmts/v4/share-kem"[..],
        b"nmts/v4/share-auth",
        b"nmts/v4/share-sig",
    ]) {
        hk.expand(label, slot).expect("expand");
    }
    out
}

fn payload<'a>(name: &'a [u8], hash: &'a [u8]) -> SharePayload<'a> {
    SharePayload {
        item_id: b"6a0f2b1c-1111-4222-8333-444455556666",
        name_ct: name,
        content_hash_ct: hash,
    }
}

fn identity_case(keys: &DerivedKeys, index: u32) -> Value {
    let seeds = share_seeds_from_root(&keys.share_id_root, index);
    let id = share::public_key_at(&seeds, index);
    let mut case = json!({
        "index": index,
        "kem_seed_hex": hex::encode(*seeds.kem),
        "auth_secret_hex": hex::encode(*seeds.auth),
        "sig_seed_hex": hex::encode(*seeds.sig),
        "root_hex": hex::encode(id.root()),
        "address_hex": hex::encode(id.address().as_bytes()),
        "address_display": id.address().display(),
        "identity_len": id.to_bytes().len(),
        "identity_sha256": sha256_hex(id.to_bytes()),
    });
    if index == 0 {
        case["identity_hex"] = json!(hex::encode(id.to_bytes()));
    }
    case
}

fn build() -> Value {
    let (code, keys) = account();
    let sender_root: [u8; 32] = ramp(0x60);
    let sender_seeds = share_seeds_from_root(&sender_root, SENDER_INDEX);
    let sender = share::public_key_at(&sender_seeds, SENDER_INDEX);
    let recipient = share::public_key_at(
        &share_seeds_from_root(&keys.share_id_root, RECIPIENT_INDEX),
        RECIPIENT_INDEX,
    );
    let (name, hash): ([u8; 61], [u8; 104]) = (ramp(0x40), ramp(0x80));
    let (dek, kem_r, nonce): ([u8; 32], [u8; 80], [u8; 24]) = (ramp(0xE0), ramp(0xD0), ramp(0x1A));
    let envelope = share::wrap_as_with_randomness(
        &sender_seeds,
        SENDER_INDEX,
        &recipient,
        &recipient.address(),
        &dek,
        &payload(&name, &hash),
        &kem_r,
        &nonce,
    )
    .expect("wrap");
    json!({
        "format": "NCF-4",
        "section": "5",
        "note": "R4(N) = HKDF-Expand(shareIdRoot, \"nmts/v4/share-id/\" || dec(N), 32) for every N including 0; seeds \
                 are nmts/v4/share-kem, share-auth, share-sig under R4(N). Identity: 0x02 || u32be(N) || composite pk \
                 (2656) || u32be(key_epoch=0) || MLKEM1024-P384 ek (1665) || X25519 (32) || composite signature (34419) \
                 over the preceding bytes with context nmts/v4/identity-bundle. Address = SHA-256(\"nmts/v4/share-address\" \
                 || u32be(N) || composite pk), all 32 bytes.",
        "account": { "label": ACCOUNT_LABEL, "code_bytes_hex": hex::encode(code), "share_id_root_hex": hex::encode(*keys.share_id_root) },
        "identities": [identity_case(&keys, 0), identity_case(&keys, RECIPIENT_INDEX)],
        "share": {
            "sender_share_id_root_hex": hex::encode(sender_root),
            "sender_index": SENDER_INDEX,
            "sender_identity_sha256": sha256_hex(sender.to_bytes()),
            "sender_address_hex": hex::encode(sender.address().as_bytes()),
            "recipient_index": RECIPIENT_INDEX,
            "name_share_ct_hex": hex::encode(name),
            "content_hash_share_ct_hex": hex::encode(hash),
            "dek_hex": hex::encode(dek),
            "kem_randomness_hex": hex::encode(kem_r),
            "envelope_nonce_hex": hex::encode(nonce),
            "envelope_len": envelope.len(),
            "envelope_hex": hex::encode(&envelope),
        },
    })
}

#[test]
#[ignore]
fn gen_ncf4_fixture() {
    std::fs::write(fixture_path(), format!("{:#}\n", build())).expect("writable");
}

#[test]
fn ncf4_fixture_reproducible() {
    let committed = std::fs::read_to_string(fixture_path()).expect("readable");
    assert_eq!(
        committed,
        format!("{:#}\n", build()),
        "an NCF-4 address would move; find the change, do not regenerate past it"
    );
}

#[test]
fn ncf4_fixture_holds() {
    let doc: Value =
        serde_json::from_str(&std::fs::read_to_string(fixture_path()).expect("readable"))
            .expect("json");
    let (_, keys) = account();
    let root = h32(&doc["account"]["share_id_root_hex"]);
    assert_eq!(*keys.share_id_root, root);
    for v in doc["identities"].as_array().expect("identities") {
        let n = u32::try_from(v["index"].as_u64().expect("index")).expect("u32");
        let [_, kem, auth, sig] = seeds_independently(&root, n);
        assert_eq!(
            (
                h32(&v["kem_seed_hex"]),
                h32(&v["auth_secret_hex"]),
                h32(&v["sig_seed_hex"])
            ),
            (kem, auth, sig),
            "seeds {n}"
        );
        let id = share::public_key_at(&share_seeds_from_root(&root, n), n);
        assert_eq!(hex::encode(id.root()), s(&v["root_hex"]));
        let independent = Sha256::new()
            .chain_update(b"nmts/v4/share-address")
            .chain_update(id.root())
            .finalize();
        assert_eq!(
            hex::encode(independent),
            s(&v["address_hex"]),
            "address {n}"
        );
        assert_eq!(id.address().display(), s(&v["address_display"]));
        assert_eq!(sha256_hex(id.to_bytes()), s(&v["identity_sha256"]));
        if let Some(full) = v["identity_hex"].as_str() {
            let bytes = hex::decode(full).expect("hex");
            assert_eq!(bytes, id.to_bytes());
            assert_eq!(
                SharePublicKey::from_bytes(&bytes)
                    .expect("parses")
                    .address(),
                id.address()
            );
        }
    }

    let c = &doc["share"];
    let sender_n = u32::try_from(c["sender_index"].as_u64().expect("n")).expect("u32");
    let sender = share::public_key_at(
        &share_seeds_from_root(&h32(&c["sender_share_id_root_hex"]), sender_n),
        sender_n,
    );
    assert_eq!(
        sha256_hex(sender.to_bytes()),
        s(&c["sender_identity_sha256"])
    );
    let sender = SharePublicKey::from_bytes(sender.to_bytes()).expect("parses");
    let n = u32::try_from(c["recipient_index"].as_u64().expect("n")).expect("u32");
    let own = share_seeds_from_root(&root, n);
    let (name, hash) = (
        hex::decode(s(&c["name_share_ct_hex"])).expect("hex"),
        hex::decode(s(&c["content_hash_share_ct_hex"])).expect("hex"),
    );
    let envelope = hex::decode(s(&c["envelope_hex"])).expect("hex");
    assert_eq!(envelope.len(), share::SHARE_ENVELOPE_LEN);
    assert_eq!(
        share::claimed_sender(&envelope).expect("sender"),
        ShareAddress(
            hex::decode(s(&c["sender_address_hex"])).expect("hex")[..]
                .try_into()
                .expect("32")
        )
    );
    let dek = share::unwrap_as(&own, n, &sender, &envelope, &payload(&name, &hash)).expect("opens");
    assert_eq!(*dek, h32(&c["dek_hex"]));
    // The same account under another number does not open it.
    let other = share_seeds_from_root(&root, n + 1);
    assert_eq!(
        share::unwrap_as(&other, n + 1, &sender, &envelope, &payload(&name, &hash)).unwrap_err(),
        ShareError::Auth
    );
}
