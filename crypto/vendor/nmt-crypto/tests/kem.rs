//! MLKEM1024-P384 against the CFRG draft's published vectors, and the refusals.
use nmt_crypto::kem::{self, DecapsulationKey, KemError};
use serde::Deserialize;

#[derive(Deserialize)]
struct File {
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    seed: String,
    randomness: String,
    encapsulation_key: String,
    ciphertext: String,
    shared_secret: String,
}

fn vectors() -> Vec<Vector> {
    let raw = include_str!("vectors/cfrg-mlkem1024-p384.json");
    serde_json::from_str::<File>(raw).expect("vector file").vectors
}

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).expect("hex")
}

#[test]
fn cfrg_vectors_key_encapsulate_decapsulate() {
    let all = vectors();
    assert_eq!(all.len(), 10);
    for (i, v) in all.iter().enumerate() {
        let seed: [u8; 32] = h(&v.seed).try_into().expect("seed");
        let dk = DecapsulationKey::from_seed(&seed).expect("seed expands");
        assert_eq!(dk.encapsulation_key().as_slice(), h(&v.encapsulation_key), "ek #{i}");

        let randomness: [u8; kem::ENCAPS_RANDOMNESS_LEN] = h(&v.randomness).try_into().expect("randomness");
        let (ct, ss) = kem::encapsulate_deterministic(dk.encapsulation_key(), &randomness).expect("encaps");
        assert_eq!(ct.as_slice(), h(&v.ciphertext), "ct #{i}");
        assert_eq!(ss.as_slice(), h(&v.shared_secret), "ss #{i}");

        let opened = dk.decapsulate(&h(&v.ciphertext)).expect("decaps");
        assert_eq!(opened.as_slice(), h(&v.shared_secret), "decaps #{i}");
    }
}

#[test]
fn random_encapsulation_round_trips() {
    let dk = DecapsulationKey::from_seed(&[7u8; 32]).expect("seed");
    let (ct, ss) = kem::encapsulate(dk.encapsulation_key()).expect("encaps");
    assert_eq!(dk.decapsulate(&ct).expect("decaps"), ss);
    let (ct2, ss2) = kem::encapsulate(dk.encapsulation_key()).expect("encaps");
    assert_ne!(ct, ct2);
    assert_ne!(ss, ss2);
}

#[test]
fn refuses_malformed_keys_and_ciphertexts() {
    let dk = DecapsulationKey::from_seed(&[9u8; 32]).expect("seed");
    let ek = dk.encapsulation_key();
    assert_eq!(kem::check_encapsulation_key(ek), Ok(()));
    assert_eq!(kem::check_encapsulation_key(&ek[1..]).unwrap_err(), KemError::BadEncapsulationKey);

    // The P-384 half: compressed tag, a point off the curve, and the identity are all refused.
    let mut compressed = *ek;
    compressed[kem::PQ_EK_LEN] = 0x02;
    assert_eq!(kem::check_encapsulation_key(&compressed).unwrap_err(), KemError::BadEncapsulationKey);
    let mut off_curve = *ek;
    off_curve[kem::ENCAPSULATION_KEY_LEN - 1] ^= 1;
    assert_eq!(kem::check_encapsulation_key(&off_curve).unwrap_err(), KemError::BadEncapsulationKey);
    let mut zero = *ek;
    zero[kem::PQ_EK_LEN..].fill(0);
    assert_eq!(kem::check_encapsulation_key(&zero).unwrap_err(), KemError::BadEncapsulationKey);

    // The ML-KEM half: a coefficient at or above q fails FIPS 203's modulus check.
    let mut bad_pq = *ek;
    bad_pq[0] = 0xff;
    bad_pq[1] = 0xff;
    assert_eq!(kem::check_encapsulation_key(&bad_pq).unwrap_err(), KemError::BadEncapsulationKey);

    let (ct, ss) = kem::encapsulate(ek).expect("encaps");
    assert_eq!(dk.decapsulate(&ct[1..]).unwrap_err(), KemError::BadCiphertext);
    let mut bad_point = ct;
    bad_point[kem::CIPHERTEXT_LEN - 1] ^= 1;
    assert_eq!(dk.decapsulate(&bad_point).unwrap_err(), KemError::BadCiphertext);
    // A changed ML-KEM half decapsulates (implicit rejection) but to a different secret.
    let mut flipped = ct;
    flipped[0] ^= 1;
    assert_ne!(dk.decapsulate(&flipped).expect("implicit rejection"), ss);
}
