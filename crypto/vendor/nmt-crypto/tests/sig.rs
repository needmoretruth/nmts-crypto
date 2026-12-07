//! The identity signature: each component against NIST ACVP, a second SLH-DSA implementation, and the composite's
//! own rules (both halves, the context, no stripping) and pinned bytes.
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa87, Signature, VerifyingKey};
use nmt_crypto::sig::{self, SigError, SigningKey};
use serde_json::Value;
use slh_dsa::{Sha2_256s, SigningKey as SlhSigningKey, VerifyingKey as SlhVerifyingKey};

fn h(v: &Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap_or_else(|| panic!("field {k}"))).expect("hex")
}

fn tests<'a>(file: &'a Value, kind: &str) -> &'a Vec<Value> {
    file[kind].as_array().expect("array")
}

#[test]
fn acvp_ml_dsa_87() {
    let file: Value = serde_json::from_str(include_str!("vectors/acvp-ml-dsa-87.json")).expect("json");
    for t in tests(&file, "keyGen") {
        let seed = ml_dsa::Seed::try_from(h(t, "seed").as_slice()).expect("seed");
        let key = ExpandedSigningKey::<MlDsa87>::from_seed(&seed);
        assert_eq!(key.verifying_key().encode().as_slice(), h(t, "pk"), "keyGen pk {}", t["tcId"]);
        #[allow(deprecated)]
        let expanded = key.to_expanded();
        assert_eq!(expanded.as_slice(), h(t, "sk"), "keyGen sk {}", t["tcId"]);
    }
    for t in tests(&file, "sigGen") {
        let sk = h(t, "sk");
        #[allow(deprecated)]
        let key = ExpandedSigningKey::<MlDsa87>::from_expanded(sk.as_slice().try_into().expect("sk"));
        let sig = key.sign_deterministic(&h(t, "message"), &h(t, "context")).expect("sign");
        assert_eq!(sig.encode().as_slice(), h(t, "signature"), "sigGen {}", t["tcId"]);
    }
    let mut saw = (false, false);
    for t in tests(&file, "sigVer") {
        let pk = h(t, "pk");
        let vk = VerifyingKey::<MlDsa87>::decode(<&EncodedVerifyingKey<MlDsa87>>::try_from(pk.as_slice()).expect("pk"));
        let sig_bytes = h(t, "signature");
        let ok = <&EncodedSignature<MlDsa87>>::try_from(sig_bytes.as_slice())
            .ok()
            .and_then(Signature::<MlDsa87>::decode)
            .is_some_and(|s| vk.verify_with_context(&h(t, "message"), &h(t, "context"), &s));
        let expected = t["testPassed"].as_bool().expect("bool");
        assert_eq!(ok, expected, "sigVer {} ({})", t["tcId"], t["reason"]);
        if expected { saw.0 = true } else { saw.1 = true }
    }
    assert_eq!(saw, (true, true));
}

#[test]
fn acvp_slh_dsa_sha2_256s() {
    let file: Value = serde_json::from_str(include_str!("vectors/acvp-slh-dsa-sha2-256s.json")).expect("json");
    for t in tests(&file, "keyGen") {
        let key = SlhSigningKey::<Sha2_256s>::slh_keygen_internal(&h(t, "skSeed"), &h(t, "skPrf"), &h(t, "pkSeed"));
        assert_eq!(key.to_bytes().as_slice(), h(t, "sk"), "keyGen sk {}", t["tcId"]);
        assert_eq!(key.as_ref().to_bytes().as_slice(), h(t, "pk"), "keyGen pk {}", t["tcId"]);
    }
    for t in tests(&file, "sigGen") {
        let key = SlhSigningKey::<Sha2_256s>::try_from(h(t, "sk").as_slice()).expect("sk");
        let sig = key.try_sign_with_context(&h(t, "message"), &h(t, "context"), None).expect("sign");
        assert_eq!(sig.to_bytes().as_slice(), h(t, "signature"), "sigGen {}", t["tcId"]);
    }
    let mut saw = (false, false);
    for t in tests(&file, "sigVer") {
        let vk = SlhVerifyingKey::<Sha2_256s>::try_from(h(t, "pk").as_slice()).expect("pk");
        let ok = slh_dsa::Signature::<Sha2_256s>::try_from(h(t, "signature").as_slice())
            .is_ok_and(|s| vk.try_verify_with_context(&h(t, "message"), &h(t, "context"), &s).is_ok());
        let expected = t["testPassed"].as_bool().expect("bool");
        assert_eq!(ok, expected, "sigVer {} ({})", t["tcId"], t["reason"]);
        if expected { saw.0 = true } else { saw.1 = true }
    }
    assert_eq!(saw, (true, true));
}

/// Replays fixed bytes as the generator fips205 reads its three seeds from, so both libraries start from the same
/// seeds. Test-only: this is the opposite of a random generator.
struct Replay(Vec<u8>);
impl rand_core::RngCore for Replay {
    fn next_u32(&mut self) -> u32 {
        unreachable!()
    }
    fn next_u64(&mut self) -> u64 {
        unreachable!()
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let n = dest.len();
        dest.copy_from_slice(&self.0[..n]);
        self.0.drain(..n);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl rand_core::CryptoRng for Replay {}

#[test]
fn slh_dsa_agrees_with_a_second_implementation() {
    use fips205::slh_dsa_sha2_256s as other;
    use fips205::traits::{SerDes, Signer, Verifier};
    let seeds: Vec<u8> = (0u8..96).collect();
    let ours = SlhSigningKey::<Sha2_256s>::slh_keygen_internal(&seeds[..32], &seeds[32..64], &seeds[64..]);
    let (their_pk, their_sk) = other::try_keygen_with_rng(&mut Replay(seeds.clone())).expect("keygen");
    assert_eq!(their_pk.clone().into_bytes().as_slice(), ours.as_ref().to_bytes().as_slice());

    let message = b"the same message, signed by two implementations";
    let ctx = b"nmt kit cross-check";
    let our_sig = ours.try_sign_with_context(message, ctx, None).expect("sign").to_bytes();
    let their_sig = their_sk.try_sign_with_rng(&mut Replay(Vec::new()), message, ctx, false).expect("sign");
    assert_eq!(our_sig.as_slice(), their_sig.as_slice());
    assert!(their_pk.verify(message, &their_sig, ctx));
}

#[test]
fn composite_signs_verifies_and_refuses() {
    let key = SigningKey::from_seed(&[1u8; 32]);
    let pk = key.public_key();
    let msg = b"an identity bundle";
    let ctx = b"product/v1/identity";
    let s = key.sign(msg, ctx).expect("sign");
    assert_eq!(s.len(), sig::SIGNATURE_LEN);
    assert_eq!(sig::verify(pk, msg, ctx, s.as_slice()), Ok(()));
    // Deterministic: the same seed and message give the same bytes.
    assert_eq!(key.sign(msg, ctx).expect("sign"), s);

    assert_eq!(sig::verify(pk, b"another bundle", ctx, s.as_slice()), Err(SigError::Invalid));
    assert_eq!(sig::verify(pk, msg, b"product/v1/other", s.as_slice()), Err(SigError::Invalid));
    // Either half alone being wrong refuses the whole.
    for at in [10, sig::ML_DSA_SIGNATURE_LEN + 10, sig::SIGNATURE_LEN - 1] {
        let mut bad = *s;
        bad[at] ^= 1;
        assert_eq!(sig::verify(pk, msg, ctx, bad.as_slice()), Err(SigError::Invalid), "flip at {at}");
    }
    // A half taken from another key's composite does not verify either.
    let other = SigningKey::from_seed(&[2u8; 32]).sign(msg, ctx).expect("sign");
    let mut mixed = *s;
    mixed[sig::ML_DSA_SIGNATURE_LEN..].copy_from_slice(&other[sig::ML_DSA_SIGNATURE_LEN..]);
    assert_eq!(sig::verify(pk, msg, ctx, mixed.as_slice()), Err(SigError::Invalid));
    assert_eq!(sig::verify(pk, msg, &[0u8; 256], s.as_slice()), Err(SigError::Invalid));
    assert_eq!(sig::verify(&pk[1..], msg, ctx, s.as_slice()), Err(SigError::Invalid));
}

#[test]
fn a_stripped_half_is_not_a_plain_signature_on_the_message() {
    let key = SigningKey::from_seed(&[3u8; 32]);
    let msg = b"an identity bundle";
    let ctx = b"product/v1/identity";
    let s = key.sign(msg, ctx).expect("sign");
    let pk = key.public_key();
    let vk = VerifyingKey::<MlDsa87>::decode(<&EncodedVerifyingKey<MlDsa87>>::try_from(&pk[..sig::ML_DSA_PUBLIC_LEN]).expect("pk"));
    let half = Signature::<MlDsa87>::decode(<&EncodedSignature<MlDsa87>>::try_from(&s[..sig::ML_DSA_SIGNATURE_LEN]).expect("sig"))
        .expect("decodes");
    assert!(!vk.verify_with_context(msg, ctx, &half));
    let slh_vk = SlhVerifyingKey::<Sha2_256s>::try_from(&pk[sig::ML_DSA_PUBLIC_LEN..]).expect("pk");
    let slh_half = slh_dsa::Signature::<Sha2_256s>::try_from(&s[sig::ML_DSA_SIGNATURE_LEN..]).expect("sig");
    assert!(slh_vk.try_verify_with_context(msg, ctx, &slh_half).is_err());
}

/// The composite's bytes, pinned: a library upgrade that changed any of them would change every identity a product
/// has published, so it must fail here first.
#[test]
fn composite_known_answer() {
    use sha3::{Digest, Sha3_256};
    let file: Value = serde_json::from_str(include_str!("vectors/nmt-composite-sig.json")).expect("json");
    for v in file["vectors"].as_array().expect("array") {
        let seed: [u8; 32] = h(v, "seed").try_into().expect("seed");
        let key = SigningKey::from_seed(&seed);
        assert_eq!(key.public_key().as_slice(), h(v, "public_key"));
        let s = key.sign(&h(v, "message"), &h(v, "context")).expect("sign");
        assert_eq!(Sha3_256::digest(s.as_slice()).as_slice(), h(v, "signature_sha3_256"));
        assert_eq!(sig::verify(key.public_key(), &h(v, "message"), &h(v, "context"), s.as_slice()), Ok(()));
    }
}
