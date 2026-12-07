//! What each operation costs on this machine, and the SLH-DSA 's' and 'f' sets side by side (the choice STANDARD.md
//! records). `cargo run --release --example timing`. With `--emit-vectors` it prints the composite known-answer file
//! instead (tests/vectors/nmt-composite-sig.json).
use std::time::Instant;

use nmt_crypto::{kem, password, sig};
use sha3::{Digest, Sha3_256};
use slh_dsa::{ParameterSet, Sha2_256f, Sha2_256s, SigningKey};

fn time<T>(label: &str, runs: u32, mut f: impl FnMut() -> T) {
    let start = Instant::now();
    for _ in 0..runs {
        std::hint::black_box(f());
    }
    let per = start.elapsed() / runs;
    println!("{label:<44} {:>10.2} ms", per.as_secs_f64() * 1000.0);
}

fn slh<P: ParameterSet>(name: &str) {
    let seeds = [5u8; 96];
    let key = SigningKey::<P>::slh_keygen_internal(&seeds[..32], &seeds[32..64], &seeds[64..]);
    let msg = [1u8; 8000];
    time(&format!("{name} keygen"), 3, || SigningKey::<P>::slh_keygen_internal(&seeds[..32], &seeds[32..64], &seeds[64..]));
    time(&format!("{name} sign"), 2, || key.try_sign_with_context(&msg, b"c", None));
    let s = key.try_sign_with_context(&msg, b"c", None).expect("sign");
    time(&format!("{name} verify"), 10, || key.as_ref().try_verify_with_context(&msg, b"c", &s));
    println!("{name:<44} {:>10} bytes signature", s.to_bytes().len());
}

fn emit_vectors() {
    let cases: [([u8; 32], &[u8], &[u8]); 2] = [
        ([0u8; 32], b"", b""),
        (core::array::from_fn(|i| i as u8), b"an identity bundle", b"product/v1/identity"),
    ];
    let mut out = Vec::new();
    for (seed, message, ctx) in cases {
        let key = sig::SigningKey::from_seed(&seed);
        let s = key.sign(message, ctx).expect("sign");
        out.push(format!(
            "  {{\"seed\": \"{}\", \"message\": \"{}\", \"context\": \"{}\", \"public_key\": \"{}\", \"signature_sha3_256\": \"{}\"}}",
            hex::encode(seed),
            hex::encode(message),
            hex::encode(ctx),
            hex::encode(key.public_key()),
            hex::encode(Sha3_256::digest(s.as_slice()))
        ));
    }
    println!("{{\"source\": \"nmt-crypto 1.0.0, examples/timing.rs --emit-vectors\", \"vectors\": [\n{}\n]}}", out.join(",\n"));
}

fn main() {
    if std::env::args().any(|a| a == "--emit-vectors") {
        return emit_vectors();
    }
    let dk = kem::DecapsulationKey::from_seed(&[3u8; 32]).expect("seed");
    time("MLKEM1024-P384 key from seed", 20, || kem::DecapsulationKey::from_seed(&[3u8; 32]));
    time("MLKEM1024-P384 encapsulate", 20, || kem::encapsulate(dk.encapsulation_key()));
    let (ct, _) = kem::encapsulate(dk.encapsulation_key()).expect("encaps");
    time("MLKEM1024-P384 decapsulate", 20, || dk.decapsulate(&ct));

    let key = sig::SigningKey::from_seed(&[4u8; 32]);
    let msg = [2u8; 8000];
    time("composite key from seed", 3, || sig::SigningKey::from_seed(&[4u8; 32]));
    time("composite sign", 2, || key.sign(&msg, b"ctx"));
    let s = key.sign(&msg, b"ctx").expect("sign");
    time("composite verify", 10, || sig::verify(key.public_key(), &msg, b"ctx", s.as_slice()));

    let ml = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa87>::from_seed(&[6u8; 32].into());
    time("ML-DSA-87 alone sign (a short-lived token)", 20, || ml.sign_deterministic(&msg[..200], b""));
    let one = ml.sign_deterministic(&msg[..200], b"").expect("sign");
    println!("{:<44} {:>10} bytes signature", "ML-DSA-87", one.encode().len());

    for (m, t, label) in [(19 * 1024, 2, "Argon2id 19 MiB, 2 passes (games today)"), (password::ARGON2ID_MEMORY_KIB, password::ARGON2ID_PASSES, "Argon2id standard set (64 MiB, 3 passes)")] {
        let params = argon2::Params::new(m, t, password::ARGON2ID_LANES, Some(password::ARGON2ID_OUTPUT_LEN)).expect("params");
        let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        let mut out = [0u8; 32];
        time(label, 3, || a.hash_password_into(b"password", &[7u8; 16], &mut out));
    }

    slh::<Sha2_256s>("SLH-DSA-SHA2-256s");
    slh::<Sha2_256f>("SLH-DSA-SHA2-256f");
}
