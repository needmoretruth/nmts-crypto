//! NCF-3 conformance vectors (docs/CRYPTO-FORMAT-NCF3.md §7).
//!
//! This file both GENERATES and VERIFIES `tests/vectors/ncf3.json` — the canonical
//! conformance artifact shared with the standalone recovery tool. Because generation and
//! verification use the deterministic (caller-nonce) constructors, the whole file is gated
//! on the `vectors` feature and does nothing without it.
//!
//! * Regenerate (writes the JSON):
//!   `cargo test --features vectors gen_vectors -- --ignored --nocapture`
//! * Verify (default; reads the committed JSON):
//!   `cargo test --features vectors`
#![cfg(feature = "vectors")]

use nmts_crypto::codes::{AccountCode, VoucherCode};
use nmts_crypto::framing::{
    forge_stream_with_final_flag, verify_part_set, FramingError, Header, StreamDecryptor,
    StreamEncryptor, DEFAULT_CHUNK_SIZE_LOG2, HEADER_LEN, TAG_LEN,
};
use nmts_crypto::{b64, kdf, manifest, wrap};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

// ----- Fixed inputs (deterministic; documented in the JSON) --------------------------

/// Fixed file DEK for framing/negative vectors: bytes 0x00..0x1F.
fn dek_a() -> [u8; 32] {
    let mut d = [0u8; 32];
    for (i, b) in d.iter_mut().enumerate() {
        *b = i as u8;
    }
    d
}

/// Fixed stream nonce prefix: bytes 0x20..0x2F.
fn nonce_prefix_a() -> [u8; 16] {
    let mut n = [0u8; 16];
    for (i, b) in n.iter_mut().enumerate() {
        *b = 0x20 + i as u8;
    }
    n
}

/// Fixed envelope key: bytes 0x40..0x5F.
fn env_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = 0x40 + i as u8;
    }
    k
}

/// Fixed envelope nonce: bytes 0x60..0x77.
fn env_nonce() -> [u8; 24] {
    let mut n = [0u8; 24];
    for (i, b) in n.iter_mut().enumerate() {
        *b = 0x60 + i as u8;
    }
    n
}

/// Deterministic plaintext used by every framing vector: `byte[i] = i mod 256`.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 256) as u8).collect()
}

/// A run of `N` bytes starting at `base`, wrapping at 256. Every fixed share input below is one
/// of these, so the JSON says what it is and a foreign implementation can rebuild it by hand.
fn ramp<const N: usize>(base: u8) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = base.wrapping_add(i as u8);
    }
    out
}

/// Nonce prefix for part `index` of a multi-part vector.
///
/// Distinct per part on purpose: the parts of one file share a DEK, so two parts drawing the
/// same prefix would repeat chunk nonces under one key — the failure XChaCha20-Poly1305 does not
/// survive. Production draws a fresh random prefix per part; this is its deterministic stand-in.
fn part_nonce_prefix(index: u32) -> [u8; 16] {
    ramp(0x40u8.wrapping_add((index as u8).wrapping_mul(16)))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("vectors")
        .join("ncf3.json")
}

// ----- Framing helpers ---------------------------------------------------------------

/// Encrypts a full stream deterministically at the given chunk size (vectors only).
fn encrypt_fixed(dek: &[u8; 32], nonce_prefix: [u8; 16], log2: u8, plaintext: &[u8]) -> Vec<u8> {
    let mut enc = StreamEncryptor::with_fixed(dek, plaintext.len() as u64, nonce_prefix, log2);
    let mut stream = Vec::new();
    stream.extend_from_slice(enc.header());
    stream.extend_from_slice(&enc.push(plaintext).unwrap());
    stream.extend_from_slice(&enc.finish().unwrap());
    stream
}

/// The five positive framing sizes (label, plaintext_len).
fn framing_sizes() -> Vec<(&'static str, usize)> {
    let mib4 = 4 * 1024 * 1024;
    vec![
        ("empty_0B", 0),
        ("one_byte", 1),
        ("exact_4MiB", mib4),
        ("4MiB_plus_1", mib4 + 1),
        ("three_chunk_9MiB", 9 * 1024 * 1024),
    ]
}

// =====================================================================================
// GENERATION
// =====================================================================================

#[test]
#[ignore = "run explicitly to (re)generate tests/vectors/ncf3.json"]
fn gen_vectors() {
    let mut root = serde_json::Map::new();
    root.insert("format".into(), json!("NCF-3"));
    root.insert(
        "note".into(),
        json!(
            "Conformance vectors for the NCF-3 format (see docs/CRYPTO-FORMAT-NCF3.md). \
             Framing plaintext is byte[i] = i mod 256. All hex is lowercase. Deterministic \
             DEK/nonce values are vector-only; production never accepts caller nonces."
        ),
    );

    // --- KDF vectors ------------------------------------------------------------------
    root.insert("kdf".into(), Value::Array(gen_kdf_vectors()));

    // --- Voucher encoding vector ------------------------------------------------------
    root.insert("voucher".into(), Value::Array(gen_voucher_vectors()));

    // --- Envelope vectors -------------------------------------------------------------
    root.insert("envelope".into(), Value::Array(gen_envelope_vectors()));

    // --- Negative envelope vectors (§7.2) ---------------------------------------------
    root.insert(
        "envelope_negative".into(),
        Value::Array(gen_envelope_negative()),
    );

    // --- Framing digests --------------------------------------------------------------
    root.insert("framing".into(), Value::Array(gen_framing_vectors()));

    // --- Multi-part header sets (§7.3) ------------------------------------------------
    root.insert("framing_parts".into(), Value::Array(gen_part_vectors()));

    // --- Negative framing vectors -----------------------------------------------------
    root.insert(
        "framing_negative".into(),
        Value::Array(gen_negative_vectors()),
    );

    let json = serde_json::to_string_pretty(&Value::Object(root)).unwrap();
    let path = vectors_path();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, json + "\n").unwrap();
    eprintln!("wrote {}", path.display());
}

/// The three KDF codes: all-zero, a fixed pattern, and a check-symbol edge case.
fn kdf_code_bytes() -> Vec<(&'static str, [u8; 20])> {
    // all-zero (check symbol '0')
    let zero = [0u8; 20];

    // fixed pattern
    let mut pat = [0u8; 20];
    for (i, b) in pat.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(17).wrapping_add(3);
    }

    // check-symbol edge case: choose the last byte so the Crockford check value is 36 ('U').
    let mut edge = [0x11u8; 20];
    for last in 0u16..=255 {
        edge[19] = last as u8;
        let mut acc: u32 = 0;
        for &b in &edge {
            acc = (acc * 256 + b as u32) % 37;
        }
        if acc == 36 {
            break;
        }
    }

    vec![
        ("all_zero", zero),
        ("fixed_pattern", pat),
        ("extended_check_symbol_U", edge),
    ]
}

fn gen_kdf_vectors() -> Vec<Value> {
    kdf_code_bytes()
        .into_iter()
        .map(|(label, bytes)| {
            let code = AccountCode::from_bytes(bytes);
            let keys = kdf::derive_from_bytes(&bytes).unwrap();
            // Recompute master separately for the vector (derive() does not expose it).
            let master = derive_master(&bytes);
            json!({
                "label": label,
                "note": "Every output of the NCF-3 account-code chain (§1). `wallet_seed_hex` is \
                         wallet 0 under its historical key name — the JS conformance harnesses \
                         read that exact spelling — and `wallet_seed_1_hex` / `wallet_seed_10_hex` \
                         cover the decimal-label rule (wallet 10 is not wallet 1 with a zero). \
                         `recovery_patch_name` is not a key: it is the public name the recovery \
                         manifest is stored under inside a quilt (§2.3), pinned here because the \
                         browser and the standalone recovery tool must compute the same one or a \
                         recovery finds nothing. `ai_account_code_N` is the AI-ACCOUNT tree of \
                         §1.5 (added 2026-09-06, the product rule of 2026-09-06): the code of sub-account N, expanded \
                         from `ai_account_root` and encoded exactly like any account code. \
                         `ai_account_code_1_1` is the first child OF that first child — it is \
                         computed by running the whole §1 chain on `ai_account_code_1` and asking \
                         it for its own first AI account, which is what pins the rule that the \
                         tree carries on downward with no special case per level.",
                "code_display": code.display(),
                "code_canonical": code.canonical(),
                "code_bytes_hex": hex::encode(bytes),
                "master_hex": hex::encode(master),
                "account_id_hex": hex::encode(keys.account_id),
                "account_id_b64": keys.account_id_b64(),
                "auth_secret_hex": hex::encode(*keys.auth_secret),
                "data_key_hex": hex::encode(*keys.data_key),
                "file_list_key_hex": hex::encode(*keys.file_list_key),
                "wallet_root_hex": hex::encode(*keys.wallet_root),
                "wallet_seed_hex": hex::encode(*keys.wallet_seed_for(0)),
                "wallet_seed_1_hex": hex::encode(*keys.wallet_seed_for(1)),
                "wallet_seed_10_hex": hex::encode(*keys.wallet_seed_for(10)),
                "ai_account_root_hex": hex::encode(*keys.ai_account_root),
                "ai_account_code_1": ai_code(&keys, 1),
                "ai_account_code_2": ai_code(&keys, 2),
                "ai_account_code_3": ai_code(&keys, 3),
                "ai_account_code_1_1": grandchild_code(&keys),
                "recovery_patch_name": manifest::recovery_patch_name(&keys.data_key),
            })
        })
        .collect()
}

/// The display form of AI account `index` under `keys` (NCF-3 §1.5).
fn ai_code(keys: &kdf::DerivedKeys, index: u32) -> String {
    keys.ai_account_code_for(index)
        .expect("ai-account indexes here are >= 1")
        .display()
}

/// The first AI account OF the first AI account — the whole §1 chain run again on a derived code.
fn grandchild_code(keys: &kdf::DerivedKeys) -> String {
    let child = keys.ai_account_code_for(1).expect("index >= 1");
    let child_keys = kdf::derive_from_bytes(child.as_bytes()).expect("a child code is a code");
    ai_code(&child_keys, 1)
}

/// Recomputes just the Argon2id master for the vector file (mirrors kdf.rs constants).
fn derive_master(code_bytes: &[u8; 20]) -> [u8; 32] {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(
        kdf::ARGON2_M_COST,
        kdf::ARGON2_T_COST,
        kdf::ARGON2_P_COST,
        Some(kdf::MASTER_LEN),
    )
    .unwrap();
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut master = [0u8; 32];
    argon
        .hash_password_into(code_bytes, kdf::ARGON2_SALT, &mut master)
        .unwrap();
    master
}

fn gen_voucher_vectors() -> Vec<Value> {
    let mut bytes = [0u8; 16];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(29).wrapping_add(7);
    }
    let v = VoucherCode::from_bytes(bytes);
    vec![json!({
        "label": "fixed_pattern",
        "code_bytes_hex": hex::encode(bytes),
        "code_display": v.display(),
        "code_canonical": v.canonical(),
        "code_hash_hex": hex::encode(v.code_hash()),
    })]
}

fn gen_envelope_vectors() -> Vec<Value> {
    let key = env_key();
    let nonce = env_nonce();

    // dek-wrap: wrap a fixed 32-byte DEK.
    let dek = dek_a();
    let dek_env = wrap::seal_with_nonce(&key, &nonce, wrap::AAD_DEK_WRAP, &dek);

    // name: encrypt a UTF-8 name (incl. multi-byte to lock UTF-8 handling).
    let name = "다국어 файл 📁.txt";
    let name_env = wrap::seal_with_nonce(&key, &nonce, wrap::AAD_NAME, name.as_bytes());

    vec![
        json!({
            "label": "dek_wrap",
            "note": "Envelope layout is nonce(24) || commitment(32) || ciphertext+tag. The \
                     commitment binds the envelope to one key, so a single ciphertext cannot be \
                     built to open under two keys into two plaintexts; it is checked FIRST and in \
                     constant time, and `commitment_hex` is the slice at bytes 24..56.",
            "key_hex": hex::encode(key),
            "aad": String::from_utf8(wrap::AAD_DEK_WRAP.to_vec()).unwrap(),
            "nonce_hex": hex::encode(nonce),
            "commitment_hex": hex::encode(wrap::commitment(&key, &nonce, wrap::AAD_DEK_WRAP)),
            "plaintext_hex": hex::encode(dek),
            "envelope_hex": hex::encode(&dek_env),
            "envelope_len": dek_env.len(),
        }),
        json!({
            "label": "name",
            "note": "A UTF-8 file name under the same key but a different AAD, so an envelope of \
                     one kind cannot be opened as another. The multi-byte characters are there to \
                     pin UTF-8 handling rather than a byte count.",
            "key_hex": hex::encode(key),
            "aad": String::from_utf8(wrap::AAD_NAME.to_vec()).unwrap(),
            "nonce_hex": hex::encode(nonce),
            "commitment_hex": hex::encode(wrap::commitment(&key, &nonce, wrap::AAD_NAME)),
            "plaintext_utf8": name,
            "plaintext_hex": hex::encode(name.as_bytes()),
            "envelope_hex": hex::encode(&name_env),
        }),
    ]
}

/// §7.2 negative: an envelope whose key commitment has been altered must not open.
fn gen_envelope_negative() -> Vec<Value> {
    let key = env_key();
    let nonce = env_nonce();
    let dek = dek_a();
    let mut env = wrap::seal_with_nonce(&key, &nonce, wrap::AAD_DEK_WRAP, &dek);
    // Flip a bit inside the commitment field (bytes 24..56).
    env[wrap::ENVELOPE_NONCE_LEN] ^= 0x01;

    vec![json!({
        "type": "altered_commitment",
        "description": "one bit flipped in the envelope's key-commitment field",
        "note": "The commitment is verified before the AEAD tag, so this is refused by the \
                 commitment check rather than by Poly1305 — and it returns the same error a bad \
                 tag gives, because an attacker who could tell 'wrong key' from 'tampered bytes' \
                 would learn which half of a guess was right.",
        "key_hex": hex::encode(key),
        "aad": String::from_utf8(wrap::AAD_DEK_WRAP.to_vec()).unwrap(),
        "envelope_hex": hex::encode(&env),
        "expect": "fail",
    })]
}

fn gen_framing_vectors() -> Vec<Value> {
    let dek = dek_a();
    let np = nonce_prefix_a();
    framing_sizes()
        .into_iter()
        .map(|(label, len)| {
            let pt = pattern(len);
            let stream = encrypt_fixed(&dek, np, DEFAULT_CHUNK_SIZE_LOG2, &pt);
            let mut obj = serde_json::Map::new();
            obj.insert("label".into(), json!(label));
            obj.insert("plaintext_len".into(), json!(len));
            obj.insert("dek_hex".into(), json!(hex::encode(dek)));
            obj.insert("nonce_prefix_hex".into(), json!(hex::encode(np)));
            obj.insert("chunk_size_log2".into(), json!(DEFAULT_CHUNK_SIZE_LOG2));
            obj.insert("plaintext_pattern".into(), json!("byte[i]=i%256"));
            obj.insert("stream_len".into(), json!(stream.len()));
            obj.insert("stream_sha256".into(), json!(sha256_hex(&stream)));
            // Include full bytes for the tiny streams (decoder self-test convenience).
            if len <= 1 {
                obj.insert("stream_hex".into(), json!(hex::encode(&stream)));
            }
            Value::Object(obj)
        })
        .collect()
}

/// §7.3 multi-part: a complete 3-part set, each part its own stream under ONE DEK.
///
/// Before NCF-3 nothing in a part's header said which part it was, so the server could serve part
/// 2 where part 1 belonged and every chunk still authenticated. The counters are in the header and
/// the header is in every chunk's AAD, so the set is now checkable — and a MISSING part is
/// invisible to the AEAD (bytes never handed over are never checked), which is why
/// `verify_part_set` has to count them separately.
fn gen_part_vectors() -> Vec<Value> {
    let dek = dek_a();
    let total = 3u32;
    let bodies: [&[u8]; 3] = [b"first part", b"second part", b"third and last part"];

    let parts: Vec<Value> = (0..total)
        .map(|index| {
            let body = bodies[index as usize];
            let stream = encrypt_part(&dek, index, total, body);
            json!({
                "part_index": index,
                "part_total": total,
                "plaintext_utf8": String::from_utf8(body.to_vec()).unwrap(),
                "plaintext_hex": hex::encode(body),
                "nonce_prefix_hex": hex::encode(part_nonce_prefix(index)),
                "header_hex": hex::encode(&stream[..HEADER_LEN]),
                "stream_len": stream.len(),
                "stream_hex": hex::encode(&stream),
            })
        })
        .collect();

    vec![json!({
        "label": "three_part_file",
        "note": "One file split into 3 parts under a single DEK (§7.3). Each part is a complete \
                 stream whose header carries part_index/part_total; the whole header is AAD for \
                 every chunk, so a part decrypted in the wrong position fails to authenticate. \
                 A conforming reader must ALSO count the set — see framing_negative/\
                 swapped_part_index for the tamper case, and note that an omitted part cannot be \
                 caught by the AEAD at all.",
        "dek_hex": hex::encode(dek),
        "chunk_size_log2": DEFAULT_CHUNK_SIZE_LOG2,
        "part_total": total,
        "verify_part_set": "ok",
        "parts": parts,
    })]
}

/// One part of a multi-part file, encrypted deterministically.
fn encrypt_part(dek: &[u8; 32], index: u32, total: u32, body: &[u8]) -> Vec<u8> {
    let mut enc = StreamEncryptor::new_part_with_nonce_prefix(
        dek,
        body.len() as u64,
        index,
        total,
        part_nonce_prefix(index),
        DEFAULT_CHUNK_SIZE_LOG2,
    );
    let mut out = enc.header().to_vec();
    out.extend_from_slice(&enc.push(body).unwrap());
    out.extend_from_slice(&enc.finish().unwrap());
    out
}

fn gen_negative_vectors() -> Vec<Value> {
    let dek = dek_a();
    let np = nonce_prefix_a();
    let mut out = Vec::new();

    // flipped_tag: 1-byte stream, flip a bit in the final tag (last byte).
    {
        let mut s = encrypt_fixed(&dek, np, DEFAULT_CHUNK_SIZE_LOG2, &pattern(1));
        let last = s.len() - 1;
        s[last] ^= 0x01;
        out.push(json!({
            "type": "flipped_tag",
            "description": "one bit flipped in the final chunk's Poly1305 tag",
            "dek_hex": hex::encode(dek),
            "stream_hex": hex::encode(&s),
            "expect": "fail",
        }));
    }

    // truncated_final_chunk: drop the last byte of a single-chunk stream.
    {
        let mut s = encrypt_fixed(&dek, np, DEFAULT_CHUNK_SIZE_LOG2, &pattern(100));
        s.pop();
        out.push(json!({
            "type": "truncated_final_chunk",
            "description": "last byte removed — the stream ends mid-chunk",
            "note": "Refused on the byte count, not the tag: the decoder runs out of input before it has a tag to check. A conforming reader may report either, but it must not accept.",
            "dek_hex": hex::encode(dek),
            "stream_hex": hex::encode(&s),
            "expect": "fail",
        }));
    }

    // reordered_chunks: 4 tiny chunks (log2=6), swap chunk 0 and chunk 1.
    {
        let log2 = 6u8; // 64-byte chunks
        let mut s = encrypt_fixed(&dek, np, log2, &pattern(200));
        let chunk_ct = (1usize << log2) + TAG_LEN; // 80 bytes
        let c0 = HEADER_LEN;
        let c1 = HEADER_LEN + chunk_ct;
        let (a, b) = s.split_at_mut(c1);
        a[c0..c0 + chunk_ct].swap_with_slice(&mut b[..chunk_ct]);
        out.push(json!({
            "type": "reordered_chunks",
            "description": "chunk 0 and chunk 1 swapped (chunk_size_log2=6)",
            "dek_hex": hex::encode(dek),
            "stream_hex": hex::encode(&s),
            "expect": "fail",
        }));
    }

    // wrong_is_final: final chunk authenticated with is_final=0x00.
    {
        let log2 = 6u8;
        let s = forge_stream_with_final_flag(&dek, &pattern(200), np, log2, false);
        out.push(json!({
            "type": "wrong_is_final",
            "description": "final chunk sealed with is_final=false",
            "dek_hex": hex::encode(dek),
            "stream_hex": hex::encode(&s),
            "expect": "fail",
        }));
    }

    // swapped_part_index: part 1's header in front of part 0's body (§7.3). Both are genuine
    // parts of one genuine file under one genuine DEK — only the position is a lie, and before
    // NCF-3 that lie authenticated cleanly because nothing in the header named the part.
    //
    // The two bodies must be the same length. They were not, once: "first part" is ten bytes
    //    and "second part" is eleven, so the forged stream declared eleven and carried ten. A
    //    reader could refuse it on the byte count and never reach the AAD — and the vector, whose
    //    whole purpose is to prove the AAD binds the part index, would have passed without that
    //    binding existing at all. Equal lengths leave the position as the ONLY lie.
    {
        let total = 3u32;
        let p0 = encrypt_part(&dek, 0, total, b"first part");
        let p1 = encrypt_part(&dek, 1, total, b"secnd part");
        let mut forged = p1[..HEADER_LEN].to_vec();
        forged.extend_from_slice(&p0[HEADER_LEN..]);
        out.push(json!({
            "type": "swapped_part_index",
            "description": "part 1's header placed in front of part 0's body",
            "note": "The whole header is AAD for every chunk, so a part served in the wrong \
                     position no longer authenticates. Compare framing_parts/three_part_file, \
                     where each part opens in its own position.",
            "dek_hex": hex::encode(dek),
            "stream_hex": hex::encode(&forged),
            "expect": "fail",
        }));
    }

    // plaintext_len_mismatch: corrupt the header's plaintext_len field.
    {
        let mut s = encrypt_fixed(&dek, np, DEFAULT_CHUNK_SIZE_LOG2, &pattern(100));
        // NCF-3 header: plaintext_len is at 16..24. Bytes 8..16 are part_index || part_total,
        //    and this line used to write there — an NCF-1 offset left behind by the reframing.
        //    The vector still failed, so nothing noticed: it was rejected as an impossible part
        //    placement (`part_total == 0`) rather than for the reason its own name gives.
        s[16..24].copy_from_slice(&99u64.to_le_bytes());
        out.push(json!({
            "type": "plaintext_len_mismatch",
            "description": "header plaintext_len changed 100 -> 99 (breaks AAD)",
            "note": "The whole 72-byte header is AAD for every chunk, so editing plaintext_len \
                     breaks the first chunk's tag. Its offset is 16..24; bytes 8..16 are \
                     part_index || part_total, and writing there is a DIFFERENT vector.",
            "dek_hex": hex::encode(dek),
            "stream_hex": hex::encode(&s),
            "expect": "fail",
        }));
    }

    out
}

// =====================================================================================
// VERIFICATION (default run)
// =====================================================================================

fn load() -> Value {
    let raw = std::fs::read_to_string(vectors_path())
        .expect("tests/vectors/ncf3.json missing — run gen_vectors first");
    serde_json::from_str(&raw).expect("ncf3.json is valid JSON")
}

fn hexd(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(v[key].as_str().unwrap()).unwrap()
}

fn as32(v: &Value, key: &str) -> [u8; 32] {
    hexd(v, key).try_into().unwrap()
}

#[test]
fn verify_kdf() {
    let doc = load();
    for v in doc["kdf"].as_array().unwrap() {
        let code_bytes: [u8; 20] = hexd(v, "code_bytes_hex").try_into().unwrap();

        // The canonical/display code strings must parse back to these exact bytes.
        let parsed = AccountCode::parse(v["code_canonical"].as_str().unwrap()).unwrap();
        assert_eq!(parsed.as_bytes(), &code_bytes, "canonical parse mismatch");
        let parsed_disp = AccountCode::parse(v["code_display"].as_str().unwrap()).unwrap();
        assert_eq!(
            parsed_disp.as_bytes(),
            &code_bytes,
            "display parse mismatch"
        );

        // Derivation must reproduce the stored keys.
        let master = derive_master(&code_bytes);
        assert_eq!(
            hex::encode(master),
            v["master_hex"].as_str().unwrap(),
            "master"
        );
        let keys = kdf::derive_from_bytes(&code_bytes).unwrap();
        assert_eq!(
            hex::encode(keys.account_id),
            v["account_id_hex"].as_str().unwrap(),
            "account_id"
        );
        assert_eq!(
            keys.account_id_b64(),
            v["account_id_b64"].as_str().unwrap(),
            "account_id_b64"
        );
        assert_eq!(
            hex::encode(*keys.auth_secret),
            v["auth_secret_hex"].as_str().unwrap(),
            "auth_secret"
        );
        assert_eq!(
            hex::encode(*keys.data_key),
            v["data_key_hex"].as_str().unwrap(),
            "data_key"
        );
        assert_eq!(
            hex::encode(*keys.file_list_key),
            v["file_list_key_hex"].as_str().unwrap(),
            "file_list_key"
        );
        // Not a key — the public name the manifest is stored under inside a quilt. It is pinned
        // in the same group as the key it derives from, because the account code is the only
        // thing a recovery has and this is what turns that code into a place to look.
        assert_eq!(
            manifest::recovery_patch_name(&keys.data_key),
            v["recovery_patch_name"].as_str().unwrap(),
            "recovery_patch_name"
        );
        assert_eq!(
            hex::encode(*keys.wallet_root),
            v["wallet_root_hex"].as_str().unwrap(),
            "wallet_root"
        );
        // `wallet_seed_hex` is wallet 0 under its historical key name — the JS conformance
        // harnesses read that exact spelling, so it stays.
        for (index, key) in [
            (0u32, "wallet_seed_hex"),
            (1, "wallet_seed_1_hex"),
            (10, "wallet_seed_10_hex"),
        ] {
            assert_eq!(
                hex::encode(*keys.wallet_seed_for(index)),
                v[key].as_str().unwrap(),
                "wallet_seed({index})"
            );
        }

        // §1.5 — the AI-account tree (added 2026-09-06, the product rule of 2026-09-06). The root first, then the three
        // codes it expands to, then the grandchild: if any of those four strings moved, an account
        // could no longer recompute the codes it handed to an agent and the tree would be lost
        // with no other symptom.
        assert_eq!(
            hex::encode(*keys.ai_account_root),
            v["ai_account_root_hex"].as_str().unwrap(),
            "ai_account_root"
        );
        for index in 1u32..=3 {
            assert_eq!(
                ai_code(&keys, index),
                v[format!("ai_account_code_{index}")].as_str().unwrap(),
                "ai_account_code({index})"
            );
        }
        assert_eq!(
            grandchild_code(&keys),
            v["ai_account_code_1_1"].as_str().unwrap(),
            "ai_account_code_1_1 — the tree must carry on downward under one rule"
        );
        // Every AI-account code must be an ordinary, parseable account code.
        for index in 1u32..=3 {
            let display = v[format!("ai_account_code_{index}")].as_str().unwrap();
            AccountCode::parse(display).expect("an AI-account code parses like any account code");
        }
        // 0 has no code: the parent walks 1..=n, so a code outside that walk cannot exist.
        assert!(keys.ai_account_code_for(0).is_err(), "index 0 was answered");

        // account_id_b64 must be the base64url of account_id.
        assert_eq!(
            b64::encode(&keys.account_id),
            v["account_id_b64"].as_str().unwrap()
        );
    }
}

#[test]
fn verify_voucher() {
    let doc = load();
    for v in doc["voucher"].as_array().unwrap() {
        let bytes: [u8; 16] = hexd(v, "code_bytes_hex").try_into().unwrap();
        let voucher = VoucherCode::from_bytes(bytes);
        assert_eq!(voucher.canonical(), v["code_canonical"].as_str().unwrap());
        assert_eq!(voucher.display(), v["code_display"].as_str().unwrap());
        assert_eq!(
            hex::encode(voucher.code_hash()),
            v["code_hash_hex"].as_str().unwrap()
        );
        // Parsing the canonical form round-trips to the bytes.
        assert_eq!(
            VoucherCode::parse(v["code_canonical"].as_str().unwrap())
                .unwrap()
                .as_bytes(),
            &bytes
        );
    }
}

#[test]
fn verify_envelope() {
    let doc = load();
    for v in doc["envelope"].as_array().unwrap() {
        let key = as32(v, "key_hex");
        let nonce: [u8; 24] = hexd(v, "nonce_hex").try_into().unwrap();
        let aad = v["aad"].as_str().unwrap().as_bytes();
        let pt = hexd(v, "plaintext_hex");
        let expected = hexd(v, "envelope_hex");

        // Deterministic seal must match byte-for-byte.
        let got = wrap::seal_with_nonce(&key, &nonce, aad, &pt);
        assert_eq!(got, expected, "envelope {}", v["label"]);

        // And open must round-trip.
        let opened = wrap::open(&key, aad, &expected).unwrap();
        assert_eq!(opened, pt, "open roundtrip {}", v["label"]);

        // Wrong AAD must fail.
        assert!(wrap::open(&key, b"nmts/v1/wrong", &expected).is_err());

        // The committed commitment must be the one the envelope carries, at bytes 24..56.
        let commitment = hex::encode(wrap::commitment(&key, &nonce, aad));
        assert_eq!(
            commitment,
            v["commitment_hex"].as_str().unwrap(),
            "commitment {}",
            v["label"]
        );
        assert_eq!(
            hex::encode(
                &expected
                    [wrap::ENVELOPE_NONCE_LEN..wrap::ENVELOPE_NONCE_LEN + wrap::COMMITMENT_LEN]
            ),
            commitment,
            "the envelope must carry the commitment in its documented position",
        );
    }
}

/// §7.2 negative — an altered key commitment must not open.
#[test]
fn verify_envelope_negative() {
    let doc = load();
    for v in doc["envelope_negative"].as_array().unwrap() {
        let key = as32(v, "key_hex");
        let aad = v["aad"].as_str().unwrap().as_bytes();
        let envelope = hexd(v, "envelope_hex");
        assert_eq!(
            wrap::open(&key, aad, &envelope),
            Err(wrap::WrapError::Auth),
            "negative envelope vector {} must fail but opened",
            v["type"]
        );
    }
}

#[test]
fn verify_framing() {
    let doc = load();
    for v in doc["framing"].as_array().unwrap() {
        let dek = as32(v, "dek_hex");
        let np: [u8; 16] = hexd(v, "nonce_prefix_hex").try_into().unwrap();
        let log2 = v["chunk_size_log2"].as_u64().unwrap() as u8;
        let len = v["plaintext_len"].as_u64().unwrap() as usize;
        let pt = pattern(len);

        let stream = encrypt_fixed(&dek, np, log2, &pt);
        assert_eq!(
            stream.len() as u64,
            v["stream_len"].as_u64().unwrap(),
            "stream_len {}",
            v["label"]
        );
        assert_eq!(
            sha256_hex(&stream),
            v["stream_sha256"].as_str().unwrap(),
            "digest {}",
            v["label"]
        );
        if let Some(full) = v.get("stream_hex").and_then(|x| x.as_str()) {
            assert_eq!(hex::encode(&stream), full, "stream_hex {}", v["label"]);
        }

        // Sequential decrypt round-trips.
        let out = StreamDecryptor::decrypt_all(&dek, &stream).unwrap();
        assert_eq!(out, pt, "roundtrip {}", v["label"]);
    }
}

/// The error each negative vector must produce — not merely "some error".
///
/// WHY THIS TABLE EXISTS (2026-08-19). `verify_negative` used to assert `is_err()` and nothing
/// else, and two vectors were quietly failing for reasons other than the ones their names give:
///
///   * `plaintext_len_mismatch` wrote at header bytes 8..16, which in NCF-3 are
///     `part_index || part_total`, not `plaintext_len` (16..24). It was rejected as an impossible
///     part placement — `part_total == 0` — so nothing about `plaintext_len` was ever exercised.
///   * `swapped_part_index` forged part 1's header onto part 0's body, but the two bodies were ten
///     and eleven bytes, so a reader could refuse it on the byte count and never reach the AAD.
///     The vector exists to prove the AAD BINDS THE PART INDEX; it would have passed with no such
///     binding in the format at all.
///
/// A negative vector that fails for the wrong reason is worse than a missing one: it reports a
/// guarantee as tested. Naming the error is what makes the vector mean what it says.
fn expected_error(kind: &str) -> FramingError {
    match kind {
        // The tag no longer matches the ciphertext.
        "flipped_tag" => FramingError::Auth,
        // NOT `Auth`. The stream is one byte short of a complete chunk, so the decoder runs out
        //    of input before it ever has a tag to check — the truncation is caught by the byte
        //    count, which is EARLIER and cheaper than the AEAD. Writing `Auth` here (the first
        //    guess) turned this assertion red on its very first run, which is how the difference
        //    got noticed at all. Both are refusals; naming the real one keeps the vector honest
        //    about which mechanism does the work.
        "truncated_final_chunk" => FramingError::Incomplete,
        // Chunk index is in the AAD, so a chunk read in another chunk's place cannot authenticate.
        "reordered_chunks" => FramingError::Auth,
        // `is_final` is in the AAD too.
        "wrong_is_final" => FramingError::Auth,
        // The one this table was written for: the part index is in the AAD, and with both
        //    bodies the same length that is the ONLY thing left to reject on.
        "swapped_part_index" => FramingError::Auth,
        // The whole header is AAD, so editing `plaintext_len` breaks the first chunk's tag.
        "plaintext_len_mismatch" => FramingError::Auth,
        other => panic!(
            "negative vector {other} has no expected error — add it to expected_error() and say \
             WHY that is the error, or the vector goes back to proving nothing in particular"
        ),
    }
}

#[test]
fn verify_negative() {
    let doc = load();
    let mut seen = 0usize;
    for v in doc["framing_negative"].as_array().unwrap() {
        let dek = as32(v, "dek_hex");
        let stream = hexd(v, "stream_hex");
        let kind = v["type"].as_str().unwrap();
        let result = StreamDecryptor::decrypt_all(&dek, &stream);
        let err = result.expect_err(&format!("negative vector {kind} must fail but decrypted"));
        assert_eq!(
            err,
            expected_error(kind),
            "negative vector {kind} failed, but for the wrong reason — it is named after a \
             guarantee it is not exercising"
        );
        seen += 1;
    }
    // A filter that matches nothing also prints "ok". Count what actually ran.
    assert!(
        seen >= 6,
        "only {seen} negative vectors ran — the set shrank or the parse broke"
    );
}

/// §7.3 — a multi-part set that verifies, part by part and as a set.
#[test]
fn verify_framing_parts() {
    let doc = load();
    for v in doc["framing_parts"].as_array().unwrap() {
        let dek = as32(v, "dek_hex");
        let total = v["part_total"].as_u64().unwrap() as u32;
        let mut headers = Vec::new();

        for p in v["parts"].as_array().unwrap() {
            let index = p["part_index"].as_u64().unwrap() as u32;
            let body = hexd(p, "plaintext_hex");
            let stream = hexd(p, "stream_hex");

            // The committed bytes must be reproducible from the documented inputs.
            assert_eq!(
                hex::encode(encrypt_part(&dek, index, total, &body)),
                hex::encode(&stream),
                "part {index} is not reproducible"
            );
            assert_eq!(stream.len() as u64, p["stream_len"].as_u64().unwrap());
            assert_eq!(
                hex::encode(&stream[..HEADER_LEN]),
                p["header_hex"].as_str().unwrap(),
                "part {index} header"
            );

            let header = Header::parse(&stream).unwrap();
            assert_eq!(
                (header.part_index, header.part_total),
                (index, total),
                "part {index} must say which part it is"
            );
            assert_eq!(
                StreamDecryptor::decrypt_all(&dek, &stream).unwrap(),
                body,
                "part {index} must open in its own position"
            );
            headers.push(header);
        }

        // The set as a whole. A missing part is invisible to the AEAD — bytes never handed over
        // are never checked — so counting them is a separate, mandatory step for any reader.
        assert!(
            verify_part_set(&headers).is_ok(),
            "the complete set must verify"
        );
        assert!(
            verify_part_set(&headers[..headers.len() - 1]).is_err(),
            "an incomplete set must be refused, or a truncated file reads as a whole one"
        );
    }
}
