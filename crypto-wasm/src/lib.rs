//! wasm-bindgen surface over the NCF-3 engine (`nmts-crypto`) for the NMTS web app.
//!
//! This crate adds ZERO cryptography of its own — every function forwards to `nmts-crypto`
//! so the browser executes byte-for-byte the same code the Rust tests exercise. It only
//! translates between the JS `Uint8Array`/`string` world and the crate's typed Rust API.
//!
//! Randomness is provided by the crate's `wasm` feature (getrandom → `crypto.getRandomValues`).
//! The deterministic caller-nonce constructors (the crate's `vectors` feature) are
//! intentionally absent: production code — and this shipped artifact — must never accept a
//! caller nonce. Conformance is proven through these production paths.
//!
//! Byte layouts crossing the boundary — the authority is `docs/CRYPTO-FORMAT-NCF3.md`, and every
//! number below is repeated in code as a named constant rather than a literal:
//! * `kdf_derive` returns 352 bytes; the field-by-field layout is on that function, which is
//!   the one place it is written down. Everything except `account_id` and `share_address` must
//!   never leave the crypto worker.
//! * envelope = `nonce(24) || key_commitment(32) || XChaCha20-Poly1305(ct||tag)`; a wrapped DEK
//!   is 104 bytes (§3.1). The commitment is what makes an envelope open under exactly one
//!   key rather than merely authenticate (§3.2, defect A5).
//! * an NCF-3 stream = `header(72) || chunks…` (§4.1). The header carries the part's PLACE in
//!   its file (`part_index` of `part_total`) and the stream's key commitment, and it is inside
//!   every chunk's AAD — so a part decrypted in a position its header does not claim fails to
//!   authenticate instead of producing the wrong bytes (defect A4).
//! * a share identity is 38,781 bytes, a share envelope 1,801 and an address 32 (NCF-4 §5,
//!   `share_ids.rs`). The address fingerprints only the identity's root (`derivation_index || composite pk`); the
//!   self-signature binds the rest.
//! * streaming: the `StreamEncryptor`/`StreamDecryptor` classes emit/consume raw chunk
//!   bytes incrementally; `stream_decrypt_chunk` decrypts ONE chunk for random access and
//!   REQUIRES the caller to state which part it thinks it is reading (§4.1 — a lone chunk
//!   arrives with its own header, so the AAD cannot tell one part of a file from another);
//!   the `header_*` helpers and `verify_part_set` expose stream geometry and placement (Rust
//!   stays the single source of truth).
//! * `StreamEncryptor.resumeFromHeader(dek, header)` is the ONE caller-nonce path — a
//!   RESUME-ONLY re-derivation used to reproduce an already-registered part's exact
//!   ciphertext. It is gated by the uploader's blobId-compare GUARD (see its safety note).
//! * lengths/indexes cross as JS numbers (`f64`) and are validated as non-negative
//!   integers ≤ 2^53 before casting to `u64` (beyond 2^53 JS numbers lose integer
//!   precision, so such values are rejected rather than silently rounded).

// NOTE: `#[wasm_bindgen]` expands to `unsafe` glue in THIS crate, so we cannot
// `forbid(unsafe_code)` here (the underlying `nmts-crypto` crate does).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use nmts_crypto::framing::{
    decrypt_chunk, Header, PartPlacement, StreamDecryptor, StreamEncryptor, AAD_LEN, HEADER_LEN,
    NONCE_LEN, NONCE_PREFIX_LEN,
};
use nmts_crypto::{b64, kdf, manifest, share, wrap};
use sha2::{Digest, Sha256};
use wasm_bindgen::{prelude::*, JsError};

// The sibling files exist because this one has a size ceiling (2026-09-20, `check:size`), not because
// the surface is split: `convert` holds the JS-boundary helpers, `openers` §1.7, `codes` the account
// code and phrase, `wallets` §1.4 and §1.9, `links` the public link (§5.8), `share_ids` sharing
// (NCF-4 §5). Exports go by symbol, so a module never changes a JavaScript name or shape.
pub mod codes;
mod convert;
pub mod links;
pub mod openers;
pub mod share_ids;
pub mod wallets;

use convert::{fixed, js_int_u32, js_int_u64, parse_header, u64_to_js};

// ---------------------------------------------------------------------------------------
// Key derivation (NCF-3 §1)
// ---------------------------------------------------------------------------------------

/// Total length of the [`kdf_derive`] output.
pub const KDF_DERIVE_LEN: usize = 352;

/// Derives the account keys from the 20 raw account-code bytes (NCF-3 §1).
///
/// Returns one concatenated buffer (`KDF_DERIVE_LEN` = 352 bytes) the caller slices:
/// ```text
///   0.. 16  account_id         public, the server's lookup key
///  16.. 48  auth_secret        secret, sent to the server over TLS at login
///  48.. 80  data_key           secret, wraps every file DEK and never leaves the worker
///  80..112  file_list_key      secret, opens the sealed drive index and nothing else
/// 112..176  zero               held NCF-3's share KEM seed and auth secret until 2026-12-05
/// 176..208  wallet_root        secret, parent of every wallet, including the first
/// 208..256  zero               held NCF-3's 16-byte address and share signing seed until 2026-12-05
/// 256..288  ai_account_root    secret, parent of every AI-account code (§1.5)
/// 288..320  share_id_root      secret, parent of every share identity, 0 included (NCF-4 §5.1)
/// 320..352  share_address      public, code 0's 32-byte address (NCF-4 §5.2), what a user hands out first
/// ```
/// Every secret region above stays inside the crypto worker and never crosses the postMessage
/// boundary.
///
/// The layout only grows at the tail, and retired regions are zeroed rather than closed up:
/// moving `wallet_root` or `share_id_root` would leave any reader with an older offset table
/// holding the wrong 32 bytes with nothing to tell it so, while a zeroed region read by such a
/// reader yields an address or key that matches nothing and fails loudly.
///
/// `share_address` is included even though it is not an HKDF output: it is the fingerprint of
/// code 0's identity root (one composite key generation, no signature), and computing it here
/// means the browser never decides for itself which key an address belongs to.
#[wasm_bindgen]
pub fn kdf_derive(code_bytes: &[u8]) -> Result<Vec<u8>, JsError> {
    let cb: [u8; 20] = fixed(code_bytes, "code_bytes")?;
    let keys = kdf::derive_from_bytes(&cb).map_err(|e| JsError::new(&e.to_string()))?;
    let mut out = Vec::with_capacity(KDF_DERIVE_LEN);
    out.extend_from_slice(&keys.account_id);
    out.extend_from_slice(&keys.auth_secret[..]);
    out.extend_from_slice(&keys.data_key[..]);
    out.extend_from_slice(&keys.file_list_key[..]);
    out.extend_from_slice(&[0u8; 64]);
    out.extend_from_slice(&keys.wallet_root[..]);
    out.extend_from_slice(&[0u8; 48]);
    out.extend_from_slice(&keys.ai_account_root[..]);
    out.extend_from_slice(&keys.share_id_root[..]);
    let code0 = kdf::share_seeds_from_root(&keys.share_id_root, 0);
    out.extend_from_slice(share::address_at(&code0.sig, 0).as_bytes());
    debug_assert_eq!(out.len(), KDF_DERIVE_LEN);
    Ok(out)
}

/// Derives the 32-byte wrapping key for a passphrase-protected "remember this device" record.
///
/// `salt` is 16 bytes the CALLER generated fresh for that record and stores beside the
/// ciphertext — a human-chosen passphrase must never share a salt with another user's (see
/// `kdf::derive_device_wrap_key`). Errors on a short passphrase or a wrong-length salt rather
/// than deriving something weak.
///
/// The returned key is ordinary bytes: the browser imports it into WebCrypto to seal the record
/// and drops it. It is NOT an account key and reaches nothing an account key reaches.
#[wasm_bindgen]
pub fn device_wrap_key(passphrase: &[u8], salt: &[u8]) -> Result<Vec<u8>, JsError> {
    let key =
        kdf::derive_device_wrap_key(passphrase, salt).map_err(|e| JsError::new(&e.to_string()))?;
    Ok(key.to_vec())
}

/// The ACCOUNT CODE of AI account number `index` (1-based) from the 32-byte `ai_account_root`
/// (NCF-3 §1.5), in the same display form `account_code_generate` returns.
///
/// It takes the root rather than the parent's code for the same reason `wallet_seed_for` does:
/// the browser derives once at sign-in and keeps only the roots, so by the time somebody asks for
/// an AI account the account code is long gone from memory and re-running Argon2id would mean
/// asking them to type it again.
///
/// The 20 bytes it returns are an ordinary account code — the child derives its own chain from
/// them, including its own AI-account root, so the tree carries on downward under one rule. The
/// expansion is one-way: a child's code reveals nothing about the parent's.
///
/// Rejects `index` 0: AI accounts are numbered from 1, so that walking `1..=n` from the top code
/// reaches every code that can exist beneath it.
#[wasm_bindgen]
pub fn derive_ai_account_code(ai_account_root: &[u8], index: f64) -> Result<String, JsError> {
    let root: [u8; 32] = fixed(ai_account_root, "ai_account_root")?;
    let n = js_int_u32(index, "index")?;
    let code =
        kdf::ai_account_code_from_root(&root, n).map_err(|e| JsError::new(&e.to_string()))?;
    Ok(code.display())
}

// ---------------------------------------------------------------------------------------
// Share addresses (NCF-4 §5.2); the rest of sharing is in `share_ids`
// ---------------------------------------------------------------------------------------

/// The display form of a 32-byte share address (`kdf_derive` bytes 320..352): nine groups,
/// `XXXXXX-XXXXXX-…-XXXXC`, Crockford Base32 with a trailing check symbol.
#[wasm_bindgen]
pub fn share_address_display(share_address: &[u8]) -> Result<String, JsError> {
    let a: [u8; share::SHARE_ADDRESS_LEN] = fixed(share_address, "share_address")?;
    Ok(share::ShareAddress(a).display())
}

/// Parses a user-entered share address (any spacing or case) back to its 32 bytes, verifying the
/// check symbol. A typo fails here, in the browser, before any lookup reaches the server.
#[wasm_bindgen]
pub fn share_address_parse(input: &str) -> Result<Vec<u8>, JsError> {
    let addr = share::ShareAddress::parse(input).map_err(|e| JsError::new(&e.to_string()))?;
    Ok(addr.as_bytes().to_vec())
}

/// Unpadded base64url of arbitrary bytes. The textual `accountId` is
/// `b64_encode(account_id_16_bytes)`.
#[wasm_bindgen]
pub fn b64_encode(data: &[u8]) -> String {
    b64::encode(data)
}

// ---------------------------------------------------------------------------------------
// Envelope encryption (NCF-3 §3)
// ---------------------------------------------------------------------------------------

/// Decrypts and authenticates an envelope (`nonce||ct||tag`) under `key`, checking `aad`.
#[wasm_bindgen]
pub fn envelope_open(key: &[u8], aad: &[u8], envelope: &[u8]) -> Result<Vec<u8>, JsError> {
    let k: [u8; 32] = fixed(key, "key")?;
    wrap::open(&k, aad, envelope).map_err(|e| JsError::new(&e.to_string()))
}

/// Encrypts `plaintext` under `key` with a FRESH random 24-byte nonce (production path).
#[wasm_bindgen]
pub fn envelope_seal(key: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
    let k: [u8; 32] = fixed(key, "key")?;
    Ok(wrap::seal(&k, aad, plaintext))
}

// ---------------------------------------------------------------------------------------
// Chunk-framed file streams (NCF-3 §4)
// ---------------------------------------------------------------------------------------

/// Decrypts a whole NCF-3 stream under the file DEK, verifying framing/anti-tamper.
#[wasm_bindgen]
pub fn stream_decrypt_all(dek: &[u8], stream: &[u8]) -> Result<Vec<u8>, JsError> {
    let d: [u8; 32] = fixed(dek, "dek")?;
    StreamDecryptor::decrypt_all(&d, stream).map_err(|e| JsError::new(&e.to_string()))
}

/// Encrypts `plaintext` into a whole NCF-3 stream under `dek` (production: random nonce prefix).
#[wasm_bindgen]
pub fn stream_encrypt_all(dek: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
    let d: [u8; 32] = fixed(dek, "dek")?;
    Ok(StreamEncryptor::encrypt_all(&d, plaintext))
}

/// Streaming NCF-3 encryptor (misuse-resistant by construction): the random
/// `nonce_prefix` is generated INSIDE Rust and chunk indexes are managed internally, so a
/// JS-side bug can never cause nonce reuse or out-of-order sealing.
///
/// Protocol (CRYPTO-FORMAT §3): construct with the file DEK and the total plaintext
/// length, emit `header()` (32 bytes) first, `push()` plaintext in arbitrary slice sizes —
/// each call returns any now-complete sealed NON-final chunks (possibly empty) — then call
/// `finish()` exactly once for the remaining sealed bytes including the final chunk.
/// `header || push outputs || finish output`, concatenated in order, is the complete
/// stream. Call `free()` afterwards to release the wasm-side memory.
#[wasm_bindgen(js_name = StreamEncryptor)]
pub struct WasmStreamEncryptor {
    inner: EncryptorInner,
}

/// Which encryptor backs a `StreamEncryptor` JS handle.
enum EncryptorInner {
    /// Production path: a fresh random nonce prefix, generated inside `nmts-crypto`. This is
    /// the ONLY path a fresh upload ever uses.
    Production(StreamEncryptor),
    /// Resume path: seeded from a PERSISTED header. See `ResumeEncryptor`'s safety note.
    Resume(ResumeEncryptor),
}

/// A self-contained NCF-3 stream encryptor seeded from an EXISTING 72-byte header, used ONLY
/// to re-derive a previously registered part's ciphertext during cross-reload resume.
///
/// # ☠️ SAFETY — FOR RESUME RE-DERIVATION ONLY
/// This is the ONE place in the browser build that seals chunks under a *caller-provided*
/// `nonce_prefix` (read from the header) instead of a fresh random one. Encrypting DIFFERENT
/// plaintext under a reused `(DEK, nonce_prefix)` is CATASTROPHIC for XChaCha20-Poly1305
/// (nonce reuse ⇒ keystream reuse ⇒ loss of confidentiality AND integrity). It is safe here
/// ONLY because the sole intended use re-encrypts the SAME file bytes to reproduce the SAME
/// ciphertext that was already registered on-chain — and the caller (the web uploader) MUST
/// NOT transmit the output unless its Walrus blobId bit-matches the originally registered
/// blobId (the encode-compare GUARD). If the file bytes differ, the ciphertext differs, the
/// blobId differs, the guard fails, and nothing is uploaded. Never wire this to any other
/// path, and never expose it as a fresh-upload constructor.
///
/// The seal math is a faithful, byte-identical mirror of `nmts_crypto::framing`'s PRIVATE
/// chunk sealing. The crypto crate deliberately cannot expose a caller-nonce constructor
/// outside its `vectors` feature (which must never ship in a browser), so this thin mirror
/// re-uses the frozen `Header`/constants and reproduces only the per-chunk nonce/AAD/seal.
/// The conformance harness asserts byte-identity against the production `StreamEncryptor`
/// on every build — any divergence fails the build.
struct ResumeEncryptor {
    cipher: XChaCha20Poly1305,
    header: [u8; HEADER_LEN],
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
    chunk_size: usize,
    plaintext_len: u64,
    chunk_count: u64,
    buf: Vec<u8>,
    next_index: u64,
    received: u64,
    finished: bool,
}

impl ResumeEncryptor {
    /// Build from the file DEK and a persisted 72-byte NCF-3 header. Validates the header
    /// exactly like the parser (magic/version/chunk_size_log2/plaintext_len) and seeds the
    /// nonce prefix + chunk geometry from it.
    fn from_header(dek: &[u8; 32], header: &[u8]) -> Result<Self, JsError> {
        let parsed = Header::parse(header).map_err(|e| JsError::new(&e.to_string()))?;
        let mut raw = [0u8; HEADER_LEN];
        raw.copy_from_slice(&header[..HEADER_LEN]);
        Ok(Self {
            cipher: XChaCha20Poly1305::new(Key::from_slice(dek)),
            header: raw,
            nonce_prefix: parsed.nonce_prefix,
            chunk_size: parsed.chunk_size() as usize,
            plaintext_len: parsed.plaintext_len,
            chunk_count: parsed.chunk_count(),
            buf: Vec::new(),
            next_index: 0,
            received: 0,
            finished: false,
        })
    }

    fn header(&self) -> &[u8; HEADER_LEN] {
        &self.header
    }

    fn chunk_count(&self) -> u64 {
        self.chunk_count
    }

    /// Seal one chunk — mirrors `framing::stream::{chunk_nonce, chunk_aad, seal_chunk}`.
    fn seal(&self, index: u64, is_final: bool, plaintext: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..NONCE_PREFIX_LEN].copy_from_slice(&self.nonce_prefix);
        nonce[NONCE_PREFIX_LEN..].copy_from_slice(&index.to_le_bytes());
        let mut aad = [0u8; AAD_LEN];
        aad[..HEADER_LEN].copy_from_slice(&self.header);
        aad[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&index.to_le_bytes());
        aad[AAD_LEN - 1] = if is_final { 0x01 } else { 0x00 };
        self.cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .expect("XChaCha20Poly1305 encryption is infallible for valid inputs")
    }

    fn push(&mut self, data: &[u8]) -> Result<Vec<u8>, JsError> {
        self.received += data.len() as u64;
        if self.received > self.plaintext_len {
            return Err(JsError::new(
                "resume push exceeds the header's plaintext_len",
            ));
        }
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        while self.next_index + 1 < self.chunk_count && self.buf.len() >= self.chunk_size {
            let chunk: Vec<u8> = self.buf.drain(..self.chunk_size).collect();
            out.extend_from_slice(&self.seal(self.next_index, false, &chunk));
            self.next_index += 1;
        }
        Ok(out)
    }

    fn finish(&mut self) -> Result<Vec<u8>, JsError> {
        if self.finished {
            return Ok(Vec::new());
        }
        if self.received != self.plaintext_len {
            return Err(JsError::new(
                "resume finish before all plaintext was pushed",
            ));
        }
        let mut out = Vec::new();
        while self.next_index + 1 < self.chunk_count {
            let take = self.chunk_size.min(self.buf.len());
            let chunk: Vec<u8> = self.buf.drain(..take).collect();
            out.extend_from_slice(&self.seal(self.next_index, false, &chunk));
            self.next_index += 1;
        }
        let final_index = self.chunk_count - 1;
        let final_out = self.seal(final_index, true, &self.buf);
        out.extend_from_slice(&final_out);
        self.buf.clear();
        self.next_index = self.chunk_count;
        self.finished = true;
        Ok(out)
    }
}

#[wasm_bindgen(js_class = StreamEncryptor)]
impl WasmStreamEncryptor {
    /// `dek` must be 32 bytes; `plaintext_len` a non-negative integer ≤ 2^53. Uses the
    /// production constructor only: fresh random nonce prefix, chunk_size_log2 = 22
    /// (4 MiB) — callers can never supply nonces or chunk sizes.
    ///
    /// `part_index` and `part_total` say WHERE this blob sits in the file (NCF-3 §4.1, defect
    /// A4). They go into the header and therefore into every chunk's AAD, so a part that is
    /// later served in another part's position fails authentication instead of decrypting into
    /// the wrong place. A whole file in one blob is part 0 of 1.
    ///
    /// The pair is validated HERE rather than left to Rust's debug assertion: an impossible
    /// placement panics inside the engine, and a panic across the wasm boundary aborts the
    /// worker rather than raising something the caller can handle.
    #[wasm_bindgen(constructor)]
    pub fn new(
        dek: &[u8],
        plaintext_len: f64,
        part_index: f64,
        part_total: f64,
    ) -> Result<WasmStreamEncryptor, JsError> {
        let d: [u8; 32] = fixed(dek, "dek")?;
        let len = js_int_u64(plaintext_len, "plaintext_len")?;
        let index = js_int_u32(part_index, "part_index")?;
        let total = js_int_u32(part_total, "part_total")?;
        if total == 0 || index >= total {
            return Err(JsError::new(&format!(
                "part {index} of {total} is not a placement any part can have"
            )));
        }
        Ok(WasmStreamEncryptor {
            inner: EncryptorInner::Production(StreamEncryptor::new_part(&d, len, index, total)),
        })
    }

    /// ☠️ RESUME RE-DERIVATION ONLY. Reconstructs an encryptor from a PERSISTED 72-byte NCF-3
    /// header so a cross-reload resume can re-derive a registered part's EXACT ciphertext.
    /// Validates the header like the parser (magic/version/chunk_size_log2/plaintext_len) and
    /// re-emits those same 32 header bytes; seeds the nonce prefix + chunk sizing from it and
    /// starts at chunk index 0.
    ///
    /// The caller MUST NOT transmit any output unless its Walrus blobId bit-matches the
    /// originally registered blobId — reusing `(DEK, nonce_prefix)` for DIFFERENT plaintext is
    /// catastrophic. This is NEVER a fresh-upload path (use the constructor, random nonce).
    /// See `ResumeEncryptor`'s safety note for the full rationale.
    #[wasm_bindgen(js_name = resumeFromHeader)]
    pub fn resume_from_header(dek: &[u8], header: &[u8]) -> Result<WasmStreamEncryptor, JsError> {
        let d: [u8; 32] = fixed(dek, "dek")?;
        if header.len() != HEADER_LEN {
            return Err(JsError::new(&format!(
                "header must be {} bytes, got {}",
                HEADER_LEN,
                header.len()
            )));
        }
        Ok(WasmStreamEncryptor {
            inner: EncryptorInner::Resume(ResumeEncryptor::from_header(&d, header)?),
        })
    }

    /// The 32 plaintext header bytes (magic/version/log2/plaintext_len/nonce_prefix).
    /// Emit these first, before any chunk output. On a resume handle these are the SAME
    /// bytes passed to `resumeFromHeader`.
    pub fn header(&self) -> Vec<u8> {
        match &self.inner {
            EncryptorInner::Production(e) => e.header().to_vec(),
            EncryptorInner::Resume(e) => e.header().to_vec(),
        }
    }

    /// Total chunk count for this stream: `max(1, ceil(plaintext_len / chunk_size))`.
    pub fn chunk_count(&self) -> f64 {
        // Derived from the (always parseable) header — geometry has a single source of truth.
        // Count ≤ 2^31 for any JS-safe plaintext_len, so the cast to f64 is exact.
        let count = match &self.inner {
            EncryptorInner::Production(e) => Header::parse(e.header())
                .expect("own header is valid")
                .chunk_count(),
            EncryptorInner::Resume(e) => e.chunk_count(),
        };
        count as f64
    }

    /// Feeds plaintext in. Returns the sealed bytes (`ciphertext||tag` each) of any chunks
    /// that became complete — possibly empty. Errors if more than `plaintext_len` bytes
    /// are pushed in total.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<u8>, JsError> {
        match &mut self.inner {
            EncryptorInner::Production(e) => e.push(data).map_err(|e| JsError::new(&e.to_string())),
            EncryptorInner::Resume(e) => e.push(data),
        }
    }

    /// Flushes any buffered chunks plus the final chunk (sealed with `is_final = 0x01`).
    /// Errors if fewer than `plaintext_len` bytes were pushed. A second call returns an
    /// empty array (idempotent — mirrors the Rust engine's `finish`).
    pub fn finish(&mut self) -> Result<Vec<u8>, JsError> {
        match &mut self.inner {
            EncryptorInner::Production(e) => e.finish().map_err(|e| JsError::new(&e.to_string())),
            EncryptorInner::Resume(e) => e.finish(),
        }
    }
}

/// Streaming sequential NCF-3 decryptor with full anti-truncation/reorder verification
/// (the download path). Construct with the file DEK and the 72-byte stream header,
/// `push()` ciphertext in arbitrary slice sizes — each call returns decrypted plaintext
/// for any chunks that completed — then call `finish()` after the last byte: it enforces
/// every end-of-stream invariant (all chunks consumed, final chunk flagged, decoded total
/// equals `plaintext_len`, no trailing bytes). Call `free()` afterwards.
#[wasm_bindgen(js_name = StreamDecryptor)]
pub struct WasmStreamDecryptor {
    inner: StreamDecryptor,
}

#[wasm_bindgen(js_class = StreamDecryptor)]
impl WasmStreamDecryptor {
    /// `dek` must be 32 bytes; `header` the 72-byte NCF-3 stream header (parsed and
    /// validated here — bad magic/version/chunk size error immediately).
    #[wasm_bindgen(constructor)]
    pub fn new(dek: &[u8], header: &[u8]) -> Result<WasmStreamDecryptor, JsError> {
        let d: [u8; 32] = fixed(dek, "dek")?;
        let inner = StreamDecryptor::new(&d, header).map_err(|e| JsError::new(&e.to_string()))?;
        Ok(WasmStreamDecryptor { inner })
    }

    /// Feeds ciphertext in. Returns decrypted plaintext for any chunks that completed
    /// (possibly empty). Tampering, reordering, and truncation surface as errors here.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<u8>, JsError> {
        self.inner
            .push(data)
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Verifies the stream ended cleanly (end-of-stream invariants above). Errors on an
    /// incomplete or oversized stream; idempotent after a successful call (mirrors Rust).
    pub fn finish(&mut self) -> Result<(), JsError> {
        self.inner
            .finish()
            .map_err(|e| JsError::new(&e.to_string()))
    }
}

/// Decrypts ONE chunk for random access (ranged reads), independent of any stream state.
///
/// `header` is the 72-byte stream header; `chunk_index` the zero-based chunk index (non-negative
/// integer); `ciphertext` must be EXACTLY that chunk's bytes — chunk `i` starts at stream
/// offset `72 + i·(chunk_size+16)` and is `chunk_plaintext_len(i) + 16` bytes. `is_final`
/// is derived from the header INSIDE Rust, so callers cannot mis-authenticate finality;
/// a wrongly sized or out-of-range slice is rejected.
///
/// `expected_part_index` / `expected_part_total` are WHERE THE CALLER BELIEVES IT IS READING
/// (§4.1, defect A4) and are required, not optional. A ranged reader receives the header and the
/// chunk in the SAME response, so the AAD it authenticates against is self-consistent whichever
/// part the server actually served — and every part of a file is sealed under one DEK, so the
/// wrong part opens cleanly with a valid tag. A whole file in one blob is `0, 1`. Take these from
/// the position the byte range was computed FROM; reading them back out of `header` compares a
/// value with itself and restores the hole.
#[wasm_bindgen]
pub fn stream_decrypt_chunk(
    dek: &[u8],
    header: &[u8],
    expected_part_index: f64,
    expected_part_total: f64,
    chunk_index: f64,
    ciphertext: &[u8],
) -> Result<Vec<u8>, JsError> {
    let d: [u8; 32] = fixed(dek, "dek")?;
    let h = parse_header(header)?;
    let expected = PartPlacement::at(
        js_int_u32(expected_part_index, "expected_part_index")?,
        js_int_u32(expected_part_total, "expected_part_total")?,
    );
    let i = js_int_u64(chunk_index, "chunk_index")?;
    decrypt_chunk(&d, &h, expected, i, ciphertext).map_err(|e| JsError::new(&e.to_string()))
}

/// `plaintext_len` from a validated 32-byte header (u64 LE at offset 8). Errors on a
/// malformed header, or on a declared length beyond 2^53 (not a JS-safe integer).
#[wasm_bindgen]
pub fn header_plaintext_len(header: &[u8]) -> Result<f64, JsError> {
    let h = parse_header(header)?;
    u64_to_js(h.plaintext_len, "plaintext_len")
}

/// Chunk count derived from a validated header: `max(1, ceil(plaintext_len/chunk_size))`.
/// Errors on a malformed header or a count beyond 2^53.
#[wasm_bindgen]
pub fn header_chunk_count(header: &[u8]) -> Result<f64, JsError> {
    let h = parse_header(header)?;
    u64_to_js(h.chunk_count(), "chunk_count")
}

/// Chunk size in bytes from a validated header (`1 << chunk_size_log2`; 4 MiB in v1).
/// Errors on a malformed header. Always a power of two, hence exact as a JS number.
#[wasm_bindgen]
pub fn header_chunk_size(header: &[u8]) -> Result<f64, JsError> {
    let h = parse_header(header)?;
    Ok(h.chunk_size() as f64)
}

/// Where this part sits in its file, and how many parts the file has (NCF-3 §4.1).
/// Exposed so the download path can show and check placement without decrypting anything.
#[wasm_bindgen]
pub fn header_part_index(header: &[u8]) -> Result<f64, JsError> {
    Ok(parse_header(header)?.part_index as f64)
}

#[wasm_bindgen]
pub fn header_part_total(header: &[u8]) -> Result<f64, JsError> {
    Ok(parse_header(header)?.part_total as f64)
}

/// Checks that a multi-part file's headers are the complete set, in order, of one file
/// (NCF-3 §4.1, defect A4). `headers` is the parts' headers CONCATENATED in the order they
/// will be decrypted — `part_total × 72` bytes.
///
/// Order is the whole point: the check is "the i-th header says part i", not "every index
/// appears once". Sorting the parts by their own claimed index before calling this would make
/// it pass on any permutation, which is exactly the attack it exists to catch. Pass them in
/// the order the download will actually consume, straight from the server's list.
#[wasm_bindgen]
pub fn verify_part_set(headers: &[u8]) -> Result<(), JsError> {
    if headers.is_empty() || !headers.len().is_multiple_of(HEADER_LEN) {
        return Err(JsError::new(&format!(
            "part headers must be a non-empty multiple of {HEADER_LEN} bytes, got {}",
            headers.len()
        )));
    }
    let parsed = headers
        .chunks_exact(HEADER_LEN)
        .map(Header::parse)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| JsError::new(&e.to_string()))?;
    nmts_crypto::framing::verify_part_set(&parsed).map_err(|e| JsError::new(&e.to_string()))
}

/// A fresh random 32-byte file DEK (WebCrypto-backed).
#[wasm_bindgen]
pub fn generate_dek() -> Vec<u8> {
    let dek = wrap::generate_dek();
    dek[..].to_vec()
}

/// SHA-256 using the same `sha2` implementation as the Rust engine.
#[wasm_bindgen]
pub fn sha256(data: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().to_vec()
}

/// Incremental SHA-256 over a file's PLAINTEXT, for the content-hash envelope
/// (`docs/CRYPTO-FORMAT-NCF3.md` §3).
///
/// WHY STREAMING: the one-shot `sha256` needs the whole file in memory at once. Uploads run
/// to many gigabytes and parts may be encrypted concurrently, so the hash is accumulated by
/// a separate sequential pass that never holds more than one slice. `update()` in order,
/// then `finalize()` exactly once. Call `free()` afterwards to release the wasm-side memory.
///
/// Not key material: the digest is of plaintext the caller already holds. It is the SEALED
/// form (see `wrap::seal_content_hash`) that ever reaches the server.
#[wasm_bindgen(js_name = Sha256Hasher)]
pub struct WasmSha256Hasher {
    /// `None` after `finalize()` — a second call is a caller bug, not a silent re-start.
    inner: Option<Sha256>,
}

#[wasm_bindgen(js_class = Sha256Hasher)]
impl WasmSha256Hasher {
    /// A fresh hasher with empty state.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self {
            inner: Some(Sha256::new()),
        }
    }

    /// Absorb the next plaintext slice, in order. Any slice size.
    pub fn update(&mut self, data: &[u8]) -> Result<(), JsError> {
        match self.inner.as_mut() {
            Some(h) => {
                h.update(data);
                Ok(())
            }
            None => Err(JsError::new("Sha256Hasher already finalized")),
        }
    }

    /// The 32-byte digest. Consumes the state — calling twice errors rather than returning
    /// the digest of a silently restarted hasher.
    pub fn finalize(&mut self) -> Result<Vec<u8>, JsError> {
        match self.inner.take() {
            Some(h) => Ok(h.finalize().to_vec()),
            None => Err(JsError::new("Sha256Hasher already finalized")),
        }
    }
}

impl Default for WasmSha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

/// The name this account's recovery manifest is stored under inside a quilt (NCF-3 §2.5).
///
/// Public, and deliberately not secret-looking: it is a v4-shaped UUID exactly like the random
/// per-item identifiers beside it in the same quilt. What it buys is that a recovery holding only
/// an account code can compute the one name to ask a public aggregator for — no NMTS server, no
/// saved file, no prior knowledge of the account's data.
///
/// Takes `dataKey` rather than the account code because that key already lives in the worker; the
/// code does not, and moving it here to hash it would put it somewhere it has no reason to be.
#[wasm_bindgen]
pub fn recovery_patch_name(data_key: &[u8]) -> Result<String, JsError> {
    let key: [u8; 32] = data_key
        .try_into()
        .map_err(|_| JsError::new("dataKey must be 32 bytes"))?;
    Ok(manifest::recovery_patch_name(&key))
}
