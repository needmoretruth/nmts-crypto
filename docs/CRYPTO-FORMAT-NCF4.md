# NMTS Crypto Format 4 (NCF-4): sharing on the ecosystem's top-grade standard

NCF-4 changes one part of NCF-3: §5, the share identity, the address and the share envelope. Everything else (the
account code, Argon2id and HKDF chain of §1, the envelope of §3, the stream of §4, the file list of §6, public links
of §5.8) is NCF-3 unchanged, and a user's own files open exactly as before. Where this document is silent, NCF-3
holds.

The primitives come from the NMT kit crate `nmt-crypto` (`crypto/vendor/nmt-crypto`, standard text in its
`STANDARD.md`), the one cryptography standard every NMT product uses. NMTS does not implement any of them.

| Use | NCF-3 (retired) | NCF-4 |
|---|---|---|
| Identity signature | ML-DSA-44 | composite: ML-DSA-87 and SLH-DSA-SHA2-256s, both must verify |
| Key exchange | X-Wing (ML-KEM-768 + X25519) | MLKEM1024-P384 (CFRG hybrid KEM) |
| Sender authentication | X25519 static-static | X25519 static-static (unchanged, §5.5) |
| Address | 16 bytes, 27 symbols | 32 bytes, 53 symbols in nine groups |
| Published identity | 4,989 bytes | 38,781 bytes |
| Envelope | 1,240 bytes | 1,801 bytes |

## 5.1 Keys

Every share identity, number 0 included, grows from the 32-byte `shareIdRoot` of the account's derivation (NCF-3 §1.2,
bytes 288..320 of `kdf_derive`):

```
R4(N)          = HKDF-Expand(shareIdRoot, "nmts/v4/share-id/" || dec(N), 32)     // every N, 0 included
kemSeed(N)     = HKDF-Expand(R4(N), "nmts/v4/share-kem",  32)   // MLKEM1024-P384 seed (kit kem::from_seed)
authSecret(N)  = HKDF-Expand(R4(N), "nmts/v4/share-auth", 32)   // X25519 scalar, §5.5
sigSeed(N)     = HKDF-Expand(R4(N), "nmts/v4/share-sig",  32)   // composite signing seed (kit sig::from_seed)
```

Unlike NCF-3 there is no special case for 0: an NCF-4 identity has no frozen value to keep.

The `kdf_derive` buffer is 352 bytes. Bytes 320..352 hold code 0's 32-byte address, appended at the tail so no other
offset moved. Bytes 112..176 (NCF-3's share seeds) and 208..256 (NCF-3's sign seed and 16-byte address) are zero: no
retired secret leaves the engine, and `deploy/wasm-conformance.mjs` checks both ranges are zero.

## 5.2 Identity and address

```
offset  len    field
     0      1  version = 0x02
     1      4  derivation_index N, u32 big-endian      ┐ root (2,660 bytes):
     5   2656  composite verification key              ┘ what the address fingerprints
  2661      4  key_epoch = 0
  2665   1665  MLKEM1024-P384 encapsulation key (ML-KEM-1024 1568 || P-384 uncompressed point 97)
  4330     32  X25519 sender-authentication key
  4362  34419  composite signature over bytes [0, 4362), context "nmts/v4/identity-bundle"
 38781         total

address = SHA-256("nmts/v4/share-address" || root)          // all 32 bytes
```

The address is the whole hash. A person relies on it to name the right recipient, and at NCF-3's 16 bytes a second
preimage was 2^128 classical work and 2^64 for a quantum search, the bottom category, while every other part of NCF-4
is at the top one. At 32 bytes it is 2^256 and 2^128.

Display form: the 256 bits as 52 Crockford base32 symbols, then one check symbol (NCF-3 §5.2's mod-37 check), written
in nine dash-separated groups of six, the last of five: `XXXXXX-XXXXXX-…-XXXXC`. Six symbols are short enough to hold
in mind while comparing two copies group by group, nine groups wrap into an even three-by-three block on a phone, and
the shape differs from the account code's eight groups of four, so a pasted account code is never mistaken for an
address. Parsing ignores spacing, case and dashes and refuses a failed check symbol.

Both signatures are deterministic (ML-DSA-87 deterministic variant, SLH-DSA deterministic signing), so the same
account code builds the same 38,781 bytes on every device and the server's first-writer-wins row is never a conflict.
The server and every client check, before using a bundle: the length, the version byte, the address equation, the
composite signature, and that the X25519 key is not of small order (§5.5). A bundle that fails any of them has no
address.

Building a bundle is the slow step: the SLH-DSA-SHA2-256s signature took 2.9 s per identity in Chrome on a Galaxy A32
(2026-12-05). The address alone needs only the composite verification key, 0.2 s there, so the web app lists and shows
codes from the address (`addressAt`) and builds a bundle only to publish it, to send as that code, or to write a
public code file.

## 5.3 Wrapping a DEK to a recipient

```
(ct, ss_kem) = MLKEM1024-P384.Encaps(recipient ek)                  // ct 1665 bytes
ss_auth      = X25519(sender authSecret, recipient X25519 key)       // §5.5
wrap_key     = HKDF-SHA256(salt = "", ikm = ss_kem || ss_auth,
                info = "nmts/v4/share-wrap" || sender_address || ct || recipient_root || payload_cmt, 32)
sealed_dek   = NCF-3 §3 envelope under wrap_key, AAD "nmts/v4/share-wrap"   // 104 bytes
envelope     = sender_address(32) || ct(1665) || sealed_dek(104)            // 1,801 bytes
```

`payload_cmt` is NCF-3 §5.3's commitment over the row (`nmts/v3/share-payload`, item id, sealed name, sealed content
hash), unchanged: a server that moves an envelope to another row, or rewrites the name beside it, makes it refuse.
The sender's own number travels inside `sender_address`; the recipient opens as the number the share was filed under.

## 5.4 The received list names each sender once

`GET /v1/shares/received` carries the identity of the sender each envelope names, since the recipient checks the
envelope against it. At 38,781 bytes an identity is most of a row, so the list carries each distinct identity once, in
`senders`, and each row points into it by position (`sender`). With 200 rows from one sender the answer is 0.64 MB
instead of 10.9 MB (`received_list_sends_each_identity_once` in `api/tests/share_limits.rs`). The server still names
nobody: the browser reads the sender from the envelope and draws it only after the unwrap proves it.

## 5.5 Sender authentication stays X25519

The sender is proved by the static-static X25519 term inside the wrapping key, as in NCF-3. A signature by the sender
would also prove it, but to anyone the recipient shows the envelope to; the static-static term proves it only to the
recipient, who could have computed it too. That deniability is a property of NMTS sharing worth keeping, and no
post-quantum KEM-based replacement is standardised yet (kit `STANDARD.md`, research note). A quantum attacker who
breaks X25519 later can forge the sender of an envelope it never saw opened, not read it: confidentiality rests on
MLKEM1024-P384.

A small-order X25519 key makes every agreement zero, so the term would prove nothing. NCF-4 asks the curve
(`was_contributory`) rather than a table. NCF-3's hand-typed table had wrong values in its high-bit rows and let five
spellings of small-order points through; `low_order_points_in_every_spelling_are_refused` in
`crypto/src/share_tests.rs` found it on 2026-12-05 and now holds every spelling.

## 5.6 Moving from NCF-3

No address is carried over (owner, 2026-12-05). Production held 26 published codes, all published automatically at
sign-in, and no share or share link had ever been made, so no NCF-3 address had been handed to anyone.

- Migration `0123_ncf4_share_identities.sql` deletes every NCF-3 `public_codes` row and every share row of the old
  envelope size, and the server accepts only 38,781-byte identities and 1,801-byte envelopes.
- An existing account publishes its NCF-4 code 0 at its next sign-in, the same way a new account does. Its address
  changes; numbered codes it had made are gone and can be made again.
- The NCF-3 share code is deleted from the crate, the wasm, the browser, the command line tool and the server. Nothing
  makes or reads an NCF-3 identity, address or envelope; an old command line tool that offers one is told to update.
- The handover file (NCF-3 §5.6) and the public code file (§5.7) keep their layout; the identity, address and envelope
  inside them are NCF-4's, and the public code file's size cap rises from 8 KiB to 64 KiB. Their fixture is
  `crypto/tests/vectors/ncf4-handover.json`.

## 7. Conformance

`crypto/tests/vectors/ncf4.json` pins one account's identities 0 and 1 (seeds, full bundle, root, address, display)
and one envelope at fixed randomness from identity 3 of another root to identity 1. `crypto/tests/vectors_ncf4.rs`
checks the seeds against an independent HKDF, `deploy/wasm-conformance-share.mjs` checks the browser's wasm against
the same file with Node's HMAC and SHA-256, and the kit's own tests hold the primitives to NIST ACVP (ML-DSA-87,
SLH-DSA-SHA2-256s) and the CFRG draft vectors (MLKEM1024-P384).
