# The NMT cryptography standard, version 1 (2026-12-05)

One standard for every NMT product. A product does not choose primitives or levels; it takes them from here, and the
two compositions the standard needs (a hybrid KEM, a two-family signature) exist once, in this crate. When the standard
moves, it moves here first, with new vectors, and each product follows through `kit.mjs sync`.

The goal is the top grade that is published and implemented today: NIST category 5 (the strength of AES-256) for
anything an attacker can record now and attack later, two independent families for anything that must stay unforgeable
for decades, and nothing invented here.

## 1. The choices

| Purpose | Standard | Level | Where |
|---|---|---|---|
| Key exchange to a person's published key (anything stored or sent that a quantum computer could open later) | **MLKEM1024-P384**: ML-KEM-1024 (FIPS 203) and ECDH on P-384, combined by the CFRG rule (`draft-irtf-cfrg-concrete-hybrid-kems`, the C2PRI combiner of `draft-irtf-cfrg-hybrid-kems`) | cat 5 + 192-bit classical | `kem` |
| Long-lived identity signature (a key a person publishes once and others trust for years) | **ML-DSA-87 (FIPS 204) AND SLH-DSA-SHA2-256s (FIPS 205)**, both must verify; the composite rule of `draft-ietf-lamps-pq-composite-sigs` (prefix, label, context, no pre-hash) | cat 5, two families | `sig` |
| A token or request between two NMT services (both ends ours) | **HMAC-SHA-256** with one 32-byte key per issuer and audience | 256-bit key, quantum safe | product (section 1a) |
| A token a party that is not ours, or many parties, must check with a public key | ML-DSA-87 alone (short-lived: a forgery needs a quantum computer while the token lives) | cat 5 | product (section 1a) |
| A permanent record that grows forever | One signature per record (Ed25519 or ML-DSA-87), and a **composite checkpoint** over the hash chain's head at a fixed interval | two families for everything before the last checkpoint | product (section 1a) |
| A signature a third party's protocol fixes (Sui and Walrus wallets, passkeys, Filecoin, OIDC from Google or Discord) | Theirs (Ed25519, secp256k1, P-256); NMT cannot change it and does not count on it beyond what that party controls | theirs | product |
| Symmetric encryption | XChaCha20-Poly1305 (or AES-256-GCM where a platform fixes it) with a key commitment | 256-bit key | product |
| Hash, MAC, KDF | SHA-256 / HMAC-SHA-256 / HKDF-SHA-256 for derivation and fingerprints; SHA3-256 and SHAKE-256 inside the KEM and signature | 128-bit quantum collision, 256-bit preimage | product, `kem`, `sig` |
| Anything derived from what a person types (a password, a recovery code, a passphrase) | **Argon2id, 64 MiB, 3 passes, 1 lane, 16-byte salt, 32-byte output**, the same set in every product | memory-hard, quantum safe (section 1b) | `password` |
| Randomness | The operating system's generator only (`getrandom`; WebCrypto `getRandomValues` in a browser). No user-space generator, no seeding from time | | `kem`, product |
| Transport | TLS 1.3 with the X25519MLKEM768 hybrid group where both ends offer it (section 4) | cat 3 hybrid | edge |

**Why cat 5 and not one step down.** The data NMT products protect is stored on public networks (Walrus) where anyone
can copy the ciphertext today and keep it. Cat 3 (ML-KEM-768) is expected to hold; cat 5 is the margin against the one
thing that cannot be patched after the fact: an attack found later against a ciphertext recorded now. The cost is bytes
(an encapsulation key of 1,665 instead of 1,216 bytes), not time (below 3 ms per operation, section 5).

**Why two signature families and not one.** A published identity key is fingerprinted into an address that people
write down and keep, so it cannot be rotated quickly when a weakness appears. ML-DSA rests on lattices (the same
assumption as ML-KEM); SLH-DSA rests only on the hash function. Requiring both means a break of lattices or a break of
the hash alone forges nothing. SLH-DSA uses SHA-2 while ML-DSA and ML-KEM use SHAKE, so one broken hash family does
not take both halves either. Two signatures are not "one more hole": the composite is accepted only when both verify
(AND, never OR), each half signs a message bound to the composite label so a half stripped out is not a valid
signature on anything a product accepts, and the tests check both.

**Why two KEM families (hybrid) and not ML-KEM alone.** ML-KEM is new; P-384 has decades of analysis. The CFRG
combiner keeps the shared secret safe as long as either half holds. Its cost is 97 bytes and about 1 ms.

**Why SLH-DSA 's' and not 'f'.** On the reference machine 256s signs in 415 ms and verifies in 0.43 ms with a
29,792-byte signature; 256f signs in 33 ms and verifies in 0.82 ms with 49,856 bytes. An identity is signed once and
verified by everyone who fetches it, so the smaller, faster-to-verify set wins.

**Not yet in the standard.** HQC (a code-based KEM, FIPS 207 in draft) would give the KEM a second post-quantum family.
It is not final and no maintained Rust implementation exists; it enters as standard version 2 when both do. Products
build their key formats so a KEM can be added without moving an address (NMTS keeps the KEM key outside the
fingerprinted root for that reason).

## 1a. Where each signature or MAC goes, and what it costs

A post-quantum signature is large: ML-DSA-87 is 4,627 bytes (6,170 characters in a token), the composite 34,419. That
is no problem where something is signed once and fetched now and then (an NMTS identity, 38,781 bytes, fetched when a
share is sent). It is a problem in three places, and the standard answers each with the primitive that fits rather
than one signature everywhere. What each context in the ecosystem uses (surveyed 2026-12-05 across `~/nmt`,
`~/game/1`, `~/game/3`, `~/333`, `~/sorkia`):

| Context (today) | Both ends ours? | Standard | Size per use, today → standard |
|---|---|---|---|
| NMTS share identity (ML-DSA-44, NCF-3) | yes | composite (`sig`), NCF-4 | 2,420 → 34,419 bytes, once per identity |
| NMTS → board access token and erasure notice (EdDSA JWT, `nmts/api/src/board_token.rs`, 5 minutes) | yes | HMAC-SHA-256, one key for NMTS → board | 64 → 32 bytes |
| NMT Account OIDC ID token to our games and sites (EdDSA, `account/crates/server/src/oidc.rs`, 10 minutes) | yes, every client is ours | HMAC-SHA-256 under each client's own secret (OIDC Core's HS256) | 64 → 32 bytes |
| Sorkia bots → keeper, NMB launch token, game guest token, `nmt-pow` challenge (HMAC-SHA-256 already) | yes | unchanged | 32 bytes |
| 333 node record, one signed entry per 333-minute epoch, kept forever (Ed25519, `333/crates/core/src/chain.rs`) | the reader is anyone | per-entry Ed25519 or ML-DSA-87, plus a composite checkpoint over the chain head | per node and year (1,578 entries): Ed25519 101 KB; ML-DSA-87 7.3 MB; composite on every entry 54 MB; Ed25519 plus a monthly checkpoint 514 KB |
| 333 heartbeats, answers, utterances (Ed25519, short-lived) | the reader is anyone | ML-DSA-87 when 333's wire format next moves; until then the checkpoint covers the record they commit to | 64 → 4,627 bytes |
| Sui and Walrus wallet signatures, passkeys, Filecoin (secp256k1), Google and Discord sign-in | no | theirs | unchanged |

Why a MAC is the right primitive between our own services, and not a weaker one: HMAC-SHA-256 with a 256-bit key is
not broken by a quantum computer (Grover's search leaves 128 bits), and it is 32 bytes, so it fits a cookie (4,096
bytes is all a browser promises, RFC 6265 section 6.1) and a header, where a 6,170-character ML-DSA-87 token does not
fit a cookie at all. The cost of a MAC is that whoever can check a token can also make one. That is harmless when the
key is used for one issuer and one audience: the board holding the NMTS-to-board key can make only tokens addressed to
the board itself. Its leak lets someone forge board tokens, exactly what a leak of the board's own server allows
anyway. A public-key token is needed only when the checker must not be able to mint, or is not ours; then ML-DSA-87.

Why short-lived signatures need no second family: a recorded token cannot be forged later, because it has expired. A
forgery needs a working quantum computer during the token's minutes of life, which is the risk that moves them to
ML-DSA-87, not to the composite.

Why permanent records take a checkpoint, not a composite on every entry: the entries are hash-linked, so one composite
signature over the head digest covers every entry before it, in two families. A record signed this way costs 34 KB
per checkpoint instead of 34 KB per entry, and an attacker who later breaks Ed25519 can forge only entries after the
last checkpoint, which other nodes' answers already contradict (`chain.rs`).

## 1b. Passwords, Argon2id and quantum computers

Today NMTS and NMT Account derive keys with 64 MiB and 3 passes; Caravan Online (`game/1`) and NMT Land (`game/3`)
hash passwords with the `argon2` crate's default, 19 MiB and 2 passes, the OWASP minimum. The standard is one set,
64 MiB / 3 passes / 1 lane, for all four. Measured on the reference machine under load: 73 ms per hash with the games'
set, 229 ms with the standard (3.1 times), once per sign-in; a game server caps how many run at once, so the memory a
burst can hold is that cap times 64 MiB. A game moves without asking anyone: the stored PHC string carries the old
parameters, so the next successful sign-in verifies with them and stores a new hash with these.

A memory-hard function stays strong against a quantum computer for two reasons. It has no algebraic structure for
Shor's algorithm to use (that is what breaks Ed25519, ECDSA and RSA); the only quantum attack is Grover's search over
the guesses, which at most halves the exponent. And each guess still has to run Argon2id in full, inside the quantum
computer: 64 MiB of memory is about 537 million bits that have to be held and addressed coherently for every
evaluation, and Grover's steps run one after another, so splitting the work across machines takes away most of its
gain. Against a password worth 40 bits, Grover would need about a million sequential Argon2id runs on a quantum
machine with gigabits of quantum memory, far beyond any published quantum roadmap; ordinary hardware stays the
cheaper attack, so what decides a password's safety is its own strength and this cost per guess, as it does today.

It is already in the standard wherever something is typed, and it cannot do more than that. Argon2id stretches a
secret both sides already know; it cannot let a stranger encrypt to you or check that you signed something, which is
what the KEM and the signatures are for. Its quantum strength comes from relying only on a hash function, and that is
exactly why SLH-DSA, a signature that also relies only on a hash function, is half of the identity signature.

## 2. Sender authentication that stays deniable

There is no standardized post-quantum way for two people's static keys to authenticate each other without a signature
(a post-quantum non-interactive key exchange). What the large deployments do today:

- Signal PQXDH (revision 3, 2023-05-24, updated 2024-01-23): "Authentication in PQXDH is not quantum-secure"; it
  "still relies on the hardness of the discrete log problem for mutual authentication in this revision of the
  protocol" (<https://signal.org/docs/specifications/pqxdh/>, sections 1 and 4.1).
- Apple iMessage PQ3 (2024-02-21): each message is "individually signed with ECDSA using the elliptic curve P-256
  device authentication key"; PQ3 "continues to rely on classical cryptographic algorithms to authenticate the
  sender", because such attacks "can't be attacked retroactively with future quantum computers"
  (<https://security.apple.com/blog/imessage-pq3/>).
- IETF HPKE for post-quantum KEMs (`draft-ietf-hpke-pq-05`, 2026-07-06, section 7.2): "The KEMs defined in this
  document do not support AuthEncap/AuthDecap"; it points to PSK mode or signatures instead.

So the standard is: confidentiality is post-quantum (the hybrid KEM), and sender authentication that must stay
deniable uses X25519 static-static, bound into the key derivation. A forged sender needs a quantum computer at the time
of sending, not later, and cannot be made against anything already recorded. Where deniability is not wanted, sign with
`sig`. This section is revisited when a post-quantum deniable construction is standardized.

## 3. The libraries, and why these

| Primitive | Crate | Why this one |
|---|---|---|
| ML-KEM-1024 | `ml-kem` 0.3 (RustCrypto) | Pure Rust, builds for `wasm32-unknown-unknown` (every browser engine needs that), `no_std`, maintained by the group whose AEAD, HKDF and SHA-2 NMT already uses. No published third-party audit; compensated by the CFRG vectors here and the NIST ACVP and Wycheproof vectors in its own tests. |
| P-384 | `p384` 0.14 (RustCrypto) | Same group, constant-time field arithmetic, used with `k256` from the same tree already in NMTS. |
| ML-DSA-87 | `ml-dsa` 0.1 (RustCrypto) | Same reasons; pinned here against NIST ACVP keyGen, sigGen (deterministic, external, pure) and sigVer. No published audit. |
| SLH-DSA-SHA2-256s | `slh-dsa` 0.2 (RustCrypto) | Same reasons; pinned against NIST ACVP keyGen, sigGen, sigVer, and cross-checked byte for byte against a second, unrelated implementation (`fips205`, IntegrityChain). No published audit. |
| SHA3-256, SHAKE-256 | `sha3` (RustCrypto) | The hashes the CFRG rule names. |
| XChaCha20-Poly1305, AES-256-GCM | `chacha20poly1305`, `aes-gcm` (RustCrypto) | Audited by NCC Group (2020). |

Considered and not taken: `aws-lc-rs` (FIPS 140-3 validated ML-KEM) needs a C toolchain and does not target
`wasm32-unknown-unknown`, so a browser would run different code from the server; `liboqs` the same, and its project
marks itself as for prototyping. The gap a validated module would close (an audit) is closed here by known-answer
vectors from NIST's own validation server and a second implementation, and is listed in section 6.

## 4. TLS

The transport is not where the top grade is held: every NMT product that stores or shares data encrypts it end to end
before it leaves the device (the KEM above), so a broken transport reveals metadata, not content. What applies:

- Browser to Cloudflare edge (every public NMT site): TLS 1.3, with X25519MLKEM768 negotiated by every current
  Chrome, Edge, Firefox and Safari. NMT does not choose this group; Cloudflare does. It is cat 3, not cat 5.
- Cloudflare to origin: the host's one shared Cloudflare Tunnel (an outbound connection from the server; no open port). Its key exchange is Cloudflare's choice and is not counted on.
- Both ends ours: the `nmts` command and SDK to the NMTS API (they still pass the edge), the NMTS server to Sui and
  Walrus endpoints (theirs at the far end). No connection today has an NMT program at both ends with no edge between,
  so there is no TLS configuration for NMT to set. A future one sets `X25519MLKEM768` first.

## 5. Cost (release build, one core)

| Operation | Time |
|---|---|
| MLKEM1024-P384 key from seed / encapsulate / decapsulate | 0.72 / 2.19 / 0.80 ms |
| Composite key from seed / sign / verify | 20.9 / 323 / 1.62 ms |
| ML-DSA-87 alone, sign (a short-lived token) | 1.16 ms (4,627 bytes) |
| Argon2id, games' set (19 MiB, 2 passes) / standard set (64 MiB, 3 passes) | 73 / 229 ms |

Sizes: encapsulation key 1,665 bytes, ciphertext 1,665, composite public key 2,656, composite signature 34,419.
The second run (2026-12-05, machine under load from other builds) measured composite sign at 669 ms; the times scale
with load, the ratios do not.
`cargo run --release --example timing` prints these again on any machine.

## 6. What is short of the goal

- No independent audit of the three post-quantum crates. Vectors and a second implementation are the substitute.
- The KEM has one post-quantum family until HQC is final.
- Sender authentication is classical (section 2), on purpose, until a standard exists.
- The transport is cat 3 (section 4) and outside NMT's control.
- Section 1a and 1b are written, not built: the board token, NMT Account's ID token, 333's checkpoint and the games'
  Argon2id set move in their own repositories, each in its own change.

## 7. Changing the standard

Bump `STANDARD_VERSION`, add the new primitive beside the old one with its vectors, and never change the bytes an old
one produces (the known-answer tests fail first if a library upgrade would). Products read the old version for as long
as they hold data made with it.
