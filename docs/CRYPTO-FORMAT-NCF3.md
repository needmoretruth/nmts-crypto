# NMTS Crypto Format v3 (NCF-3) — the mainnet format

> Status: FROZEN — re-frozen at the mainnet cutover, 2026-08-02 UTC. The
> production service now runs against Sui/Walrus MAINNET; from this moment the §1 derivation
> chain and the §5 share identity never change again — changing them destroys real users'
> wallets and orphans addresses already handed out. Any future format change is a NEW version
> (NCF-4): bump the version byte, re-run the §2 registry discipline, regenerate the conformance
> vectors, and carry the recovery path — additive only, never a mutation of NCF-3.
>
> (History: first adversarial review, 2026-07-29 — a five-lens panel, 15 findings, all acted
> on including sender authentication (§5.5) and the file-list parent link (§6.1); wire sizes
> finalised 2026-08-02, with the launch audit confirming the registry 28/28.)
>
> The wire sizes in §5 changed again on 2026-08-02 — a published identity is now
> **4989 bytes**: it gained an ML-DSA-44 verification key and a deterministic self-signature over
> the key bundle, so that keys can still be added or replaced after the freeze while the published
> address stays immutable (§5.2a). A share envelope is still 1240 bytes. Anything quoting 1248 as
> the identity — or 1216/1224 — predates this revision.
>
> **A second adversarial review then attacked the wired share path and found A6** (§10.3): the envelope
> authenticated the DEK and the sender but not the FILE, so a colluding co-recipient and a server
> could swap the row beside a genuine envelope. Fixed in §5.3 by binding the row into the wrapping
> key — **no wire size changes**, the envelope is still 1240 bytes.
>
> **NCF-3 replaces NCF-1 and NCF-2 outright.** It is not additive. Every account, every stored
> object, and every share address produced under the old formats stops being readable, and that is
> deliberate — see §0.2.
>
> **It re-freezes at the mainnet cutover.** After that
> cutover the derivation chain in §1 and the share identity in §5 can never change again, because
> changing them destroys real users' wallets and orphans addresses they have already handed out.

---

## 0. Why this format exists

### 0.1 What was wrong

Seven defects, all found in stage E of the audit. Each one is unfixable after the mainnet cutover,
which is the only reason they are being fixed together and now. **A6 arrived after the others** —
the second adversarial review found it on 2026-07-29, once A1–A5 were already built.

| | Defect | Consequence |
|---|---|---|
| **A1** | The share **address** and the share **public key** are two independent derivations from the account code. A sender receives the recipient's public key **from the server** and has no way to check that it belongs to that address. | **The server is an undetectable man-in-the-middle for every person-to-person share.** It hands the sender its own public key, reads the DEK, re-wraps to the real recipient. Both screens look normal. The product's central claim — "the server cannot reach file keys" — is false on the sharing path. |
| **A2** | DEKs are wrapped to a recipient with **X25519** alone. | Walrus is a public network: ciphertext can be collected today and opened later by anyone with a large enough quantum computer ("harvest now, decrypt later"). Only *shared* files are exposed — an account's own files are protected by a symmetric key derived from its code — but shared files are exposed permanently, and the address that identifies the key cannot be rotated. |
| **A3** | The file-list version (`seq`) is a **server column**, not part of the sealed blob. | The server can serve an older `(seq, ciphertext)` pair. The client cannot tell. Deleted files reappear, recent uploads vanish, and a rename can be silently undone. |
| **A4** | A multi-part file's parts carry **no part number and no part count** in their headers. All parts of one file share one DEK. | The server can reorder parts, drop the tail, or replay an old part. Every chunk still authenticates, because each part's AAD covers only its own header. |
| **A5** | The AEAD is **not key-committing**. | One ciphertext can be constructed to decrypt to two different plaintexts under two different keys. Public links hand the DEK to the recipient, so "this ciphertext is that file" is a claim anyone can dispute. This matters for abuse reports and for any legal process that asks what a stored blob actually is. |
| **A6** | A share envelope authenticates the DEK, and since §5.5 the sender — and **nothing about which file that DEK belongs to**. The item id, the sealed name and the sealed content digest are server columns stored beside it. | A share wraps the file's **own** DEK, so every co-recipient of that file holds it. One of them, together with a server willing to rewrite a row, can leave the genuine envelope untouched and replace only the columns beside it with values sealed under that same DEK. The recipient then sees an attacker-chosen file attributed to a sender whose authentication **passed**, and the download's content-digest check passes too, because the digest was replaced in the same breath. |
| **N1** | The word **`manifest`** names three unrelated objects: the recovery list (`nmts/v1/recovery-manifest`), the sealed file list (`nmts/v2/manifest`), and the key that opens the file list (`nmts/v2/manifest-key`). | Not a vulnerability. It is the reason a reader has to hold three meanings at once, and domain-separator mistakes are exactly the class of bug that is invisible until it is catastrophic. |

### 0.2 Why nothing is migrated

There is no compatibility path and no reader for the old formats. Stored data is throwaway testnet
data (the database was measured before the cutover: nothing in it had to survive), and
the mainnet cutover invalidates it regardless.

The specific casualties, stated plainly rather than glossed:

* **Every existing account code stops working.** The Argon2id salt changes (§1.1), so the same code
  derives a different `accountId` and a different `authSecret`; the server has no row to match.
* **Every embedded wallet address changes**, and the balance at the old address is unreachable
  forever — no code path can produce the old seed again. Decided 2026-07-29: the testnet
  embedded wallets are abandoned rather than drained.
* **Every uploaded file becomes unopenable**, because `dataKey` changes.
* **Every share address already handed out becomes meaningless.**

This paragraph expires at the mainnet cutover. A later session must not read §0.2 as
permission to break accounts once real ones exist.

### 0.3 Naming

`NCF-3` is the whole format. The stream magic becomes `"NCF3"`, every domain separator carries
`nmts/v3/`, and `account.kdf_version = 3`. There is no mixed state: a build either speaks NCF-3 or
it does not.

---

## 1. Derivation chain

### 1.1 From account code to master

```text
master = Argon2id(pwd = code_bytes(20), salt = "NMTS-KDF-v3-salt",
                  m = 65536 KiB, t = 3, p = 1, out = 32)
```

**The account code is unchanged**: 160 random bits, machine-generated, displayed as 32 Crockford
symbols plus a check symbol. Nothing about the code's length, alphabet, or display form changes in
NCF-3 — changing what a person types is a product decision and no defect asks for it.

**The salt changes and only the salt changes: `NMTS-KDF-v1-salt` → `NMTS-KDF-v3-salt`.**
Be honest about what this buys: **nothing cryptographically.** A fixed salt is safe here because
the input is a 160-bit machine-generated secret — there is no dictionary to precompute and no user
to share a password with. The change is a *version boundary*: it guarantees that an NCF-1 account
and an NCF-3 account created from the same code have no value in common, so no old `authSecret`,
`accountId`, or wrapped key can ever be accepted by a v3 code path. `KdfVersion` already exists in
the crate with a single variant; this is what makes it mean something.

The salt is NOT split per purpose. An earlier audit note proposed one salt per derived key.
That is the wrong prescription: purpose separation is what HKDF's `info` is for, and one Argon2id
pass per purpose would multiply a 64 MiB memory-hard computation by the number of keys for no gain.
One Argon2id pass, many HKDF expansions.

**Argon2id parameters stay at m = 64 MiB, t = 3, p = 1.** Re-examined for NCF-3 (item Ⅰ-3) and
kept. Reasoning: the commonly cited OWASP minimum is m = 19 MiB / t = 2 / p = 1 and we are well
above it on the expensive axis; and against a
160-bit machine-generated input the KDF's cost is close to irrelevant anyway, because there is no
guessing attack for it to slow down. Raising it would cost seconds on a low-end phone and buy a
margin against an attack that cannot be mounted. `p = 1` is correct for a single-threaded WASM
build. The parameters live in the code as named constants and are covered by the test vectors.

### 1.2 From master to keys

One HKDF-Extract (empty salt, per RFC 5869), then one Expand per purpose:

```text
PRK          = HKDF-Extract(salt = "", ikm = master)

accountId    = HKDF-Expand(PRK, "nmts/v3/account-id",   16)   // public — server lookup key
authSecret   = HKDF-Expand(PRK, "nmts/v3/auth-secret",  32)   // sent to the server over TLS
dataKey      = HKDF-Expand(PRK, "nmts/v3/data-key",     32)   // never leaves the browser
fileListKey  = HKDF-Expand(PRK, "nmts/v3/file-list-key",32)   // opens the file list only  (N1)
shareKemSeed = HKDF-Expand(PRK, "nmts/v3/share-kem",    32)   // X-Wing decapsulation seed (§5.1)
shareAuthSk  = HKDF-Expand(PRK, "nmts/v3/share-auth",   32)   // sender-auth scalar        (§5.5)
walletRoot   = HKDF-Expand(PRK, "nmts/v3/wallet-root",  32)   // parent of every wallet
```

### 1.3 Wallets — one rule, no special case

```text
walletSeed(N) = HKDF-Expand(walletRoot, "nmts/v3/wallet/" || dec(N), 32)   // for every N ≥ 0
```

NCF-2 gave wallet 0 a frozen derivation straight off the account PRK (`nmts/v1/wallet-key`) and
derived wallets 1, 2, 3… from a separate root, because wallet 0 already existed and could not move.
NCF-3 has no such constraint, so the special case is deleted: **every wallet, including the first,
comes from `walletRoot` under the same rule.** Holding `walletRoot` grants wallets and nothing else
— never `authSecret`, never `dataKey`.

`dec(N)` is `N` in decimal ASCII with no padding, so wallet 10 is `nmts/v3/wallet/10`. There is no
`nmts/v3/wallet/010`.

### 1.4 The one derivation that does not start from an account code

```text
deviceWrapKey = HKDF-Expand(
                  HKDF-Extract(salt = "", ikm = Argon2id(pwd = passphrase,
                                                          salt = 16 random bytes per record,
                                                          m = 65536 KiB, t = 3, p = 1, out = 32)),
                  "nmts/v3/device-wrap", 32)
```

Unchanged from NCF-2 §7 apart from the label. This is the "remember this device" passphrase branch
Its salt is **random per record and never a constant** — the fixed-salt argument in §1.1
depends on the input being machine-generated, and a passphrase is exactly the case it excludes.
Minimum passphrase length is 8 bytes, enforced in the crate rather than only in the UI.

### 1.5 AI accounts — a tree of codes, all recomputable from the top one (added 2026-09-06)

```text
aiAccountRoot   = HKDF-Expand(PRK, "nmts/v3/ai-account-root", 32)
aiAccountCode(N) = HKDF-Expand(aiAccountRoot, "nmts/v3/ai-account/" || dec(N), 20)  // for N ≥ 1
```

Product rule of 2026-09-06: a person may create up to three *AI accounts* under their
account, and each of those up to three more — twelve in all. An AI account is an ordinary NMTS
account in every respect; the only thing that is different is where its 20 code bytes come from.
They are **expanded, not drawn from the CSPRNG**, so the code above computes the codes below it.

**The property this exists for, in both directions.**

* From an account code, the codes of its AI accounts are **recomputable**. Nothing has to be
  written down beside the main code, nothing can be lost separately, and a person who still has
  their own code can restore the whole tree offline — `nmts-recovery --derive --ai-accounts` does
  exactly this walk with no network.
* From a child's code, the parent's is **NOT** recoverable, and neither is a sibling's. HKDF-Expand
  is one-way, and the child is handed the 20 output bytes, never the root that produced them. So
  handing an agent an AI-account code hands it that sub-account and whatever hangs below it — never
  the account above, never the one next to it.

`dec(N)` is `N` in decimal ASCII with no padding, exactly as in §1.3. **AI accounts are numbered
from 1**, and index 0 is refused rather than answered: a parent restores its tree by walking
`1..=n`, so a code minted outside that walk would be unreachable from the only thing a person
keeps. The 20 bytes are encoded and displayed by the account-code encoder unchanged — one alphabet,
one check symbol, one normalizer — because a differently-shaped child code would be a second thing
to type and a second thing to get wrong.

**The child's own chain runs from its code like any account's.** `aiAccountCode(N)` goes through
§1.1 and §1.2 as-is, so the child has its own `master`, its own `PRK`, its own wallet root and its
own `aiAccountRoot`. A grandchild is therefore `aiAccountCode(M)` of the child, under the same two
lines above — one rule at every level, no special case per depth. The conformance vectors pin a
grandchild (`ai_account_code_1_1`) for exactly that reason.

This did not move NCF-3 to a fourth version, and the judgement is recorded rather than
implied — the same test §2.5 applied on 2026-08-17. No existing key, envelope, address or code
changes value; no reader of existing data behaves differently; the version byte means what it meant
before. What was added is one more `HKDF-Expand` off the same `PRK`, under a label §2.1 records as
taken. A change that altered any derivation already in §1 would still require NCF-4.

Limit. The one-way property protects the parent's code, not the parent's *existence*. The
wallet of an AI account is paid for from the same person's funds and its files sit on the same
public storage, so the tree is not an anonymity boundary between the sub-accounts — it is a
boundary between what one agent can decrypt and what another can.

### 1.7 Openers — a removable way in, and the one part of this document that is NOT frozen (added 2026-09-20)

Everything above is frozen because a value derived under it can never be recomputed any other way.
This subsection is the opposite case, deliberately, and the distinction is the whole design.

An **opener** is a way to reach an account's NMTS key. The key itself never changes; what an opener
adds is another road to it, and roads can be added and taken away — LUKS key slots, in the same
shape and for the same reason. The first opener is a Sui wallet's signature; a WebAuthn passkey's
PRF output is the next, and a slot carries a `kind` byte so the two are told apart.

```text
sig(64)  = the PURE signature inside the wallet's serialized one (flag || sig || pk)
wrapKey  = HKDF-Expand(HKDF-Extract(salt = "", ikm = sig), "nmts/v3/opener-wrap/1",    32)
locator  = HKDF-Expand(HKDF-Extract(salt = "", ikm = sig), "nmts/v3/opener-locator/1", 16)
slot     = version(1) || kind(1) || nonce(24) || XChaCha20-Poly1305(wrapKey, nmtsKey(20),
                                                                   aad = version || kind)
```

A slot is exactly **62 bytes**. `version` is `0x01`; `kind` is `0x01` for a wallet signature and
`0x02` for a passkey PRF, `0x03` for an NMT Account's key. The two leading bytes are both plaintext and AAD: readable, so a client
knows how to open the slot, and authenticated, so nobody can re-label one kind's slot as another's.
HKDF-SHA-256 with an empty extract salt, §1.2's choice for §1.2's reason — the input cannot be
predicted without the wallet's private key, so there is no dictionary for a salt to defeat.

**The message (version 1).** LF endings, no trailing newline, ASCII:

```text
NMTS wallet sign-in

Signing this message lets this wallet open your NMTS account.
Sign it only on nmts.me or in a tool you trust with your files.
Anyone who gets this signature can open your files
until you remove this wallet from the account.

Wallet: <the signing Sui address: 0x and 64 LOWERCASE hex characters>
Account: <decimal, no padding, from 1>
App: <optional product scope: 1–64 of a-z0-9.- , starting and ending alphanumeric>
Version: 1
```

The `App:` line appears only when one is given, between `Account` and `Version`. With it, one
wallet opens a different account per product; without it, the same wallet opens the same account
everywhere — the caller chooses, and the screen that offers the choice is where the price is
written. The heading differs from the signature-derived road's on purpose: one signature must never
serve two purposes, and the first line is what keeps them apart. Every value is **refused rather
than repaired** when it is not already canonical, because all three sit inside the bytes a person
reads in the wallet popup, and a caller that could smuggle a newline through one of them could
write that popup's text.

**Which wallets.** A slot only reopens if the same wallet returns the same signature, so the scheme
flag is an **allow list**: `0x00` Ed25519 (97 bytes serialized), `0x01` secp256k1 and `0x02`
secp256r1 (98). `0x03` multisig, `0x05` zkLogin and `0x06` passkey are refused with their own
reasons, and any other flag is refused as unknown — a scheme nobody has judged must not arrive by
being new. An accepted flag at the wrong length is refused rather than sliced. This format verifies
nothing: checking the signature against the `Wallet` address is the client's step, with the Sui
library.

The signature and the wrapping key never leave the crypto boundary. The entry points take
the SERIALIZED signature and answer with a locator, a sealed slot, or an opened key — never with
the 64 signature bytes and never with the 32 wrapping bytes.

What the server holds and what it learns. One opaque 62-byte record, whose account it is,
its kind, and the day it was made. Not which wallet, not which passkey — the locator comes from the
secret — and not what is inside.

Removing an opener is forward-looking only. It means "this wallet can no longer open the
account". It does not mean the wallet never knew the NMTS key: anything that opened the account
once holds the root, and the only answer to that is a new account. Whoever holds the 64 signature
bytes holds the account for as long as the slot exists.

Why this is not frozen, and what that buys. A slot carries its own version byte, lives under
a name its owner can list and delete, and holds a key that exists independently of it. So the day
the message or the derivation has to change — a wallet that starts hedging its signatures, a
scheme that has to be dropped, a post-quantum successor — the next sign-in re-wraps the same NMTS
key into a new slot and removes the old one, and nothing is lost. That is exactly what §1 cannot
do, and it is why the road through §1 is frozen and this one is not. Being unfrozen does not make
it loose: the message is pinned byte for byte, every refusal is pinned by name, and the vectors
live in their own fixture (`crypto/tests/vectors/ncf3-openers.json`) so that `ncf3.json` stays
untouched.

**The second opener: a passkey (added 2026-09-23).** A WebAuthn passkey or security key with the
PRF extension answers a salt with 32 bytes bound to the site and to that salt. Every NMTS passkey
is asked about ONE salt, and its answer takes the wallet signature's place in the two expansions:

```text
prfSalt  = SHA-256("nmts/v3/passkey-prf/1")          (32 bytes; WebAuthn `prf.eval.first`)
prf(32)  = the authenticator's PRF result for prfSalt, with user verification
wrapKey, locator, slot = as above with ikm = prf, and kind = 0x02
```

The browser hashes `prfSalt` once more with WebAuthn's own prefix before the authenticator sees it;
`prfSalt` is the value a client passes, and the one the vectors pin. A PRF result of any other
length than 32 is refused by its length. The server stores nothing about the passkey — no public
key, no credential id, no device name: the locator comes from the secret, exactly as a wallet's
does. An opener refuses a slot whose kind is not its own, and the kind byte in the AAD keeps anybody from relabelling one.

This is an ADDITION, not NCF-4, by the same test §2.5 applied on 2026-08-17 and again for
§1.5: no existing key, envelope, address or code changes value, and no reader of existing data
behaves differently. What is taken is two labels §2.1 records below and the passkey salt's label
in §2.3.

**The third opener: an NMT Account (added 2026-12-23).** A person's NMT Account derives a 32-byte key for each product,
the same on every device of that person, and hands it to nmts.me's page at the end of a sign-in
(`~/nmt/account/docs/keys.md`, "Key handoff"). It takes the signature's place once more:

```text
accountKey(32) = HKDF-SHA-256(the NMT Account's key, salt "nmt-account product key v1", info "nmts\0" || "0")
wrapKey, locator, slot = as above with ikm = accountKey, and kind = 0x03
```

Any other length is refused. The server learns one thing it does not learn from the other two kinds: which NMT Account
the slot belongs to, because that is how the account's sign-in finds the drive. The recovery tool does not open this
kind: the NMTS key itself, shown in the settings, is what a person keeps for the day NMTS is gone. An addition by the
same test as the passkey's, taking no label.

### 1.8 The recovery phrase — the account code in another spelling (added 2026-09-23)

The 20 bytes of an account code can also be written as a **BIP-39 mnemonic**: 15 words from the
English or the Korean BIP-39 list. It is a spelling, not a derivation. Nothing in §1.1–§1.7 reads
the words; a phrase is turned back into `code_bytes` and everything after that is §1.1 unchanged,
so a phrase opens exactly what its code opens, no more and no less.

```text
words(code) = BIP-39 mnemonic of code_bytes(20): entropy = those bytes, checksum = the first
              5 bits of SHA-256(entropy), 165 bits = 15 words of 11 bits, English or Korean list
code(words) = BIP-39 entropy of the words, after: split on any whitespace · drop a piece with no
              letter in it (a list number: "1." "2)" "11–15") · lowercase · Hangul syllables
              decomposed to conjoining jamo (Unicode §3.12, the list's own form) · an English piece
              of four or more letters that begins exactly one list word is read as that word.
              All 15 words come from ONE list, else the input is refused.
```

- **Which one an input is.** Twelve or more whitespace-separated pieces, each at least two
  characters long, are read as a phrase; anything else is read as an account code. A code typed in
  its groups has at most nine pieces, and typed one symbol at a time its pieces are one character.
- **Fixed length.** 15 words, because the code is 160 bits. Twelve and 24 words carry 128 and 256
  bits and are refused by their count, never truncated or padded — a 12-word wallet seed is not an
  account code and must not become one.
- **Refusals, by name.** `phrase:count:{n}` · `phrase:word:{i}` (the 1-based position of the first
  word that is in neither list, or not in the list the words before it came from) ·
  `phrase:checksum`. A failed checksum is never corrected: a phrase with one wrong word is refused,
  not guessed at.
- **Output form.** Words separated by one ASCII space; Korean words composed (NFC), which is what a
  keyboard types. Input is accepted composed or decomposed.
- **The lists are BIP-39's and no other.** A language without a published BIP-39 list gets no
  phrase: a list only this format can read would be read by no other tool.

This is an ADDITION, not NCF-4. No key, envelope, address or code changes value; this is a
second way to type the input of §1.1, and it takes no separator.

### 1.9 EVM wallets — the key that pays for NMTS Heavy on Filecoin (added 2026-09-23)

```text
evmSeed(N)  = HKDF-Expand(walletRoot, "nmts/v3/evm-wallet/" || dec(N), 48)   // for every N ≥ 0
evmKey(N)   = (OS2IP(evmSeed(N)) mod (n − 1)) + 1        // n = the secp256k1 group order
evmAddr(N)  = keccak256(X ‖ Y of evmKey(N)·G)[12..32]    // 20 bytes; written EIP-55
```

NMTS Heavy stores a sealed part on Filecoin, whose storage is paid through EVM contracts, so an
account needs a secp256k1 key the same way it needs its Sui wallets. `OS2IP` reads the 48 bytes as
one big-endian integer. The 20-byte address is the account's `0x…` address on Filecoin's EVM and,
spelled in Filecoin's delegated form, its `f410…` / `t410…` address — one account, two spellings.

- **Off `walletRoot`, like every wallet.** Holding the wallet root yields wallets and nothing else
  (§1.3), and an EVM key is a wallet. Exporting one EVM key discloses that wallet, never `dataKey`.
- **48 bytes and `mod (n − 1)) + 1` — FIPS 186-5 Appendix A.2.1**, key generation with extra
  random bits. There is no rejection loop and no retry counter for two implementations to disagree
  about, the result is never 0, and the bias is below 2⁻¹²⁸. 48 is RFC 9380's `L` for a 256-bit
  order at the 128-bit level.
- **Not the Ed25519 seed of the same index.** One secret, one purpose: reusing `walletSeed(N)` as a
  secp256k1 scalar would make exporting a Sui wallet also export an EVM wallet.
- **Not BIP-32/BIP-44 from the recovery phrase (§1.8).** That path (`m/44'/60'/0'/0/N`) would show
  the same address in any EVM wallet the phrase is typed into — and would teach people to type the
  secret that opens every file into software that only needed a wallet key. It also breaks §1.8's
  promise: BIP-39 seeds are computed from the WORDS, so the English and Korean spellings of one code
  would give two different wallets. The exported private key (32 bytes of hex) imports into every
  EVM wallet, which is the interoperability that matters.
- `dec(N)` is `N` in decimal ASCII with no padding, as in §1.3. `nmts/v3/evm-wallet/` and
  `nmts/v3/wallet/` are not prefixes of each other.

This is an ADDITION, not NCF-4, by the test §1.5, §1.7 and §2.5 applied: no existing key,
envelope, address or code changes value, and no reader of existing data behaves differently. What is
taken is one label in §2.1. A derivation carries no version byte of its own — nothing is stored — so
if this one ever has to change, the change is a NEW label beside it (the label is the version), and
the old one keeps deriving the wallets people funded.

Vectors: §7 item 11.

### 1.10 The keys a browser keeps beside the code (added 2026-12-25)

```text
keepKey  = HKDF-SHA-256(ikm = code_bytes(20), salt = "", info = "nmts/v3/kept-keys", 32)
keptKeys = E(keepKey, "nmts/v3/kept-keys <values> <length> <name:offset> …", kdf_derive output)   // §3 envelope
```

A browser that remembers a drive (§1.4, either branch) keeps what §1.1 and §1.2 derive from its code, so that a
visit opens it instead of running Argon2id again: 1.0 to 1.5 s on a low-end phone (Galaxy A32, 2026-12-25).

- **The code itself is the key, by a fast derivation.** Its 160 bits are machine-drawn (§1.1), so there is nothing to
  guess. The bytes lie in the same record as the code's own protected copy; whoever opens that copy has the code and
  every key it derives, and whoever does not has nothing to open these with. On the passphrase branch the Argon2id over
  the passphrase (§1.4) still runs on every visit; the one over the code does not.
- **The associated data names the derivation and the layout** of the derived buffer (`values` is 1), so keys kept by a
  build that made them otherwise do not open. Kept keys that do not open for any reason are derived again and replaced: nothing depends on them.
- Never sent anywhere, and removed with the record.

---

## 2. Domain separator registry

**Every string used as an HKDF `info`, an AEAD AAD, or a hash prefix appears here.** A separator not
in this table does not exist. `web/test/domain-separator-registry.test.ts` cross-checks the code
against this section; adding a separator without adding the row fails that test.

### 2.1 Key derivation (HKDF `info`)

| Label | Length | Purpose |
|---|---|---|
| `nmts/v3/account-id` | 16 | Public server lookup key |
| `nmts/v3/auth-secret` | 32 | Login proof, sent to the server |
| `nmts/v3/data-key` | 32 | Wraps DEKs; seals names, metadata, content hashes |
| `nmts/v3/file-list-key` | 32 | Opens the sealed file list, nothing else |
| `nmts/v3/share-id-root` | 32 | `shareIdRoot`, the parent of every numbered identity `N ≥ 1` (§5.9, added 2026-09-23) |
| `nmts/v3/wallet-root` | 32 | Parent of every wallet seed |
| `nmts/v3/wallet/<N>` | 32 | Wallet `N`, expanded from `walletRoot` (§1.3) |
| `nmts/v3/evm-wallet/<N>` | **48** | EVM wallet `N`'s seed, expanded from `walletRoot` (§1.9, added 2026-09-23) and reduced to a secp256k1 key by FIPS 186-5 A.2.1. Forty-eight bytes, not thirty-two: the extra 128 bits are what make the reduction's bias negligible |
| `nmts/v3/ai-account-root` | 32 | Parent of every AI-account code (§1.5, added 2026-09-06) |
| `nmts/v3/ai-account/<N>` | **20** | The account CODE of AI account `N`, expanded from `aiAccountRoot` (§1.5). Twenty bytes, not thirty-two: the output *is* a 160-bit account code |
| `nmts/v3/opener-wrap/1` | 32 | The key one opener's slot is sealed under (§1.7, added 2026-09-20). The trailing `1` is the frozen version of the pair (message, derivation), not an index: a `/2` would be a new row, never an edit of this one |
| `nmts/v3/opener-locator/1` | **16** | The name the server files that slot under (§1.7). Sixteen bytes because it is a lookup key, not a secret — and it comes from the secret, which is why the server cannot tell whose wallet it is |
| `nmts/v3/device-wrap` | 32 | "Remember this device" passphrase branch (§1.4) |
| `nmts/v3/kept-keys` | 32 | Seals the derived keys a browser keeps beside the code (§1.10, added 2026-12-25); from the code, not from `master` |
| `nmts/v4/share-id/<N>` | 32 | `R4(N)`, the root of share identity `N` (0 included) under NCF-4, expanded from `shareIdRoot` (CRYPTO-FORMAT-NCF4.md §5.1) |
| `nmts/v4/share-kem` · `nmts/v4/share-auth` · `nmts/v4/share-sig` | 32 | The MLKEM1024-P384 seed, the X25519 sender-auth scalar and the composite signing seed of an NCF-4 identity, expanded from `R4(N)` (NCF-4 §5.1) |
| `nmts/v4/share-wrap` | 32 | Wrapping key for one MLKEM1024-P384 encapsulation, bound to the sender, the recipient and the row (NCF-4 §5.3) |
| `nmts/v3/stream-commit` | 32 | Stream key commitment (§4.2) |
| `nmts/v3/envelope-commit` | 32 | Envelope key commitment (§3.2) |

### 2.2 Envelope AAD

| Label | Sealed under | Contents |
|---|---|---|
| `nmts/v3/dek-wrap` | `dataKey` | A file DEK |
| `nmts/v3/name` | `dataKey` | An item name (UTF-8) |
| `nmts/v3/meta` | `dataKey` | Folder-path metadata (JSON) |
| `nmts/v3/content-hash` | `dataKey` | SHA-256 of a whole file's plaintext |
| `nmts/v3/recovery-map` | `dataKey` | The recovery list (**N1**: was `recovery-manifest`) |
| `nmts/v3/file-list` | `fileListKey` | The sealed file list (**N1**: was `manifest`) |
| `nmts/v3/file-list-chunk` | `fileListKey` | One chunk of the chunked file list (§6.3, added 2026-09-06). A different label from the index so a chunk can never be presented as an index, or an index as a chunk |
| `nmts/v4/share-wrap` | MLKEM1024-P384 and X25519 shared secrets | A DEK wrapped to one recipient (NCF-4 §5.3) |
| `nmts/v3/share-name` | the file DEK | An item name re-sealed for a recipient (in a handover file, the name document that also binds its parts list and network, §5.6) |
| `nmts/v3/share-content-hash` | the file DEK | A content hash re-sealed for a recipient |
| `nmts/v3/handover-parts` | the file DEK | The list of stored pieces inside a handover file (§5.6, added 2026-09-23) |
| `nmts/v3/link-wrap` | a public link's secret `S` | A file DEK wrapped for a public link (§5.8, added 2026-09-26) |
| `nmts/v3/link-secret` | `dataKey` | A public link's secret `S`, kept for its uploader so the link can be shown again (§5.8, added 2026-09-26) |
| `nmts/v3/api-key` | `dataKey` | An API key string (65 characters), kept for its owner so the key can be shown again (137 bytes; the opened string must start with the handle it was asked for; added 2026-12-23) |
| `nmts/v3/device-label` | `dataKey` | A device's display name |
| `nmts/v3/device-preview` | `dataKey` | A photo's small preview, made and kept on one device and never sent (added 2026-09-23) |
| `nmts/v3/device-record` | `deviceWrapKey` | The "remember this device" record |
| `nmts/v3/kept-keys` | `keepKey` | The derived keys beside that record (§1.10); the derivation and the layout follow the label |
| `nmts/v3/delegation` | `dataKey` | The standing auto-approve record |
| `nmts/v3/wallet-import` | `dataKey` | An imported (non-derived) wallet's private key |

### 2.3 Hash prefixes

| Label | Purpose |
|---|---|
| `nmts/v3/share-payload` | Commitment over the row a share envelope is stored beside (§5.3, **A6**) |
| `nmts/v4/share-address` | NCF-4 share address = fingerprint of the identity root (NCF-4 §5.2) |
| `nmts/v4/identity-bundle` | Context of the NCF-4 identity's composite self-signature (NCF-4 §5.2) |
| `nmts/v3/recovery-name` | The name the recovery manifest is stored under inside a quilt (§2.5) |
| `nmts/v3/passkey-prf/1` | SHA-256 of this is the PRF salt every NMTS passkey is asked about (§1.7, added 2026-09-23) |

### 2.4 What N1 fixed

Three objects were called `manifest`. They are now named for what they are, and the ambiguity is
gone from the code as well as this table:

| Was | Is | What it actually is |
|---|---|---|
| `nmts/v1/recovery-manifest` | `nmts/v3/recovery-map` | The offline recovery list file |
| `nmts/v2/manifest` | `nmts/v3/file-list` | The sealed list of items in the drive |
| `nmts/v2/manifest-key` | `nmts/v3/file-list-key` | The key that opens that list |

NCF-4 retired NCF-3 sharing on 2026-12-05 (CRYPTO-FORMAT-NCF4.md §5.6). No code derives, seals or hashes under
these labels any more, and none of them may be given a new meaning:

| Label | Role it had | Replaced by |
|---|---|---|
| `nmts/v3/share-kem` · `nmts/v3/share-auth` · `nmts/v3/share-sig` | HKDF info: an identity's X-Wing seed, X25519 scalar and ML-DSA-44 seed, from `PRK` for identity 0 and from `R(N)` for `N` (§5.1, §5.9) | `nmts/v4/share-kem` · `-auth` · `-sig` under `R4(N)` |
| `nmts/v3/share-id/<N>` | HKDF info: `R(N)` for identity `N ≥ 1` under `shareIdRoot` (§5.9) | `nmts/v4/share-id/<N>` |
| `nmts/v3/share-wrap` | HKDF info prefix and AAD of an X-Wing DEK wrap (§5.3) | `nmts/v4/share-wrap` |
| `nmts/v3/share-address` | Hash prefix of the 16-byte address (§5.2) | `nmts/v4/share-address` |
| `nmts/v3/identity-bundle` | ML-DSA-44 signature context of an identity (§5.2a) | `nmts/v4/identity-bundle` |

### 2.5 The one public name derived from a key (added 2026-08-17)

```text
recovery_patch_name = uuid_form( SHA-256("nmts/v3/recovery-name" || dataKey)[0..16] )
```

**This is not a key and nothing is sealed with it.** It is a public label, and it is here for the
same reason a share address (`nmts/v4/share-address`) is: a value computed from a secret, published in the clear,
and therefore subject to the same no-reuse rule as everything else in this registry.

**What it is for.** A blob id on Walrus is computed from the blob's own bytes, so nothing predicts
one from an account code. What *is* choosable is the identifier each patch carries inside a quilt.
Deriving that identifier from `dataKey` is what lets a tool holding only an account code compute
the exact name to ask a public aggregator for — the last piece of "recover with the account code
and nothing else". The address that owns the quilt comes from the same code by §1.3.

**Why derived rather than a fixed word.** A constant such as `nmts-recovery-list` would recover
identically and would also let anyone reading public storage pick NMTS accounts out of the crowd:
patch identifiers travel in the clear in a quilt's index. Derived, the name is unguessable to
everyone who does not already hold the key that opens what it points at.

**Why it is rendered as a v4 UUID.** Every other patch in the same quilt is identified by a random
UUID (the upload path's per-item client id). A differently shaped string beside them would mark
which patch is worth attention and undo the previous paragraph, so the fingerprint is rendered in
that same shape, version and variant bits included. The cost is six of the 128 bits; impersonating
a *specific* account's name still means finding a preimage of a 122-bit value (about 2⁶¹ with Grover's algorithm on a quantum computer, still out of reach).

**This did not move NCF-3 to a fourth version, and the judgement is recorded rather than
implied.** The frozen surface is the §1 derivation chain and the §5 share identity: no existing
key, envelope or address changes value, no reader of existing data behaves differently, and the
version byte means what it meant before. What was added is a new name for a new object — the case
§2 exists to arbitrate. A change that altered any derivation in §1 would still require NCF-4.

**Limit.** The name hides *which patch is the manifest*. It does not hide that the account exists:
the blob object holding the quilt is owned by the wallet that paid for it, and that wallet comes
from the same account code, so anyone who already knows an account's wallet address can see how
many quilts it holds and when.

And the name is the only thing that hides it — the bytes do not (recorded 2026-08-21 after
an adversarial review pointed at it). Every other patch in the quilt is a file stream, and a file
stream begins with the four ASCII bytes `NCF3` (§4.1). The recovery manifest is an envelope (§3.1),
which begins with a random nonce. So a reader who fetches the quilt and looks at four bytes per
patch picks it out without guessing a name. Two paragraphs above say a differently shaped *string*
beside the others would "mark which patch is worth attention"; a differently shaped *prefix* does
the same thing, and this document did not say so until now. What it costs is not the manifest's
contents — those are sealed — but the ability to single that patch out and watch its length.
Closing it means giving the envelope the same first four bytes or the file streams a different
first byte, which is an NCF-4 question, not a wording one, and it is tracked for the next format version.

---

## 3. Envelope

### 3.1 Format

```text
E(key, aad, plaintext) = nonce(24, random)
                       || commitment(32)
                       || XChaCha20Poly1305(key, nonce, plaintext, aad')   // ct || tag(16)

aad' = aad || commitment
```

A wrapped 32-byte DEK is therefore `24 + 32 + 32 + 16 = 104` bytes (NCF-2: 72).

The cipher is unchanged: **XChaCha20-Poly1305**, 24-byte random nonce, 16-byte tag. It was
re-examined for NCF-3 and there is nothing better to move to — a 24-byte random nonce makes reuse a
non-event (a 1 TiB file's chunk nonces collide with probability on the order of 10⁻³³), and AES-GCM
would trade that away for hardware acceleration we do not need.

### 3.2 Key commitment (fixes A5)

```text
commitment = HKDF(ikm = key, salt = nonce, info = "nmts/v3/envelope-commit" || aad, 32)
```

The reader recomputes it from its own key and compares in **constant time before decrypting**; a
mismatch is the same error as an authentication failure, because telling the two apart tells an
attacker which half of their guess was right.

Poly1305 is not key-committing: given two keys, an attacker can build one ciphertext that
authenticates under both and decrypts to two different plaintexts. The commitment removes that —
a ciphertext now names exactly one key, and because `aad` and `nonce` are part of the derivation it
also names exactly one role and one nonce (CMT-3 in the Bellare–Hoang framework).

**Why one uniform envelope rather than committing only where it matters.** The commitment is only
load-bearing where an outsider supplies the ciphertext: file streams (a public link hands out the
DEK) and share envelopes (the sender builds them). It buys nothing on, say, a name envelope the
same client sealed a moment earlier under its own `dataKey`. Two formats would be the cheaper
choice by bytes and the more expensive choice by everything else — every reader would need to know
which one it was holding, and "which envelopes commit?" is precisely the question nobody wants to
have to answer during an incident. **One format, always committing.**

**The cost, in numbers.** +32 bytes per envelope. The file list carries two envelopes per file
(the wrapped DEK and the sealed content hash), so a 10,000-file drive's sealed list grows by about
860 KB of base64 — against an 8 MiB ceiling, and a normal drive is nowhere near either figure.
Nothing a person can perceive.

**Alternative rejected: CTX** (Chan–Rogaway), which replaces the Poly1305 tag with
`SHA-256(K ‖ N ‖ A ‖ T)` and gives CMT-4. **The first draft of this paragraph got the trade
wrong** and the first adversarial review caught it: CTX *truncated to 16 bytes* is not "the same strength for half the
bytes" — committing security is bounded by half the output, so 16 bytes buys ≈2⁶⁴ and 32 bytes
buys ≈2¹²⁸. At the strength this format needs, CTX costs the same 32 bytes as what is built here.

With the size argument gone, the remaining difference is assembly risk, and it points the same
way: CTX requires driving the AEAD in detached-tag mode on both paths, so a mistake shows up as
*a working system with no commitment at all* rather than as a test failure. The HKDF commitment is
a separate value a test can assert on directly, and it is what the AWS Encryption SDK deploys for
the same purpose. **Decision: keep the HKDF commitment. Do not "save 16 bytes" by truncating
either scheme — that halves the guarantee permanently.**

---

## 4. Stream

### 4.1 Header

```text
stream = header(72) || C0 || C1 || …

offset  size  field
 0       4    magic = "NCF3"
 4       1    version = 3
 5       1    chunk_size_log2 = 22            // 4 MiB
 6       2    reserved = 0
 8       4    part_index   (u32 LE)           // A4
12       4    part_total   (u32 LE)           // A4
16       8    plaintext_len (u64 LE)          // of THIS part
24      16    nonce_prefix (random)
40      32    key_commitment                  // A5, §4.2

chunk_size  = 1 << chunk_size_log2
chunk_count = max(1, ceil(plaintext_len / chunk_size))     // 0 bytes ⇒ 1 empty chunk
nonce_i(24) = nonce_prefix(16) || i (u64 LE)
aad_i(81)   = header(72) || i (u64 LE) || is_final(1: 0x01 iff i == chunk_count-1)
C_i         = XChaCha20Poly1305(DEK, nonce_i, plaintext_i, aad_i)          // ct || tag(16)
```

The header grows 32 → 72 bytes, once per part. On a 4 MiB part that is one ten-thousandth of the
part.

**`part_index` and `part_total` fix A4.** They are in the header, the header is in every chunk's
AAD, so a part decrypted in a position its header does not claim fails authentication instead of
producing the wrong bytes. A single-blob file is `part_index = 0, part_total = 1`.

**The reader's obligation is positional, not set-based.** The first adversarial review found that the first implementation
checking only that every index appeared exactly once — which a **permutation satisfies**. All the
right parts in the wrong order would have passed, and every chunk would still have authenticated,
because each part is internally valid and nothing compared its declared index with the position it
was being used in. The rule is therefore stated as: for the sequence of parts the reader is about
to concatenate, `headers[i].part_index == i` for every `i`, `headers.len() == part_total`, and
every part agrees on `part_total`. **Sorting the parts by `part_index` before checking defeats the
check** — it must run on the order the server actually supplied.

Enforced in two places, both of which must exist because they answer different questions:

- `crypto/src/framing/header.rs::verify_part_set` — for a caller holding every header at once.
  Exposed to the browser as the WASM `verify_part_set`, which the conformance harness exercises.
- `web/src/lib/download/engine.ts` — for the streaming reader, which does **not** hold every header
  at once. It checks each part as it reaches it: the header must declare the position being written
  into and the same total as the set. This is the same rule stated incrementally, and it fails
  **before any byte of a misplaced part reaches the file** rather than after the whole download.
  A short set fails at part 0, whose header names the real total.

The upload side is `web/src/lib/upload/encrypt-part.ts`, where placement is an OPTIONAL input that
defaults to part 0 of 1 — because the overwhelmingly common case is a whole file in one blob, and
making every such caller write `0 of 1` is noise that gets copied wrongly.

The default is safe rather than merely convenient, and that is the reason it is allowed. A
multi-part upload that forgot to pass placement seals N parts each claiming to be the whole file,
and the reader refuses every one of them at position 0. The failure is loud, immediate, and on the
uploader's own next download — not a wrong file assembled quietly months later. A default that
failed the other way would not be acceptable here at any convenience.

`u32` rather than `u16` for both: a `u16` ceiling of 65,535 parts is a limit somebody would
eventually hit, and a format that has to be re-versioned to raise a counter is a format that was
sized wrong. Four bytes each, once per part.

### 4.2 Stream key commitment

```text
key_commitment = HKDF(ikm = DEK, salt = nonce_prefix,
                      info = "nmts/v3/stream-commit" || header[0..40], 32)
```

`header[0..40]` is every byte above the commitment field: magic, version, `chunk_size_log2`, the
reserved pair, both part counters, `plaintext_len`, and the nonce prefix.

**The first draft bound only the DEK and the nonce prefix, and the first adversarial review showed why that is not
enough.** The other fields are covered by every chunk's AEAD tag, so an edit is *eventually*
caught — but only after a reader has used them to decide how much memory to allocate and how many
chunks to expect. A rewritten `chunk_size_log2` turns a bounded streaming read into an unbounded
one before a single tag is checked. Folding the prefix in moves that refusal to the same
constant-time comparison that catches a wrong key.

Checked in constant time **before any chunk is decrypted — on every path**. `StreamDecryptor::new`
does it at construction, and the random-access `decrypt_chunk` does it per call: that review found the
ranged-read path skipping it entirely, which left A5 unfixed for previews, seeks, and partial
downloads while looking correct for anyone using the right key.

This is the defect (A5) that matters most in practice, because the public-link design deliberately
hands the DEK to the recipient: possession of the link *is* possession of the key. Without a
commitment, "this stored blob is that file" is arguable. With it, it is not.

### 4.3 What is unchanged

Anti-truncation and anti-reorder *within* a part were already correct and stay exactly as they
were: `plaintext_len` in the header and therefore in every AAD, `is_final` on the last chunk only,
the chunk index in both the nonce and the AAD, and a sequential decrypt that verifies the chunk
count, the final flag, the recovered length, and that nothing follows the final chunk.

---

## 5. Share identity

> **Retired by NCF-4 (2026-12-05).** Share identities, addresses and envelopes are now `docs/CRYPTO-FORMAT-NCF4.md`
> §5: the composite signature, MLKEM1024-P384, every identity from `shareIdRoot`, and a 32-byte address in nine groups.
> No code makes or reads the NCF-3 forms below any more; this section stays as their record. §5.3's payload commitment,
> the check symbol of §5.2, and the file layouts of §5.6-§5.8 still apply, with NCF-4's identity, address and envelope
> inside. The handover fixture named below is now `crypto/tests/vectors/ncf4-handover.json`.

### 5.1 Keys

```text
shareKemSeed     = HKDF-Expand(PRK, "nmts/v3/share-kem",  32)      // §1.2
shareAuthSecret  = HKDF-Expand(PRK, "nmts/v3/share-auth", 32)      // §1.2, §5.5
shareSigSeed     = HKDF-Expand(PRK, "nmts/v3/share-sig",  32)      // added 2026-08-02
(sk_kem, pk_kem) = X-Wing.KeyGenDerand(shareKemSeed)
pk_auth          = X25519(shareAuthSecret)
(sk_sig, pk_sig) = ML-DSA-44.KeyGen_internal(shareSigSeed)         // FIPS 204 Algorithm 6, ξ = seed

pk_kem   = ML-KEM-768 encapsulation key(1184) || X25519 public key(32) = 1216 bytes
pk_auth  = X25519 public key                                           =   32 bytes
pk_sig   = ML-DSA-44 verification key                                  = 1312 bytes

offset  size   field
     0     1   identity_version = 0x01     ← OUTSIDE the fingerprint; fixed offset forever
     1     4   derivation_index (u32 BE)   ← the identity's number (§5.9); 0 for the first
     5  1312   pk_sig
  1317     4   key_epoch (u32 BE)          ← reserved for key replacement; always 0 today
  1321  1216   pk_kem
  2537    32   pk_auth
  2569  2420   self_sig = ML-DSA-44.Sign_det(sk_sig, M = bytes[0..2569), ctx = "nmts/v3/identity-bundle")

root     = bytes[1..1317)  = derivation_index || pk_sig            = 1316 bytes — what §5.2 fingerprints
identity = bytes[0..4989)  = the whole table                       = 4989 bytes — published
secrets  = the three 32-byte seeds above; every half is re-expanded =   96 bytes
```

X-Wing expands `shareKemSeed` with SHAKE-256 into the ML-KEM seed and the X25519 scalar, ML-DSA-44
expands `shareSigSeed` the same way (its keygen is deterministic from ξ by definition), and all
three secrets come from the account code, so the whole share identity is reproducible on any device
from the code alone — **including the self-signature**, because only the deterministic FIPS 204
signing variant is ever used (§5.2a). **There is no share key to back up and none to lose** — the
property the rest of NMTS depends on, kept.

**`identity` is the unit the server publishes and a sender fetches.** The address in §5.2
fingerprints only the `root`; the self-signature in §5.2a binds everything else to that root. The
`identity_version` byte sits **in front of** the root at an offset that can never move, so a future
body layout can be introduced without touching the root or the address — that byte is what makes
the whole revision worth its bytes. A value quoting 1248 bytes as the published identity predates
this revision (2026-08-02); 1216 predates the sender authentication in §5.5.

### 5.2 Address = fingerprint of the root (fixes A1 · revised 2026-08-02)

```text
share_address = SHA-256("nmts/v3/share-address" || root)[0..16]      // root = 1316 B, §5.1
```

**The address is no longer derived from the account code.** It is a fingerprint of the identity
**root** — the derivation index and the ML-DSA-44 verification key — so a sender who is handed an
identity by the server checks two things before encrypting anything to it: the root hashes to the
address they were given out-of-band, and the self-signature over the rest of the bundle verifies
under the key that root pins (§5.2a). If the server substitutes any key, one of the two checks
fails. The server cannot lie about which keys belong to an address, so the man-in-the-middle
position closes.

**Until 2026-08-02 the fingerprint covered the whole published bundle.** That made the bundle as
immutable as the address, and closed for good the door NCF-2 had paid server trust to keep open:
no key could ever be added or replaced. The 2026-08-02 revision re-bought that option deliberately and paid for it
with a signature instead of with trust: the address pins one permanent, lattice-based anchor, and
every other key is bound to that anchor by the self-signature rather than by the fingerprint.
NCF-2's price for agility was believing the server's key table; this revision's price is 3,741
bytes, once per account.

**The server enforces the same equation.** `PUT /v1/account/share-identity` recomputes
`SHA-256("nmts/v3/share-address" ‖ root)[0..16]` — and **verifies the self-signature as well**: the
column is first-writer-wins, so an unverifiable bundle would otherwise be stored permanently and
every client would refuse it forever, with no way to repair the address. This is not
redundant with the sender's check, and the review was right to insist on it: the sender's check protects
*confidentiality*, but only the server can stop **address squatting**. The address column is unique
and first-writer-wins, so without this an attacker could publish (their own key, a victim's
address) — learning nothing, but permanently killing an address the victim's account code is the
only thing that can derive, on a value the design says is immutable.

**Length stays 16 bytes** and the display form is unchanged — 27 Crockford symbols in three groups
of nine, the last carrying the check symbol, visibly different from an account code's eight groups
of four. Truncating to 128 bits costs nothing that matters here: impersonating a *specific*
address means finding a preimage (2¹²⁸ classically; about 2⁶⁴ with Grover's algorithm on a quantum computer, still out of reach), not a collision. A birthday attack produces two addresses
that collide with each other, which buys an attacker nothing, because the address they must match
is fixed by their target's account code.

**Alternatives rejected.** ① Publishing address → key on chain, first-writer-wins: costs gas per
account and puts a wallet in the way of receiving a share. ② Users comparing fingerprints out of
band: real defence, but it is advice, not a mechanism, and it cannot be the only one.

### 5.2a The self-signature (new 2026-08-02)

```text
self_sig = ML-DSA-44.Sign_det(sk_sig, M = identity bytes [0..2569), ctx = "nmts/v3/identity-bundle")
```

**What it covers**: everything published except itself — the version byte, the root, `key_epoch`,
`pk_kem`, `pk_auth`. It cannot cover its own 2,420 bytes and does not need to: altering the
signature breaks verification, the verification key sits inside the root, and the root is pinned by
the address. **It is the only signature this format ever makes. Envelopes, files and messages
are never signed** — §5.5 chose deniable origin proof on purpose, and a signature over a *public
key bundle* proves only a public fact, so it creates no transferable receipt.

Only the deterministic FIPS 204 variant is used (`rnd = 0³²`, Algorithm 2's deterministic
mode). This is a constraint, not a preference: a hedged signature would give the same account
different identity bytes on every device, which would (a) make the server's first-writer 409 refuse
the account's own second device, (b) make the account screen's server-comparison report a false
mismatch, and (c) make the conformance vectors unpinnable.

**Verification order, binding on every reader** (client before encrypting to an identity, server
before storing one):

1. Exact length for the version it claims (v1 = 4,989 bytes).
2. `identity_version` is known — an unknown version is **refused**, never parsed by an older rule.
3. `SHA-256("nmts/v3/share-address" ‖ root)[0..16]` equals the address the identity was fetched by.
4. `self_sig` verifies under `pk_sig` with `ctx = "nmts/v3/identity-bundle"`.
5. The ML-KEM half decodes; neither X25519 half is a low-order encoding (§5.3).
6. Only then may `pk_kem` and `pk_auth` be used.

**What this buys, precisely.** The root — index and verification key — is immutable forever; that
anchor is lattice-based on purpose, so it survives the adversary that breaks the classical keys.
Everything else can now change under a frozen format and an unchanged address: replacing `pk_kem`
or `pk_auth` is a `key_epoch` bump re-signed by the same root (value agility), and a future body
layout — a new key *type*, §17-style derived identities — is a new `identity_version` under the
same root (structural agility). `key_epoch` has no procedure and is always 0 — §5.9 says
why none is needed for replacing a code. **`derivation_index` has one since 2026-09-23**: §5.9
numbers an account's identities under the label family `nmts/v3/share-id/<N>` this paragraph
reserved, shaped like `nmts/v3/wallet/<N>`, and index 0 keeps its three labels bit for bit.

What it does not buy: freshness. The signature proves a bundle is genuine, not that it is the
*latest* — a server can keep serving a stale signed bundle after a future epoch bump (same shape as
the §6.1 rollback). That limit is stated in §9 and its enforcement anchor is backlog, not format.

### 5.3 Wrapping a DEK to a recipient (fixes A2 and A6)

```text
(ct_kem, ss_kem) = X-Wing.Encapsulate(pk_kem_recipient)        // ct_kem = 1120 bytes
ss_auth          = X25519(sk_auth_sender, pk_auth_recipient)   // static-static, §5.5

payload_cmt = SHA-256("nmts/v3/share-payload"
                      || u32be(len(item_id))               || item_id
                      || u32be(len(name_share_ct))         || name_share_ct
                      || u32be(len(content_hash_share_ct)) || content_hash_share_ct)

wrap_key    = HKDF(ikm  = ss_kem || ss_auth, salt = "",
                   info = "nmts/v3/share-wrap" || sender_address || ct_kem
                                               || root_recipient || payload_cmt, 32)
sealed_dek  = E(wrap_key, "nmts/v3/share-wrap", DEK)           // §3 envelope, 104 bytes

share envelope = sender_address(16) || ct_kem(1120) || sealed_dek(104) = 1240 bytes   (NCF-2: 104)
```

`root_recipient` is the recipient's identity **root** — the 1,316 bytes the address fingerprints
(§5.2), not the full published bundle. (Until 2026-08-02 the full 1,248-byte identity stood here;
the root replaced it in the same revision that made the rest of the bundle replaceable, so that a
future `key_epoch` bump does not silently change every wrapping key.) Nothing is lost by the
narrowing: the *exact* KEM key is already bound through `ct_kem` in this same `info` and through
ML-KEM's own derivation, which mixes `H(ek)` into the shared secret; the *exact* auth key is bound
through `ss_auth` itself; and §5.2a has already verified both keys against the root before any wrap
is allowed to happen. `sender_address` is the 16 bytes the envelope carries, and `ss_auth` is what
makes them a fact rather than a label. **§5.5 is where both come from and why the proof of origin
is an agreement rather than a signature**; it is not restated here. The two secrets are
concatenated as HKDF input keying material and mixed by HKDF-Extract, not combined by hand.

X-Wing is X25519 and ML-KEM-768 combined by a fixed rule:
`ss = SHA3-256(ss_ML-KEM ‖ ss_X25519 ‖ ct_X25519 ‖ pk_X25519 ‖ "\.//^\")`. **Both must be broken to
recover the DEK**, so a quantum computer alone does not open the harvested ciphertext, and a flaw
found later in ML-KEM does not put us below where we are today.

The combiner is not ours. House rule: cryptography is never hand-written, and that rule
covers combining as much as it covers the primitives. X-Wing is used exactly as specified, with the
specification's own test vectors in our conformance set.

**Deviation from the original audit plan, recorded deliberately.** That plan called for a hybrid
combiner must take **both** ciphertexts and **both** public keys. X-Wing takes the X25519 halves
and the ML-KEM *shared secret*, not the ML-KEM ciphertext or encapsulation key. That rule is the
correct generic advice, and X-Wing departs from it on purpose: its security argument accounts for
ML-KEM-768 specifically, and its shared secret already binds the encapsulation key through the FIPS
203 derivation. Following the generic rule here would mean writing a *variant* of X-Wing, which is
the thing the house rule forbids and which would throw away the published test vectors.
**This was named as the single most important thing for the review to attack.** The hybrid-KEM lens ran
on 2026-07-29 and did not overturn it — none of the findings in §10.1 or §10.2 touch the combiner.
The recorded fallback stands unused: if a later review does reject the argument, the answer is a
standard generic combiner over both KEMs, **not** a modified X-Wing.

**Implementation: the `x-wing` crate (RustCrypto, Apache-2.0/MIT).** Same maintainers as the
`chacha20poly1305`, `hkdf`, `sha2`, and `x25519-dalek` we already depend on, and it exposes
deterministic key generation from a 32-byte seed as a first-class API, which §5.1 requires.

Its description says "draft 06", which raises the obvious question of whether a later draft moved
the wire format. **Measured, 2026-07-29:** the crate ships the draft's own published test vectors
and passes them (`cargo test --all-features` → `rfc_test_vectors ok`; 3 vectors, `pk` 1216 B,
`ct` 1120 B, `sk` 32 B — the sizes this section states). Reading it against the independent
draft-10 implementation (`rxwing`) shows the same label `\.//^\`, the same combiner input order,
and the same 96-byte SHAKE-256 seed expansion split 64/32. That is a source-level comparison plus a
vector check on one of the two, **not** a byte-for-byte run of both against a shared vector set —
`rxwing` does not make its derandomised entry points public, so it cannot be driven from outside.
The conformance vectors in §7 pin our bytes regardless of which implementation produced them.

**The row the envelope is stored beside is bound into the wrapping key (fixes A6).** Authenticating
the sender is not the same as authenticating **what they sent**, and until `payload_cmt` was added
the envelope did only the first. Its plaintext is a DEK and nothing else, so an envelope said "this
key came from Alice" and never "and it belongs to *that* file". The item id, the sealed name and the
sealed content digest sat in server columns beside it.

That gap is reachable rather than theoretical, because a share wraps the file's **own** DEK: every
co-recipient of that file holds it. One such recipient, together with a server willing to rewrite a
row, leaves Alice's genuine envelope untouched and replaces only the two sealed columns with values
they sealed under that same DEK. The victim's screen then shows an attacker-chosen file, attributed
to Alice with the sender check **passing**, and the download's content-digest check passes as well,
because the digest was replaced in the same breath.

Hashing the three fields into the HKDF `info` closes it: change any of them and the wrapping key
changes and the envelope stops opening. Both sides build `payload_cmt` from bytes they already hold
— the sender from what it is about to POST, the recipient from what the inbox returned.

**Every field is length-prefixed with a big-endian `u32`, and that is load-bearing, not
decoration.** A sealed name has no fixed length, so plain concatenation is ambiguous: `("ab","cd")`
and `("abc","d")` are the same bytes and would commit to the same value — which is precisely a way
to rewrite a name. A field whose length does not fit in a `u32` is refused rather than truncated,
because a truncated length prefix is a collision.

**`item_id` is the ASCII item id lowercased**, exactly as the API serialises it, and lowercasing is
the only normalisation performed. Both sides read the same identifier from the same server, so they
already agree; the fold exists so that a future difference in **case alone** cannot turn every share
into "could not be opened", a failure no screen could explain. **Any other difference is meant to
break the unwrap** — it means the two sides are not talking about the same file.

**`content_hash_share_ct` is mandatory for a share.** It was previously optional. A share without it
leaves the recipient unable to verify the body they downloaded, and leaves nothing binding that body
into the chain at all — which is exactly the share an attacker wants. It is therefore required in
the crate (`ShareError::EmptyPayloadField`) rather than in a screen that could forget it; an empty
item id or name is refused for the same reason.

**The order of operations changes.** The name and the content digest must be sealed **before** the
envelope is wrapped, because they are inputs to the wrapping key. Wrapping first and sealing
afterwards produces an envelope that will not open beside its own row.

**No byte on the wire changes.** The envelope is still 1240 bytes and carries no new field. The
binding is entirely in the derivation, and both sides recompute it from data they already have.

**One failure, not three.** A rewritten row is refused **identically** to a forged envelope and to
an envelope addressed to somebody else: each changes the wrapping key, and the only observable
result is that the §3 envelope does not open. There is deliberately no way for a caller to tell the
cases apart — a caller that could would be telling an attacker which half of their guess was right.

Limits, stated rather than implied. This authenticates the **contents of a row that is
shown**. It does not stop the server **deleting** a share, **replaying** an older share it kept, or
showing the *sender* a "shared with" list that is fiction. It authenticates a row, not the set of
rows.

**Other rules that survive from the plan and are binding here:**

* No algorithm-selection field in the envelope. One format. A field you can flip is a
  downgrade.
* No fallback to the old wrapping on failure. ML-KEM does not report failure; it returns a
  random-looking secret (implicit rejection). Code that reacts to "it did not open" by trying the
  classical path is a downgrade oracle.
* Public keys are validated on receipt, before anything is encrypted to them — the full
  §5.2a order: known version, root-to-address fingerprint, self-signature, and then the halves:
  the ML-KEM half must decode, and neither X25519 half may be one of the low-order encodings. The
  low-order check is not decoration and it is not the KEM crate's job — `x25519-dalek` accepts
  every 32-byte string and its Diffie–Hellman is infallible, so a low-order point agrees to the
  all-zero shared secret with every private key. Inside X-Wing that does not expose the DEK
  (ML-KEM still carries it) but it **silently removes the classical half of the hybrid**, which is
  this section's entire promise. An account that published such a key would degrade every share
  ever sent to it, permanently, with nothing on any screen to say so — the address is a
  fingerprint of the root and addresses are immutable. The review found this listed here and
  implemented nowhere; it is now enforced in `SharePublicKey::from_bytes` with a test.

**What it costs, honestly.** The registered public identity goes 32 → 1248 → **4989** bytes
(2026-08-02, §5.2a); the share envelope 104 → 1240 and **unchanged by the revision**; the browser's
crypto module gains ML-KEM, SHA-3 and now ML-DSA (measured ceiling ~29 KB more, shared SHAKE
already on board). The A6 binding adds nothing to either figure — one SHA-256 over three values the
caller is already holding. Against files measured in megabytes none of this is perceptible, and **a person who
never shares pays only the module size.** If the module measurably slows the first screen, it is
split out and loaded on the sharing path — **not** turned into a user-facing choice. Nobody is
asked to pick their own cryptography: the question is unanswerable, and the wrong answer would be
permanent because the address is immutable.

### 5.4 What travels with a shared file

The item name and the whole-file content hash are re-sealed under the **file DEK**
(`nmts/v3/share-name`, `nmts/v3/share-content-hash`), so the recipient can read them once they hold
the DEK, and the server — which stores them — cannot. That much is NCF-2 §2.3 unchanged.

Two things about them are new in NCF-3, both consequences of A6 (§5.3):

* **Both are sealed before the DEK is wrapped.** Their sealed bytes, with the item id, are hashed
  into the wrapping key, so a row is built in one order and only one: seal the name, seal the
  digest, then wrap the DEK beside them.
* **The content hash is no longer optional.** A share without it leaves the recipient unable to
  verify the body they downloaded, and leaves nothing binding that body to the envelope. An empty
  one is refused by the crate, not by a screen.

### 5.5 Sender authentication

An envelope proves who it was **for**. Until this section existed it proved nothing about who it
was **from**: X-Wing is an unauthenticated KEM, so anyone holding a recipient's public key — which
is public by construction — can build a valid envelope for them, and the "from" line in an inbox
was a **server-supplied column**. A hostile server, or an ordinary account with a squatted address,
could place a file in someone's inbox attributed to a contact they trust.

```text
shareAuthSecret  = HKDF-Expand(PRK, "nmts/v3/share-auth", 32)      // §1.2
pk_auth          = X25519(shareAuthSecret)
identity         = the 4989-byte bundle of §5.1 (pk_auth at bytes 2537..2569)
address          = SHA-256("nmts/v3/share-address" || root)[0..16]          // §5.2

ss_auth          = X25519(sk_auth_sender, pk_auth_recipient)       // static-static
wrap_key         = HKDF(ikm = ss_kem || ss_auth,
                        info = "nmts/v3/share-wrap" || sender_address
                                                    || ct_kem || root_recipient
                                                    || payload_cmt, 32)   // payload_cmt: §5.3

share envelope   = sender_address(16) || ct_kem(1120) || sealed_dek(104) = 1240 bytes
```

**The check is that it opens at all.** A wrong sender yields a different `ss_auth`, a different
wrapping key, and an envelope that does not decrypt. There is no separate "is the sender genuine?"
step, so no caller can use the DEK without having performed the check. The row binding of §5.3 is
the same single line: "it opened", "the claimed sender really sent it" and "these are the columns
they sent it with" are one fact, and no caller can take one of them without the others.

**The sender address in the envelope is bound into the wrapping key**, so it cannot be relabelled:
editing those 16 bytes changes the key and the envelope stops opening rather than opening under a
false name. It is there so a reader knows *whose* identity to fetch, and the fetched identity is
checked against it by fingerprint before anything else happens.

**Why static-static rather than a signature.** A signature would prove origin **to anyone,
forever** — a transferable receipt that account X sent file Y to account Z, generated by a product
whose design is about not producing such records. The static-static agreement gives the recipient
the same certainty while giving a third party nothing: the recipient could have computed the
identical value themselves, so a leaked envelope proves nothing about its author. Same construction
as HPKE's `mode_auth`. It also costs 16 bytes instead of ~1300. **The §5.2a self-signature does not
touch this**: it signs the public key bundle — a public fact — and never an envelope, so the
deniability of *what was sent, and to whom*, is intact.

**The self-signature binds BOTH working keys to the root.** Covering only the KEM key would let an
attacker swap the authentication half and impersonate every sender to that address while the
address stayed valid. (Until 2026-08-02 this binding came from the address fingerprinting the whole
bundle; the signature now carries it — §5.2a.)

Two limits, stated rather than implied.
1. **The authentication half is X25519 — classical only.** Confidentiality is hybrid and survives a
   quantum adversary; *origin* does not. This is a deliberate asymmetry: forging a sender requires
   the quantum machine **at the time of forging**, so there is no harvest-now-forge-later, whereas
   confidentiality genuinely is harvested today. Another 1.2 KB per envelope to close a gap with no
   retroactive component was not worth it. **What changed on 2026-08-02**: the identity now carries
   a lattice-based anchor (§5.2a), so a post-quantum origin mechanism can be *added later under the
   same address* if that judgement ever flips — before the revision this limit was permanent, now
   it is revisitable. Today's envelopes remain classical-origin on purpose.
2. **Verification needs the sender's published identity**, fetched by the address the envelope
   claims. A server that refuses to answer blocks the check — and the share then does not open,
   which is the safe direction.

### 5.6 The handover file — `nmts-handover` version 1 (added 2026-09-23)

A handover is a §5.3 share that travels in a file instead of a server row. The sender saves it and
passes it on by any means; the recipient opens it with their own NMTS key and fetches the pieces
straight from Walrus aggregators. The NMTS server is asked nothing on the recipient's side, and no
share row is written on the sender's side.

**Nothing is newly constructed.** The envelope is `wrap_dek_for` (§5.3) bit for bit, with the same
`share-wrap` label and the same `payload_cmt` over `item`, `name` and `hash`. The digest is the §5.4
re-seal. The name is the §5.4 re-seal of the §5.4 share document, extended by two keys (below).
What the built-in share fetches from the server — the sender's identity, the list of stored pieces
and the network — goes into the file. The one new object is that list, sealed under the file DEK
with its own AAD (`nmts/v3/handover-parts`, §2.2). Like §2.5 this is a new name for a new object and
not NCF-4: no existing key, envelope or address changes value.

The file is one JSON object, UTF-8, at most 1 MiB (1,048,576 bytes). Every binary value is
unpadded base64url in canonical form: the bits of the last character that carry no data are zero.

```text
{
  "format":   "nmts-handover",
  "version":  1,
  "network":  "mainnet" | "testnet",
  "item":     item id — a lowercase hyphenated UUID, exactly as bound into payload_cmt
  "sender":   the sender's published identity, 4989 bytes (§5.1)
  "envelope": the share envelope, 1240 bytes (§5.5) — its first 16 bytes are the sender's address
  "name":     E(DEK, "nmts/v3/share-name", name document)             73 .. 65,536 bytes
  "hash":     E(DEK, "nmts/v3/share-content-hash", SHA-256), 104 bytes
  "parts":    E(DEK, "nmts/v3/handover-parts", parts document)        73 .. 655,360 bytes
  "note":     ["<one English line>", "<one Korean line>"]             optional
}

name document  = {"f":"nmts-share-file/1","name":"<file name>","size":<real length>,
                  "network":"mainnet"|"testnet","parts_sha256":"<SHA-256 of the parts bytes>"}
parts document = {"f":"nmts-handover-parts/1",
                  "parts":[{"i":0,"blob":"<blob id>"|null,"patch":"<quilt patch id>"|null,
                            "len":<sealed length>,"exp":<end epoch>}, …]}
```

* **The binding.** `parts_sha256` is SHA-256 over the decoded bytes of `parts` (the sealed value,
  not its text), unpadded base64url; `network` repeats the file's own. The name document is inside
  `payload_cmt`, so both are bound to the envelope. Without them the parts list would be
  authenticated only by the DEK — and every other recipient of the same file holds that DEK (the A6
  reasoning of §5.3): such a holder could re-seal a list of their choosing, and anyone holding two
  handovers of one file could swap their lists, and the recipient would see either under the real
  sender's name. The writer therefore seals `parts` first, then the name document, then the envelope.
* **The name document** is the §5.4 share document with `network` and `parts_sha256` added; a
  built-in share's reader reads `name` and `size` and ignores keys it does not know, so the same
  document is a valid share name. In a handover `size` is required, and the key set is exactly
  these five.
* **The parts document.** `i` runs 0, 1, … in order; each piece names exactly one of `blob` or
  `patch` (a quilt patch is fetched by its patch id); ids are 1 to 256 characters of the base64url
  alphabet; there are 1 to 4096 pieces; `len` is the sealed length the stream occupies (a positive
  integer), from which the stream's own plaintext length follows exactly (§4.1). The key set of the
  document and of each piece is closed.
* **`exp`** is the piece's end epoch as the sender's drive recorded it when the file was made:
  exclusive — the storage has ended once the current epoch reaches it — and 0 when the drive did
  not know it. It is a hint, not a promise. The sender may extend the storage afterwards (the
  pieces keep their ids) or destroy it, so a reader shows it as the value recorded at making time
  and never refuses a download because of it. An integer from 0 to 2³²−1.
* The real file length is `size` in the name document, as for any share; padding (if any) is taken
  off with it.
* **`note`** is for whoever opens the file in a text editor and is not read back. A reader accepts
  it absent, or as an array of strings of any content. The two lines the reference writer puts
  there are the `note` of `file_text` in the conformance fixture
  `crypto/tests/vectors/ncf3-handover.json` (§7). The English one is
  `An NMTS handover file. Sign in at nmts.me with the NMTS key it was made for, then open it from
  Shared with me → Open handover file.`; the second says the same in Korean.
* The default file name is `nmts-handover-<YYYY-MM-DD>.nmtshandover`, the date in UTC. It does not
  carry the original file's name.

**Reading one, in this order.** A reader refuses exactly what this list refuses, and the outcome
it names:

1. More than 1 MiB → *not a handover file*, before it is parsed.
2. Not a JSON object → *not a handover file*. `format` other than `nmts-handover` → *not a handover
   file*.
3. `version`: an integer greater than 1 → *newer version*; any other value but 1 → *damaged*.
4. `network` not `mainnet` or `testnet` → *damaged*; not the network the reader is on → *other
   network*.
5. A key other than the ten above → *damaged*. `note` present and not an array of strings →
   *damaged*.
6. `item` not already a lowercase hyphenated UUID → *damaged*. §5.3 lowercases the id before binding
   it, so "ABC" and "abc" bind the same; a reader that accepted "ABC" would show text other than
   what was bound.
7. A binary field that is not canonical base64url, or not its exact length or within its bounds
   (`sender` 4989, `envelope` 1240, `hash` 104, `name` and `parts` as above) → *damaged*.
8. `sender` does not parse under §5.2a, or `verify_address(sender, envelope[0..16])` fails →
   *damaged*.
9. `unwrap_dek` with `payload_cmt` over `item`, `name`, `hash` fails under every identity the
   reader's key holds → *not for this key* (made for another key, or changed after it was made —
   deliberately indistinguishable, §5.5). The file does not name the recipient's identity (§5.9), so
   a reader tries its own: live ones in ascending number, then revoked ones, the most recently
   revoked first, and takes the first that opens.
10. `name` does not open, or is not the name document above, or its `network` is not the file's, or
    its `parts_sha256` is not SHA-256 of `parts` → *damaged*.
11. `parts` does not open, or is not the parts document above → *damaged*.

A download then checks every fetched stream's position against its own header (§4.1) and the whole
file against the sealed digest. Duplicate keys are not refused; a reader takes the last, as
`JSON.parse` does — every value that matters is authenticated, so two spellings of one file can
differ only in what nobody reads.

**No signature.** As in §5.5, the recipient's certainty about the sender comes from the envelope
opening at all, and a leaked handover file proves nothing to a third party.

Limits.
* Whoever holds the file sees the sender's public code in the clear (the envelope's first 16
  bytes) and the item id (`item`), which is the file's id in the sender's drive.
* The lengths are not padded: the length of `name` gives the length of the file name, and the
  length of `parts` gives the number of pieces and whether they are quilt patches.
* A handover cannot be taken back. The recipient can download the file until its storage ends or
  its stored bytes are destroyed; removing the file from the sender's drive does neither, and a
  piece in a quilt can only be destroyed together with the other files in that quilt.
* When the sender names the recipient by public code, the server is asked for that code's identity
  and so learns whom the account looked up, moments before the same account reads the file's
  pieces. A §5.7 public code file avoids that lookup.
* The chain shows which wallet paid for the storage. The aggregator the recipient fetches from sees
  the recipient's network address, as for any download.

### 5.7 The public code file — `nmts-public-code` version 1 (added 2026-09-23)

A sender who has the recipient's public code file can make a handover without asking the server
for the recipient's identity. The recipient saves it and gives it out like the public code.

```text
{"format":"nmts-public-code","version":1,
 "code":"<public code, display form (§5.2)>",
 "identity":"<the published identity, 4989 bytes, base64url>"}
```

The file is at most 8 KiB (8,192 bytes). A reader refuses it when it is larger;
when it is not a JSON object or `format` is not `nmts-public-code`; when `version` is an integer
greater than 1 (*newer version*) or any other value but 1; when it has a key other than these four;
when `code` is empty or longer than 64 characters or does not parse as a public code; when
`identity` is not canonical base64url of exactly 4989 bytes or does not parse under §5.2a; and when
the address `identity` fingerprints to (§5.2) is not the address `code` spells. Nothing in this
file is secret. The default file name is `nmts-public-code-<public code>.nmtscode`.

Limits.
* **The file proves only itself.** Whoever writes it chooses both `code` and `identity`, so a
  reader that accepts it knows the two agree, not that they belong to the intended recipient. It
  authenticates nothing unless the sender compares `code` with the code the recipient gave them
  some other way. A sender who has both a code they were told and a file must use the code as the
  check: the reference program refuses to make a handover when they differ.
* **A file pins one identity.** `identity` carries its `derivation_index` and `key_epoch` (§5.1). A
  public code is replaced by publishing a new numbered identity and revoking the old one (§5.9); a
  file made before that keeps sealing to the old identity, and a handover sealed to it still opens,
  because the recipient's reader tries its revoked identities too (§5.6 step 9). Whether the
  identity has been revoked is not in the file: the server answers that, since revocation is
  outside this format (§5.9).

### 5.8 The public link (added 2026-09-26)

A public link opens one file for whoever holds it, without an account and without an NMTS key.

```text
link    = https://nmts.me/l/<token>#<secret>
token   = the link id: 16 bytes the server draws, unpadded base64url, 22 characters
secret  = S: 32 bytes from the uploader's CSPRNG, one per link, unpadded base64url, 43 characters

stored beside the token — all four made in the uploader's browser:
  wrapped      = E(S,       "nmts/v3/link-wrap",          DEK)             104 bytes
  name         = E(DEK,     "nmts/v3/share-name",         name document)   §5.4 — always present
  hash         = E(DEK,     "nmts/v3/share-content-hash", SHA-256)         104 bytes, §5.4
  owner_secret = E(dataKey, "nmts/v3/link-secret",        S)               104 bytes — the uploader's copy
```

**Nothing else is newly constructed.** `E` is the §3 envelope. `name` and `hash` are the §5.4
re-seals under the file DEK, and the name document is the §5.4 share document
(`{"f":"nmts-share-file/1","name":…,"size":…}`). A link that hides the name seals the same
document without the `name` field — `size`, and `mime` when there is one — because the reader needs
the real length to take any size padding off. The server keeps a flag saying which of the two was
chosen and cannot check it. The two new objects are the DEK wrapped under
`S` and `S` sealed under the uploader's `dataKey`, each with its own AAD (`nmts/v3/link-wrap`,
`nmts/v3/link-secret`, §2.2). Like §2.5 and §5.6, these are new names for new objects and not
NCF-4: no existing key, envelope or address changes value.

* **`S` is used as the envelope key directly.** It is 32 bytes of CSPRNG output, which is what an
  XChaCha20-Poly1305 key is. It is derived from nothing, so one link's secret says nothing about the
  uploader's other keys or other links.
* **The browser never sends the fragment.** The server, its logs and a `Referer` header see the token
  and never `S`.
* **The link carries no piece ids.** The server hands out the file's list of stored pieces only while
  the token is alive, read from the file's current record at the time of the request, so an
  extended storage period keeps the link working. A cut or expired token returns nothing. That is
  what lets the uploader or the operator cut a link.
* **The uploader can show the link again.** `owner_secret` goes back only to the account that made
  the link, never to a link holder; the uploader opens it with `dataKey` and rebuilds the whole link
  from the token and `S`. Its label keeps it from being opened as a wrapped DEK, which has the same
  length under the same key.
* A link opens one file. The account key, `dataKey` and the key that opens the recovery list
  never go into a link.

**What the server can and cannot do.** It can withhold the file. It cannot substitute another one:
`wrapped` opens only under this link's `S`, and pieces from another file fail the stream
authentication under the DEK (§4) or the digest check.

**Reading one, in this order.**

1. Split the link at `#`. A fragment that is not canonical unpadded base64url of exactly 32 bytes →
   *damaged link*.
2. Ask the server for the token: unknown → *no such link*; cut or expired → *link cut*.
3. `unwrap_dek_from_link(S, wrapped)` fails → *damaged link*. A wrong secret and a changed envelope
   are deliberately indistinguishable (§3.2).
4. Open `name` under the DEK with `nmts/v3/share-name` and read the share document as §5.4 readers
   do. A document without `name` is a link that hides the name; one without an integer `size` →
   *damaged link*.
5. Fetch the pieces and open each stream under the DEK, checking its position against its own
   header (§4.1).
6. Open `hash` under the DEK with `nmts/v3/share-content-hash`, take padding off with the document's
   `size`, and compare SHA-256 of the whole plaintext. A mismatch discards the download.

A link password is not part of this version; when it comes it is a new object with its own label.

Limits.
* **The link is the key.** Anyone who receives the whole link opens the file, including an operator
  who is sent it in a report. Cutting the link stops the server from serving the piece list. It does
  not reach copies already downloaded or piece ids already learned, and a piece stays on the network
  until its storage ends or is destroyed.
* **Hiding the name does not hide the real length.** The name document is still sealed and still
  carries `size`; only the `name` field is left out. Whoever opens the link learns the length.
* The lengths are not padded: the length of `name` gives the length of the file name, and a link
  that hides the name is told apart from one that shows it by that length.
* The fragment stays in the browser history of whoever opened the link.

### 5.9 Numbered identities — more than one public code per key (added 2026-09-23)

An account may publish more than one identity. Each is numbered by the `derivation_index` field
§5.1 reserved for exactly this, and each has its own keys, its own root and therefore its own
address. Identity 0 is the one every account already has; identities 1, 2, 3… hang off one
sub-root per number, the family §5.2a named in advance, and every sub-root hangs off one parent —
the shape of `walletRoot` and `wallet/<N>` in §1.3.

```text
shareIdRoot        = HKDF-Expand(PRK, "nmts/v3/share-id-root", 32)         // parent of every N ≥ 1
R(0)               = PRK                                                  // §1.2 — identity 0, unchanged
R(N)               = HKDF-Expand(shareIdRoot, "nmts/v3/share-id/" || dec(N), 32)   // for every N ≥ 1
shareKemSeed(N)    = HKDF-Expand(R(N), "nmts/v3/share-kem",  32)
shareAuthSecret(N) = HKDF-Expand(R(N), "nmts/v3/share-auth", 32)
shareSigSeed(N)    = HKDF-Expand(R(N), "nmts/v3/share-sig",  32)
identity(N)        = the §5.1 bundle from those three seeds, derivation_index = N, key_epoch = 0
address(N)         = §5.2 over root(N) = u32be(N) || pk_sig(N)
```

`dec(N)` is `N` in decimal ASCII with no padding, exactly as in §1.3; `N` fits in the bundle's
`u32`. **Numbered from 1**, and index 0 is refused by the sub-root function rather than answered:
identity 0 already exists under `R(0) = PRK`, and a second road to "identity 0" would be a second
value for one published address.

**Why a parent, and not each `R(N)` straight off `PRK`.** A browser does not keep `PRK` after
sign-in; it keeps the roots it will need later (`walletRoot`, `aiAccountRoot`) and forgets the
rest. A person makes a new public code whenever they like, long after the NMTS key was typed, and
the numbers grow past three as codes are revoked, so they cannot all be computed in advance.
Keeping `shareIdRoot` is what lets the next number be made without asking for the key again.
Holding it grants every numbered identity from 1 up and nothing else: not identity 0 (whose
seeds come from `PRK`), not `dataKey`, not a wallet.

**Why identity 0 has no sub-root of its own.** It has been published by every account since the
mainnet cutover, and §5 froze it. Taking `PRK` as its root is what keeps it bit for bit what it is;
the conformance vectors check it against the seeds and identities `ncf3.json` pins, not against a
re-derivation of itself.

**Why the same three labels under a different root, rather than three new labels per number.**
The labels already say what the 32 bytes are for — the X-Wing seed, the authentication scalar and
the ML-DSA seed of an identity — and the root says whose. It is the rule §1.5 uses for the
child accounts a key derives, where a child runs the whole of §1.2 from its own input. One rule at every number means
no per-index special case, and the registry keeps one row per purpose. Holding `R(N)` grants
identity `N` and nothing else: it computes neither `shareIdRoot` nor another number's root,
because HKDF-Expand is one-way — the same property §1.3 gives each wallet.

**The number is inside the root, and that is deliberate.** Two numbers already differ by their
signing keys; the index in the root also lets a reader of a bundle see which number it is. It is
a label chosen by whoever holds the key, and it proves nothing: a verifier reads it, a server orders
by it, and nobody treats it as evidence of anything.

**Nothing else in §5 changes.** An envelope's `sender_address` is the address of the identity the
sender sends as; `root_recipient` is the root of the identity the sender addressed. The wrap, the
row binding and the sender check are §5.3 and §5.5 unchanged, applied to whichever identity is in
play.

**Opening: the recipient must use the identity the envelope was sealed to.** An envelope does not
name its recipient, and that is not new. The built-in inbox knows which address a share was
stored against, so the recipient opens with that number. A carrier that does not say — the
handover file (§5.6), sealed by a sender who may hold an older public key file (§5.7) — is opened
by trying the account's identities in turn, live ones first. Each try is an ordinary §5.3 unwrap
under a key the account owns, so trying never weakens anything; a wrong number fails exactly like
any other refusal, and a caller cannot tell which of its numbers was close. The cost is one
identity derivation and one unwrap per number tried.

This is an ADDITION, not NCF-4, by the test §2.5 applied on 2026-08-17 and again for §1.5
and §1.7: no existing key, envelope, address or code changes value — identity 0 is `R(0) = PRK` and
the vectors pin it against the frozen bytes; no reader of existing data behaves differently — the
§5.2a order never refused a non-zero `derivation_index`, it verifies whatever the root says; and
the version byte means what it meant before. What is taken is one label and one label family,
both recorded in §2.1.
A change to identity 0's derivation, to the bundle layout, or to the envelope would still require
NCF-4.

**Revoking a number is not in this format.** Which identities an account has published, which it
has revoked, and what a server answers for a revoked address are service state, specified by the
service rather than here. Two things were weighed and left out on purpose:

* **A signed revocation statement** (PGP's revocation certificate). What it would add is that a
  server cannot fake a revocation — but a server that wants a code dead can already refuse to serve
  it (§9, availability), and a server that wants a revocation hidden can still keep serving the
  bundle (§9, freshness); a statement helps only a reader who receives it by another road, and the
  product has no such road. It can be added later without touching any identity: the anchor it
  would be signed under is the lattice key already in every root.
* **`key_epoch`.** It stays 0. Replacing an identity's KEM or authentication key under the same
  address cannot shut out a key holder, because every epoch's seeds would come from the same
  `PRK`. What a person needs when a code must stop being theirs is a different address, and that
  is a new number. The epoch's one remaining use is replacing an algorithm, which comes with a new
  `identity_version` and is specified with it.

Limits.
1. **A key holder derives every number.** Whoever holds the NMTS key holds identity 0, 1, 2 … and
   every one of them opens whatever was sealed to it. Revoking a number ends its use through NMTS
   and tells others it was revoked; it does not take anything away from somebody who already holds
   the key. The use of more than one number is keeping circles apart — a code for one group of
   people, another for everyone else, and retiring the one that reached the wrong hands.
2. **Numbers are linkable by the account's owner and by the server, not by anyone else.** The
   server stores which account published which address. To an outsider two addresses of one
   account are two unrelated 128-bit values; the bundles share nothing but the version byte.
3. **Revocation is server state**, so it has the freshness limit of §9: a server can keep answering
   for a revoked address as if it were live.

---

## 6. File list

The format is NCF-2 §5 (NMF-1) with two changes. Everything else — one sealed blob per account, the
compression flag inside the sealed plaintext, exact times, optional fields omitted rather than
nulled, `w` and `h` carried verbatim — is unchanged.

### 6.1 The version number moves inside the seal (fixes A3)

```jsonc
{ "v": 1,
  "seq": 41,          // NEW — the version this blob was sealed AT
  "p": "<base64url>", // NEW — SHA-256 of the SEALED blob this one was built on (absent at seq 1)
  "items": [ … ] }
```

```text
body        = 0x00 || utf8(json)  |  0x01 || gzip(utf8(json))
file_list_ct = E(fileListKey, "nmts/v3/file-list", body)      // §3 envelope
```

`"p"` is the SHA-256 of the parent blob's **base64url transport string**, in base64url — not of the
bytes that string encodes. That is sound because the encoding is canonical (fixed alphabet, no
padding, one string per byte sequence), so committing to the string commits to the blob. It also
means the column must travel **verbatim**: padding added or the alphabet swapped anywhere on the way
is a silent break that reports a rollback on a perfectly good drive. The value is pinned by
`web/test/manifest-codec.test.ts` — §7's vectors cover the crate, and this function is
TypeScript-only, so nothing else can pin it.

The server still keeps `seq` as a column — it has to, to serialise concurrent writes — but it is no
longer the only copy. On every read the client checks **both**:

1. the `seq` inside the opened blob equals the `seq` the server reported; and
2. that `seq` is **not lower than the highest this device has ever seen**, which the device stores
   **in its own record, separate from the cached blob** (`web/src/lib/drive/manifest-cache.ts`).
   It was kept only in memory until 2026-08-01, which meant a cold start re-established it *only*
   as a side effect of the cached blob opening: every way of losing that blob — quota eviction, a
   blob that will not open — took the rollback defence with it silently. The record is a version
   number and a hash, it names no file, and it is versioned so that a change to how the fingerprint
   is computed cannot brick a returning device.

Either check failing is a rollback, reported as one. Without (2) the server could serve a
consistent old *pair* and the first check would pass.

3. and, when this device holds the version being claimed as the parent, `prev` must equal the
   SHA-256 of the exact sealed bytes it opened at that version.

Check (3) is the parent link, added after that review. Checks (1) and (2) both pass for a **fork** the
server grew from an older version, because a fork's numbers only go up too; and (2) is satisfied by
standing still, so a device that is merely *behind* could be pinned there indefinitely and two
devices could be shown two different histories. A list that does not continue the blob a device
actually read is not a newer version of it, and the link is what makes that difference visible.

A writer names the blob **it actually opened** as the parent — never one reconstructed from a
number — and refuses to save at all if it has not read the current version.

**Limit, stated plainly — and it is wider than "a brand new device"** (corrected 2026-08-01 after an
independent review; the earlier wording understated it). Check (3) can only run when this device
**holds the blob being claimed as the parent**, which means it runs on *consecutive* reads. A server
picks the gap: publish version N+2 while the device last opened N, and checks (1) and (2) still pass
while (3) is never reached. Refusing gaps is not available as an answer, because legitimate gaps are
ordinary — another device writing twice while this one was closed is byte-for-byte the same
situation. So what the parent link buys is precisely this: **a drive in active use cannot be forked
or rolled back without the next consecutive read seeing it**, and a device that skipped versions
records that continuity was *not* proved (`chainState().continuityChecked`) rather than implying it
was. Closing the gap needs an anchor the server does not control — the recovery list, or the chain —
and is recorded in our backlog rather than quietly left out.

### 6.2 Renamed key and AAD

`fileListKey` / `nmts/v3/file-list` replace `manifestKey` / `nmts/v2/manifest` (N1). No behavioural
change; the name now says which of the three former "manifests" it is.

### 6.3 The chunked list — format version 2 (2026-09-06)

Version 1 is one sealed blob that every edit rewrites whole. Version 2 keeps everything §6.1 proved —
the version inside the seal, the parent link, the two reads a device checks — and moves the entries
out of that blob into **chunks**: sealed blobs of at most 4 MiB each, addressed by their own hash,
written only when something inside them changed. The blob the server has always stored as "the
file list" becomes the **index**: small, and the only thing whose version and parent link matter.

**Readers accept both versions. Writers write version 2.** An account converts on the first save by
a build that knows version 2; a build that does not know it refuses `"v": 2` as it refuses any
version it has not met (§6.1's rule — an unknown version is never rendered as an empty drive).

#### 6.3.1 Index

```jsonc
{ "v": 2,
  "seq": 41,              // as §6.1
  "p": "<base64url>",     // as §6.1 — SHA-256 of the parent INDEX's transport string
  "settings": { … },      // the account settings, moved here from beside the entries
  "chunks": [             // in placement order (6.3.3)
    { "h": "<base64url>", // SHA-256 of THIS CHUNK's transport string — the chunk's name and its pin
      "n": 9120,          // how many entries it holds
      "f": "<key>",       // placement key of its first entry
      "l": "<key>" }      // placement key of its last entry
  ] }
```

```text
body        = flag || payload                 // flag as 6.3.4
index_ct    = E(fileListKey, "nmts/v3/file-list", body)          // §3 envelope, unchanged label
```

The index carries no entries. `"chunks"` may be empty (an account with no items). A chunk's hash
is computed exactly as `"p"` is — over the base64url transport string, which is canonical — and for
the same reason: the string is what travels, so it is what is pinned. **A chunk is named by its hash
and nothing else**: there is no chunk number in the index, so the server has no sequence to reorder
and a chunk moved between two positions is simply a different list with the same bytes.

#### 6.3.2 Chunk

```jsonc
{ "v": 2,
  "seq": 41,              // the index version this chunk was written FOR
  "items": [ … ] }        // entries exactly as version 1 carried them, in placement order
```

```text
chunk_ct    = E(fileListKey, "nmts/v3/file-list-chunk", body)   // §2 — its own label
```

A chunk is immutable: an edit produces a new chunk with a new hash and the index stops naming the
old one. `"seq"` inside the chunk is the version it was written at, not the current version — a
chunk untouched for a hundred saves still says the version that made it, and that is correct: the
index is what says which chunks make up version 141. The label is different from the index's so
that a chunk handed back where an index was asked for fails at the AEAD rather than at the parser.

**What the index pins.** The index is authenticated (envelope) and continued (`"p"`), and it names
every chunk by hash. So every check §6.1 makes on the one blob now covers the whole list: a server
that swaps, drops, duplicates or rolls back a chunk produces bytes whose hash is not in the index,
and a server that rolls back the index is caught by §6.1 (1)–(3) exactly as before. The chunk
carries `"seq"` as well so that a chunk from version 40 handed over for version 41's hash is refused
twice — once by the hash, once by the number — but the hash alone is sufficient.

#### 6.3.3 Placement

Entries are placed by **placement key**: the entry's folder path from the drive root, each segment
the folder's plaintext name, then the entry's own name, joined by `/`, compared by Unicode code
point. An entry whose parent cannot be resolved is placed after every entry that can. Entries in
the trash keep the key they had. Placement is the writer's duty and the reader's convenience: a
reader **must** find an entry by opening the chunks the index names, and **may** open the chunk
whose `[f, l]` range covers the folder on screen first so that the first screen is drawn before the
rest arrive. A reader must not assume that keys inside a chunk are sorted, nor that ranges do not
overlap — a writer that violates placement has written a slow list, not a wrong one.

A writer packs entries in key order and closes a chunk when the next entry would push its
**plaintext payload** past `CHUNK_PLAIN_MAX = 3,900,000` bytes; the unused remainder is left unused
(the owner's rule — a chunk is never split across two blobs). The bound is on the plaintext, not the
sealed size, so that it is decidable before compression: a raw-flag chunk of 3,900,000 bytes plus
the flag byte and the 72-byte envelope overhead is below 4 MiB (4,194,304) by construction, and a
compressed one is smaller still. **The server's ceiling is 4 MiB of sealed bytes**, and it is the
only ceiling the server can measure.

Later edits touch the fewest chunks they can:

- a mark, a rename that keeps the folder, a share receipt, a label: rewrite the one chunk;
- an addition: into the chunk whose range covers the key, or the nearest neighbour; if that chunk
  would exceed the bound, it is **split** into two halves at the median key (one chunk becomes two);
- a move between folders: a removal and an addition (at most two chunks);
- a removal: rewrite the one chunk; when a chunk's payload falls below half the bound and merging it
  with an adjacent chunk fits under the bound, the two are **merged** (two chunks become one);
- a settings change: rewrite the index only.

Split and merge keep the placement invariant without rewriting anything else, which is what makes
an edit's cost independent of the list's size.

#### 6.3.4 Compression flag — 0x02 is zstd

```text
body = 0x00 || utf8(json)  |  0x01 || gzip(utf8(json))  |  0x02 || zstd(utf8(json))
```

`0x02` is new with version 2 — chosen because zstd packs faster than gzip and a little smaller, and the readers were changing anyway — and applies to index and chunks alike; a version-2 writer uses it when it
has a zstd encoder, `0x01` when it has only the platform's gzip, `0x00` otherwise. A reader accepts
all three in either version. The zstd frame is a single standard frame with the content size
present, so a reader can refuse a frame that claims to expand past `CHUNK_PLAIN_MAX` before it
allocates for it. Measured 2026-09-05: compression removes about 40 % of a list's bytes
whichever encoder is used, and zstd removes about 9 % more than gzip; the per-file envelopes it
cannot touch are random by construction. Compression is a bonus on top of chunking, not the lever.

#### 6.3.5 What the server sees

Nothing new. The index is stored where the version-1 blob was and versioned by the same `seq`; a
chunk is stored by `(account, hash)`, at most 4 MiB, immutable, and served by hash — which is why
a client may cache it for as long as it likes (the name changes when the bytes change). The server
learns how many chunks an account has and how large each is — the same shape of fact it already
had from one blob's size — and learns which hashes the current index names, because the client
tells it at every write so that unreferenced chunks can be freed. It does not learn which folder
lives where: the placement keys are inside the seal.

How many chunks an account may hold is server policy (a base allowance that grows with
the number of items the chain has confirmed, so that claiming files nobody stored buys no room), not format. A list that will not fit is refused at
the write with the same `413` the single blob had, naming the allowance.

#### 6.3.6 Conversion, and version 1 in the wild

A version-1 blob is opened as before and its entries become the in-memory list; the first save
packs them (6.3.3), writes every chunk, then writes an index whose `"p"` is the hash of the
version-1 blob it replaced — the parent link crosses the version boundary unchanged. From then on
the account is version 2. Nothing converts on read: a reader that only reads never writes.

Version 1 is not deprecated as a reader format, only as a writer format. A device running an older
build after the conversion refuses the index as an unknown version, which is the designed outcome
of §6.1's rule and the reason the version byte lives inside the seal.

---

## 7. Conformance vectors

The vectors are part of this specification, not an afterthought to it. `crypto/tests/vectors/`
gains, all with fixed inputs and committed expected bytes:

1. **Derivation** — one account code → `master`, `accountId`, `authSecret`, `dataKey`,
   `fileListKey`, `shareKemSeed`, `shareAuthSecret`, `shareSigSeed`, `walletRoot`, `walletSeed(0)`,
   `walletSeed(1)`, `walletSeed(10)`, `aiAccountRoot`, `aiAccountCode(1..3)`, and — since
   2026-09-06 — `ai_account_code_1_1`, the first AI account OF the first AI account, which is what
   pins §1.5's claim that the tree carries on downward with no special case per level.
2. **Envelope** — a sealed DEK with a fixed nonce, including the commitment, and a negative case
   where the commitment is altered and opening must fail.
3. **Stream** — single-chunk, multi-chunk, and empty; plus a multi-part set proving that a header
   with a swapped `part_index` fails to authenticate.
4. **Share** — X-Wing's own published vectors, and a full wrap/unwrap from fixed identity seeds
   with fixed encapsulation randomness and a fixed envelope nonce (an envelope has two random
   inputs, and both must be pinned or the last 104 bytes are not reproducible). The `share` group
   pins the **row** as well as the envelope — `item_id_ascii`, `name_share_ct_hex`,
   `content_hash_share_ct_hex` and `payload_commitment_hex` (§5.3, A6) — so an implementation that
   builds the commitment differently fails on the commitment rather than on 1240 opaque bytes. The
   two sealed columns are opaque stand-ins of deliberately different lengths, because the length
   prefixes are what stop two rows hashing alike.
   `share_negative` holds **seven** cases, every one of which must refuse:
   `wrong_sender_identity`, `restamped_sender_address`, `swapped_name_ct`,
   `swapped_content_hash_ct`, `repointed_item_id`, and — since 2026-08-02 — `bad_self_signature`
   (one flipped bit in the self-signature refuses the whole identity) and
   `root_mismatched_address` (a genuine bundle fetched by an address its root does not hash to).
   The first is refused at the fingerprint check (`AddressMismatch`); the four row cases are
   refused at the envelope (`Auth`) and are deliberately indistinguishable from each other.
5. **Address** — `identity` → `share_address` → display form → parsed back. Since 2026-08-02 each
   vector also pins `root_hex` / `root_len: 1316` beside the full identity, so a mismatch is found
   at the root rather than inside a five-kilobyte blob.
6. **ML-DSA** — key generation is pinned by NIST ACVP known-answer vectors (seed → verification
   key), the same way and for the same reason §5.3 carries X-Wing's published vectors. The
   **signature** vectors are pinned differently, and honestly so: NIST's sigGen cases carry the
   2,560-byte *expanded* signing key, importable only through an API the crate deprecates as
   panic-prone, so our signature cases use a NIST seed with our own message and context and are
   pinned against an independent implementation (`fips204`, dev-dependency only — it ships in
   nothing). Deterministic signing makes that pin exact; the vector file says the same in its own
   comment.

7. **File list, version 2** (§6.3, 2026-09-06) — pinned in TypeScript, not in the crate, for the
   reason §6.1 gives (the crate never reads a file list): `web/test/manifest-codec.test.ts` holds a
   fixed entry set and pins its placement keys, the chunk boundaries at a small `CHUNK_PLAIN_MAX`,
   each chunk's hash as the index names it, the index's `"p"` across a version-1 → version-2
   conversion, and three refusals — a chunk whose hash the index does not name, a chunk opened
   under the index label, and a `0x02` frame whose declared size exceeds the bound. The CLI reads
   the same generated codec, so one pin covers both readers.

8. **Openers** (§1.7, 2026-09-20) — in their OWN fixture, `crypto/tests/vectors/ncf3-openers.json`,
   because the opener layer is re-wrappable and `ncf3.json` is the file whose promise is that
   nothing in it ever moves. It pins the message for two inputs (hex, length, SHA-256, with and
   without an `App:` line), every refusal by its sentence — account `0`, an uppercased address, a
   short one, a long one, one carrying a trailing LF or a CRLF, an app with a capital or a newline,
   the three refused scheme flags, two unknown flags and two wrong lengths — the locator for all
   three accepted schemes, and a seal/open round trip at a fixed nonce with the negative that
   matters: a signature one bit away yields a different locator and does not open the slot.
   Since 2026-12-23 it pins the NMT Account opener: a fixed 32-byte key's locator and slot. Since 2026-09-23 it also pins the passkey opener: the PRF salt, a fixed 32-byte PRF result's
   locator and slot, and the refusal for a result of the wrong length.

9. **The recovery phrase** (§1.8, 2026-09-23) — in its own fixture,
   `crypto/tests/vectors/ncf3-words.json`: five codes (all zero, all one and three random) in both
   lists, and four refusals — two words swapped (checksum), a word from the other list, fourteen
   words, and a word in neither list. It was written by an independent implementation
   (`@scure/bip39`), not by the crate, and both the crate and the browser engine are held to it.

10. **The handover file and the public code file** (§5.6, §5.7, 2026-09-23) — in their own
   fixture, `crypto/tests/vectors/ncf3-handover.json`: three accounts from fixed codes, a handover
   file from the first to the second with every nonce and the encapsulation randomness fixed — its
   whole text, `note` included, and the name and parts documents under its seals — and twelve
   refusals, each a complete file with the reader's network and the outcome §5.6 names: a parts list
   from another handover of the same file, a parts list re-sealed by another holder of the file key,
   a relabelled network, the other network, an upper-case item, a swapped sender, the wrong
   recipient, a newer version, a version that is not a number, a non-canonical base64url value, an
   unknown key, and not a handover at all. Beside them, the recipient's public code file and one
   whose identity is another code's. The crate regenerates and opens it; the browser's reader and
   the command-line tool's reader are both held to it.
11. **EVM wallets** (§1.9, 2026-09-23) — in their own fixture, `crypto/tests/vectors/ncf3-evm.json`,
   written by an independent implementation (`web/scripts/gen-evm-vectors.mjs`: `@noble/hashes` for
   HKDF-Expand and Keccak-256, `@noble/curves`' `mapHashToField` for the reduction, and every address
   checked a second time against viem). For the three `ncf3.json` accounts it pins wallets 0, 1 and
   10 — seed, key and EIP-55 address — plus the reduction's edges (0 → 1, n − 1 → 1, n − 2 → n − 1,
   2³⁸⁴ − 1) and private key 1's address, the generator's. The crate (`tests/vectors_evm.rs`) and the
   browser engine are both held to it.

12. **The public link** (§5.8, 2026-09-26) — in its own fixture, `crypto/tests/vectors/ncf3-links.json`:
   a fixed link secret with its fragment spelling, a fixed DEK, and `wrapped`, `name` and `hash` at
   fixed nonces, with the name document and the body the digest is taken over, and `owner_secret`
   under a fixed `dataKey`. Six refusals, each a (secret, envelope) pair that must not open: another
   link's secret, the right secret and DEK under the `dek-wrap` label, the same under the
   `share-name` label, a flipped commitment byte, a flipped tag byte, and a truncated envelope. Two
   more for `owner_secret`: another account's `dataKey`, and `S` under the right `dataKey` with the
   `dek-wrap` label. The crate regenerates and opens it.

13. **Numbered identities** (§5.9, 2026-09-23) — in their own fixture,
   `crypto/tests/vectors/ncf3-identities.json`, so that `ncf3.json` stays untouched. For one
   account code of the derivation group: identity 0 by the numbered path, its three seeds compared
   byte for byte with the seeds `ncf3.json` pins for that code, and the bundle builder at index 0
   compared with every identity the `address` group pins; `shareIdRoot`, then `R(N)`, the three
   seeds, `root_hex`, the address and its display form, and the identity's SHA-256 for
   `N = 1, 2, 10`, with identity 1's 4,989 bytes in full; the refusal of `N = 0` by the sub-root
   function; and a wrap to identity 1 at fixed randomness that opens with identity 1's secrets and
   is refused, identically to any other refusal, with identity 0's and identity 2's.

Vectors are generated by the `vectors` cargo feature, which is the only thing in the crate that may
supply a nonce; production constructors never accept one.

---

## 8. What NCF-3 deliberately does not change

| | Why |
|---|---|
| **XChaCha20-Poly1305** for bulk data | Current best practice. Nothing to move to (§3.1) |
| **Argon2id → HKDF-SHA-256** | Current best practice; parameters re-measured and kept (§1.1) |
| **The account code's length and display form** | No defect asks for it; what a person types is a product decision |
| **4 MiB chunks** | Ranged reads and memory ceilings were sized around it; no defect touches it |
| **Server never holds a key** | The product's reason to exist |
| **Share addresses immutable once published** | Still true — the address pins the identity *root*. What changed 2026-08-02: the rest of the bundle is bound by the self-signature instead of the fingerprint, so it *can* be re-published under the same address once a replacement flow is specified (§5.2a). What changed 2026-09-23: an account may publish more than one identity, each under its own number and its own address (§5.9) — every one of them immutable once published |
| **No file version history** | Decided 2026-07-26 — storage is paid from the user's wallet |

---

## 9. Limits — what this format still does not stop

Written here because a specification that lists only its defences is a marketing document.

* **The code the browser runs.** Everything in this document assumes the delivered JavaScript and
  WASM are what we published. A compromised delivery path defeats all of it. This is the honest
  root of trust for every in-browser E2EE product and NCF-3 does not change it.
* **Sender authentication is classical-only** (§5.5). Confidentiality survives a quantum
  adversary; proof of *origin* does not. Since 2026-08-02 this is a *revisitable* limit rather than
  a permanent one — the identity's lattice anchor (§5.2a) leaves room to add a post-quantum origin
  mechanism under the same address — but today's envelopes are still classical-origin.
* **Identity freshness** (§5.2a). The self-signature proves a bundle is genuine, not that it is the
  latest. Once a replacement flow exists, a server could keep serving a stale signed bundle — the
  same shape as the §6.1 rollback, with the same class of answer (an anchor the server does not
  control) recorded in our backlog, not quietly left out.
* **The signature crate's keygen sampler — closed on 2026-11-08.** `ml-dsa` 0.1.1, which NMTS
  shipped from 2026-08-02, branched on secret-derived values in `coeff_from_half_byte`, and this
  paragraph carried that as an accepted limit. Since 2026-11-08 every build (engine, browser
  WASM, server, recovery tool) uses `ml-dsa` 0.1.2 (released 2026-10-31), whose mapping is
  branch-free. What still varies with the secret stream is the rejection step FIPS 204 itself
  specifies (Algorithm 31, `RejBoundedPoly`): its running time reveals how many candidate values
  were discarded, never the coefficients kept. The move changed no output: the §7 vectors and a
  fixed-seed key and deterministic signature recorded on 0.1.1 (`crypto/tests/ml_dsa_pin.rs`)
  pass unchanged on 0.1.2, so every published identity keeps its bytes.
* **Deletion, replay, and the sender's own view of a share** (§5.3). The row binding authenticates
  the contents of a share that is shown. A server can still withhold a share, serve an older one it
  kept, or show the *sender* a "shared with" list that is fiction. It authenticates a row, not the
  set of rows.

* **A file-list rollback across a gap in versions** (§6.1). The parent link is checked on
  consecutive reads; a server that skips a version number is never checked, and a device with no
  history at all has nothing to compare on first contact. Closing either needs an anchor the server
  does not control (the recovery list, or the chain) and is recorded in our backlog rather than
  quietly left out.
* **Availability.** A server that refuses to return a public key, or returns "no such address",
  blocks a share. NCF-3 closes lying, not refusing.
* **Traffic shape.** Sizes, times, and counts are still visible to the server and to Walrus. That is
  covered by the metadata-privacy work, not here.
* **The wallet's signatures.** Sui's Ed25519 is quantum-vulnerable and is not ours to change.
  Removing "X25519 is our only quantum exposure" from the audit plan's wording: it was not true.
* **The login secret in transit.** `authSecret` travels over TLS, so a recorded session opened later
  would hand over an account — and unlike A2 this touches **every account, not only the ones that
  share.** ✅ **MEASURED 2026-08-01, and the answer is good**: the edge negotiates
  **X25519MLKEM768** — a hybrid post-quantum key exchange — with a current Chromium against
  `https://nmts.me` (read from the browser's own security details over CDP, not from a vendor claim).
  The guarantee is PER CLIENT, not absolute. A client that does not OFFER a hybrid group still
  gets classical X25519 and is harvestable; an OpenSSL 3.0.13 client on the same machine negotiated
  plain X25519 in the same test, because it cannot offer the hybrid at all. So this is not something
  the format fixes or can promise — it is a property of the browser the person happens to use.
* **The login secret is STATIC, and it can end the account** (written 2026-08-30 after an outside
  assessment named it). `authSecret` is derived from the account code, so it cannot be
  rotated: changing it means changing the code, which changes `accountId` too and is therefore a
  different account. It travels on account creation, on every sign-in — including the silent one a
  browser does when its session token lapses — on the three API-key routes, and on erase-with-code;
  it does **not** travel on ordinary requests, which carry a session token that expires in 24 hours.
  What holding it gets somebody: sign-in, cutting API keys, and **erasing the account**. What it
  does not get them: any file. The file key comes from a different range of the same derivation and
  never leaves the browser, so this is a credential to the account, not to its contents.
  TLS ends at the CDN, not at our server. Everything above is inside TLS from the browser to
  the edge and inside the tunnel from the edge to the origin — but the edge sees the plaintext body
  in between, and that is true of the session token too. The difference is that a token expires and
  this does not.
  The fix is not a smaller change than it looks. Sending a proof instead of the secret only
  helps if the stored verifier cannot be replayed, and today the server stores a password hash that
  is useless to a thief of the database. A naive challenge-response would make that stored value
  sufficient to sign in — trading a wire exposure for a database-theft exposure. Closing it properly
  means an augmented PAKE, which is a new derivation and therefore **NCF-4**; it is written down
  with that reasoning rather than half-done here.
* **A stolen unlocked device.** "Remember this device" stores a key the browser can read back
  (§1.4). Clearing it is forward-looking, not at-rest protection.

---

## 10. Adversarial review — outcome and what is still open

### 10.0 The first adversarial review (a five-lens panel)

A five-lens panel ran on 2026-07-29 (hybrid KEM · key commitment · share address · stream and
parts · derivation and registry), each lens followed by a skeptic told to refute its findings.
**15 findings survived refutation; 5 were killed.** The surviving ones are recorded where they
belong rather than in a list here — every fix above that names that review is one of them.

### 10.1 Fixed in this pass

| | What it was |
|---|---|
| **Part reordering** | `verify_part_set` accepted any permutation of the right parts, so A4 did not actually stop reordering (§4.1) |
| **Ranged reads uncommitted** | random-access `decrypt_chunk` never checked the key commitment, leaving A5 unfixed for previews and seeks (§4.2) |
| **Commitment too narrow** | the commitment bound only the DEK and nonce prefix, so a rewritten `chunk_size_log2` sized a reader's buffers before any tag was checked (§4.2) |
| **Address squatting** | the server stored address→key as two unchecked values, so anyone could permanently seize any address (§5.2) |
| **Unvalidated X25519 half** | the promised contributory check existed only in prose; a published key could silently drop every incoming share to ML-KEM alone (§5.3) |
| **The CTX comparison** | §3.2 compared 16-byte CTX against 32-byte HKDF as if the strengths matched; they do not |

### 10.2 The two that were open — both decided, both being implemented

Owner directive 2026-07-29 closed them without a further round of questions: *"this audit is doing
what cannot be done later, so if it is needed, just put it in yourself and report afterwards."*

1. **Sender authentication for shares → BUILT** (§5.5). Static-static X25519 mixed into the
   wrapping key, chosen over a signature so the proof reaches the recipient and nobody else.
   Envelope 1224 → 1240 bytes, identity 1216 → 1248.
2. **A parent link in the sealed file list → BUILT** (§6.1). Each list seals the SHA-256 of the
   blob it was built on, so a fork is visible to the next reader on any device that holds the
   parent.

Wiring across the browser, the server and the conformance vectors was still in progress when
this line was written; the remaining list was tracked internally until it was done.

### 10.3 The second adversarial review — the share path, once it was wired (found A6)

A second pass ran on 2026-07-29 against the claim *"a recipient's inbox shows a sender's address
only when that sender genuinely produced the envelope."* Its scope was the share path end to end —
the crate, the WASM boundary, the browser and the server — which the first review could not cover because that
wiring was still being written.

It found **A6** (§0.1, §5.3): the envelope authenticated the triple *(sender, recipient, DEK)* and
nothing about the file, so "a file from Alice" was only as authentic as the DEK was secret — and the
DEK is held by every other recipient of that same file, and by anyone holding a public link to it.
That is a format change, so it could only be made before the mainnet cutover. It is built.

### 10.4 Not yet re-attacked

Between them, the first two reviews covered the specification, the Rust crate and the share path.
The two gaps this section named — **the server outside sharing** and **the embedded-wallet key
export** — were both closed on 2026-08-20.

* **The key export.** The export path was checked WITH this format, as this section demanded.
  Two defects came out of it: an embedded wallet outlived the account that made it, and the one
  door that hands back a secret verified nothing itself. Both are fixed; the check now happens
  where the key is, and what comes back is a single-use permission the worker mints.
* **The server outside sharing.** Every route outside `shares.rs` / `share_links.rs` was walked.
  The authorisation layer held: every account-scoped statement carries the account in its `WHERE`,
  every operator route checks the key before doing work, and no path reads or moves another
  account's rows. What it did find was elsewhere — text a stranger writes reaching an operator's
  terminal as control characters (fixed the same day), a statutory clock a whole class of user
  could not start, and several gates that pass because nothing can currently make them failing.
* **The browser outside the share path** — attacked 2026-08-21, the last surface this section had
  left standing. A 26-agent adversarial sweep read the crypto worker, the wallet, the key-export
  corridor, the sealed file list and the upload/download paths against this document. The
  derivation chain, the envelope and the share identity held; every finding that survived
  refutation was a LOW-severity property of a surrounding layer rather than of the format — with one
  MEDIUM, fixed the same day: an `absent` answer from the server could make a device rebuild its
  own sealed file list without asking, then refuse the rebuild on the next cold load and lock
  itself out. The other five are recorded and open. The largest is that the embedded wallet will
  sign a server-supplied string as a personal message with no format check — reachable only from a
  route that is not mounted today. Two of the five are about this document rather than the code:
  the length of the recovery manifest riding in a quilt is not padded while every file beside it
  is, and the §2.5 limit above was incomplete.

* **The handover file and the public code file** (§5.6, §5.7) — reviewed once, on 2026-09-23,
  before either was published. That review found that the parts list was bound to nothing but the
  file key (fixed before publication: the name document now binds it and the network), that the
  reader's refusals were stricter than this document said (now listed in §5.6 and §5.7 and nothing
  else), and that the public code file proves only itself (now a stated limit). It has not been
  attacked again since those changes.

What is still NOT re-attacked: the handover and public code files as changed after their first
review (above). The published recovery tool is reviewed on its own schedule, and had its own
adversarial pass on 2026-08-20. That is a statement about coverage, not about safety — a surface
that has been attacked once has been attacked by the questions somebody thought to ask that day.
