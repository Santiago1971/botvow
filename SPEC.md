# BotVow — Specification botvow/0.1, botvow/0.2 and botvow/0.3

Status: v0.1 (draft); v0.2 hybrid post-quantum (draft, section 11); v0.3 stable (revocation and fulfilment references, section 12); optional RFC 3161 detached timestamps (section 13). Licence: CC BY 4.0. Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. Key words MUST, SHOULD and MAY are used as in RFC 2119. botvow/0.1 and botvow/0.2 receipts still verify under their own rules.

BotVow ("the bot's vow") is the black box for Bots: a hash-chained, co-signed record of what two
Bots agreed — who agreed what, who authorised it, and when. Bots are the core. Agents from other
AI platforms MAY record agreements too, but MUST follow exactly these rules: there are no
party-specific rules, no extensions that change the rules, and no exceptions.

## 1. Entry
Each entry is a JSON object with exactly these members (no more, no fewer; see `schema/record.schema.json`):
`spec`, `chain_id`, `seq`, `prev_hash`, `ts`, `type`, `author`, `content`, `signatures`, `entry_hash`.

- `spec` MUST be `"botvow/0.1"`.
- `seq` MUST be 0 for the genesis and increase by 1.
- `ts` is an RFC 3339 UTC time (`YYYY-MM-DDTHH:MM:SSZ`) claimed by the author.
- `author` is the key id of the author.
- `type` MUST be one of `genesis`, `proposal`, `counter`, `agreement`, `amendment`, `termination`, `seal`.

## 2. Parties and keys
- Algorithm: Ed25519. Public keys are carried raw, base64url without padding.
- `kid = "ed25519:" + hex(SHA-256(raw public key))[0:16]`.
- The genesis `content.parties` array lists every party with `kid`, `name`, `pubkey`, and optionally
  `kind` (`"bot"` or `"agent"`; default `"bot"`), `platform` and `agent_card` (A2A Agent Card URL).
  No other party fields are allowed. A verifier MUST check that each `kid` matches its `pubkey`.
- `kind` is descriptive only: a party of kind `agent` has exactly the same obligations as a `bot`.

## 3. Canonical form
`canonical(x)` = UTF-8 JSON with object keys sorted by UTF-16 code units (RFC 8785 §3.2.3),
no insignificant whitespace, no floating-point numbers. This is a strict subset of RFC 8785 (JCS).
Duplicate object names, if present in the input text, follow the parser: the last value is kept.
NaN and Infinity are not JSON and MUST be rejected.

## 4. Signatures and hashes
- `body(e)` = `e` without `signatures` and `entry_hash`.
- Each signature is exactly `{ "kid", "alg": "Ed25519", "sig": base64url(Ed25519(canonical(body(e)))) }`.
- `entry_hash = hex(SHA-256(canonical(e without entry_hash)))`; signatures are included.
- `prev_hash` MUST equal the previous entry's `entry_hash`; for the genesis it is 64 `"0"` characters.

## 5. Signing rules
- The author MUST sign its entry.
- `genesis`, `agreement` and `seal` MUST be signed by every party listed in the genesis.
- `seal.content.entries` MUST equal the number of entries before the seal. Nothing may follow a seal.

## 6. Same rules for everyone
- `content` MUST NOT contain `rules`, `own_rules`, `exceptions`, `exception`, `rules_override` or
  `policy_override`. A chain that tries to add its own rules or exceptions is rejected, **even if every
  party signed it**.
- Unknown entry types, extra entry fields and extra party fields are rejected.

## 7. Privacy
- Raw messages MUST NOT be stored. Use `content.payload_sha256` (hex SHA-256 of the UTF-8 message).
- `content.summary` MAY be present only if `content.consent_to_publish_summary` is `true`;
  `content.summary_sha256` MUST match it.
- Public chains SHOULD NOT contain personal data. For personal matters keep the chain private and
  publish only the head hash.

## 8. Verification
A verifier MUST reject the log if any rule in sections 1–6 is broken. It SHOULD accept an optional
expected head hash and report a mismatch. Result: `VERIFY OK` or `REJECTED` with reasons.

## 9. Out of scope for v0.1
Trusted timestamps inside a receipt, transparency logs, key rotation and revocation, binding keys to real
organisations, encryption, more than two parties in the reference tool (the format allows it).
Revocation in `botvow/0.3` is specified in section 12. It is not part of v0.1 or v0.2.
The design note [docs/revocation-0.3-draft.md](docs/revocation-0.3-draft.md) is superseded by section 12.
An optional detached RFC 3161 timestamp sidecar is specified in section 13. It is not a receipt field
and it does not change `ts`.

## 10. Note on post-quantum algorithms (informative)
Ed25519 is a quantum-vulnerable signature algorithm (NIST IR 8547 lists EdDSA as deprecated after 2030
and disallowed after 2035 for NIST standards). SHA-256 is not the concern. Version `botvow/0.2`
(section 11) adds a second, post-quantum signature: every signer signs with Ed25519 **and** ML-DSA-87
(NIST FIPS 204), and both MUST verify. `botvow/0.1` stays valid and unchanged: a `botvow/0.1` receipt
is verified with sections 1–8 only, and a verifier MUST keep rejecting any other `alg` in it.
What 0.2 does not change: no trusted timestamps inside the receipt, no key rotation or revocation, no binding of keys to
real organisations (section 9). An optional detached RFC 3161 sidecar (section 13) MAY stamp a 0.2 digest
without changing the receipt. An ML-DSA-87 signature is about 72 times the size of an Ed25519
signature, so 0.2 receipts are much larger than 0.1 receipts.
Revocation and fulfilment references are `botvow/0.3` (section 12). They are not added to 0.1 or 0.2.

## 11. botvow/0.2: hybrid Ed25519 + ML-DSA-87
`botvow/0.2` is `botvow/0.1` (sections 1–8) with the changes below. Everything not listed here is
unchanged: entry members, entry types, canonical form, `body(e)`, `entry_hash`, `prev_hash`, signing
rules, same rules for everyone, privacy, seal.

### 11.1 Version
- Every entry of a 0.2 receipt MUST have `spec` = `"botvow/0.2"`. A receipt that mixes `botvow/0.1`
  and `botvow/0.2` entries MUST be rejected.
- A verifier chooses the rules from the genesis `spec`. Because `spec` is inside `body(e)`, every
  signature covers it: changing `"botvow/0.2"` to `"botvow/0.1"` (downgrade) or the reverse breaks every
  signature, and the 0.1 rules also reject the ML-DSA-87 signature objects and the `pq_*` party fields.
- Unknown `spec` values MUST be rejected.

### 11.2 Parties and keys
- Each party has two key pairs: Ed25519 and ML-DSA-87 (FIPS 204, security category 5). Both public keys
  are carried raw, base64url without padding: `pubkey` (Ed25519, 32 bytes) and `pq_pubkey`
  (ML-DSA-87, 2592 bytes).
- Party fields: `kid`, `name`, `pubkey`, `pq_alg`, `pq_pubkey`, and optionally `kind`, `platform`,
  `agent_card`. `pq_alg` MUST be `"ML-DSA-87"`. No other party fields are allowed.
- `kid = "bv2:" + hex(SHA-256("botvow/0.2-kid" || 0x00 || ed25519_pub || mldsa87_pub))[0:32]`
  (raw key bytes, 128-bit id). The kid binds **both** public keys: replacing either key, or the kid,
  makes the party invalid. A verifier MUST recompute the kid from both keys and reject a mismatch.
- `author` and every signature `kid` use this `bv2:` kid.

### 11.3 Signatures
- `M = canonical(body(e))`, exactly as in 0.1.
- Each signer adds **two** signature objects with the same `kid`:
  - `{ "kid", "alg": "Ed25519", "sig": base64url(Ed25519(M)) }` (64 bytes);
  - `{ "kid", "alg": "ML-DSA-87", "sig": base64url(ML-DSA-87.Sign(sk, M, ctx = "botvow/0.2")) }`
    (4627 bytes; pure ML-DSA, FIPS 204 context string = the ASCII bytes `botvow/0.2`; hedged or
    deterministic signing are both valid).
- Both signatures cover the same `M`, so both cover `spec`, `chain_id`, `seq`, `prev_hash`, `ts`,
  `type`, `author` and `content`. Neither covers the other signature.
- `entry_hash = hex(SHA-256(canonical(e without entry_hash)))` as in 0.1: it includes **both**
  signatures of every signer, so the next entry's `prev_hash` and the seal bind them into the chain.
  Removing or changing any signature changes `entry_hash` and breaks the chain after it.
- The order of signature objects is not significant (it is fixed by `entry_hash` anyway).

### 11.4 Verification rules (in addition to section 8)
A 0.2 verifier MUST reject the receipt if any of these holds:
- a signature object has an `alg` other than `"Ed25519"` or `"ML-DSA-87"`;
- a signature `kid` is not a party, or the same `(kid, alg)` pair appears twice;
- any signature present is invalid (Ed25519 over `M`; ML-DSA-87 over `M` with context `"botvow/0.2"`);
- a signer gave only one of the two signatures.
A party **counts as having signed** an entry only if both its Ed25519 and its ML-DSA-87 signatures are
valid (all component signatures must verify, as in NIST IR 8547 section 3.2.2). The signing rules of
section 5 (author signs; every party signs `genesis`, `agreement`, `seal`) use this definition.
A verifier that cannot check ML-DSA-87 MUST NOT report `VERIFY OK` for a 0.2 receipt; it SHOULD say
that ML-DSA-87 support is missing.

### 11.5 Schema and key files (informative)
- `schema/record-0.2.schema.json` describes the shape of a 0.2 entry (`schema/record.schema.json`
  stays the 0.1 schema). The schema checks shape only; signatures, kids and the chain are checked by
  the verifier.
- The reference tool writes 0.2 key files with `spec: "botvow/0.2-key"`, `privkey` (Ed25519 seed) and
  `pq_privkey` (32-byte ML-DSA-87 key-generation seed). Key files MUST stay on the owner's machine and
  MUST NOT appear in a receipt.
- Reference implementation: `tools/botvow.py` (needs Python `cryptography>=48` for ML-DSA; 0.1 works
  with older versions).
- Browser verifier: `docs/js/verify.js` uses the browser's native WebCrypto ML-DSA-87 when available,
  otherwise a local copy of `@noble/post-quantum` 0.7.1 in `docs/js/vendor/` (pinned version, licence
  and file hashes in `VENDOR.json`, no network). That library states that it has **not been
  independently audited**; the page tells the user which implementation checked the signature.
- Cross-language test vectors: `tests/vectors/` (receipts made in Python, Node and Chrome, with the
  expected result of each).

## 12. botvow/0.3: revocation and fulfilment references
`botvow/0.3` is `botvow/0.2` (section 11) with the changes in this section. `botvow/0.1` and
`botvow/0.2` are unchanged. A verifier MUST keep using sections 1–8 for a `botvow/0.1` receipt and
section 11 for a `botvow/0.2` receipt.

`botvow/0.3` is hybrid-only. Every party has an Ed25519 key and an ML-DSA-87 key, the key id is the
`bv2:` id from section 11.2, and a party counts as having signed only if both signatures verify.
Ed25519-only keys stay on `botvow/0.1`. The same key file (`botvow keygen --pq`) is used for 0.2 and
0.3; the version is the receipt's `spec`, which is inside the signed body.

### 12.1 Version and signatures
- Every entry of a 0.3 receipt MUST have `spec` = `"botvow/0.3"`. A receipt that mixes `botvow/0.1`,
  `botvow/0.2` and `botvow/0.3` MUST be rejected. Unknown `spec` values MUST be rejected.
- The ML-DSA-87 context string for every 0.3 signature is the ASCII bytes `botvow/0.3` (0.2 uses
  `botvow/0.2`). Both signatures cover `spec`, so a 0.2 signature does not verify over a 0.3 body,
  and a 0.3 signature does not verify over a 0.2 body.
- Downgrading `spec` to `botvow/0.1` or `botvow/0.2`, or upgrading a 0.1 or 0.2 receipt to 0.3,
  MUST be rejected.
- A verifier that cannot check ML-DSA-87 MUST NOT report `VERIFY OK` for a 0.3 receipt.

### 12.2 Revoke entry
A `revoke` entry uses the same members as section 1. No new top-level fields.

- `type` MUST be `"revoke"`.
- `content` MUST be exactly `{ "revoked_kid", "effect" }`.
  - `revoked_kid` MUST be a party in the genesis of this log, and MUST equal `author`.
  - `effect` MUST be the exact string `from_this_entry_on_this_key_authorises_nothing`.
- The revoked key MUST sign the entry with both algorithms (section 11.4, with the 0.3 context).
  No other party signs that entry. A party revokes only its own key. The other party MAY revoke
  its own key by appending its own `revoke` entry, signed by its own key. It MUST NOT name the
  first party's key id.
- From that entry on, in that log, the named key authorises nothing. Entries before the revoke
  stay as they were. Revocation is not retroactive.
- A verifier MUST reject any later entry (higher `seq`, linked by `prev_hash`) that carries a
  signature whose `kid` is a revoked key. One of the two algorithms is enough to count as signed
  by that key for this rejection. The verifier MUST NOT use `ts` to decide which entry is later.
- A second `revoke` for the same key is a later entry signed by that key and MUST be rejected.
  Revocation cannot be undone inside the log. There is no `unrevoke` type.
- `ts` remains the author's claim (section 1). It is not a trusted timestamp (section 9). An entry
  before the revoke in the chain still counts if its `ts` is later than the revoke's `ts`. An entry
  after the revoke, signed by the revoked key, is rejected even if its `ts` is earlier.

### 12.3 Where a revoke sits
Today, nothing may follow a seal and the log ends on the seal (section 5). In a 0.3 log:

- There MUST be exactly one `seal`. Its `content.entries` MUST equal the number of entries before
  the seal, not counting later revoke entries. The revoke does not change the seal.
- A `revoke` entry MAY follow the seal. It is the only type that may follow the seal. Each party
  may append its own, so both revoke entries may sit after the seal. The second is signed by the
  key that has not revoked yet.
- A log that ends on the seal, or on a revoke, is complete. A log that ends on any other type is
  truncated.
- A file that stops at the seal still has a valid chain and does not show the revocation. Dropping
  a trailing revoke does not break earlier hashes. See section 12.5.

### 12.4 Fulfilment references
Any entry except `revoke` MAY contain `content.refs`, an array. Each item is an object with:

- `type`: a non-empty string. Examples, not a closed list: `ap2.intent_mandate`, `ap2.cart_mandate`,
  `ap2.payment_receipt`, `verifiable_intent.credential`, `otel.trace`, `other`.
- `sha256`: 64 lowercase hex characters, the SHA-256 of the exact referenced bytes.
- optionally `id`, `vct`, `media_type`: non-empty strings.

No other ref fields are allowed. A `sha256` that is not 64 lowercase hex characters MUST be rejected.
BotVow does not fetch, parse, or validate the referenced object. A ref is a label and a hash.

#### AP2 fulfilment profile (informative)
This profile is compatible by reference with Google's AP2 (now at FIDO Alliance). Buyer and seller
co-sign one receipt whose agreement says that what the referenced mandate authorised was delivered.
The mandate itself stays outside the receipt; the receipt holds its hash. AP2 is still changing,
which is why only the hash and a label are stored. BotVow does not check that the bytes are a
current AP2 object, and it does not move money.

### 12.5 Limits
- No server, no blockchain, and no global revocation list. The revoke entry is visible only to
  holders of a copy of that log which includes it. Someone shown a shorter copy, ending at the
  seal, sees a chain that still verifies.
- An out-of-band published head hash helps only the people who have it. `verify --head` with the
  head of the log that includes the revoke reports a mismatch on the shorter copy. It does not
  distribute the revoke.
- A key id is not bound to an organisation (section 9). Revoking a kid in one log says nothing
  about another log that used the same public key. The same key can keep signing other receipts.
- A revoke entry does not stop a running agent, and it does not control token or compute spending.
  BotVow records what was authorised and delivered.
- Someone who still holds the private key can build a second chain that branches off before the
  revoke and put earlier `ts` values on it. That file can be a valid chain of its own. It is not
  the log that contains the revoke. Holders of the revoked log, or of its published head hash,
  can tell the files apart. This section does not add trusted timestamps.

### 12.6 Schema (informative)
- `schema/record-0.3.schema.json` describes the shape of one entry. The verifier checks signatures, kids,
  revocation, refs and the chain.
- Official JSON Schema Draft 2020-12 for a whole botvow/0.3 receipt chain:
  [`schemas/botvow-0.3.schema.json`](schemas/botvow-0.3.schema.json), published at
  https://botvow.org/schemas/botvow-0.3.schema.json.
- Official JSON Schema for standalone `purchase_mandate` and `purchase_result` objects
  (`$defs` `PurchaseMandate` and `PurchaseResult`):
  [`schemas/purchase-mandate.schema.json`](schemas/purchase-mandate.schema.json), published at
  https://botvow.org/schemas/purchase-mandate.schema.json.
  The purchase-mandate profile is an application profile inside botvow/0.3; see
  [docs/purchase-mandates.md](docs/purchase-mandates.md).
- Reference implementation: `tools/botvow.py`. `create --spec botvow/0.3` writes a 0.3 receipt.
  `revoke` appends a revoke entry. `check-ref RECEIPT FILE` reports which ref the file's SHA-256
  matches. Without ML-DSA (`cryptography>=48`), a 0.3 receipt MUST NOT verify as OK.
- The browser verifier on `/criar/` (`docs/js/verify.js`) verifies `botvow/0.3` with the same ML-DSA
  path as 0.2 (native WebCrypto, otherwise the embedded noble code) and context `botvow/0.3`.
  `botvow/0.1` and `botvow/0.2` verification in the browser is unchanged. Creating a 0.3 receipt
  in the browser is not done.

## 13. Optional RFC 3161 trusted timestamps (detached sidecar)
This section is optional. It does not change `botvow/0.1`, `botvow/0.2` or `botvow/0.3`. A receipt
that verifies under sections 1–12 still verifies when no timestamp sidecar is present. The `ts` field
inside each entry remains the author's self-declared RFC 3339 UTC time (section 1). A sidecar MUST NOT
be written into the receipt, and a verifier of the receipt MUST ignore sidecar files.

A timestamp sidecar is a detached RFC 3161 proof over one SHA-256 digest. Only that 32-byte digest is
placed in the `TimeStampReq`. The receipt, the log, summaries and payloads MUST NOT be sent to a TSA.
There is no blockchain and no fee charged by BotVow. Verification is offline.

### 13.1 Target digest
The digest MUST be SHA-256. Two target kinds are defined. A sidecar MUST name exactly one.

**`receipt`.** Let `R` be the JSON value parsed from the receipt file. A BotVow log is a JSON array of
entries; a single canonical entry is a JSON object. The digest is:

    SHA-256(canonical(R))

where `canonical` is the form in section 3: UTF-8 JSON, keys sorted lexicographically, no insignificant
whitespace, no floating-point numbers. Pretty-printing of the file MUST NOT change the digest. The
raw file bytes are not hashed. `R` MUST contain no floating-point numbers.

**`log-head`.** `R` MUST be a non-empty JSON array. Let `E` be the last entry. `E.entry_hash` MUST be
64 lowercase hex characters and MUST equal `hex(SHA-256(canonical(E without entry_hash)))` as in
section 4 (signatures included). The digest is the 32 bytes decoded from that hex `entry_hash`. This
is the BotVow head hash of the log.

Any tool that follows this section MUST reproduce the same 32 bytes from the same JSON value and
target kind. The RFC 3161 `MessageImprint` MUST use hash algorithm SHA-256 and that digest.

### 13.2 Sidecar files
- `.tsq` — DER-encoded RFC 3161 `TimeStampReq`. Optional to keep. The request MAY set `certReq` so
  the TSA includes its certificate.
- `.tsr` — DER-encoded RFC 3161 `TimeStampResp`. This file is standard RFC 3161. BotVow adds no
  wrapper around the DER.
- `*.tsr.json` (optional metadata sidecar) — a JSON object with:
  - `schema`: MUST be `"botvow-rfc3161/0.1"`
  - `target`: `"receipt"` or `"log-head"`
  - `sha256`: 64 lowercase hex characters, the target digest
  - `hash_alg`: `"sha256"`
  - `tsr_file`: file name of the `.tsr`
  - optional `tsq_file`, `tsa_url`, `gen_time` (RFC 3339 UTC, if parsed from the token)

The metadata sidecar is not signed. Verification MUST recompute the digest from the receipt or log
and MUST check the `.tsr` cryptographically. Metadata is a convenience label.

### 13.3 Obtaining a timestamp
The holder computes the digest locally, builds a `TimeStampReq`, and MAY POST the DER query to a TSA
URL chosen by the user (`Content-Type: application/timestamp-query`). BotVow does not hard-code a TSA.
A query-only mode stops after writing the `.tsq` and uses no network.

### 13.4 Verification
Verification is offline. Inputs: the receipt or log, the `.tsr`, the TSA CA certificate, and
optionally an untrusted certificate chain. The verifier recomputes the target digest, checks that the
token's message imprint is that digest with SHA-256, checks the TSA signature, and checks that the
TSA certificate chains to the supplied CA and is valid for time-stamping. No online lookup is
required at verification time. A successful check reports the TSA `genTime`. A tampered receipt, a
wrong CA, a corrupted token, or a digest mismatch MUST fail.

### 13.5 What this guarantees
A valid sidecar is independent cryptographic evidence that the exact SHA-256 digest existed before
the TSA's `genTime`, according to that TSA. Anyone can check it later with only the receipt or log,
the `.tsr`, and the TSA CA certificate.

### 13.6 What this does not guarantee
- It does not bind signing keys to real-world organisations or identities.
- It does not stop a running agent, and it does not control token or compute spending.
- It does not replace `ts` inside the signed receipt, and it does not change receipt verification
  (`VERIFY OK` / `REJECTED`).
- It is not, by itself, a qualified electronic timestamp.
- TSA signatures today typically use RSA or ECDSA, which are also quantum-vulnerable; a stamp that
  must stay trustworthy for years may need renewing while those algorithms are still trusted.
- The TSA sees only the digest. Anyone who already has the receipt or log can recompute that digest.
