# BotVow — Specification botvow/0.1 and botvow/0.2

Status: v0.1 (draft); v0.2 hybrid post-quantum (draft, section 11). Licence: CC BY 4.0. Key words MUST, SHOULD and MAY are used as in RFC 2119.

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
`canonical(x)` = UTF-8 JSON with keys sorted lexicographically, no insignificant whitespace, no
floating-point numbers. This is a strict subset of RFC 8785 (JCS).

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
Trusted timestamps (RFC 3161), transparency logs, key rotation and revocation, binding keys to real
organisations, encryption, more than two parties in the reference tool (the format allows it).
A non-normative draft of in-log key revocation for a future `botvow/0.3`, not implemented, is in [docs/revocation-0.3-draft.md](docs/revocation-0.3-draft.md).

## 10. Note on post-quantum algorithms (informative)
Ed25519 is a quantum-vulnerable signature algorithm (NIST IR 8547 lists EdDSA as deprecated after 2030
and disallowed after 2035 for NIST standards). SHA-256 is not the concern. Version `botvow/0.2`
(section 11) adds a second, post-quantum signature: every signer signs with Ed25519 **and** ML-DSA-87
(NIST FIPS 204), and both MUST verify. `botvow/0.1` stays valid and unchanged: a `botvow/0.1` receipt
is verified with sections 1–8 only, and a verifier MUST keep rejecting any other `alg` in it.
What 0.2 does not change: no trusted timestamps, no key rotation or revocation, no binding of keys to
real organisations (section 9). An ML-DSA-87 signature is about 72 times the size of an Ed25519
signature, so 0.2 receipts are much larger than 0.1 receipts.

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
