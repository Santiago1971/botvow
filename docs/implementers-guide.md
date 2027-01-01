# Implementer's guide for an independent BotVow verifier

**INFORMATIVE.** This page is a reading aid for people who write a verifier outside this repository. [SPEC.md](../SPEC.md) is the normative source. Where this guide and SPEC.md differ, SPEC.md wins. Receipt wire formats `botvow/0.1`, `botvow/0.2` and `botvow/0.3` are unchanged.

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. This document is CC BY 4.0 (see [LICENSE-docs](../LICENSE-docs)).

The rules below are taken from SPEC.md and from the reference implementation in [`tools/botvow/_impl.py`](../tools/botvow/_impl.py). They do not add, relax, or replace a SPEC.md rule. Verification is offline. There is no blockchain. A receipt holds public keys only.

## 1. Scope: what the challenge scores

The [external verifier challenge](challenge/README.md) asks for an independent verifier in a repository that is not `Santiago1971/*`. Score it from a BotVow clone:

```bash
python3 docs/challenge/check.py --verifier 'COMMAND'
```

`check.py` reads the 38 vectors in [`conformance/manifest.json`](../conformance/manifest.json) (28 `verify`, 10 `check-mandate`) and compares each result with [`docs/challenge/expect.json`](challenge/expect.json). A matching run prints `EXPECT OK 38`.

`COMMAND` is invoked once per vector, from the repository root, with this CLI contract ([challenge README](challenge/README.md)):

```text
COMMAND verify FILE [--head HEX]
COMMAND check-mandate FILE [FILE...]
```

- A `verify` vector passes `FILE` from the manifest `file` field. If the manifest lists `head`, `check.py` also passes `--head HEX`. The verifier MUST then require that the last `entry_hash` equals that hex value (SPEC.md section 8; SPEC.md section 12.5).
- A `check-mandate` vector passes every path in the manifest `files` array, in that order.

Print one of these as the first non-empty stdout line:

- `VALID`, `VERIFY OK` or `MANDATE OK` (all count as `VALID`)
- `REJECTED`

Or print a JSON object: `{"result":"VALID"}` or `{"result":"REJECTED"}` (`status` is accepted as an alias of `result`).

The challenge scores `VALID` / `REJECTED` only. The `[BV-…]` codes in [`docs/errors.md`](errors.md) and [`tools/botvow/errors.py`](../tools/botvow/errors.py) are the Python reference labels for the same outcomes. An independent verifier does not have to print those codes.

Public keys are inside each receipt. No vector needs a private key or a network call. Do not load, print, or commit a `.key.json` file.

## 2. Suggested implementation order

Work in this order. `check.py` always runs all 38 vectors. After each step, run it and treat a mismatch on a later family as expected until that family is implemented.

1. **botvow/0.1 `verify`.** Implement sections 3–5 of this guide. Then:

   ```bash
   python3 docs/challenge/check.py --verifier 'COMMAND'
   ```

   The seven `v01-*` ids in the table in section 8 should already match `expect.json`. Hybrid and mandate vectors can still mismatch.

2. **botvow/0.2, then botvow/0.3 `verify`.** Add hybrid keys and signatures (SPEC.md section 11), then revoke, refs, and the 0.3 seal rules (SPEC.md section 12). Run the same `check.py` command. The 28 `verify` vectors should match. The 10 `check-mandate` vectors can still mismatch.

3. **`check-mandate`.** Implement section 6 of this guide. Run `check.py` again. A complete verifier prints `EXPECT OK 38`.

A plug-in example that already matches all 38, using the reference CLI through the same interface:

```bash
python3 docs/challenge/check.py --verifier 'python3 tools/botvow.py'
```

## 3. Shared building blocks

These steps apply to every spec. Each step cites the SPEC.md section that states the rule.

### 3.1 Parse the receipt

Cite: SPEC.md section 8; reference `parse_receipt_json` / `load_json`.

```text
function parse_receipt(path):
    bytes ← read file as raw bytes
    if bytes is empty: REJECT  (BV-JSON)
    text ← decode bytes as UTF-8; on failure REJECT  (BV-JSON)
    value ← parse JSON text
        reject NaN, Infinity, -Infinity          # SPEC.md section 3
        on JSON error or nesting too deep: REJECT  (BV-JSON)
    if value contains a field named privkey or pq_privkey anywhere: REJECT  (BV-PRIVKEY)
    if value is not a non-empty JSON array of objects: REJECT  (BV-EMPTY)
    return value
```

A BotVow receipt is a JSON array of entries, not a wrapper object.

### 3.2 Reject floating-point numbers

Cite: SPEC.md section 3.

```text
function has_float(x):
    if x is a floating-point number: return true
    if x is an object: return any has_float(v) for v in values
    if x is an array: return any has_float(v) for v in items
    return false

# After parse, before canonical form:
if has_float(entry): REJECT  (BV-CANON)
```

JSON numbers with a fraction or an exponent (`1.0`, `1.5`, `1e2`) are floating-point. Integers, including `0` and negatives, are allowed. `NaN` and `Infinity` are not JSON and MUST be rejected (SPEC.md section 3).

### 3.3 Canonical JSON (RFC 8785 JCS subset)

Cite: SPEC.md section 3.

`canonical(x)` is UTF-8 JSON with:

- object keys sorted by UTF-16 code units (RFC 8785 §3.2.3), not by Unicode code points
- no insignificant whitespace
- no floating-point numbers
- non-ASCII characters written as UTF-8, not as `\u` escapes
- `/` left unescaped
- duplicate object names, if present in the input text, follow the parser: the last value is kept

```text
function canonical(x) -> bytes:
    reject if has_float(x)
    serialize x as UTF-8 JSON:
        sort every object key by its UTF-16-BE encoding
        separators "," and ":"
        no extra spaces
        ensure_ascii = false
    return those bytes
```

Shared edge-case vectors (not part of the 38 challenge vectors) live in [`tests/jcs_vectors.json`](../tests/jcs_vectors.json).

### 3.4 Entry hash, body, and chain links

Cite: SPEC.md section 4.

```text
function body(e):
    return e without members signatures and entry_hash

function entry_hash(e):
    return lowercase hex SHA-256 of canonical(e without entry_hash)
    # signatures ARE included

GENESIS_PREV = 64 ASCII "0" characters
```

`prev_hash` of entry `i > 0` MUST equal `entry_hash` of entry `i-1`. For the genesis, `prev_hash` MUST be `GENESIS_PREV`.

### 3.5 Choose the rule set from the genesis `spec`

Cite: SPEC.md section 8; SPEC.md section 11.1; SPEC.md section 12; SPEC.md section 12.1.

```text
g ← log[0]
if g.spec == "botvow/0.2": verify_v2(log, expected_head)
else if g.spec == "botvow/0.3": verify_v3(log, expected_head)
else: verify_v1(log, expected_head)     # botvow/0.1 rules, sections 1–8
```

Unknown `spec` values MUST be rejected (SPEC.md section 11.1; SPEC.md section 12.1). A 0.1 verifier MUST keep rejecting any `alg` other than `Ed25519` (SPEC.md section 10).

## 4. botvow/0.1 verification

Cite: SPEC.md sections 1–8. Reference: `verify` / `_verify_rules`.

```text
function verify_v1(log, expected_head):
    errors ← []
    if any entry is not an object: record BV-FIELDS and continue carefully

    # Genesis — SPEC.md section 1, section 2, section 4
    g ← log[0]
    if g.type != "genesis" or g.seq != 0 or g.prev_hash != GENESIS_PREV:
        REJECT path (BV-GENESIS)
    parties_raw ← g.content.parties if content is an object else []
    if any party has pq_pubkey or pq_alg:
        record "downgrade" (BV-SPEC)          # hybrid keys in a 0.1 label
    keys ← {}
    for each party p in parties_raw:
        if p is not an object: BV-GENESIS
        if p has a field outside {kid, name, pubkey, kind, platform, agent_card}: BV-GENESIS
        if p.kind (default "bot") not in {bot, agent}: BV-GENESIS
        raw ← base64url_decode(p.pubkey)     # padding optional
        if kid_v1(raw) != p.kid: BV-GENESIS  # SPEC.md section 2
        keys[p.kid] ← Ed25519 public key from raw (32 bytes)
    if fewer than 2 parties loaded: BV-GENESIS
    parties ← set of loaded kids

    prev ← none
    for i, e in enumerate(log):
        # Shape and labels — SPEC.md section 1, section 6
        if set(e.keys) != {spec, chain_id, seq, prev_hash, ts, type, author, content, signatures, entry_hash}:
            BV-FIELDS
        if e.spec != "botvow/0.1": BV-SPEC
        if e.type not in {genesis, proposal, counter, agreement, amendment, termination, seal}: BV-TYPE
        if e.chain_id != g.chain_id: BV-CHAIN-ID
        if e.seq != i: BV-SEQ                         # SPEC.md section 1
        if e.ts does not fullmatch YYYY-MM-DDTHH:MM:SSZ: BV-TS
        if i > 0 and e.prev_hash != prev.entry_hash: BV-CHAIN-HASH
        if entry_hash(e) != e.entry_hash: BV-ENTRY-HASH
        if e.content is not an object: BV-FIELDS
        if e.content has any of {rules, own_rules, exceptions, exception, rules_override, policy_override}:
            BV-RULES                                  # SPEC.md section 6
        if has_float(e): BV-CANON

        # Signatures — SPEC.md section 4, section 5
        msg ← canonical(body(e))                      # UTF-8 bytes
        signed_by ← empty set
        if e.signatures is not a list: BV-FIELDS
        for each signature s:
            if s is not an object with exactly {kid, alg, sig}: BV-SIG
            if s.kid not in keys or s.alg != "Ed25519": BV-SIG-UNKNOWN
            if Ed25519 verify of base64url_decode(s.sig) over msg fails: BV-SIG-ED25519
            else signed_by.add(s.kid)
        if e.author not in signed_by: BV-SIG          # author MUST sign
        if e.type in {genesis, agreement, seal} and signed_by != parties:
            BV-SIG                                    # every party MUST sign

        # Privacy — SPEC.md section 7
        if "summary" in e.content:
            if e.content.consent_to_publish_summary is not true: BV-SUMMARY
            if SHA-256(UTF-8(summary)) hex != e.content.summary_sha256: BV-SUMMARY

        if i > 0 and prev.type == "seal": BV-SEAL     # SPEC.md section 5
        prev ← e

    last ← log[-1]
    if last.type != "seal": BV-SEAL
    else if last.content.entries != len(log) - 1: BV-SEAL
    if expected_head is set and last.entry_hash != expected_head: BV-HEAD
    return VALID if errors is empty else REJECTED
```

Key id for 0.1 (SPEC.md section 2):

```text
kid_v1(raw_ed25519_32_bytes) =
    "ed25519:" + lowercase_hex(SHA-256(raw))[0:16]
```

Public keys and signatures are raw bytes, base64url without padding (SPEC.md section 2; SPEC.md section 4).

Chain order is `seq` and `prev_hash`. `ts` is the author's claim (SPEC.md section 1; SPEC.md section 9). A later `ts` on an earlier entry does not by itself reject the log. Vector `v01-backdated-ts-chain-order` is VALID for that reason.

## 5. botvow/0.2 and botvow/0.3 verification

### 5.1 Hybrid parties and key ids

Cite: SPEC.md section 11.2. The same `bv2:` kid is used for botvow/0.3 (SPEC.md section 12).

```text
KID_V2_TAG = ASCII "botvow/0.2-kid" followed by one 0x00 byte

kid_v2(ed_raw, pq_raw) =
    "bv2:" + lowercase_hex(SHA-256(KID_V2_TAG || ed_raw || pq_raw))[0:32]
```

Each party MUST carry `pubkey` (Ed25519, 32 bytes) and `pq_pubkey` (ML-DSA-87, 2592 bytes), both raw base64url without padding. `pq_alg` MUST be `"ML-DSA-87"`. Allowed party fields: `kid`, `name`, `pubkey`, `pq_alg`, `pq_pubkey`, and optionally `kind`, `platform`, `agent_card`. Recompute the kid from both keys and reject a mismatch.

### 5.2 Hybrid signatures and context strings

Cite: SPEC.md section 11.3; SPEC.md section 11.4; SPEC.md section 12.1.

```text
M = canonical(body(e))                 # same bytes for both algorithms

Ed25519 signature:
    { kid, alg: "Ed25519", sig: base64url(Ed25519.Sign(sk, M)) }     # 64 bytes

ML-DSA-87 signature:
    { kid, alg: "ML-DSA-87",
      sig: base64url(ML-DSA-87.Sign(sk, M, ctx)) }                   # 4627 bytes
    ctx = ASCII bytes "botvow/0.2"   for a botvow/0.2 entry
    ctx = ASCII bytes "botvow/0.3"   for a botvow/0.3 entry
```

Pure ML-DSA (FIPS 204). Hedged or deterministic signing are both valid. The context is part of the signature: a 0.2 signature does not verify over a 0.3 body, and the reverse also fails (SPEC.md section 12.1).

A party counts as having signed only if **both** signatures are present and valid (SPEC.md section 11.4). The same `(kid, alg)` pair MUST NOT appear twice. Signature object order is not significant.

A verifier that cannot check ML-DSA-87 MUST NOT report `VERIFY OK` for a 0.2 or 0.3 receipt (SPEC.md section 11.4; SPEC.md section 12.1).

### 5.3 botvow/0.2 walk

Cite: SPEC.md section 11 (0.2 is 0.1 with the listed changes). Reference: `verify_v2`.

Use the 0.1 walk with these replacements:

- every entry `spec` MUST be `"botvow/0.2"`; a mixed 0.1/0.2 chain is rejected (SPEC.md section 11.1)
- load hybrid parties and `kid_v2`
- `alg` MUST be `Ed25519` or `ML-DSA-87`
- verify Ed25519 over `M`; verify ML-DSA-87 over `M` with context `botvow/0.2`
- author and co-signature checks use the hybrid "counts as signed" definition
- nothing may follow a seal; the last entry MUST be a seal (SPEC.md section 5)

Downgrading a 0.2 receipt to the label `botvow/0.1` is rejected: `spec` is inside `body(e)`, so every signature covers it, and the 0.1 rules also reject `pq_*` party fields and ML-DSA-87 signature objects (SPEC.md section 11.1). Vector `v02-spec-downgraded` exercises that path (`BV-SPEC`).

### 5.4 botvow/0.3 walk

Cite: SPEC.md section 12. Reference: `verify_v3`.

botvow/0.3 is hybrid-only and reuses section 11 with these changes.

**Version.** Every entry `spec` MUST be `"botvow/0.3"`. Mixed 0.1 / 0.2 / 0.3 is rejected. Unknown `spec` is rejected (SPEC.md section 12.1).

**Allowed types.** The 0.1 types plus `revoke` (SPEC.md section 12.2).

**Refs.** Any entry except `revoke` MAY contain `content.refs`, an array (SPEC.md section 12.4). Each item MUST be an object with:

- `type`: non-empty string
- `sha256`: 64 lowercase hex characters
- optionally `id`, `vct`, `media_type`: non-empty strings

No other ref fields. A bad `refs` value is `BV-REFS`. The verifier does not fetch or parse the referenced bytes.

**Revoke entry** (SPEC.md section 12.2):

```text
type MUST be "revoke"
content MUST be exactly { revoked_kid, effect }
revoked_kid MUST be a genesis party and MUST equal author
effect MUST be exactly "from_this_entry_on_this_key_authorises_nothing"
the revoked key MUST sign with both algorithms
no other party signs that entry
```

`revoked_kid` and `effect` on a non-revoke entry are rejected.

**Revocation effect.** Walk the log in `seq` order. After a valid revoke, add `author` to the revoked set. Any later entry that carries a signature whose `kid` is already revoked MUST be rejected. One of the two algorithms is enough to count as signed by that key for this rejection. Do **not** use `ts` to decide which entry is later (SPEC.md section 12.2). A second revoke for the same key is a later entry signed by that key and MUST be rejected.

**Seal and completeness** (SPEC.md section 12.3):

- exactly one `seal`
- `seal.content.entries` equals the number of entries before the seal, not counting later revoke entries
- only `revoke` may follow the seal
- a log that ends on the seal, or on a revoke, is complete
- a log that ends on any other type is truncated

**Truncation versus a published head** (SPEC.md section 12.5):

- a copy that stops at the seal still verifies on its own
- `verify --head` with the head of the longer log that includes the revoke reports a mismatch on the shorter copy
- vector `v03-truncated-before-revoke-no-head` is VALID without `--head`
- vector `v03-truncated-copy-head-mismatch` is REJECTED with `--head` (`BV-HEAD`)

ML-DSA context for every 0.3 signature is the ASCII bytes `botvow/0.3`.

## 6. check-mandate

Cite: SPEC.md section 12.6 points to the purchase-mandate profile. The profile does not change botvow/0.3. The check rules below are the ones in reference `check_mandate` / `mandate_rule_errors`. The published object shapes are in [`schemas/purchase-mandate.schema.json`](../schemas/purchase-mandate.schema.json) and [`docs/purchase-mandates.md`](purchase-mandates.md).

```text
function check_mandate(receipts):
    # receipts is one log, or a list of logs
    errors ← []
    for each receipt:
        errors.extend(verify(receipt))          # full receipt verification first
    errors.extend(mandate_rule_errors(receipts))
    return VALID / MANDATE OK if errors is empty else REJECTED
```

A cancelled mandate can be checked from the mandate receipt alone.

### 6.1 Collect profile objects

Walk every entry `content`:

- `purchase_mandate` on an agreement
- `purchase_result` on an agreement
- `purchase_mandate_cancel` only on a `termination` entry

Reject nested own-rules keys (`BV-RULES`) and card-secret field names `pan`, `cvv`, `cvc`, `card_number`, `primary_account_number`, `account_number` (`BV-MANDATE-SECRET`).

### 6.2 Mandate shape

`purchase_mandate.profile` MUST be `botvow-purchase-mandate/0.1`.

| Field | Rule | Code |
|---|---|---|
| `mandate_id` | non-empty string | `BV-MANDATE-SHAPE` |
| `max_amount_minor` | integer ≥ 0; a float is rejected | `BV-MANDATE-FLOAT` / `BV-MANDATE-SHAPE` |
| `currency` | 3-letter ISO 4217 (`[A-Z]{3}`) | `BV-MANDATE-SHAPE` |
| `merchant_allowlist` / `mcc_allowlist` | at least one present; each a non-empty list of non-empty strings; no `*` in any entry | `BV-MANDATE-WILDCARD` / `BV-MANDATE-SHAPE` |
| `not_before`, `expires` | `YYYY-MM-DDTHH:MM:SSZ`; `not_before` MUST NOT be after `expires` | `BV-MANDATE-SHAPE` |
| `purpose` | non-empty string, length ≤ 200 | `BV-MANDATE-SHAPE` |
| `payment_instrument` | exactly `{provider, kind, ref_sha256}`; `ref_sha256` is 64 lowercase hex | `BV-MANDATE-SHAPE` |
| `max_purchases` | integer ≥ 1 | `BV-MANDATE-SHAPE` |
| refs | agreement MUST carry `botvow.purchase_mandate`; Stripe shared-payment-token instruments also need `stripe.shared_payment_token` matching `ref_sha256`; otherwise `ref_sha256` MUST appear in some `content.refs` item | `BV-MANDATE-REF` |

Duplicate `mandate_id` values are rejected (`BV-MANDATE-MISSING`).

### 6.3 Result checks

`purchase_result.profile` MUST be `botvow-purchase-result/0.1`. Link the result to a mandate by both `mandate_id` and `mandate_entry_hash` (the mandate agreement `entry_hash`). Then:

- `amount_minor` MUST be an integer ≥ 0 and MUST be ≤ `max_amount_minor` (`BV-MANDATE-OVER-LIMIT`)
- `currency` MUST equal the mandate currency (`BV-MANDATE-CURRENCY`)
- if the mandate has `merchant_allowlist`, `merchant` MUST be in that list (`BV-MANDATE-MERCHANT`)
- if the mandate has `mcc_allowlist`, `mcc` MUST be in that list (`BV-MANDATE-MCC`)
- `purchased_at` MUST be RFC 3339 UTC `…Z` and MUST lie in `[not_before, expires]` (`BV-MANDATE-WINDOW`)
- `status` MUST be one of `captured`, `declined`, `refunded`, `failed` (`BV-MANDATE-SHAPE`)
- the result agreement MUST carry refs `botvow.purchase_mandate` (matching `mandate_entry_hash`) and `payment.receipt` (`BV-MANDATE-REF`)

`captured` and `refunded` count toward `max_purchases`. `declined` and `failed` do not (`BV-MANDATE-COUNT`). A result outside the merchant, category, amount, currency or time window is still a violation when the status is `declined` or `failed`. Vector `mandate-declined-out-of-bounds` is REJECTED for the amount, not for the status.

Compare the UTC timestamps as strings of that exact form.

### 6.4 Cancellation

A `termination` with `purchase_mandate_cancel` `{mandate_id, mandate_entry_hash}` marks that mandate cancelled when both fields match. `check-mandate` then rejects with `mandate … is cancelled` (`BV-MANDATE-CANCELLED`).

### 6.5 Floats on a mandate receipt

A floating-point `amount_minor` fails receipt verification (`BV-CANON`, SPEC.md section 3) and also fails the mandate integer rule (`BV-MANDATE-FLOAT`). `check-mandate` reports both; the first reference code on `mandate-float-amount` is `BV-CANON`.

## 7. Common pitfalls

**JCS numbers.** Reject `1.0`, `1e2` and any fraction. Do not canonicalise a float by writing `1`. Integers outside the IEEE-754 safe range are a separate JCS concern; the published receipts use ordinary integers. JSON `-0` canonicalises to `0` in the reference serializer.

**JCS strings and keys.** Sort keys by UTF-16 code units. U+1F600 sorts before U+E000. Do not sort by Unicode code point. Do not NFC-normalise: NFC `é` and NFD `e` + combining acute are different keys. Write non-ASCII as UTF-8. Escape `"`, `\`, and C0 controls; leave `/` unescaped. Array order is preserved.

**Duplicate names.** SPEC.md section 3: if the input text repeats an object name, the last value is kept. Hash the parsed value, not the raw file bytes.

**base64 versus base64url.** Public keys and signatures use base64url (`-` and `_`) without padding. Standard base64 (`+` and `/`) will not decode to the same bytes. Decoders SHOULD accept missing padding (the reference decoder restores it).

**Key id derivation.** 0.1 hashes the raw 32-byte Ed25519 public key, not the base64 text, and keeps 16 hex characters after `ed25519:`. Hybrid kids hash the domain tag `botvow/0.2-kid`, a `0x00` byte, the 32-byte Ed25519 key, then the 2592-byte ML-DSA-87 key, and keep 32 hex characters after `bv2:`. Hashing the base64 strings, omitting the tag or the `0x00`, or swapping the key order produces a different kid.

**Signature over what bytes.** Sign and verify `canonical(body(e))`, the UTF-8 canonical JSON of the entry without `signatures` and without `entry_hash`. Do not sign `entry_hash`. Do not sign the pretty-printed file. `entry_hash` is SHA-256 of the canonical entry **with** signatures and **without** `entry_hash`.

**ML-DSA context.** Pass the context as the ASCII bytes of the spec string. An empty context, a UTF-16 context, or the other version's context fails verification. Context `botvow/0.2` is wrong for a 0.3 entry.

**Hybrid half-signatures.** One valid Ed25519 signature without the matching ML-DSA-87 signature (or the reverse) is not a signature. Vector `v03-invalid-hybrid-signature` is REJECTED (`BV-SIG`).

**`ts` is not chain order.** Do not sort entries by `ts`. Do not treat a backdated `ts` as a broken chain. Revocation uses `seq` and `prev_hash` (SPEC.md section 12.2).

**`--head`.** When `check.py` passes `--head HEX`, compare HEX with the last `entry_hash` of the file you were given. A truncated copy can be VALID without `--head` and REJECTED with `--head`.

**Unknown algorithms and versions.** Reject them. Do not skip an unknown `alg` and still report VALID.

## 8. Rule → SPEC section → vectors → BV code

Every one of the 38 ids in [`conformance/manifest.json`](../conformance/manifest.json) appears at least once. For a REJECTED vector, the BV code is the first code the Python reference maps from its reason list. A VALID vector has no BV code.

| Rule | SPEC section | Vector id(s) | BV code |
|---|---|---|---|
| Valid sealed botvow/0.1 receipt | SPEC.md section 8 | `v01-valid-sealed` | — |
| Chain order is `seq` and `prev_hash`, not `ts` | SPEC.md section 1, SPEC.md section 4 | `v01-backdated-ts-chain-order` | — |
| Own rules or exceptions in `content` | SPEC.md section 6 | `v01-forbidden-own-rules`, `v02-forbidden-rules`, `v03-forbidden-policy-override` | `BV-RULES` |
| Missing co-signature / author did not sign | SPEC.md section 5 | `v01-missing-cosignature`, `v02-missing-cosignature` | `BV-SIG` |
| Invalid Ed25519 signature | SPEC.md section 4 | `v01-invalid-signature` | `BV-SIG-ED25519` |
| Tampered `prev_hash` | SPEC.md section 4 | `v01-tampered-prev-hash`, `v03-tampered-prev-hash` | `BV-CHAIN-HASH` |
| Tampered content / `entry_hash` mismatch | SPEC.md section 4 | `v01-tampered-content`, `v02-tampered-content`, `v03-tampered-content` | `BV-ENTRY-HASH` |
| Valid sealed botvow/0.2 hybrid receipt | SPEC.md section 11, SPEC.md section 11.4 | `v02-valid-sealed` | — |
| 0.2 receipt relabelled botvow/0.1 | SPEC.md section 11.1 | `v02-spec-downgraded` | `BV-SPEC` |
| Mixed `spec` in a 0.2 chain | SPEC.md section 11.1 | `v02-mixed-spec` | `BV-SPEC` |
| Valid sealed botvow/0.3 receipt with `content.refs` | SPEC.md section 12, SPEC.md section 12.4 | `v03-valid-sealed-refs` | — |
| Valid revoke after seal | SPEC.md section 12.2, SPEC.md section 12.3 | `v03-revoke-after-seal` | — |
| Later entry signed by a revoked key | SPEC.md section 12.2 | `v03-revoked-key-later-entry` | `BV-REVOKE` |
| Revoke names another party's key | SPEC.md section 12.2 | `v03-revoke-signed-by-other-party` | `BV-REVOKE` |
| Non-revoke entry after the seal | SPEC.md section 12.3 | `v03-non-revoke-after-seal` | `BV-SEAL` |
| Backdated `ts` after revoke still loses to chain position | SPEC.md section 12.2 | `v03-backdated-entry-after-revoke` | `BV-REVOKE` |
| Entry before revoke still counts when its `ts` is later | SPEC.md section 12.2 | `v03-later-ts-before-revoke` | — |
| Mixed `spec` in a 0.3 chain | SPEC.md section 12.1 | `v03-mixed-spec` | `BV-SPEC` |
| 0.3 receipt relabelled botvow/0.2 (signatures cover `spec`; 0.2 context fails) | SPEC.md section 12.1 | `v03-spec-downgraded` | `BV-SIG-ED25519` |
| Truncated copy with published `--head` of the longer log | SPEC.md section 8, SPEC.md section 12.5 | `v03-truncated-copy-head-mismatch` | `BV-HEAD` |
| Same truncated copy without `--head` | SPEC.md section 12.3, SPEC.md section 12.5 | `v03-truncated-before-revoke-no-head` | — |
| Hybrid signer missing the ML-DSA-87 half | SPEC.md section 11.4, SPEC.md section 12 | `v03-invalid-hybrid-signature` | `BV-SIG` |
| Valid mandate and purchase result | SPEC.md section 12.6 | `mandate-valid` | — |
| Amount over `max_amount_minor` | SPEC.md section 12.6 | `mandate-over-limit`, `mandate-declined-out-of-bounds` | `BV-MANDATE-OVER-LIMIT` |
| Currency mismatch | SPEC.md section 12.6 | `mandate-wrong-currency` | `BV-MANDATE-CURRENCY` |
| Merchant not in allowlist | SPEC.md section 12.6 | `mandate-disallowed-merchant` | `BV-MANDATE-MERCHANT` |
| MCC not in allowlist | SPEC.md section 12.6 | `mandate-disallowed-mcc` | `BV-MANDATE-MCC` |
| Wildcard in `merchant_allowlist` | SPEC.md section 12.6 | `mandate-wildcard-allowlist` | `BV-MANDATE-WILDCARD` |
| `purchased_at` outside the window | SPEC.md section 12.6 | `mandate-outside-window` | `BV-MANDATE-WINDOW` |
| Cancelled mandate | SPEC.md section 12.6 | `mandate-cancelled` | `BV-MANDATE-CANCELLED` |
| Floating-point amount | SPEC.md section 3, SPEC.md section 12.6 | `mandate-float-amount` | `BV-CANON` |

The 38 ids, listed so a reader can tick them off:

`v01-valid-sealed`, `v01-forbidden-own-rules`, `v01-missing-cosignature`, `v01-invalid-signature`, `v01-backdated-ts-chain-order`, `v01-tampered-prev-hash`, `v01-tampered-content`, `v02-valid-sealed`, `v02-forbidden-rules`, `v02-missing-cosignature`, `v02-spec-downgraded`, `v02-mixed-spec`, `v02-tampered-content`, `v03-valid-sealed-refs`, `v03-revoke-after-seal`, `v03-revoked-key-later-entry`, `v03-revoke-signed-by-other-party`, `v03-non-revoke-after-seal`, `v03-backdated-entry-after-revoke`, `v03-later-ts-before-revoke`, `v03-tampered-prev-hash`, `v03-tampered-content`, `v03-mixed-spec`, `v03-spec-downgraded`, `v03-truncated-copy-head-mismatch`, `v03-truncated-before-revoke-no-head`, `v03-forbidden-policy-override`, `v03-invalid-hybrid-signature`, `mandate-valid`, `mandate-over-limit`, `mandate-wrong-currency`, `mandate-disallowed-merchant`, `mandate-disallowed-mcc`, `mandate-wildcard-allowlist`, `mandate-outside-window`, `mandate-cancelled`, `mandate-float-amount`, `mandate-declined-out-of-bounds`.

## 9. Library pointers by language

These are pointers to public specifications and to kinds of library an implementer may already know. They are not a ranking, and they are not a statement that any library is complete for BotVow. Check each library's own documentation for Ed25519, SHA-256, RFC 8785, base64url, and ML-DSA-87 with a context string.

| Need | Public specification |
|---|---|
| Canonical JSON | [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) (BotVow uses the subset in SPEC.md section 3) |
| Ed25519 | [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032) |
| SHA-256 | [FIPS 180-4](https://csrc.nist.gov/publications/detail/fips/180/4/final) |
| ML-DSA-87 | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) |
| base64url | [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648) §5 |

| Language | Places implementers often look (stdlib or widely packaged crypto / JSON) |
|---|---|
| Python | `hashlib`, `json`, `base64`; the `cryptography` package for Ed25519 and, in recent releases, ML-DSA-87 |
| JavaScript / TypeScript | Web Crypto; Node.js `crypto`; packages that implement RFC 8785 and ML-DSA |
| Go | `crypto/ed25519`, `crypto/sha256`, `encoding/base64`, `encoding/json`; ML-DSA support depends on the Go release |
| Rust | crates that provide SHA-256, Ed25519, base64url, a JCS serializer, and ML-DSA-87 |
| Java / Kotlin | `java.security` / Bouncy Castle for Ed25519 and SHA-256; a JCS library; an ML-DSA provider |
| C / C++ | OpenSSL or libsodium for Ed25519 and SHA-256; a JCS serializer; an ML-DSA implementation |
| C# | `System.Security.Cryptography`; a JCS library; an ML-DSA provider |
| Ruby | `openssl`, `digest`; a JCS gem; an ML-DSA binding |

This repository already contains independent verifiers in Python (`tools/botvow.py`), JavaScript (`js/botvow.mjs`), Go (`go/botvow`) and Rust (`rust/botvow`). A challenge entry MUST live outside `Santiago1971/*`. Reading those trees is allowed; copying them into the challenge repository is a choice for the entrant and the entry licence.

Until the Board of 14 January 2027, or until an external challenge entry, this repository does not add new languages, adapters or examples. An outside verifier for the challenge is the intended next implementation.

## 10. What this guide does not cover

- Creating or signing receipts
- Trust stores (`--trusted-keys`)
- RFC 3161 sidecars (SPEC.md section 13)
- MCP, A2A, or payment rails

Those surfaces are outside the 38-vector challenge score.
