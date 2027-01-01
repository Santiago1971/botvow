# BotVow verification error codes

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. This document is CC BY 4.0 (see LICENSE-docs).

When `botvow verify`, MCP `verify_vow`, or `python3 docs/challenge/check.py` rejects a receipt, the Python tools print a stable code, the original reason, and a one-line fix hint:

```text
REJECTED
 - error [BV-CHAIN-HASH]: entry 2 (agreement): prev_hash does not match hash of entry 1 (broken chain). Hint: the receipt was edited or entries were reordered; re-export the original log. See docs/errors.md#bv-chain-hash
```

`--json` keeps the existing fields and adds `code` (and `codes` for every reason). Exit codes are unchanged: 0 is `VERIFY OK` / `MANDATE OK`, 1 is `REJECTED`.

These codes are shared by the Python, Node, Go and Rust verifiers. They do not change botvow/0.1, botvow/0.2 or botvow/0.3 verification outcomes. Commands below read files under `conformance/vectors/` and do not write that directory.

Reproduce a rejection from the repository root:

<!-- doc-test reject -->
```bash
python3 tools/botvow.py verify conformance/vectors/v01-tampered-prev-hash.json
```

## BV-JSON

**Meaning.** The input is empty, not UTF-8, nested too deeply, or not valid JSON.

**Typical cause.** A truncated download, a pretty-printer that wrote comments, or a file that is not JSON.

**Fix.** Save a UTF-8 JSON array of receipt entries and retry `botvow verify`.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 -c "from pathlib import Path; Path('/tmp/botvow-bad.json').write_text('{not json', encoding='utf-8')"
python3 tools/botvow.py verify /tmp/botvow-bad.json
```

## BV-FILE

**Meaning.** The receipt path is missing, unreadable, or `verify` was called with no file.

**Typical cause.** A wrong path, or a directory with no `.json` receipts.

**Fix.** Pass an existing receipt JSON path.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py verify /tmp/botvow-no-such-receipt.json
```

## BV-CLI

**Meaning.** `verify` was invoked with flags that do not apply.

**Typical cause.** `--head` together with a directory or several files.

**Fix.** Use `--head` only with a single receipt file.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py verify conformance/vectors/v01-valid-sealed.json conformance/vectors/v01-tampered-content.json --head 00
```

## BV-CRYPTO

**Meaning.** The Python `cryptography` package is missing, or ML-DSA-87 is unavailable for a hybrid receipt.

**Typical cause.** A bare interpreter without `pip install botvow` or `pip install "botvow[pq]"`.

**Fix.** Install `cryptography` for botvow/0.1, or `botvow[pq]` (`cryptography>=48`) for botvow/0.2 and botvow/0.3.

**Reproduce.** Run `botvow verify` in an environment where `cryptography` cannot be imported.

## BV-EMPTY

**Meaning.** The JSON value is not a non-empty receipt log.

**Typical cause.** `[]`, `{}`, or a wrapper object instead of the entry array.

**Fix.** Verify the original JSON array written by `botvow create`.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 -c "from pathlib import Path; Path('/tmp/botvow-empty.json').write_text('[]', encoding='utf-8')"
python3 tools/botvow.py verify /tmp/botvow-empty.json
```

## BV-MALFORMED

**Meaning.** The receipt could not be walked as a BotVow log.

**Typical cause.** A non-object entry, or JSON that triggers a type error while verifying.

**Fix.** Re-export the original receipt; do not wrap or rewrite the JSON structure.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 -c "from pathlib import Path; Path('/tmp/botvow-malformed.json').write_text('[1]', encoding='utf-8')"
python3 tools/botvow.py verify /tmp/botvow-malformed.json
```

## BV-PRIVKEY

**Meaning.** The JSON contains a `privkey` or `pq_privkey` field.

**Typical cause.** A `.key.json` file was passed to `verify`, or a private key was copied into the receipt.

**Fix.** Remove private key fields. A receipt holds public keys only.

**Reproduce.** Copy a public receipt, add a dummy `privkey` field, and run `botvow verify` on that copy. Never use a real private key.

## BV-GENESIS

**Meaning.** Entry 0 is not a valid genesis, or a party key, kid, kind or `pq_alg` is invalid.

**Typical cause.** A truncated log, a swapped public key, or fewer than two parties.

**Fix.** Keep the original genesis with at least two parties whose kid matches the public keys.

**Reproduce.** Edit `conformance/vectors/v01-valid-sealed.json` so entry 0 is not `genesis`, then verify the copy.

## BV-FIELDS

**Meaning.** An entry has extra or missing fields, or `content` / `signatures` have the wrong type.

**Typical cause.** A hand-edited receipt or an exporter that added keys.

**Fix.** Restore the exact BotVow entry fields.

**Reproduce.** Add an extra top-level key to an entry in a copy of `conformance/vectors/v01-valid-sealed.json` and verify the copy.

## BV-SPEC

**Meaning.** The spec label is unknown, mixed across entries, or a hybrid receipt was relabelled as an older spec.

**Typical cause.** Editing `spec` without rewriting keys and signatures.

**Fix.** Keep every entry on the original spec.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py verify conformance/vectors/v02-spec-downgraded.json
python3 tools/botvow.py verify conformance/vectors/v02-mixed-spec.json
python3 tools/botvow.py verify conformance/vectors/v03-mixed-spec.json
python3 tools/botvow.py verify conformance/vectors/v03-spec-downgraded.json
```

`v03-spec-downgraded` fails hybrid signature checks after the relabel; the printed code is then `BV-SIG-MLDSA` or `BV-SIG-ED25519`.

## BV-TYPE

**Meaning.** An entry type is not allowed by the BotVow rules.

**Typical cause.** A custom type such as `custom` or `agent_custom_commitment`.

**Fix.** Use only the documented entry types for that spec.

**Reproduce.** Change an entry `type` in a copy of a valid vector and verify the copy.

## BV-SEQ

**Meaning.** An entry `seq` does not match its position in the log.

**Typical cause.** A deleted or reordered entry.

**Fix.** Restore the original order.

**Reproduce.** Swap two entries in a copy of `conformance/vectors/v01-valid-sealed.json` and verify the copy.

## BV-CHAIN-ID

**Meaning.** An entry `chain_id` does not match genesis.

**Typical cause.** Entries from two receipts were spliced together.

**Fix.** Keep one chain per receipt file.

**Reproduce.** Change `chain_id` on a later entry in a copy of a valid vector and verify the copy.

## BV-CHAIN-HASH

**Meaning.** `prev_hash` does not match the previous `entry_hash`.

**Typical cause.** The receipt was edited or entries were reordered.

**Fix.** Re-export the original log.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py verify conformance/vectors/v01-tampered-prev-hash.json
python3 tools/botvow.py verify conformance/vectors/v03-tampered-prev-hash.json
```

## BV-ENTRY-HASH

**Meaning.** `entry_hash` does not match the canonical entry content.

**Typical cause.** Content was changed after signing.

**Fix.** Restore the original bytes, or have both parties sign a new receipt.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py verify conformance/vectors/v01-tampered-content.json
python3 tools/botvow.py verify conformance/vectors/v02-tampered-content.json
python3 tools/botvow.py verify conformance/vectors/v03-tampered-content.json
```

## BV-TS

**Meaning.** An entry timestamp is not RFC 3339 UTC ending in `Z`.

**Typical cause.** A local time, a space instead of `T`, or a missing `Z`.

**Fix.** Write `ts` as `YYYY-MM-DDTHH:MM:SSZ`.

**Reproduce.** Change `ts` on a copy of a valid vector to `2026-12-31 00:00:00` and verify the copy.

## BV-CANON

**Meaning.** The entry cannot be canonicalised, often because it contains a floating-point number.

**Typical cause.** A JSON number such as `1.5` in content.

**Fix.** Use integers and strings only.

**Reproduce.** Put a float in a copy of a valid receipt and verify the copy. Mandate float amounts are `BV-MANDATE-FLOAT`.

## BV-RULES

**Meaning.** Content contains own-rules or exception keys (`rules`, `own_rules`, `exceptions`, `policy_override`, and the other forbidden names).

**Typical cause.** An agent added platform-specific rules to the receipt.

**Fix.** Remove those keys. Every party follows the same BotVow rules.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py verify conformance/vectors/v01-forbidden-own-rules.json
python3 tools/botvow.py verify conformance/vectors/v02-forbidden-rules.json
python3 tools/botvow.py verify conformance/vectors/v03-forbidden-policy-override.json
```

## BV-SIG-ED25519

**Meaning.** An Ed25519 signature does not verify.

**Typical cause.** Signed bytes changed, or the signature was edited.

**Fix.** Restore the original receipt.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py verify conformance/vectors/v01-invalid-signature.json
```

## BV-SIG-MLDSA

**Meaning.** An ML-DSA-87 signature does not verify.

**Typical cause.** Hybrid signed bytes changed, the ML-DSA context string is wrong, or a botvow/0.3 receipt was relabelled botvow/0.2.

**Fix.** Restore the original hybrid receipt. Both Ed25519 and ML-DSA-87 must verify.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py verify conformance/vectors/v03-spec-downgraded.json
```

## BV-SIG-UNKNOWN

**Meaning.** A signature names an unknown key or algorithm.

**Typical cause.** A third-party kid, or ML-DSA-87 on a botvow/0.1 receipt.

**Fix.** Sign only with genesis party keys and the algorithms allowed by that spec.

**Reproduce.** Change `alg` on a botvow/0.1 signature in a copy of `conformance/vectors/v01-valid-sealed.json` and verify the copy.

## BV-SIG

**Meaning.** A required signature is missing, duplicated, or only half of the hybrid pair is present. Also covers `author did not sign` and `needs signatures of ALL parties`.

**Typical cause.** One party has not signed, or a hybrid signer omitted Ed25519 or ML-DSA-87.

**Fix.** Collect every required signature. Hybrid receipts need both algorithms from each signer.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py verify conformance/vectors/v01-missing-cosignature.json
python3 tools/botvow.py verify conformance/vectors/v02-missing-cosignature.json
python3 tools/botvow.py verify conformance/vectors/v03-invalid-hybrid-signature.json
```

## BV-SEAL

**Meaning.** The log is truncated, unsealed, the seal entry count is wrong, or an illegal entry follows the seal.

**Typical cause.** A partial copy, or a non-revoke entry appended after the seal.

**Fix.** Use the complete sealed receipt. On botvow/0.3 only a revoke may follow the seal.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py verify conformance/vectors/v03-non-revoke-after-seal.json
```

## BV-HEAD

**Meaning.** The last `entry_hash` does not match the published `--head` value.

**Typical cause.** A truncated copy, or the wrong head hash.

**Fix.** Use the full log that produced that head, or check the published head hash.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py verify conformance/vectors/v03-truncated-copy.json --head 20db5f05871771763f161bc2dbdc4729bd6477a9b13cb76f2ceb76092dc6be0e
```

## BV-SUMMARY

**Meaning.** A summary is present without `consent_to_publish_summary: true`, or `summary_sha256` does not match.

**Typical cause.** A summary was added after signing, or consent was left false.

**Fix.** Set consent on both parties, or omit the summary.

**Reproduce.** Add a `summary` without consent to a copy of a valid vector and verify the copy.

## BV-REFS

**Meaning.** `content.refs` is not a well-formed botvow/0.3 hash-ref list.

**Typical cause.** A missing `type` or `sha256`, extra fields, or a non-array `refs`.

**Fix.** Each ref needs `type` and a 64-character lowercase `sha256`.

**Reproduce.** Break `refs` on a copy of `conformance/vectors/v03-valid-sealed-refs.json` and verify the copy.

## BV-REVOKE

**Meaning.** A botvow/0.3 revoke entry is malformed, signed by the wrong party, or a later entry is signed by a revoked key.

**Typical cause.** The other party signed the revoke, or the revoked key signed again after revoke.

**Fix.** Only the revoked key may sign its revoke. After revoke that key authorises nothing.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py verify conformance/vectors/v03-revoked-key-later-entry.json
python3 tools/botvow.py verify conformance/vectors/v03-revoke-signed-by-other-party.json
python3 tools/botvow.py verify conformance/vectors/v03-backdated-entry-after-revoke.json
```

## BV-TRUST-UNKNOWN-KEY

**Meaning.** A genesis signer is not in the `--trusted-keys` store. JSON `error` stays `untrusted_key`.

**Typical cause.** The trust store pins a different key or fingerprint.

**Fix.** Add that party's public key or fingerprint to the trust store, or omit `--trusted-keys`.

**Reproduce.** Verify a valid receipt with `--trusted-keys` pointing at a store that does not list its genesis parties.

## BV-TRUST-NOT-YET-VALID

**Meaning.** A receipt timestamp is before the trust-store `not_before` of a matching key. JSON `error` stays `key_not_yet_valid`.

**Typical cause.** The key window starts after this receipt.

**Fix.** Wait until `not_before`, or pin a key whose window covers this receipt.

**Reproduce.** Use a trust-store entry with `not_before` after the receipt timestamps. See `tests/trust_store_vectors.json`.

## BV-TRUST-EXPIRED

**Meaning.** A receipt timestamp is after the trust-store `not_after` of a matching key. JSON `error` stays `key_expired`.

**Typical cause.** The key window ended before this receipt.

**Fix.** Rotate to a current key, or widen `not_after` if this historical receipt should still pass policy.

**Reproduce.** Use a trust-store entry with `not_after` before the receipt timestamps.

## BV-TRUST-REVOKED

**Meaning.** A matching trust-store key is revoked at this receipt timestamp. JSON `error` stays `key_revoked`. This is trust-store policy, separate from a botvow/0.3 `revoke` entry (`BV-REVOKE`).

**Typical cause.** `revoked: true`, or `revoked_at` at or before the receipt timestamp.

**Fix.** Receipts at or after `revoked_at` fail policy; earlier receipts stay auditable.

**Reproduce.** Use a trust-store entry with `revoked_at` at or before the receipt timestamps.

## BV-TRUST-STORE

**Meaning.** The `--trusted-keys` file or directory could not be loaded.

**Typical cause.** A missing path, or unparseable `not_before` / `not_after` / `revoked_at` metadata.

**Fix.** Pass a JSON trust store or a directory of public-key files with ISO-8601 UTC timestamps.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py verify conformance/vectors/v01-valid-sealed.json --trusted-keys /tmp/botvow-no-such-trust.json
```

## BV-MANDATE-SHAPE

**Meaning.** A purchase mandate, result or cancel object is missing required fields or has the wrong types.

**Typical cause.** A missing `mandate_id`, a non-integer amount, or a bad profile name.

**Fix.** Use integer minor units, ISO 4217 currency, RFC 3339 UTC times, and the documented profile names.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py check-mandate conformance/vectors/mandate-float-amount.json conformance/vectors/mandate-result-float-amount.json
```

That vector also reports `BV-MANDATE-FLOAT` and a receipt canonical-form error.

## BV-MANDATE-OVER-LIMIT

**Meaning.** The purchase amount is greater than `max_amount_minor`. Declined attempts are still judged.

**Typical cause.** `amount_minor` 6000 against a cap of 5000.

**Fix.** Keep `amount_minor` at or below the mandate cap.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py check-mandate conformance/vectors/mandate-over-limit.json conformance/vectors/mandate-result-over-limit.json
python3 tools/botvow.py check-mandate conformance/vectors/mandate-declined-out-of-bounds.json conformance/vectors/mandate-result-declined-out-of-bounds.json
```

## BV-MANDATE-CURRENCY

**Meaning.** The purchase currency does not match the mandate currency.

**Typical cause.** USD on the result and EUR on the mandate.

**Fix.** Use the same 3-letter ISO 4217 code on both receipts.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py check-mandate conformance/vectors/mandate-wrong-currency.json conformance/vectors/mandate-result-wrong-currency.json
```

## BV-MANDATE-MERCHANT

**Meaning.** The merchant is not in `merchant_allowlist`.

**Typical cause.** A merchant that was never listed.

**Fix.** Purchase only from a listed merchant.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py check-mandate conformance/vectors/mandate-disallowed-merchant.json conformance/vectors/mandate-result-disallowed-merchant.json
```

## BV-MANDATE-MCC

**Meaning.** The MCC is not in `mcc_allowlist`.

**Typical cause.** An MCC that was never listed.

**Fix.** Use an MCC listed on the mandate.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py check-mandate conformance/vectors/mandate-disallowed-mcc.json conformance/vectors/mandate-result-disallowed-mcc.json
```

## BV-MANDATE-WINDOW

**Meaning.** `purchased_at` is outside the mandate `not_before` / `expires` window.

**Typical cause.** A purchase after `expires`.

**Fix.** Purchase inside the signed window, or issue a new mandate.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py check-mandate conformance/vectors/mandate-outside-window.json conformance/vectors/mandate-result-outside-window.json
```

## BV-MANDATE-CANCELLED

**Meaning.** The mandate was cancelled by a termination entry.

**Typical cause.** `check-mandate` on a cancelled mandate receipt.

**Fix.** Create a new mandate. A cancelled mandate cannot authorise a purchase.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py check-mandate conformance/vectors/mandate-cancelled.json
```

## BV-MANDATE-FLOAT

**Meaning.** A mandate or result amount is a floating-point number.

**Typical cause.** JSON such as `12.5` instead of integer minor units.

**Fix.** Pass integer minor units.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py check-mandate conformance/vectors/mandate-float-amount.json conformance/vectors/mandate-result-float-amount.json
```

## BV-MANDATE-WILDCARD

**Meaning.** An allowlist entry contains a wildcard.

**Typical cause.** `merchant_allowlist` includes `*`.

**Fix.** List exact merchant or MCC strings.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py check-mandate conformance/vectors/mandate-wildcard-allowlist.json conformance/vectors/mandate-result-wildcard-allowlist.json
```

## BV-MANDATE-MISSING

**Meaning.** `check-mandate` could not find a matching mandate, result, or `mandate_id`.

**Typical cause.** Only the result receipt was passed, or `mandate_id` / `mandate_entry_hash` do not match.

**Fix.** Pass the mandate receipt and the matching purchase-result receipt.

**Reproduce.**

<!-- doc-test reject -->
```bash
python3 tools/botvow.py check-mandate conformance/vectors/mandate-result-valid.json
```

## BV-MANDATE-REF

**Meaning.** A required purchase hash ref is missing or does not match.

**Typical cause.** The result entry lacks `botvow.purchase_mandate` or `payment.receipt`.

**Fix.** Store those refs with the matching SHA-256.

**Reproduce.** Remove a required ref from a copy of a valid mandate result and run `check-mandate`.

## BV-MANDATE-SECRET

**Meaning.** A purchase object contains a card secret field (`pan`, `cvv`, `card_number`, and the other forbidden names).

**Typical cause.** A payment token or card number was copied into the mandate.

**Fix.** Store only a salted SHA-256 of the payment instrument.

**Reproduce.** Add a dummy `pan` field to a copy of a mandate object. Never use a real card number.

## BV-MANDATE-COUNT

**Meaning.** Counted purchases (`captured` and `refunded`) exceed `max_purchases`.

**Typical cause.** More counted results than the mandate allows.

**Fix.** Stop after `max_purchases` counted results.

**Reproduce.** Check a mandate with `max_purchases` 1 against two captured results.

## BV-REJECTED

**Meaning.** Verification failed for a reason that has no more specific code.

**Typical cause.** A new reason string that is not yet in the table.

**Fix.** Read the original reason text. File an issue if a reachable verifier path prints this code.

**Reproduce.** Not used by the 38 conformance vectors when the mapping is complete.
