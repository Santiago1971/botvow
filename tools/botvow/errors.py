# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Stable verification error codes and one-line fix hints.

The reference verifier still returns the historical reason strings. This
module maps those strings to documented codes for CLI, MCP and docs.
Receipt wire formats and VALID/REJECTED outcomes are unchanged.
"""
from __future__ import annotations

import re
from typing import Any

DOC_PATH = "docs/errors.md"

# Ordered: first matching rule wins. Patterns are searched in the original
# reason text so existing callers that look for a substring keep working.
_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("BV-PRIVKEY", re.compile(r"private key field|private key in receipt", re.I)),
    ("BV-JSON", re.compile(r"malformed JSON|empty input|invalid UTF-8", re.I)),
    ("BV-CRYPTO", re.compile(r"needs the Python package 'cryptography'|needs ML-DSA-87|cryptography>=", re.I)),
    ("BV-TRUST-STORE", re.compile(r"trusted-keys path|trust store ", re.I)),
    ("BV-TRUST-UNKNOWN-KEY", re.compile(r"\buntrusted_key\b")),
    ("BV-TRUST-NOT-YET-VALID", re.compile(r"\bkey_not_yet_valid\b")),
    ("BV-TRUST-EXPIRED", re.compile(r"\bkey_expired\b")),
    ("BV-TRUST-REVOKED", re.compile(r"\bkey_revoked\b")),
    ("BV-FILE", re.compile(
        r": not found|: cannot read|no \.json receipts|verify needs a receipt file|"
        r"no receipt files to verify|provide receipt_path or receipt|provide mandate_path or mandate",
        re.I,
    )),
    ("BV-CLI", re.compile(r"--head applies to a single receipt file", re.I)),
    ("BV-MANDATE-FLOAT", re.compile(r"floats are rejected", re.I)),
    ("BV-MANDATE-WILDCARD", re.compile(r"must not contain a wildcard", re.I)),
    ("BV-MANDATE-OVER-LIMIT", re.compile(r"greater than max_amount_minor", re.I)),
    ("BV-MANDATE-CURRENCY", re.compile(r"does not match mandate currency", re.I)),
    ("BV-MANDATE-MERCHANT", re.compile(r"not in merchant_allowlist", re.I)),
    ("BV-MANDATE-MCC", re.compile(r"not in mcc_allowlist", re.I)),
    ("BV-MANDATE-WINDOW", re.compile(r"is before not_before|is after expires", re.I)),
    ("BV-MANDATE-CANCELLED", re.compile(r"is cancelled", re.I)),
    ("BV-MANDATE-COUNT", re.compile(r"max_purchases .+ exceeded", re.I)),
    ("BV-MANDATE-SECRET", re.compile(r"payment secrets are not allowed", re.I)),
    ("BV-MANDATE-REF", re.compile(
        r"missing ref |ref .+ sha256|payment_instrument\.ref_sha256 is not in content\.refs",
        re.I,
    )),
    ("BV-MANDATE-MISSING", re.compile(
        r"no purchase mandate|no purchase result to check|does not match a purchase mandate|"
        r"does not match the mandate entry|names unknown mandate_id|duplicate mandate_id",
        re.I,
    )),
    ("BV-MANDATE-SHAPE", re.compile(
        r"purchase_mandate|purchase_result|purchase_mandate_cancel|"
        r"amount_minor must be|max_amount_minor must be|max_purchases must be|"
        r"status .+ is not one of|purchased_at must be",
        re.I,
    )),
    ("BV-CHAIN-HASH", re.compile(r"prev_hash does not match", re.I)),
    ("BV-ENTRY-HASH", re.compile(r"entry_hash does not match content", re.I)),
    ("BV-HEAD", re.compile(r"head hash differs from the published head", re.I)),
    ("BV-SIG-MLDSA", re.compile(r"INVALID ML-DSA-87 signature", re.I)),
    ("BV-SIG-ED25519", re.compile(r"INVALID (Ed25519 )?signature", re.I)),
    ("BV-SIG-UNKNOWN", re.compile(r"unknown key or algorithm|unknown algorithm|signature by unknown key", re.I)),
    ("BV-SEAL", re.compile(
        r"last entry is not a seal|log has no seal|seal entry count|"
        r"nothing may follow a seal|only a revoke entry may follow a seal|a log has one seal",
        re.I,
    )),
    ("BV-REVOKE", re.compile(
        r"signed by revoked key|revoke entry|revoked_kid|author must be the revoked key|"
        r"effect must be",
        re.I,
    )),
    ("BV-SIG", re.compile(
        r"only half of the hybrid signature|duplicate .+ signature|"
        r"author did not sign|needs signatures of ALL parties|signature fields differ",
        re.I,
    )),
    ("BV-SUMMARY", re.compile(r"summary without consent|summary does not match summary_sha256", re.I)),
    ("BV-REFS", re.compile(r"\brefs(\[\d+\])? (must be|has fields|needs type|type must|sha256 must)|refs must be an array", re.I)),
    ("BV-SPEC", re.compile(r"unknown spec|mixed or downgraded|downgrade:", re.I)),
    ("BV-CHAIN-ID", re.compile(r"chain_id mismatch", re.I)),
    ("BV-SEQ", re.compile(r"seq .+ != position", re.I)),
    ("BV-TS", re.compile(r"ts must be RFC 3339", re.I)),
    ("BV-CANON", re.compile(r"floating-point numbers are not allowed|content cannot be canonicalised", re.I)),
    ("BV-RULES", re.compile(r"own rules or exceptions are not allowed", re.I)),
    ("BV-TYPE", re.compile(r"entry type not allowed", re.I)),
    ("BV-GENESIS", re.compile(r"valid genesis|genesis:", re.I)),
    ("BV-FIELDS", re.compile(
        r"fields differ from the BotVow rules|content must be an object|signatures must be a list",
        re.I,
    )),
    ("BV-EMPTY", re.compile(r"^empty log$|^no receipt$|entries must be JSON objects", re.I)),
    ("BV-MALFORMED", re.compile(r"malformed receipt", re.I)),
]


CODES: dict[str, dict[str, str]] = {
    "BV-JSON": {
        "meaning": "The file or text is not readable JSON.",
        "hint": "save a UTF-8 JSON array of receipt entries and retry verify.",
    },
    "BV-FILE": {
        "meaning": "The receipt path is missing, unreadable, or no file was given.",
        "hint": "pass an existing receipt JSON path to botvow verify.",
    },
    "BV-CLI": {
        "meaning": "The verify command was invoked with incompatible flags.",
        "hint": "use --head only with a single receipt file.",
    },
    "BV-CRYPTO": {
        "meaning": "The Python cryptography package, or ML-DSA-87, is missing.",
        "hint": "pip install cryptography for botvow/0.1, or pip install 'botvow[pq]' for hybrid receipts.",
    },
    "BV-EMPTY": {
        "meaning": "The JSON value is not a non-empty receipt log.",
        "hint": "verify the original JSON array written by botvow create, not a wrapper object.",
    },
    "BV-MALFORMED": {
        "meaning": "The receipt could not be walked as a BotVow log.",
        "hint": "re-export the original receipt; do not wrap or rewrite the JSON structure.",
    },
    "BV-PRIVKEY": {
        "meaning": "The JSON contains a privkey or pq_privkey field.",
        "hint": "remove private key fields; a receipt holds public keys only.",
    },
    "BV-GENESIS": {
        "meaning": "Entry 0 is not a valid genesis, or a party key is invalid.",
        "hint": "keep the original genesis with at least two parties whose kid matches the public keys.",
    },
    "BV-FIELDS": {
        "meaning": "An entry has extra or missing fields, or content/signatures have the wrong type.",
        "hint": "restore the exact BotVow entry fields; extra keys are rejected.",
    },
    "BV-SPEC": {
        "meaning": "The spec label is unknown, mixed across entries, or a hybrid receipt was downgraded.",
        "hint": "keep every entry on the original spec (botvow/0.1, botvow/0.2 or botvow/0.3).",
    },
    "BV-TYPE": {
        "meaning": "An entry type is not allowed by the BotVow rules.",
        "hint": "use only the documented entry types for that spec.",
    },
    "BV-SEQ": {
        "meaning": "An entry seq does not match its position in the log.",
        "hint": "restore the original order; do not delete or reorder entries.",
    },
    "BV-CHAIN-ID": {
        "meaning": "An entry chain_id does not match genesis.",
        "hint": "do not splice entries from another receipt into this log.",
    },
    "BV-CHAIN-HASH": {
        "meaning": "prev_hash does not match the previous entry_hash.",
        "hint": "the receipt was edited or entries were reordered; re-export the original log.",
    },
    "BV-ENTRY-HASH": {
        "meaning": "entry_hash does not match the canonical entry content.",
        "hint": "the entry was modified after signing; restore the original bytes or re-sign with both parties.",
    },
    "BV-TS": {
        "meaning": "An entry timestamp is not RFC 3339 UTC ending in Z.",
        "hint": "write ts as YYYY-MM-DDTHH:MM:SSZ.",
    },
    "BV-CANON": {
        "meaning": "The entry cannot be canonicalised, often because it contains a float.",
        "hint": "use integers and strings only; BotVow canonical JSON rejects floats.",
    },
    "BV-RULES": {
        "meaning": "Content contains own-rules or exception keys.",
        "hint": "remove rules, own_rules, exceptions and similar keys; every party follows the same rules.",
    },
    "BV-SIG-ED25519": {
        "meaning": "An Ed25519 signature does not verify.",
        "hint": "the signed bytes changed or the signature was edited; restore the original receipt.",
    },
    "BV-SIG-MLDSA": {
        "meaning": "An ML-DSA-87 signature does not verify.",
        "hint": "restore the original hybrid receipt; both Ed25519 and ML-DSA-87 must verify.",
    },
    "BV-SIG-UNKNOWN": {
        "meaning": "A signature names an unknown key or algorithm.",
        "hint": "sign only with genesis party keys and the algorithms allowed by that spec.",
    },
    "BV-SIG": {
        "meaning": "A required signature is missing, duplicated, or only half of the hybrid pair is present.",
        "hint": "collect every required signature; hybrid receipts need both Ed25519 and ML-DSA-87 from each signer.",
    },
    "BV-SEAL": {
        "meaning": "The log is truncated, unsealed, or has an illegal entry after the seal.",
        "hint": "use the complete sealed receipt; on botvow/0.3 only a revoke may follow the seal.",
    },
    "BV-HEAD": {
        "meaning": "The last entry_hash does not match the published --head value.",
        "hint": "use the full log that produced that head, or check the published head hash.",
    },
    "BV-SUMMARY": {
        "meaning": "A summary is present without consent, or summary_sha256 does not match.",
        "hint": "set consent_to_publish_summary true on both parties, or omit the summary.",
    },
    "BV-REFS": {
        "meaning": "content.refs is not a well-formed botvow/0.3 hash-ref list.",
        "hint": "each ref needs type and a 64-character lowercase sha256; do not add extra fields.",
    },
    "BV-REVOKE": {
        "meaning": "A botvow/0.3 revoke entry is malformed, or a later entry is signed by a revoked key.",
        "hint": "only the revoked key may sign its revoke; after revoke that key authorises nothing.",
    },
    "BV-TRUST-UNKNOWN-KEY": {
        "meaning": "A genesis signer is not in the --trusted-keys store.",
        "hint": "add that party's public key or fingerprint to the trust store, or drop --trusted-keys.",
    },
    "BV-TRUST-NOT-YET-VALID": {
        "meaning": "A receipt timestamp is before the trust-store not_before of a matching key.",
        "hint": "wait until not_before, or pin a key whose window covers this receipt.",
    },
    "BV-TRUST-EXPIRED": {
        "meaning": "A receipt timestamp is after the trust-store not_after of a matching key.",
        "hint": "rotate to a current key, or widen not_after if this historical receipt should still pass policy.",
    },
    "BV-TRUST-REVOKED": {
        "meaning": "A matching trust-store key is revoked at this receipt timestamp.",
        "hint": "receipts at or after revoked_at fail policy; earlier receipts stay auditable.",
    },
    "BV-TRUST-STORE": {
        "meaning": "The --trusted-keys file or directory could not be loaded.",
        "hint": "pass a JSON trust store or a directory of public-key files with parseable ISO-8601 UTC metadata.",
    },
    "BV-MANDATE-SHAPE": {
        "meaning": "A purchase mandate, result or cancel object is missing required fields or has the wrong types.",
        "hint": "use integer minor units, ISO 4217 currency, RFC 3339 UTC times, and the documented profile names.",
    },
    "BV-MANDATE-OVER-LIMIT": {
        "meaning": "The purchase amount is greater than max_amount_minor.",
        "hint": "keep amount_minor at or below the mandate cap, including declined attempts.",
    },
    "BV-MANDATE-CURRENCY": {
        "meaning": "The purchase currency does not match the mandate currency.",
        "hint": "use the same 3-letter ISO 4217 code on the mandate and the result.",
    },
    "BV-MANDATE-MERCHANT": {
        "meaning": "The merchant is not in merchant_allowlist.",
        "hint": "purchase only from a listed merchant; wildcards are not allowed.",
    },
    "BV-MANDATE-MCC": {
        "meaning": "The MCC is not in mcc_allowlist.",
        "hint": "use an MCC listed on the mandate.",
    },
    "BV-MANDATE-WINDOW": {
        "meaning": "purchased_at is outside the mandate not_before/expires window.",
        "hint": "purchase inside the signed window, or issue a new mandate.",
    },
    "BV-MANDATE-CANCELLED": {
        "meaning": "The mandate was cancelled by a termination entry.",
        "hint": "a cancelled mandate cannot authorise a purchase; create a new mandate.",
    },
    "BV-MANDATE-FLOAT": {
        "meaning": "A mandate or result amount is a floating-point number.",
        "hint": "pass integer minor units, never a float.",
    },
    "BV-MANDATE-WILDCARD": {
        "meaning": "An allowlist entry contains a wildcard.",
        "hint": "list exact merchant or MCC strings; * is rejected.",
    },
    "BV-MANDATE-MISSING": {
        "meaning": "check-mandate could not find a matching mandate, result, or mandate_id.",
        "hint": "pass the mandate receipt and the matching purchase-result receipt.",
    },
    "BV-MANDATE-REF": {
        "meaning": "A required purchase hash ref is missing or does not match.",
        "hint": "store botvow.purchase_mandate and payment.receipt refs with the matching SHA-256.",
    },
    "BV-MANDATE-SECRET": {
        "meaning": "A purchase object contains a card secret field.",
        "hint": "store only a salted SHA-256 of the payment instrument, never a PAN, CVV or token.",
    },
    "BV-MANDATE-COUNT": {
        "meaning": "Counted purchases exceed max_purchases.",
        "hint": "stop after max_purchases captured or refunded results.",
    },
    "BV-REJECTED": {
        "meaning": "Verification failed for a reason that has no more specific code.",
        "hint": "read the original reason text and docs/errors.md.",
    },
}


def _strip_prefix(message: str) -> str:
    text = str(message or "")
    text = re.sub(r"^receipt \d+:\s*", "", text)
    return text


def classify(message: str) -> str:
    """Return the stable code for one verifier reason string."""
    text = _strip_prefix(message)
    for code, pattern in _RULES:
        if pattern.search(text):
            return code
    return "BV-REJECTED"


def hint_for(code: str) -> str:
    """Return the one-line fix hint for a documented code."""
    info = CODES.get(code) or CODES["BV-REJECTED"]
    return info["hint"]


def doc_anchor(code: str) -> str:
    """Return the docs/errors.md anchor for a code, such as bv-json."""
    return code.lower()


def format_error(message: str) -> str:
    """Human line: code, original reason, hint, docs link. Original text stays a substring."""
    original = str(message)
    code = classify(original)
    hint = hint_for(code)
    return (
        f"error [{code}]: {original}. Hint: {hint} "
        f"See {DOC_PATH}#{doc_anchor(code)}"
    )


def format_errors(errors: list[Any] | None) -> list[str]:
    """Format every verifier reason with its code, hint and docs link."""
    return [format_error(str(item)) for item in (errors or [])]


def codes_for(errors: list[Any] | None) -> list[str]:
    """Return the stable code for every verifier reason."""
    return [classify(str(item)) for item in (errors or [])]


def primary_code(errors: list[Any] | None) -> str | None:
    """Return the first stable code, or None when there are no errors."""
    codes = codes_for(errors)
    return codes[0] if codes else None


def allowlisted_code(value: str) -> str:
    """Return a code copied from the documented table, never a caller-supplied string."""
    for known in CODES:
        if value == known:
            return known
    return "BV-REJECTED"


def public_summary(code: str) -> str:
    """Non-sensitive explanation: documented code, meaning and hint only."""
    safe = allowlisted_code(code)
    info = CODES[safe]
    return (
        f"[{safe}] {info['meaning']} Hint: {info['hint']} "
        f"See {DOC_PATH}#{doc_anchor(safe)}"
    )


def attach_codes(result: dict[str, Any]) -> dict[str, Any]:
    """Add code/codes to a verify or mandate result without removing existing fields."""
    out = dict(result)
    errors = out.get("errors") or []
    if not isinstance(errors, list):
        errors = [errors]
    if out.get("ok") is True or (not errors and out.get("ok") is not False):
        out.setdefault("code", None)
        out.setdefault("codes", [])
        return out
    codes = codes_for(errors)
    if not codes and out.get("error"):
        codes = [classify(str(out.get("error")))]
    out["codes"] = codes
    out["code"] = codes[0] if codes else "BV-REJECTED"
    return out


__all__ = [
    "CODES",
    "DOC_PATH",
    "allowlisted_code",
    "attach_codes",
    "classify",
    "codes_for",
    "doc_anchor",
    "format_error",
    "format_errors",
    "hint_for",
    "primary_code",
    "public_summary",
]

