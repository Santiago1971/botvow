# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Additive key pinning for BotVow verification.

The trust store does not change receipt wire formats. After a receipt is
cryptographically valid, every genesis party must match a pinned key or
fingerprint. An unmatched signer is reported as untrusted_key. Optional
per-key metadata (not_before, not_after, revoked_at, revoked) is then
evaluated against each receipt entry timestamp.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from typing import Any

UNTRUSTED_KEY = "untrusted_key"
KEY_NOT_YET_VALID = "key_not_yet_valid"
KEY_EXPIRED = "key_expired"
KEY_REVOKED = "key_revoked"
TRUST_POLICY_ERRORS = (UNTRUSTED_KEY, KEY_NOT_YET_VALID, KEY_EXPIRED, KEY_REVOKED)

_HEX = re.compile(r"^[0-9a-fA-F]+$")
_SHA256_PREFIX = re.compile(r"^sha256:", re.I)
_PRIVATE_FIELDS = {"privkey", "pq_privkey", "private_key", "secret_key"}
_PUB_SUFFIXES = (".json", ".pub", ".pub.json")
_ISO8601_UTC = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})$"
)
_LIFECYCLE_FIELDS = ("label", "not_before", "not_after", "revoked_at", "revoked")


def sha256_hex(data: bytes) -> str:
    """Return the lowercase hex SHA-256 of ``data``."""
    return hashlib.sha256(data).hexdigest()


def decode_key_bytes(value: object) -> bytes | None:
    """Decode a public key from raw bytes, hex, standard base64, or base64url."""
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if _HEX.fullmatch(text) and len(text) % 2 == 0:
        try:
            decoded = bytes.fromhex(text)
        except ValueError:
            decoded = b""
        if decoded:
            return decoded
    padded = text + "=" * (-len(text) % 4)
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            raw = decoder(padded)
        except (ValueError, TypeError):
            continue
        if raw:
            return raw
    return None


def public_key_fingerprint(ed_raw: bytes | bytearray, pq_raw: bytes | bytearray | None = None) -> str:
    """Canonical fingerprint: sha256:<hex> of the normalised public key material.

    Ed25519-only parties hash the 32-byte public key. Hybrid parties hash
    Ed25519 || ML-DSA-87. The same helper is used by Python, Go and Node.
    """
    if not isinstance(ed_raw, (bytes, bytearray)) or not ed_raw:
        raise ValueError("public key fingerprint needs Ed25519 public key bytes")
    material = bytes(ed_raw)
    if pq_raw:
        material = material + bytes(pq_raw)
    return "sha256:" + sha256_hex(material)


def fingerprint_hex(fingerprint: str) -> str:
    """Return the hex digest of a sha256:<hex> fingerprint, or the lowercased input."""
    text = str(fingerprint or "").strip().lower()
    if text.startswith("sha256:"):
        return text[7:]
    return text


def parse_iso8601_utc(value: object, field: str) -> datetime:
    """Parse an ISO-8601 UTC timestamp. Unparseable values raise ValueError."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"trust store {field} must be an ISO-8601 UTC timestamp")
    text = value.strip()
    if not _ISO8601_UTC.fullmatch(text):
        raise ValueError(f"trust store {field} is not a parseable ISO-8601 UTC timestamp: {value}")
    normalised = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(normalised)
    except ValueError as exc:
        raise ValueError(f"trust store {field} is not a parseable ISO-8601 UTC timestamp: {value}") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"trust store {field} must include a UTC offset or Z")
    return parsed.astimezone(timezone.utc)


def parse_receipt_ts(value: object) -> datetime | None:
    """Parse a receipt entry timestamp. Returns None when the value is unusable."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return parse_iso8601_utc(value, "ts")
    except ValueError:
        return None


class TrustEntry:
    """One pinned key or fingerprint, with optional lifecycle metadata."""

    def __init__(self) -> None:
        self.fingerprints: set[str] = set()
        self.prefixes: set[str] = set()
        self.keys: set[bytes] = set()
        self.label: str | None = None
        self.not_before: datetime | None = None
        self.not_after: datetime | None = None
        self.revoked_at: datetime | None = None
        self.revoked = False

    def add_fingerprint(self, value: object) -> None:
        """Pin a 16- or 64-character hex fingerprint, with or without the sha256: prefix."""
        if not isinstance(value, str):
            return
        text = value.strip().lower()
        if not text:
            return
        if text.startswith("sha256:"):
            text = text[7:]
        if not _HEX.fullmatch(text):
            return
        if len(text) == 64:
            self.fingerprints.add(text)
        elif len(text) == 16:
            self.prefixes.add(text)

    def add_key_bytes(self, raw: bytes | bytearray | None) -> None:
        """Pin raw public-key bytes and the matching fingerprints."""
        if not raw:
            return
        blob = bytes(raw)
        self.keys.add(blob)
        digest = sha256_hex(blob)
        self.fingerprints.add(digest)
        self.prefixes.add(digest[:16])

    def add_party(self, party: object) -> None:
        """Pin the public keys and fingerprints found on a party object."""
        if not isinstance(party, dict):
            return
        ed = _party_ed25519(party)
        pq = _party_mldsa87(party)
        if ed:
            self.add_key_bytes(ed)
        if pq:
            self.add_key_bytes(pq)
        if ed:
            try:
                self.add_fingerprint(public_key_fingerprint(ed, pq))
            except ValueError:
                pass
        fp = party.get("fingerprint")
        if isinstance(fp, str):
            self.add_fingerprint(fp)
        for extra in ("ed25519_fingerprint", "mldsa87_fingerprint"):
            if isinstance(party.get(extra), str):
                self.add_fingerprint(party[extra])

    def matches_party(self, party: object) -> bool:
        """True when this entry matches the party's keys or fingerprints."""
        if not isinstance(party, dict):
            return False
        ed = _party_ed25519(party)
        pq = _party_mldsa87(party)
        candidates_fp: list[str] = []
        candidates_keys: list[bytes] = []
        if ed:
            candidates_keys.append(ed)
            candidates_fp.append(sha256_hex(ed))
            try:
                candidates_fp.append(fingerprint_hex(public_key_fingerprint(ed, pq)))
            except ValueError:
                pass
        if pq:
            candidates_keys.append(pq)
            candidates_fp.append(sha256_hex(pq))
        if isinstance(party.get("fingerprint"), str):
            candidates_fp.append(fingerprint_hex(party["fingerprint"]))
        for key in candidates_keys:
            if key in self.keys:
                return True
        for digest in candidates_fp:
            digest = digest.lower()
            if digest in self.fingerprints:
                return True
            if digest[:16] in self.prefixes:
                return True
        return False

    def policy_error(self, receipt_ts: datetime | None) -> str | None:
        """Return a lifecycle error code for this timestamp, or None if allowed."""
        if receipt_ts is None:
            return None
        if self.revoked and self.revoked_at is None:
            return KEY_REVOKED
        if self.revoked_at is not None and receipt_ts >= self.revoked_at:
            return KEY_REVOKED
        if self.not_before is not None and receipt_ts < self.not_before:
            return KEY_NOT_YET_VALID
        if self.not_after is not None and receipt_ts > self.not_after:
            return KEY_EXPIRED
        return None


class TrustStore:
    """Pinned public keys and fingerprints, with optional per-key lifecycle."""

    def __init__(self) -> None:
        self.entries: list[TrustEntry] = []
        self.fingerprints: set[str] = set()
        self.prefixes: set[str] = set()
        self.keys: set[bytes] = set()

    def add_entry(self, entry: TrustEntry) -> None:
        """Add one pinned entry and merge its keys and fingerprints."""
        self.entries.append(entry)
        self.fingerprints.update(entry.fingerprints)
        self.prefixes.update(entry.prefixes)
        self.keys.update(entry.keys)

    def add_fingerprint(self, value: object) -> None:
        """Pin a fingerprint as its own entry."""
        entry = TrustEntry()
        entry.add_fingerprint(value)
        if entry.fingerprints or entry.prefixes:
            self.add_entry(entry)

    def add_key_bytes(self, raw: bytes | bytearray | None) -> None:
        """Pin raw public-key bytes as their own entry."""
        entry = TrustEntry()
        entry.add_key_bytes(raw)
        if entry.keys:
            self.add_entry(entry)

    def add_party(self, party: object) -> None:
        """Pin a party object's public keys and fingerprints."""
        entry = TrustEntry()
        entry.add_party(party)
        if entry.fingerprints or entry.prefixes or entry.keys:
            self.add_entry(entry)

    def matching_entries(self, party: object) -> list[TrustEntry]:
        """Return every pinned entry that matches this party."""
        return [entry for entry in self.entries if entry.matches_party(party)]

    def matches_party(self, party: object) -> bool:
        """True when at least one pinned entry matches this party."""
        return bool(self.matching_entries(party))

    def untrusted_parties(self, parties: list[Any] | None) -> list[object]:
        """Return genesis parties that match no pinned entry."""
        missing: list[object] = []
        for party in parties or []:
            if not self.matches_party(party):
                missing.append(party)
        return missing


def _party_ed25519(party: dict[str, object]) -> bytes | None:
    for field in ("pubkey", "ed25519_public_key", "public_key", "ed25519"):
        raw = decode_key_bytes(party.get(field))
        if raw and len(raw) == 32:
            return raw
    return None


def _party_mldsa87(party: dict[str, object]) -> bytes | None:
    for field in ("pq_pubkey", "mldsa87_public_key", "pq_public_key"):
        raw = decode_key_bytes(party.get(field))
        if raw and len(raw) == 2592:
            return raw
    return None


def receipt_parties(log: object) -> list[dict[str, object]]:
    """Return the genesis party objects from a receipt log."""
    if not (isinstance(log, list) and log and isinstance(log[0], dict)):
        return []
    raw_content = log[0].get("content")
    content = raw_content if isinstance(raw_content, dict) else {}
    raw_parties = content.get("parties")
    parties = raw_parties if isinstance(raw_parties, list) else []
    return [p for p in parties if isinstance(p, dict)]


def receipt_timestamps(log: object) -> list[datetime]:
    """Return parseable entry timestamps from a receipt log."""
    stamps: list[datetime] = []
    if not isinstance(log, list):
        return stamps
    for entry in log:
        if isinstance(entry, dict):
            parsed = parse_receipt_ts(entry.get("ts"))
            if parsed is not None:
                stamps.append(parsed)
    return stamps


def _looks_like_receipt(value: object) -> bool:
    if not (isinstance(value, list) and value and isinstance(value[0], dict)):
        return False
    first = value[0]
    spec = first.get("spec")
    if isinstance(spec, str) and spec.startswith("botvow/"):
        return True
    return "chain_id" in first and "seq" in first and "entry_hash" in first


def _apply_lifecycle(entry: TrustEntry, source: object) -> None:
    if not isinstance(source, dict):
        return
    if "label" in source and source["label"] is not None:
        if not isinstance(source["label"], str):
            raise ValueError("trust store label must be a string")
        entry.label = source["label"]
    for field in ("not_before", "not_after", "revoked_at"):
        if field in source and source[field] is not None:
            setattr(entry, field, parse_iso8601_utc(source[field], field))
    if "revoked" in source and source["revoked"] is not None:
        if not isinstance(source["revoked"], bool):
            raise ValueError("trust store revoked must be a boolean")
        entry.revoked = source["revoked"]


def _ingest_json_value(store: TrustStore, value: object) -> None:
    if isinstance(value, list):
        if _looks_like_receipt(value):
            return
        for item in value:
            _ingest_entry(store, item)
        return
    if isinstance(value, dict):
        if isinstance(value.get("trusted_keys"), list):
            for item in value["trusted_keys"]:
                _ingest_entry(store, item)
            return
        if isinstance(value.get("keys"), list):
            for item in value["keys"]:
                _ingest_entry(store, item)
            return
        _ingest_entry(store, value)


def _ingest_entry(store: TrustStore, entry: object) -> None:
    if isinstance(entry, str):
        text = entry.strip()
        item = TrustEntry()
        if _SHA256_PREFIX.match(text) or (_HEX.fullmatch(text) and len(text) in (16, 64)):
            item.add_fingerprint(text)
            if _HEX.fullmatch(text) and len(text) == 64:
                try:
                    raw = bytes.fromhex(text)
                except ValueError:
                    raw = b""
                if len(raw) == 32:
                    item.add_key_bytes(raw)
            if item.fingerprints or item.prefixes or item.keys:
                store.add_entry(item)
            return
        decoded_key = decode_key_bytes(text)
        if decoded_key:
            item.add_key_bytes(decoded_key)
            store.add_entry(item)
        return
    if isinstance(entry, dict):
        cleaned = {k: v for k, v in entry.items() if k not in _PRIVATE_FIELDS}
        item = TrustEntry()
        _apply_lifecycle(item, cleaned)
        item.add_party(cleaned)
        if item.fingerprints or item.prefixes or item.keys:
            store.add_entry(item)


def _read_json_file(path: str) -> object:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _is_key_filename(name: str) -> bool:
    lower = name.lower()
    return lower.endswith(_PUB_SUFFIXES) or lower.endswith(".pub")


def load_trust_store(path: str) -> TrustStore:
    """Load pinned keys from a JSON file or a directory of public-key files."""
    if not path:
        raise ValueError("trusted-keys path is empty")
    if not os.path.exists(path):
        raise ValueError(f"trusted-keys path not found: {path}")
    store = TrustStore()
    if os.path.isdir(path):
        for root, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "node_modules")]
            for name in files:
                if not _is_key_filename(name):
                    continue
                full = os.path.join(root, name)
                try:
                    value = _read_json_file(full)
                except (OSError, ValueError, json.JSONDecodeError):
                    try:
                        with open(full, encoding="utf-8") as fh:
                            text = fh.read().strip()
                    except OSError:
                        continue
                    if text:
                        _ingest_entry(store, text)
                    continue
                _ingest_json_value(store, value)
        return store
    value = _read_json_file(path)
    _ingest_json_value(store, value)
    return store


def _party_label(party: dict[str, object]) -> tuple[object, str | None]:
    kid = party.get("kid") or "(unknown kid)"
    ed = _party_ed25519(party)
    pq = _party_mldsa87(party)
    fp = None
    if ed:
        try:
            fp = public_key_fingerprint(ed, pq)
        except ValueError:
            fp = None
    return kid, fp


def _entry_allows(entries: list[TrustEntry], receipt_ts: datetime | None) -> str | None:
    errors: list[str] = []
    for entry in entries:
        err = entry.policy_error(receipt_ts)
        if err is None:
            return None
        errors.append(err)
    return errors[0] if errors else None


def trust_policy_errors(log: object, store: TrustStore) -> tuple[str | None, list[str]]:
    """Return (error_code, messages). Crypto verification must already have succeeded."""
    parties = receipt_parties(log)
    missing = store.untrusted_parties(parties)
    if missing:
        missing_errors: list[str] = []
        for party in missing:
            if not isinstance(party, dict):
                continue
            kid, fp = _party_label(party)
            detail = f"{UNTRUSTED_KEY}: signer {kid} is not in the trust store"
            if fp:
                detail += f" (fingerprint {fp})"
            missing_errors.append(detail)
        return UNTRUSTED_KEY, missing_errors

    stamps: list[datetime | None] = list(receipt_timestamps(log))
    if not stamps:
        stamps = [None]
    errors: list[str] = []
    code: str | None = None
    for party in parties:
        matches = store.matching_entries(party)
        kid, fp = _party_label(party)
        for stamp in stamps:
            policy = _entry_allows(matches, stamp)
            if not policy:
                continue
            if code is None:
                code = policy
            when = stamp.strftime("%Y-%m-%dT%H:%M:%SZ") if stamp is not None else "(missing ts)"
            detail = f"{policy}: signer {kid} at {when}"
            if fp:
                detail += f" (fingerprint {fp})"
            errors.append(detail)
            break
    return code, errors


def untrusted_key_errors(log: object, store: TrustStore) -> list[str]:
    """Return untrusted_key messages, or an empty list when every signer is pinned."""
    code, errors = trust_policy_errors(log, store)
    if code == UNTRUSTED_KEY:
        return errors
    return []


def apply_trust_store(result: dict[str, object], log: object, store: TrustStore | None) -> dict[str, object]:
    """After cryptographic verification, apply pinning and lifecycle policy."""
    if store is None:
        return result
    if not result.get("ok"):
        return result
    code, errors = trust_policy_errors(log, store)
    if not errors:
        result = dict(result)
        result["trusted"] = True
        return result
    out = dict(result)
    out["ok"] = False
    out["error"] = code
    out["reason"] = code
    out["trusted"] = False
    existing = result.get("errors") or []
    out["errors"] = list(existing) + errors if isinstance(existing, list) else list(errors)
    return out


def is_trust_policy_error(code: object) -> bool:
    """True when ``code`` is a trust-store policy error."""
    return code in TRUST_POLICY_ERRORS


__all__ = [
    "KEY_EXPIRED",
    "KEY_NOT_YET_VALID",
    "KEY_REVOKED",
    "TRUST_POLICY_ERRORS",
    "TrustEntry",
    "TrustStore",
    "UNTRUSTED_KEY",
    "apply_trust_store",
    "decode_key_bytes",
    "fingerprint_hex",
    "is_trust_policy_error",
    "load_trust_store",
    "parse_iso8601_utc",
    "parse_receipt_ts",
    "public_key_fingerprint",
    "receipt_parties",
    "receipt_timestamps",
    "sha256_hex",
    "trust_policy_errors",
    "untrusted_key_errors",
]

