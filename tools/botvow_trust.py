# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Additive key pinning for BotVow verification.

The trust store does not change receipt wire formats. After a receipt is
cryptographically valid, every genesis party must match a pinned key or
fingerprint. An unmatched signer is reported as untrusted_key.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re

UNTRUSTED_KEY = "untrusted_key"
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_SHA256_PREFIX = re.compile(r"^sha256:", re.I)
_PRIVATE_FIELDS = {"privkey", "pq_privkey", "private_key", "secret_key"}
_PUB_SUFFIXES = (".json", ".pub", ".pub.json")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def decode_key_bytes(value):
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
            raw = bytes.fromhex(text)
        except ValueError:
            raw = None
        if raw:
            return raw
    padded = text + "=" * (-len(text) % 4)
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            raw = decoder(padded)
        except (ValueError, TypeError):
            continue
        if raw:
            return raw
    return None


def public_key_fingerprint(ed_raw, pq_raw=None) -> str:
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
    text = str(fingerprint or "").strip().lower()
    if text.startswith("sha256:"):
        return text[7:]
    return text


class TrustStore:
    """Pinned public keys and fingerprints."""

    def __init__(self):
        self.fingerprints = set()
        self.prefixes = set()
        self.keys = set()

    def add_fingerprint(self, value):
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

    def add_key_bytes(self, raw):
        if not raw:
            return
        blob = bytes(raw)
        self.keys.add(blob)
        digest = sha256_hex(blob)
        self.fingerprints.add(digest)
        self.prefixes.add(digest[:16])

    def add_party(self, party):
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

    def matches_party(self, party) -> bool:
        if not isinstance(party, dict):
            return False
        ed = _party_ed25519(party)
        pq = _party_mldsa87(party)
        candidates_fp = []
        candidates_keys = []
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

    def untrusted_parties(self, parties):
        missing = []
        for party in parties or []:
            if not self.matches_party(party):
                missing.append(party)
        return missing


def _party_ed25519(party):
    for field in ("pubkey", "ed25519_public_key", "public_key", "ed25519"):
        raw = decode_key_bytes(party.get(field))
        if raw and len(raw) == 32:
            return raw
    return None


def _party_mldsa87(party):
    for field in ("pq_pubkey", "mldsa87_public_key", "pq_public_key"):
        raw = decode_key_bytes(party.get(field))
        if raw and len(raw) == 2592:
            return raw
    return None


def receipt_parties(log):
    if not (isinstance(log, list) and log and isinstance(log[0], dict)):
        return []
    content = log[0].get("content") if isinstance(log[0].get("content"), dict) else {}
    parties = content.get("parties") if isinstance(content.get("parties"), list) else []
    return [p for p in parties if isinstance(p, dict)]


def _looks_like_receipt(value) -> bool:
    if not (isinstance(value, list) and value and isinstance(value[0], dict)):
        return False
    first = value[0]
    spec = first.get("spec")
    if isinstance(spec, str) and spec.startswith("botvow/"):
        return True
    return "chain_id" in first and "seq" in first and "entry_hash" in first


def _ingest_json_value(store: TrustStore, value):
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


def _ingest_entry(store: TrustStore, entry):
    if isinstance(entry, str):
        text = entry.strip()
        if _SHA256_PREFIX.match(text) or (_HEX.fullmatch(text) and len(text) in (16, 64)):
            store.add_fingerprint(text)
            if _HEX.fullmatch(text) and len(text) == 64:
                try:
                    raw = bytes.fromhex(text)
                except ValueError:
                    raw = b""
                if len(raw) == 32:
                    store.add_key_bytes(raw)
            return
        raw = decode_key_bytes(text)
        if raw:
            store.add_key_bytes(raw)
        return
    if isinstance(entry, dict):
        cleaned = {k: v for k, v in entry.items() if k not in _PRIVATE_FIELDS}
        store.add_party(cleaned)


def _read_json_file(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _is_key_filename(name: str) -> bool:
    lower = name.lower()
    return lower.endswith(_PUB_SUFFIXES) or lower.endswith(".pub")


def load_trust_store(path: str) -> TrustStore:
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


def untrusted_key_errors(log, store: TrustStore):
    parties = receipt_parties(log)
    missing = store.untrusted_parties(parties)
    errors = []
    for party in missing:
        kid = party.get("kid") or "(unknown kid)"
        ed = _party_ed25519(party)
        pq = _party_mldsa87(party)
        fp = None
        if ed:
            try:
                fp = public_key_fingerprint(ed, pq)
            except ValueError:
                fp = None
        detail = f"{UNTRUSTED_KEY}: signer {kid} is not in the trust store"
        if fp:
            detail += f" (fingerprint {fp})"
        errors.append(detail)
    return errors


def apply_trust_store(result, log, store):
    """After cryptographic verification, reject signers missing from the store."""
    if store is None:
        return result
    if not result.get("ok"):
        return result
    errors = untrusted_key_errors(log, store)
    if not errors:
        result = dict(result)
        result["trusted"] = True
        return result
    out = dict(result)
    out["ok"] = False
    out["error"] = UNTRUSTED_KEY
    out["reason"] = UNTRUSTED_KEY
    out["trusted"] = False
    out["errors"] = list(result.get("errors") or []) + errors
    return out
