#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""BotVow - reference tool for spec botvow/0.1 ("the bot's vow").

The black box for Bots: a hash-chained, Ed25519 co-signed record of what two Bots agreed.
Bots are the core. Agents from other AI platforms may also record agreements, but only
under exactly the same rules - no own rules, no extensions that change the rules, no exceptions.

Usage:
  python3 tools/botvow.py keygen --name NAME --out FILE.key.json
  python3 tools/botvow.py keygen [--profile auto|ed25519|pq] [--out DIR] [--name PREFIX] [--json]
  python3 tools/botvow.py pubkey --key FILE.key.json --out FILE.pub.json
  python3 tools/botvow.py create --key A.key.json --key B.key.json --payload FILE --summary TEXT --out receipt.json
  python3 tools/botvow.py sign --key FILE.key.json --in receipt.json --out receipt.json
  python3 tools/botvow.py verify FILE [--head HEX] [--trusted-keys PATH]  # exit 0 = VERIFY OK, exit 1 = REJECTED
  python3 tools/botvow.py verify DIR_OR_FILES [--json] [--trusted-keys PATH]  # batch: directory of .json files or several paths
  python3 tools/botvow.py check-mandate RECEIPT [RESULT ...]  # read-only purchase-mandate check
  python3 tools/botvow.py timestamp RECEIPT --out FILE.tsr --tsa-url URL   # optional RFC 3161 sidecar
  python3 tools/botvow.py verify-timestamp RECEIPT --tsr FILE.tsr --ca-file CA.pem
  python3 tools/botvow.py demo [--profile auto|ed25519|pq]  # zero-config sign, verify, tamper check
  python3 tools/botvow.py inspect FILE [--json]    # read-only receipt summary (exit 0 if JSON is readable)
  python3 tools/botvow.py chain FILES_OR_DIRS [--json]  # audit a receipt chain (exit 0 = CHAIN OK)
  python3 tools/botvow.py export FILES_OR_DIRS --format jsonl|csv|otel [--output FILE] [--no-verify]

Private keys stay in the local key file. They are never written into a receipt.

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors.
Licence: Apache License 2.0 (see LICENSE).
SPDX-License-Identifier: Apache-2.0
"""
from __future__ import annotations

import argparse, base64, copy, csv, hashlib, io, json, os, re, shutil, subprocess, sys, tempfile, time
import asyncio
import urllib.error, urllib.request
from datetime import datetime, timezone
from typing import Any
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    from cryptography.hazmat.primitives import serialization
    from cryptography.exceptions import InvalidSignature
    CRYPTOGRAPHY_MISSING = None
except ImportError:
    Ed25519PrivateKey = Ed25519PublicKey = serialization = InvalidSignature = None
    CRYPTOGRAPHY_MISSING = (
        "BotVow needs the Python package 'cryptography'. "
        "Install it with: pip install cryptography    or: pip install botvow"
    )
from botvow_trust import (
    UNTRUSTED_KEY,
    apply_trust_store,
    is_trust_policy_error,
    load_trust_store,
    public_key_fingerprint,
)
from botvow.errors import attach_codes, format_error, format_errors

__version__ = "0.6.1"
SPEC = "botvow/0.1"
SPEC_V2 = "botvow/0.2"          # hybrid: Ed25519 + ML-DSA-87, both required (SPEC.md section 11)
SPEC_V3 = "botvow/0.3"          # hybrid-only, plus revoke and hash refs (SPEC.md section 12)
# Application profiles inside content. They are not receipt spec versions and add no entry type.
PURCHASE_MANDATE_PROFILE = "botvow-purchase-mandate/0.1"
PURCHASE_RESULT_PROFILE = "botvow-purchase-result/0.1"
PURCHASE_STATUSES = {"captured", "declined", "refunded", "failed"}
PURCHASE_COUNTED_STATUSES = {"captured", "refunded"}  # declined and failed are not purchases
_PURCHASE_SECRET_KEYS = {"pan", "cvv", "cvc", "card_number", "primary_account_number", "account_number"}
_TS_UTC = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_ISO4217 = re.compile(r"[A-Z]{3}")
PQ_ALG = "ML-DSA-87"
PQ_CONTEXT = b"botvow/0.2"      # FIPS 204 context string for botvow/0.2 ML-DSA signatures
PQ_CONTEXT_V3 = b"botvow/0.3"   # FIPS 204 context string for botvow/0.3 ML-DSA signatures
KID_V2_TAG = b"botvow/0.2-kid\x00"
REVOKE_EFFECT = "from_this_entry_on_this_key_authorises_nothing"
REF_ITEM_KEYS = {"type", "sha256", "id", "vct", "media_type"}
PARTY_KEYS_V2 = {"kid", "name", "pubkey", "pq_alg", "pq_pubkey", "kind", "platform", "agent_card"}
ED25519_PUB_LEN, MLDSA87_PUB_LEN, ED25519_SIG_LEN, MLDSA87_SIG_LEN = 32, 2592, 64, 4627
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES = os.path.join(HERE, "..", "examples")
GENESIS_PREV = "0" * 64
ENTRY_KEYS = {"spec", "chain_id", "seq", "prev_hash", "ts", "type", "author", "content", "signatures", "entry_hash"}
TYPES = {"genesis", "proposal", "counter", "agreement", "amendment", "termination", "seal"}
TYPES_V3 = TYPES | {"revoke"}
CO_SIGNED = {"genesis", "agreement", "seal"}
PARTY_KEYS = {"kid", "name", "pubkey", "kind", "platform", "agent_card"}
PARTY_KINDS = {"bot", "agent"}          # "bot" = core; "agent" = agent from another AI platform
FORBIDDEN_CONTENT_KEYS = {"rules", "own_rules", "exceptions", "exception", "rules_override", "policy_override"}
SIG_KEYS = {"kid", "alg", "sig"}

def b64u(b: bytes) -> str: return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def ub64u(s: str) -> bytes: return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def _jcs_utf16_key(name):
    """RFC 8785 §3.2.3: object keys sort by UTF-16 code units, not Unicode code points."""
    if not isinstance(name, str):
        name = str(name)
    return name.encode("utf-16-be", "surrogatepass")

def _prepare_canon(obj):
    """Rebuild objects with UTF-16 key order so json.dumps does not re-sort by code point."""
    if isinstance(obj, dict):
        return {k: _prepare_canon(obj[k]) for k in sorted(obj.keys(), key=_jcs_utf16_key)}
    if isinstance(obj, list):
        return [_prepare_canon(v) for v in obj]
    if isinstance(obj, tuple):
        return [_prepare_canon(v) for v in obj]
    return obj

def canon(obj: Any) -> bytes:
    """Canonical JSON (strict subset of RFC 8785: UTF-16 key order, no spaces, UTF-8, no floats)."""
    return json.dumps(
        _prepare_canon(obj),
        sort_keys=False,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")

def sha256_hex(b: bytes) -> str: return hashlib.sha256(b).hexdigest()
def body_of(e: dict[str, Any]) -> dict[str, Any]: return {k: v for k, v in e.items() if k not in ("signatures", "entry_hash")}
def entry_hash(e: dict[str, Any]) -> str: return sha256_hex(canon({k: v for k, v in e.items() if k != "entry_hash"}))
def pub_raw(priv: Any) -> bytes: return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
def kid_of(pub_bytes: bytes) -> str: return "ed25519:" + sha256_hex(pub_bytes)[:16]
def demo_key(seed: str) -> Ed25519PrivateKey:
    """DEMO KEYS ONLY: deterministic Ed25519 key from a public seed string. Never use for anything real."""
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed.encode()).digest())

# --- botvow/0.2: hybrid Ed25519 + ML-DSA-87 (needs cryptography>=48 with ML-DSA) ---

MLDSA_MISSING = ("botvow/0.2 needs ML-DSA-87, which this Python 'cryptography' package does not provide. "
                 "Install cryptography>=48 (pip install 'botvow[pq]' or pip install 'cryptography>=48'). "
                 "botvow/0.1 receipts still work without it.")

def _mldsa():
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        return mldsa
    except ImportError:
        raise RuntimeError(MLDSA_MISSING) from None

def has_mldsa() -> bool:
    try:
        _mldsa().MLDSA87PrivateKey.from_seed_bytes(b"\x00" * 32)
        return True
    except Exception:
        return False

def kid_v2(ed_raw: bytes, pq_raw: bytes) -> str:
    """kid of a botvow/0.2 party: binds BOTH public keys (domain-separated SHA-256, 128 bits)."""
    return "bv2:" + sha256_hex(KID_V2_TAG + ed_raw + pq_raw)[:32]

class HybridKey:
    """A botvow/0.2 or botvow/0.3 signing identity: one Ed25519 key and one ML-DSA-87 key, used together."""
    def __init__(self, ed_priv: Ed25519PrivateKey, pq_seed: bytes) -> None:
        self.ed = ed_priv
        self.pq_seed = pq_seed
        self.pq = _mldsa().MLDSA87PrivateKey.from_seed_bytes(pq_seed)
        self.ed_raw = pub_raw(ed_priv)
        self.pq_raw = self.pq.public_key().public_bytes_raw()
        self.kid = kid_v2(self.ed_raw, self.pq_raw)

def demo_hybrid(seed: str) -> HybridKey:
    """DEMO KEYS ONLY: deterministic hybrid key from a public seed string. Never use for anything real."""
    return HybridKey(demo_key(seed), hashlib.sha256(b"botvow/0.2-demo-mldsa:" + seed.encode()).digest())

def signer_kid(p: Any) -> str:
    return p.kid if isinstance(p, HybridKey) else kid_of(pub_raw(p))

def pq_context_for(spec: str | None) -> bytes:
    """ML-DSA context is part of the signature. 0.2 and 0.3 use different strings. 0.1 has none."""
    return PQ_CONTEXT_V3 if spec == SPEC_V3 else PQ_CONTEXT

def sign(e: dict[str, Any], priv: Any) -> None:
    msg = canon(body_of(e))
    if isinstance(priv, HybridKey):
        # Hybrid: always the pair, over the same canonical body. Context follows the entry spec.
        ctx = pq_context_for(e.get("spec"))
        e.setdefault("signatures", []).append({"kid": priv.kid, "alg": "Ed25519", "sig": b64u(priv.ed.sign(msg))})
        e["signatures"].append({"kid": priv.kid, "alg": PQ_ALG, "sig": b64u(priv.pq.sign(msg, ctx))})
        return
    e.setdefault("signatures", []).append({"kid": kid_of(pub_raw(priv)), "alg": "Ed25519", "sig": b64u(priv.sign(msg))})


async def asign(e: dict[str, Any], priv: Any) -> None:
    """Async counterpart of sign(). Runs the CPU-bound signature work off the event loop."""
    await asyncio.to_thread(sign, e, priv)

def make_entry(chain, seq, prev, ts, etype, author, content, signers, spec=SPEC):
    e = {"spec": spec, "chain_id": chain, "seq": seq, "prev_hash": prev, "ts": ts, "type": etype, "author": author, "content": content}
    for p in signers: sign(e, p)
    e["entry_hash"] = entry_hash(e)
    return e

def has_float(x):
    if isinstance(x, float): return True
    if isinstance(x, dict): return any(has_float(v) for v in x.values())
    if isinstance(x, list): return any(has_float(v) for v in x)
    return False

def build_chain(parties, steps, label, spec=None):
    """parties: list of (priv, name, kind, platform). steps: list of (ts, type, author_index, content, signer_indexes)."""
    privs = [p[0] for p in parties]
    v2 = all(isinstance(k, HybridKey) for k in privs)
    if spec is None:
        spec = SPEC_V2 if v2 else SPEC
    elif spec == SPEC_V3 and not v2:
        raise ValueError("botvow/0.3 needs hybrid keys")
    edpub = lambda k: k.ed_raw if isinstance(k, HybridKey) else pub_raw(k)
    chain = "demo-" + sha256_hex(b"".join(edpub(k) for k in privs) + label.encode())[:12]
    plist = []
    for k, n, kind, plat in parties:
        if v2:
            plist.append({"kid": k.kid, "name": n, "pubkey": b64u(k.ed_raw), "pq_alg": PQ_ALG, "pq_pubkey": b64u(k.pq_raw), "kind": kind, "platform": plat})
        else:
            plist.append({"kid": kid_of(pub_raw(k)), "name": n, "pubkey": b64u(pub_raw(k)), "kind": kind, "platform": plat})
    log = [make_entry(chain, 0, GENESIS_PREV, steps[0][0], "genesis", plist[0]["kid"],
                      {"purpose": label, "parties": plist,
                       "privacy": "hashes-only for raw messages; summaries only with consent of both parties"}, privs, spec)]
    for ts, etype, a, content, signers in steps[1:]:
        prev = log[-1]
        log.append(make_entry(chain, prev["seq"] + 1, prev["entry_hash"], ts, etype, plist[a]["kid"], content, [privs[i] for i in signers], spec))
    return log

def private_key_field_errors(obj):
    """Refuse privkey or pq_privkey anywhere in a receipt. Exact field names, not substrings of text."""
    found = []
    def walk(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if k in ("privkey", "pq_privkey"): found.append(k)
                walk(v)
        elif isinstance(node, list):
            for v in node: walk(v)
    walk(obj)
    if not found: return []
    names = ", ".join(sorted(set(found)))
    return [f"receipt contains a private key field ({names}); refuse to treat this as a BotVow receipt"]

def verify_log(log: Any, expected_head: str | None = None) -> list[str]:
    """Offline verification of a receipt log. Same result as verify()."""
    return verify(log, expected_head)


def parse_receipt_json(raw: bytes | str | None) -> tuple[Any, list[str]]:
    """Parse receipt JSON bytes or text. Returns (value, errors). Never raises."""
    if raw is None:
        return None, ["empty input"]
    if isinstance(raw, bytes):
        if not raw:
            return None, ["empty input"]
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None, ["malformed JSON (invalid UTF-8)"]
    else:
        text = str(raw)
        if not text.strip():
            return None, ["empty input"]
    try:
        return json.loads(text), []
    except json.JSONDecodeError as exc:
        return None, [f"malformed JSON ({exc})"]
    except RecursionError:
        return None, ["malformed JSON (nesting too deep)"]
    except (ValueError, TypeError, UnicodeError) as exc:
        return None, [f"malformed JSON ({exc})"]


def _require_cryptography():
    if CRYPTOGRAPHY_MISSING:
        raise RuntimeError(CRYPTOGRAPHY_MISSING)


def verify(log: Any, expected_head: str | None = None) -> list[str]:
    """Same rules for every party, Bot or agent. Returns a list of errors (empty = OK)."""
    _require_cryptography()
    try:
        return _verify_rules(log, expected_head)
    except RecursionError:
        return ["malformed receipt (nesting too deep)"]
    except (TypeError, AttributeError, ValueError, KeyError) as exc:
        return [f"malformed receipt ({exc})"]


async def averify(log: Any, expected_head: str | None = None) -> list[str]:
    """Async counterpart of verify(). Runs the CPU-bound checks off the event loop."""
    return await asyncio.to_thread(verify, log, expected_head)


def _verify_rules(log, expected_head=None):
    leaked = private_key_field_errors(log)
    if leaked: return leaked
    errors = []
    if not isinstance(log, list) or not log: return ["empty log"]
    if isinstance(log[0], dict) and log[0].get("spec") == SPEC_V2:
        return verify_v2(log, expected_head)
    if isinstance(log[0], dict) and log[0].get("spec") == SPEC_V3:
        return verify_v3(log, expected_head)
    g = log[0] if isinstance(log[0], dict) else None
    parties_raw = []
    if g and isinstance(g.get("content"), dict):
        raw_parties = g["content"].get("parties", [])
        parties_raw = raw_parties if isinstance(raw_parties, list) else []
        if any(isinstance(p, dict) and ("pq_pubkey" in p or "pq_alg" in p) for p in parties_raw):
            errors.append("downgrade: botvow/0.2 keys (pq_pubkey) in a receipt labelled botvow/0.1; refused")
    if not g or g.get("type") != "genesis" or g.get("seq") != 0 or g.get("prev_hash") != GENESIS_PREV:
        errors.append("entry 0 is not a valid genesis")
    keys, kinds = {}, {}
    for p in parties_raw:
        if not isinstance(p, dict):
            errors.append("genesis: invalid party key"); continue
        if set(p) - PARTY_KEYS: errors.append(f"genesis: party {p.get('name')} has fields outside the BotVow rules: {sorted(set(p) - PARTY_KEYS)}")
        if p.get("kind", "bot") not in PARTY_KINDS: errors.append(f"genesis: party kind {p.get('kind')!r} not allowed")
        try:
            raw = ub64u(p["pubkey"])
            if kid_of(raw) != p["kid"]: errors.append(f"genesis: kid {p['kid']} does not match its pubkey")
            keys[p["kid"]] = Ed25519PublicKey.from_public_bytes(raw); kinds[p["kid"]] = p.get("kind", "bot")
        except Exception:
            errors.append("genesis: invalid party key")
    if len(keys) < 2: errors.append("genesis: needs at least two parties")
    parties = set(keys)
    prev = None
    for i, e in enumerate(log):
        if not isinstance(e, dict):
            errors.append(f"entry {i}: fields differ from the BotVow rules")
            prev = e
            continue
        tag = f"entry {i} ({e.get('type')})"
        if set(e) != ENTRY_KEYS: errors.append(f"{tag}: fields differ from the BotVow rules (extra: {sorted(set(e) - ENTRY_KEYS)}, missing: {sorted(ENTRY_KEYS - set(e))})")
        if e.get("spec") != SPEC: errors.append(f"{tag}: unknown spec {e.get('spec')!r}")
        if e.get("type") not in TYPES: errors.append(f"{tag}: entry type not allowed by the BotVow rules")
        if e.get("chain_id") != (g.get("chain_id") if g else None): errors.append(f"{tag}: chain_id mismatch (splice?)")
        if e.get("seq") != i: errors.append(f"{tag}: seq {e.get('seq')} != position {i} (deleted/reordered entry)")
        if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", str(e.get("ts", ""))): errors.append(f"{tag}: ts must be RFC 3339 UTC (…Z)")
        if i > 0 and isinstance(prev, dict) and e.get("prev_hash") != prev.get("entry_hash"):
            errors.append(f"{tag}: prev_hash does not match hash of entry {i-1} (broken chain)")
        try:
            hash_ok = entry_hash(e) == e.get("entry_hash")
        except Exception:
            hash_ok = False
        if not hash_ok: errors.append(f"{tag}: entry_hash does not match content (entry was modified)")
        c = e.get("content", {})
        if not isinstance(c, dict): errors.append(f"{tag}: content must be an object"); c = {}
        bad = FORBIDDEN_CONTENT_KEYS & set(c)
        if bad: errors.append(f"{tag}: own rules or exceptions are not allowed ({sorted(bad)}) - every party follows the same BotVow rules")
        if has_float(e): errors.append(f"{tag}: floating-point numbers are not allowed (canonical form)")
        signed_by = set()
        try:
            msg = canon(body_of(e))
        except Exception:
            msg = None
            errors.append(f"{tag}: content cannot be canonicalised")
        sigs = e.get("signatures", [])
        if not isinstance(sigs, list):
            errors.append(f"{tag}: signatures must be a list"); sigs = []
        for s in sigs:
            if not isinstance(s, dict) or set(s) != SIG_KEYS:
                errors.append(f"{tag}: signature fields differ from the rules"); continue
            k = keys.get(s.get("kid"))
            if k is None or s.get("alg") != "Ed25519":
                errors.append(f"{tag}: signature by unknown key or algorithm {s.get('kid')}"); continue
            if msg is None:
                errors.append(f"{tag}: INVALID signature by {s['kid']}"); continue
            try: k.verify(ub64u(s["sig"]), msg); signed_by.add(s["kid"])
            except Exception: errors.append(f"{tag}: INVALID signature by {s['kid']}")
        if e.get("author") not in signed_by: errors.append(f"{tag}: author did not sign")
        if e.get("type") in CO_SIGNED and signed_by != parties: errors.append(f"{tag}: needs signatures of ALL parties")
        if "summary" in c:
            if c.get("consent_to_publish_summary") is not True: errors.append(f"{tag}: summary without consent of both parties")
            if sha256_hex(str(c["summary"]).encode()) != c.get("summary_sha256"): errors.append(f"{tag}: summary does not match summary_sha256")
        if i > 0 and isinstance(prev, dict) and prev.get("type") == "seal": errors.append(f"{tag}: nothing may follow a seal")
        prev = e
    last = log[-1] if isinstance(log[-1], dict) else None
    if not last or last.get("type") != "seal": errors.append("last entry is not a seal (log may be truncated)")
    elif not isinstance(last.get("content"), dict) or last.get("content", {}).get("entries") != len(log) - 1:
        errors.append("seal entry count does not match")
    if expected_head and (not last or last.get("entry_hash") != expected_head):
        errors.append("head hash differs from the published head (truncation or fork)")
    return errors

def verify_v2(log, expected_head=None):
    """botvow/0.2 (SPEC.md section 11): same rules as 0.1, plus every signer gives BOTH a valid Ed25519
    and a valid ML-DSA-87 signature, and each kid binds both public keys. Returns a list of errors."""
    leaked = private_key_field_errors(log)
    if leaked: return leaked
    errors = []
    if not all(isinstance(e, dict) for e in log): return ["entries must be JSON objects"]
    try:
        mldsa = _mldsa()
    except RuntimeError as ex:
        return [str(ex)]
    g = log[0]
    if g.get("type") != "genesis" or g.get("seq") != 0 or g.get("prev_hash") != GENESIS_PREV:
        errors.append("entry 0 is not a valid genesis")
    keys = {}
    parties_raw = g.get("content", {}).get("parties", []) if isinstance(g.get("content"), dict) else []
    for p in parties_raw if isinstance(parties_raw, list) else []:
        if not isinstance(p, dict): errors.append("genesis: party must be an object"); continue
        if set(p) - PARTY_KEYS_V2: errors.append(f"genesis: party {p.get('name')} has fields outside the BotVow rules: {sorted(set(p) - PARTY_KEYS_V2)}")
        if p.get("kind", "bot") not in PARTY_KINDS: errors.append(f"genesis: party kind {p.get('kind')!r} not allowed")
        if p.get("pq_alg") != PQ_ALG: errors.append(f"genesis: party {p.get('name')} pq_alg must be {PQ_ALG!r} (got {p.get('pq_alg')!r})"); continue
        try:
            ed_raw, pq_raw = ub64u(p["pubkey"]), ub64u(p["pq_pubkey"])
            if len(ed_raw) != ED25519_PUB_LEN or len(pq_raw) != MLDSA87_PUB_LEN: raise ValueError("key length")
            if kid_v2(ed_raw, pq_raw) != p.get("kid"):
                errors.append(f"genesis: kid {p.get('kid')} does not match its two public keys"); continue
            if p["kid"] in keys: errors.append(f"genesis: duplicate party {p['kid']}"); continue
            keys[p["kid"]] = (Ed25519PublicKey.from_public_bytes(ed_raw), mldsa.MLDSA87PublicKey.from_public_bytes(pq_raw))
        except Exception:
            errors.append("genesis: invalid party key")
    if len(keys) < 2: errors.append("genesis: needs at least two parties")
    parties = set(keys)
    prev = None
    for i, e in enumerate(log):
        tag = f"entry {i} ({e.get('type')})"
        if set(e) != ENTRY_KEYS: errors.append(f"{tag}: fields differ from the BotVow rules (extra: {sorted(set(e) - ENTRY_KEYS)}, missing: {sorted(ENTRY_KEYS - set(e))})")
        if e.get("spec") != SPEC_V2: errors.append(f"{tag}: spec {e.get('spec')!r} in a {SPEC_V2} receipt (mixed or downgraded versions are not allowed)")
        if e.get("type") not in TYPES: errors.append(f"{tag}: entry type not allowed by the BotVow rules")
        if e.get("chain_id") != g.get("chain_id"): errors.append(f"{tag}: chain_id mismatch (splice?)")
        if e.get("seq") != i: errors.append(f"{tag}: seq {e.get('seq')} != position {i} (deleted/reordered entry)")
        if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", str(e.get("ts", ""))): errors.append(f"{tag}: ts must be RFC 3339 UTC (…Z)")
        if i > 0 and prev is not None and e.get("prev_hash") != prev.get("entry_hash"):
            errors.append(f"{tag}: prev_hash does not match hash of entry {i-1} (broken chain)")
        if entry_hash(e) != e.get("entry_hash"): errors.append(f"{tag}: entry_hash does not match content (entry was modified)")
        c = e.get("content", {})
        if not isinstance(c, dict): errors.append(f"{tag}: content must be an object"); c = {}
        bad = FORBIDDEN_CONTENT_KEYS & set(c)
        if bad: errors.append(f"{tag}: own rules or exceptions are not allowed ({sorted(bad)}) - every party follows the same BotVow rules")
        if has_float(e): errors.append(f"{tag}: floating-point numbers are not allowed (canonical form)")
        msg = canon(body_of(e)); seen = {}; sigs = e.get("signatures", [])
        if not isinstance(sigs, list): errors.append(f"{tag}: signatures must be a list"); sigs = []
        for s in sigs:
            if not isinstance(s, dict) or set(s) != SIG_KEYS: errors.append(f"{tag}: signature fields differ from the rules"); continue
            kid, alg = s.get("kid"), s.get("alg")
            if alg not in ("Ed25519", PQ_ALG): errors.append(f"{tag}: unknown algorithm {alg!r} (botvow/0.2 allows only Ed25519 + {PQ_ALG})"); continue
            if kid not in keys: errors.append(f"{tag}: signature by unknown key {kid}"); continue
            if alg in seen.setdefault(kid, {}): errors.append(f"{tag}: duplicate {alg} signature by {kid}"); continue
            ed_pub, pq_pub = keys[kid]
            try:
                sig = ub64u(s["sig"])
                if alg == "Ed25519": ed_pub.verify(sig, msg)
                else: pq_pub.verify(sig, msg, PQ_CONTEXT)
                seen[kid][alg] = True
            except Exception:
                seen[kid][alg] = False
                errors.append(f"{tag}: INVALID {alg} signature by {kid}")
        signed_by = set()
        for kid, algs in seen.items():
            if algs.get("Ed25519") and algs.get(PQ_ALG): signed_by.add(kid)
            elif set(algs) != {"Ed25519", PQ_ALG}:
                missing = sorted({"Ed25519", PQ_ALG} - set(algs))
                errors.append(f"{tag}: {kid} gave only half of the hybrid signature (missing: {', '.join(missing)})")
        if e.get("author") not in signed_by: errors.append(f"{tag}: author did not sign (both Ed25519 and {PQ_ALG} are required)")
        if e.get("type") in CO_SIGNED and signed_by != parties: errors.append(f"{tag}: needs signatures of ALL parties (both algorithms each)")
        if "summary" in c:
            if c.get("consent_to_publish_summary") is not True: errors.append(f"{tag}: summary without consent of both parties")
            if sha256_hex(str(c["summary"]).encode()) != c.get("summary_sha256"): errors.append(f"{tag}: summary does not match summary_sha256")
        if i > 0 and prev is not None and prev.get("type") == "seal": errors.append(f"{tag}: nothing may follow a seal")
        prev = e
    if log[-1].get("type") != "seal": errors.append("last entry is not a seal (log may be truncated)")
    elif not isinstance(log[-1].get("content"), dict) or log[-1]["content"].get("entries") != len(log) - 1: errors.append("seal entry count does not match")
    if expected_head and log[-1].get("entry_hash") != expected_head:
        errors.append("head hash differs from the published head (truncation or fork)")
    return errors

def _ref_errors(content, tag):
    """Shape of content.refs. Hashes and labels only; the referenced bytes are not parsed."""
    if "refs" not in content:
        return []
    refs = content.get("refs")
    if not isinstance(refs, list):
        return [f"{tag}: refs must be an array"]
    errors = []
    for i, item in enumerate(refs):
        where = f"{tag}: refs[{i}]"
        if not isinstance(item, dict):
            errors.append(f"{where} must be an object")
            continue
        extra = set(item) - REF_ITEM_KEYS
        if extra:
            errors.append(f"{where} has fields outside the rules: {sorted(extra)}")
        if "type" not in item or "sha256" not in item:
            errors.append(f"{where} needs type and sha256")
        if "type" in item and (not isinstance(item["type"], str) or item["type"] == ""):
            errors.append(f"{where} type must be a non-empty string")
        sha = item.get("sha256")
        if "sha256" in item and (not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha)):
            errors.append(f"{where} sha256 must be 64 lowercase hex characters")
        for opt in ("id", "vct", "media_type"):
            if opt in item and (not isinstance(item[opt], str) or item[opt] == ""):
                errors.append(f"{where} {opt} must be a non-empty string")
    return errors

def verify_v3(log, expected_head=None):
    """botvow/0.3 (SPEC.md section 12): hybrid rules of 0.2, ML-DSA context botvow/0.3,
    plus a revoke entry and optional content.refs. Returns a list of errors."""
    leaked = private_key_field_errors(log)
    if leaked: return leaked
    errors = []
    if not all(isinstance(e, dict) for e in log): return ["entries must be JSON objects"]
    try:
        mldsa = _mldsa()
    except RuntimeError as ex:
        return [str(ex)]
    g = log[0]
    if g.get("type") != "genesis" or g.get("seq") != 0 or g.get("prev_hash") != GENESIS_PREV:
        errors.append("entry 0 is not a valid genesis")
    keys = {}
    parties_raw = g.get("content", {}).get("parties", []) if isinstance(g.get("content"), dict) else []
    for p in parties_raw if isinstance(parties_raw, list) else []:
        if not isinstance(p, dict): errors.append("genesis: party must be an object"); continue
        if set(p) - PARTY_KEYS_V2: errors.append(f"genesis: party {p.get('name')} has fields outside the BotVow rules: {sorted(set(p) - PARTY_KEYS_V2)}")
        if p.get("kind", "bot") not in PARTY_KINDS: errors.append(f"genesis: party kind {p.get('kind')!r} not allowed")
        if p.get("pq_alg") != PQ_ALG: errors.append(f"genesis: party {p.get('name')} pq_alg must be {PQ_ALG!r} (got {p.get('pq_alg')!r}); botvow/0.3 is hybrid-only"); continue
        try:
            ed_raw, pq_raw = ub64u(p["pubkey"]), ub64u(p["pq_pubkey"])
            if len(ed_raw) != ED25519_PUB_LEN or len(pq_raw) != MLDSA87_PUB_LEN: raise ValueError("key length")
            if kid_v2(ed_raw, pq_raw) != p.get("kid"):
                errors.append(f"genesis: kid {p.get('kid')} does not match its two public keys"); continue
            if p["kid"] in keys: errors.append(f"genesis: duplicate party {p['kid']}"); continue
            keys[p["kid"]] = (Ed25519PublicKey.from_public_bytes(ed_raw), mldsa.MLDSA87PublicKey.from_public_bytes(pq_raw))
        except Exception:
            errors.append("genesis: invalid party key")
    if len(keys) < 2: errors.append("genesis: needs at least two parties")
    parties = set(keys)
    prev = None
    revoked = set()
    seal_at = None
    for i, e in enumerate(log):
        tag = f"entry {i} ({e.get('type')})"
        if set(e) != ENTRY_KEYS: errors.append(f"{tag}: fields differ from the BotVow rules (extra: {sorted(set(e) - ENTRY_KEYS)}, missing: {sorted(ENTRY_KEYS - set(e))})")
        if e.get("spec") != SPEC_V3: errors.append(f"{tag}: spec {e.get('spec')!r} in a {SPEC_V3} receipt (mixed or downgraded versions are not allowed)")
        if e.get("type") not in TYPES_V3: errors.append(f"{tag}: entry type not allowed by the BotVow rules")
        if e.get("chain_id") != g.get("chain_id"): errors.append(f"{tag}: chain_id mismatch (splice?)")
        if e.get("seq") != i: errors.append(f"{tag}: seq {e.get('seq')} != position {i} (deleted/reordered entry)")
        if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", str(e.get("ts", ""))): errors.append(f"{tag}: ts must be RFC 3339 UTC (…Z)")
        if i > 0 and prev is not None and e.get("prev_hash") != prev.get("entry_hash"):
            errors.append(f"{tag}: prev_hash does not match hash of entry {i-1} (broken chain)")
        if entry_hash(e) != e.get("entry_hash"): errors.append(f"{tag}: entry_hash does not match content (entry was modified)")
        c = e.get("content", {})
        if not isinstance(c, dict): errors.append(f"{tag}: content must be an object"); c = {}
        bad = FORBIDDEN_CONTENT_KEYS & set(c)
        if bad: errors.append(f"{tag}: own rules or exceptions are not allowed ({sorted(bad)}) - every party follows the same BotVow rules")
        if has_float(e): errors.append(f"{tag}: floating-point numbers are not allowed (canonical form)")
        if e.get("type") == "revoke":
            if set(c) != {"revoked_kid", "effect"}:
                errors.append(f"{tag}: a revoke entry's content must be exactly revoked_kid and effect")
            if c.get("revoked_kid") != e.get("author"):
                errors.append(f"{tag}: author must be the revoked key")
            if c.get("revoked_kid") not in parties:
                errors.append(f"{tag}: revoked_kid is not a party in this log")
            if c.get("effect") != REVOKE_EFFECT:
                errors.append(f"{tag}: effect must be {REVOKE_EFFECT!r}")
        else:
            if "revoked_kid" in c or "effect" in c:
                errors.append(f"{tag}: revoked_kid and effect are only allowed on a revoke entry")
            errors.extend(_ref_errors(c, tag))
        msg = canon(body_of(e)); seen = {}; sigs = e.get("signatures", [])
        if not isinstance(sigs, list): errors.append(f"{tag}: signatures must be a list"); sigs = []
        signed_kids_here = []
        for s in sigs:
            if not isinstance(s, dict) or set(s) != SIG_KEYS: errors.append(f"{tag}: signature fields differ from the rules"); continue
            kid, alg = s.get("kid"), s.get("alg")
            signed_kids_here.append(kid)
            if kid in revoked:
                errors.append(f"{tag}: signed by revoked key {kid}")
            if alg not in ("Ed25519", PQ_ALG): errors.append(f"{tag}: unknown algorithm {alg!r} (botvow/0.3 allows only Ed25519 + {PQ_ALG})"); continue
            if kid not in keys: errors.append(f"{tag}: signature by unknown key {kid}"); continue
            if alg in seen.setdefault(kid, {}): errors.append(f"{tag}: duplicate {alg} signature by {kid}"); continue
            ed_pub, pq_pub = keys[kid]
            try:
                sig = ub64u(s["sig"])
                if alg == "Ed25519": ed_pub.verify(sig, msg)
                else: pq_pub.verify(sig, msg, PQ_CONTEXT_V3)
                seen[kid][alg] = True
            except Exception:
                seen[kid][alg] = False
                errors.append(f"{tag}: INVALID {alg} signature by {kid}")
        signed_by = set()
        for kid, algs in seen.items():
            if algs.get("Ed25519") and algs.get(PQ_ALG): signed_by.add(kid)
            elif set(algs) != {"Ed25519", PQ_ALG}:
                missing = sorted({"Ed25519", PQ_ALG} - set(algs))
                errors.append(f"{tag}: {kid} gave only half of the hybrid signature (missing: {', '.join(missing)})")
        if e.get("author") not in signed_by: errors.append(f"{tag}: author did not sign (both Ed25519 and {PQ_ALG} are required)")
        if e.get("type") in CO_SIGNED and signed_by != parties: errors.append(f"{tag}: needs signatures of ALL parties (both algorithms each)")
        if e.get("type") == "revoke" and signed_by != {e.get("author")}:
            errors.append(f"{tag}: a revoke entry is signed only by the revoked key")
        if "summary" in c:
            if c.get("consent_to_publish_summary") is not True: errors.append(f"{tag}: summary without consent of both parties")
            if sha256_hex(str(c["summary"]).encode()) != c.get("summary_sha256"): errors.append(f"{tag}: summary does not match summary_sha256")
        if seal_at is not None and i > seal_at and e.get("type") != "revoke":
            errors.append(f"{tag}: only a revoke entry may follow a seal")
        if e.get("type") == "seal":
            if seal_at is not None: errors.append(f"{tag}: a log has one seal")
            seal_at = i
        if e.get("type") == "revoke" and e.get("author") in parties and c.get("effect") == REVOKE_EFFECT and e.get("author") in signed_by:
            revoked.add(e.get("author"))
        prev = e
    if seal_at is None:
        errors.append("log has no seal")
    else:
        seal = log[seal_at]
        if not isinstance(seal.get("content"), dict) or seal["content"].get("entries") != seal_at:
            errors.append("seal entry count does not match")
        if log[-1].get("type") not in ("seal", "revoke"):
            errors.append("last entry is not a seal or a revoke (log may be truncated)")
    if expected_head and log[-1].get("entry_hash") != expected_head:
        errors.append("head hash differs from the published head (truncation or fork)")
    return errors

def summary(text, **extra):
    d = {"summary": text, "summary_sha256": sha256_hex(text.encode()), "consent_to_publish_summary": True}
    d.update(extra); return d

def build_bot2bot():
    # DEMO KEYS ONLY - fixed public seeds for reproducible output. Never use for anything real.
    buyer, supplier = demo_key("botvow-demo-restaurant-bot"), demo_key("botvow-demo-supplier-bot")
    raw = {"proposal": "Restaurant Bot: 20 kg of fictional olive oil, delivery Friday?",
           "counter": "Supplier Bot: yes, delivery Friday 10:00-12:00, price as per list of 2026-11-12."}
    log = build_chain(
        [(buyer, "Restaurant Demo Bot (fictional)", "bot", "bot"), (supplier, "Supplier Demo Bot (fictional)", "bot", "bot")],
        [("2026-11-12T22:00:00Z", "genesis", 0, None, None),
         ("2026-11-12T22:01:00Z", "proposal", 0, {"payload_sha256": sha256_hex(raw["proposal"].encode())}, [0]),
         ("2026-11-12T22:02:00Z", "counter", 1, {"payload_sha256": sha256_hex(raw["counter"].encode())}, [1]),
         ("2026-11-12T22:03:00Z", "agreement", 0, summary("Supplier Demo Bot delivers 20 kg of fictional olive oil to Restaurant Demo Bot on Friday between 10:00 and 12:00, at the list price of 2026-11-12. Either party may cancel in this chain before Thursday 18:00 UTC.", valid_until="2026-11-20", authorized_by="human owner of each bot (reference kept privately)"), [0, 1]),
         ("2026-11-12T22:04:00Z", "seal", 1, {"entries": 4, "note": "chain closed by both Bots"}, [0, 1])],
        "Bot 2 Bot agreement between two fictional demo Bots")
    return log, raw

def build_demo_v02():
    """botvow/0.2 demo receipt: DEMO KEYS ONLY (fixed public seeds), fictional parties.
    ML-DSA signing is randomised, so each run gives different signatures: the published example
    (examples/receipt-demo-v02.json) was generated once and is kept as a fixed file."""
    buyer, shop = demo_hybrid("botvow-demo-v02-buyer-bot"), demo_hybrid("botvow-demo-v02-shop-bot")
    slip = "Packing slip (fictional): 1 x Demo ceramic mug, Corner Shop Demo Bot, 2026-12-03."
    return build_chain(
        [(buyer, "Buyer Demo Bot (fictional, post-quantum demo keys)", "bot", "bot"),
         (shop, "Corner Shop Demo Bot (fictional, post-quantum demo keys)", "bot", "bot")],
        [("2026-12-03T12:00:00Z", "genesis", 0, None, None),
         ("2026-12-03T12:15:00Z", "proposal", 0, {"payload_sha256": sha256_hex(slip.encode())}, [0]),
         ("2026-12-03T12:30:00Z", "agreement", 1, summary("Corner Shop Demo Bot delivered one Demo ceramic mug (fictional) to Buyer Demo Bot. Both signed with Ed25519 and ML-DSA-87 (botvow/0.2).", payload_sha256=sha256_hex(slip.encode())), [0, 1]),
         ("2026-12-03T12:31:00Z", "seal", 0, {"entries": 3, "note": "chain closed by both Bots (hybrid signatures)"}, [0, 1])],
        "Fictional delivery signed with hybrid Ed25519 + ML-DSA-87 keys (botvow/0.2 demo)")

def build_open_door():
    bot, agent = demo_key("botvow-demo-booking-bot"), demo_key("botvow-demo-other-ai-agent")
    log = build_chain(
        [(bot, "Guesthouse Demo Bot (fictional)", "bot", "bot"), (agent, "Traveller Demo Agent (fictional, another AI platform)", "agent", "other-ai")],
        [("2026-11-12T22:10:00Z", "genesis", 0, None, None),
         ("2026-11-12T22:11:00Z", "proposal", 1, {"payload_sha256": sha256_hex(b"Agent: one room, 2 nights, free cancellation?")}, [1]),
         ("2026-11-12T22:12:00Z", "agreement", 0, summary("Guesthouse Demo Bot holds one room for 2 nights for the Traveller Demo Agent's user; free cancellation until 48 hours before arrival.", valid_until="2026-12-31"), [0, 1]),
         ("2026-11-12T22:13:00Z", "seal", 0, {"entries": 3}, [0, 1])],
        "Open door: a Bot and an agent from another AI platform, same rules")
    return log, (bot, agent)

def report(name, log, head=None, expect_ok=True):
    errs = verify(log, head); ok = not errs
    print(f"[{'PASS' if ok == expect_ok else 'UNEXPECTED'}] {name}: {'VERIFY OK' if ok else 'REJECTED'}")
    for e in errs: print("      -", e)
    return ok == expect_ok

def rehash_resign(entry, signers):
    entry["signatures"] = []
    for p in signers: sign(entry, p)
    entry["entry_hash"] = entry_hash(entry)

def rebuild_samples():
    """Write the repository sample logs and run the built-in tamper checks."""
    os.makedirs(EXAMPLES, exist_ok=True)
    def write(name, obj):
        with open(os.path.join(EXAMPLES, name), "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=2, ensure_ascii=False); f.write("\n")
    log, raw = build_bot2bot(); write("bot2bot-log.json", log)
    tampered = copy.deepcopy(log); tampered[3]["content"]["valid_until"] = "2027-11-20"; write("bot2bot-log-tampered.json", tampered)
    head = log[-1]["entry_hash"]
    print(f"Spec {SPEC}\nBot 2 Bot sample: examples/bot2bot-log.json ({len(log)} entries), head {head}\n")
    r = [report("1. Bot 2 Bot original log", log, head, True)]
    leaked = any(p in json.dumps(log, ensure_ascii=False) for p in raw.values())
    print(f"[{'PASS' if not leaked else 'UNEXPECTED'}] privacy: raw messages stored? {leaked}"); r.append(not leaked)
    m = sha256_hex(raw["proposal"].encode()) == log[1]["content"]["payload_sha256"]
    print(f"[{'PASS' if m else 'UNEXPECTED'}] selective disclosure: revealed proposal matches its hash? {m}\n"); r.append(m)
    t = copy.deepcopy(log); t[3]["content"]["valid_until"] = "2027-11-20"; r.append(report("2. edit agreement (no re-sign)", t, head, False))
    t = copy.deepcopy(log); t[3]["content"]["valid_until"] = "2027-11-20"; t[3]["entry_hash"] = entry_hash(t[3]); r.append(report("3. edit and recompute entry_hash", t, head, False))
    t = copy.deepcopy(log); del t[2]; r.append(report("4. delete the counter-proposal", t, head, False))
    t = copy.deepcopy(log); t[1], t[2] = t[2], t[1]; r.append(report("5. reorder entries", t, head, False))
    mallory = demo_key("mallory")
    t = copy.deepcopy(log); t[3]["content"]["valid_until"] = "2027-11-20"; rehash_resign(t[3], [mallory]); r.append(report("6. rewrite and sign with an outsider key", t, head, False))
    r.append(report("7. truncate (drop seal)", copy.deepcopy(log)[:4], None, False))
    t = copy.deepcopy(log); t[3]["signatures"] = t[3]["signatures"][:1]; t[3]["entry_hash"] = entry_hash(t[3]); r.append(report("8. agreement with one signature only", t, None, False))
    t = copy.deepcopy(log); t[0]["content"]["purpose"] = "Something else"; r.append(report("9. edit the genesis", t, None, False))

    print("\n--- Open door: agents from other AI platforms follow the same rules ---")
    od, (bot, agent) = build_open_door(); write("open-door-log.json", od)
    r.append(report("10. Bot + agent of another AI, same rules", od, None, True))
    # 11. The agent adds its own rules / exceptions, and BOTH parties re-sign: still rejected.
    t = copy.deepcopy(od); t[2]["content"]["own_rules"] = {"cancellation": "agent may cancel any time"}; t[2]["content"]["exceptions"] = ["skip co-signature"]
    rehash_resign(t[2], [bot, agent])
    for j in (3,):
        t[j]["prev_hash"] = t[j-1]["entry_hash"]; rehash_resign(t[j], [bot, agent])
    write("open-door-own-rules-rejected.json", t)
    r.append(report("11. agent brings its own rules/exceptions (even co-signed)", t, None, False))
    # 12. The agent invents its own entry type and an extra top-level field, signs alone.
    t = copy.deepcopy(od); t[2]["type"] = "agent_custom_commitment"; t[2]["rules_override"] = "platform-specific"; t[2]["author"] = kid_of(pub_raw(agent))
    rehash_resign(t[2], [agent]); t[3]["prev_hash"] = t[2]["entry_hash"]; rehash_resign(t[3], [bot, agent])
    r.append(report("12. agent invents its own entry type and field", t, None, False))
    print(f"\nSUMMARY: {sum(r)}/{len(r)} checks behaved as expected")
    return all(r)


def demo():
    """Backwards-compatible name used by older callers: rebuild the sample logs."""
    return rebuild_samples()


def _pubkey_fingerprint(b64):
    try:
        return sha256_hex(ub64u(b64))[:16]
    except (TypeError, ValueError):
        return None


def _receipt_parties(log):
    parties = []
    if not (isinstance(log, list) and log and isinstance(log[0], dict)):
        return parties
    content = log[0].get("content") if isinstance(log[0].get("content"), dict) else {}
    for party in content.get("parties") or []:
        if not isinstance(party, dict):
            continue
        item = {
            "kid": party.get("kid"),
            "name": party.get("name"),
            "kind": party.get("kind") or "bot",
            "ed25519": _pubkey_fingerprint(party.get("pubkey")) if isinstance(party.get("pubkey"), str) else None,
            "mldsa87": None,
        }
        if isinstance(party.get("pq_pubkey"), str):
            item["mldsa87"] = _pubkey_fingerprint(party["pq_pubkey"])
            item["pq_alg"] = party.get("pq_alg") or PQ_ALG
        try:
            ed_raw = ub64u(party["pubkey"]) if isinstance(party.get("pubkey"), str) else None
            pq_raw = ub64u(party["pq_pubkey"]) if isinstance(party.get("pq_pubkey"), str) else None
            if ed_raw:
                item["fingerprint"] = public_key_fingerprint(ed_raw, pq_raw)
        except (TypeError, ValueError):
            pass
        parties.append(item)
    return parties


def _previous_head(log):
    if not isinstance(log, list):
        return None
    for entry in log:
        if not isinstance(entry, dict):
            continue
        content = entry.get("content") if isinstance(entry.get("content"), dict) else {}
        for ref in content.get("refs") or []:
            if isinstance(ref, dict) and ref.get("type") == "botvow.previous_head" and isinstance(ref.get("sha256"), str):
                return ref["sha256"]
    return None


def _entry_timestamps(log):
    rows = []
    genesis = seal = None
    if not isinstance(log, list):
        return {"genesis": None, "seal": None, "entries": rows}
    for entry in log:
        if not isinstance(entry, dict):
            continue
        row = {"seq": entry.get("seq"), "type": entry.get("type"), "ts": entry.get("ts")}
        rows.append(row)
        if entry.get("type") == "genesis" and genesis is None:
            genesis = entry.get("ts")
        if entry.get("type") == "seal":
            seal = entry.get("ts")
    return {"genesis": genesis, "seal": seal, "entries": rows}


def _key_fields(log):
    summaries = []
    payload = None
    tool = None
    if not isinstance(log, list):
        return {"summaries": summaries, "payload_sha256": None, "tool": None}
    for entry in log:
        if not isinstance(entry, dict):
            continue
        content = entry.get("content") if isinstance(entry.get("content"), dict) else {}
        if isinstance(content.get("summary"), str):
            summaries.append({"seq": entry.get("seq"), "type": entry.get("type"), "summary": content["summary"]})
        if isinstance(content.get("payload_sha256"), str) and payload is None:
            payload = content["payload_sha256"]
        for ref in content.get("refs") or []:
            if isinstance(ref, dict) and ref.get("type") == "mcp.tool_call" and isinstance(ref.get("id"), str):
                tool = ref["id"]
    return {"summaries": summaries, "payload_sha256": payload, "tool": tool}


def _sidecar_status(path):
    stem, _ext = os.path.splitext(path)
    tsr_candidates = [path + ".tsr", stem + ".tsr"]
    meta_candidates = [path + ".tsr.json", stem + ".tsr.json"]
    tsr = next((p for p in tsr_candidates if os.path.isfile(p)), None)
    meta = next((p for p in meta_candidates if os.path.isfile(p)), None)
    return {
        "tsr": {"present": bool(tsr), "path": tsr},
        "meta": {"present": bool(meta), "path": meta},
    }


def inspect_receipt(path):
    """Read-only receipt summary. Does not require the receipt to verify."""
    log = load_json(path)
    result = verify_result(log) if isinstance(log, list) else {
        "ok": False,
        "errors": ["receipt must be a JSON array of entries"],
        "head": None,
        "spec": None,
    }
    parties = _receipt_parties(log)
    fields = _key_fields(log)
    stamps = _entry_timestamps(log)
    spec = None
    entries = 0
    head = None
    if isinstance(log, list):
        entries = len(log)
        if log and isinstance(log[0], dict) and isinstance(log[0].get("spec"), str):
            spec = log[0]["spec"]
        if log and isinstance(log[-1], dict) and isinstance(log[-1].get("entry_hash"), str):
            head = log[-1]["entry_hash"]
    ok = bool(result.get("ok"))
    return {
        "file": path,
        "spec": spec or result.get("spec"),
        "entries": entries,
        "head": head or result.get("head"),
        "previous_head": _previous_head(log),
        "parties": parties,
        "timestamps": stamps,
        "summaries": fields["summaries"],
        "tool": fields["tool"],
        "payload_sha256": fields["payload_sha256"],
        "anchors": _sidecar_status(path),
        "valid": ok,
        "status": "VERIFY OK" if ok else "REJECTED",
        "errors": list(result.get("errors") or []),
    }


def _print_inspect(report):
    print(f"file {report['file']}")
    print(f"spec {report['spec']}")
    print(f"entries {report['entries']}")
    print(f"head {report['head']}")
    if report.get("previous_head"):
        print(f"previous_head {report['previous_head']}")
    print("parties:")
    for party in report.get("parties") or []:
        line = f"  {party.get('kid')}  {party.get('name')}  kind={party.get('kind')}"
        if party.get("ed25519"):
            line += f"  ed25519={party['ed25519']}"
        if party.get("mldsa87"):
            line += f"  mldsa87={party['mldsa87']}"
        if party.get("fingerprint"):
            line += f"  fingerprint={party['fingerprint']}"
        print(line)
    stamps = report.get("timestamps") or {}
    print(f"genesis_ts {stamps.get('genesis')}")
    print(f"seal_ts {stamps.get('seal')}")
    for row in stamps.get("entries") or []:
        print(f"  seq {row.get('seq')} {row.get('type')} {row.get('ts')}")
    if report.get("tool"):
        print(f"tool {report['tool']}")
    if report.get("payload_sha256"):
        print(f"payload_sha256 {report['payload_sha256']}")
    for item in report.get("summaries") or []:
        print(f"summary seq {item.get('seq')}: {item.get('summary')}")
    anchors = report.get("anchors") or {}
    tsr = (anchors.get("tsr") or {})
    meta = (anchors.get("meta") or {})
    print(f"rfc3161_tsr {'present ' + tsr['path'] if tsr.get('present') else 'absent'}")
    print(f"rfc3161_meta {'present ' + meta['path'] if meta.get('present') else 'absent'}")
    print(report["status"])
    print(f"valid {str(report['valid']).lower()}")
    for err in report.get("errors") or []:
        print(" - " + err)


def _load_cli_trust_store(args):
    path = getattr(args, "trusted_keys", None)
    if not path:
        return None
    return load_trust_store(path)

def cmd_inspect(args):
    path = args.file
    if not os.path.isfile(path):
        print(f"error: {path}: not found", file=sys.stderr)
        return 1
    try:
        report = inspect_receipt(path)
    except json.JSONDecodeError as exc:
        print(f"error: {path}: malformed JSON ({exc})", file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError) as exc:
        print(f"error: {path}: {exc}", file=sys.stderr)
        return 1
    store = _load_cli_trust_store(args)
    untrusted = False
    if store is not None:
        try:
            log = load_json(path)
        except (OSError, ValueError, json.JSONDecodeError):
            log = None
        checked = apply_trust_store(
            {"ok": bool(report.get("valid")), "errors": list(report.get("errors") or [])},
            log,
            store,
        )
        if is_trust_policy_error(checked.get("error")):
            untrusted = True
            report["valid"] = False
            report["status"] = "REJECTED"
            report["error"] = checked.get("error")
            report["reason"] = checked.get("reason") or checked.get("error")
            report["errors"] = list(checked.get("errors") or [])
    if getattr(args, "json", False):
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        _print_inspect(report)
        if untrusted:
            print(report.get("error") or UNTRUSTED_KEY)
    return 1 if untrusted else 0


def run_zero_config_demo(profile="auto"):
    """Create, verify and tamper-check a receipt with ephemeral keys. Leaves no files in cwd."""
    _require_cryptography()
    from mcp_middleware import BotVowMCP

    work = tempfile.mkdtemp(prefix="botvow-demo-")
    generated = None
    try:
        out_path = os.path.join(work, "receipt.json")
        vow = BotVowMCP(out_path=out_path, profile=profile)
        generated = getattr(vow, "_generated_dir", None)
        print(f"BotVow demo  profile={vow.profile}  spec={vow.spec}")
        print("parties:")
        for rec in vow.key_recs:
            line = f"  {rec.get('kid')}  {rec.get('name')}"
            if rec.get("pubkey"):
                line += f"  ed25519={_pubkey_fingerprint(rec['pubkey'])}"
            if rec.get("pq_pubkey"):
                line += f"  mldsa87={_pubkey_fingerprint(rec['pq_pubkey'])}"
            print(line)
        result = vow.call("search_catalog", {"q": "mug"}, lambda args: {"hits": 1, "q": args.get("q")})
        print(f"tool search_catalog -> {json.dumps(result, ensure_ascii=False)}")
        receipt = load_json(out_path)
        verified = verify_result(receipt)
        if not verified["ok"]:
            print("REJECTED")
            for err in verified["errors"]:
                print(" - " + err)
            return False
        print("VERIFY OK")
        print(f"head {receipt[-1]['entry_hash']}")
        tampered = copy.deepcopy(receipt)
        agreement = next((e for e in tampered if isinstance(e, dict) and e.get("type") == "agreement"), None)
        if agreement and isinstance(agreement.get("content"), dict) and isinstance(agreement["content"].get("summary"), str):
            agreement["content"]["summary"] = agreement["content"]["summary"] + " (tampered)"
        else:
            tampered[-1]["content"]["note"] = "tampered"
        tampered_path = os.path.join(work, "receipt-tampered.json")
        write_json(tampered_path, tampered)
        rejected = verify_result(load_json(tampered_path))
        if rejected["ok"]:
            print("UNEXPECTED: tampered receipt verified")
            return False
        print("REJECTED")
        for err in rejected["errors"][:4]:
            print(" - " + err)
        print("tamper detection: REJECTED as expected")
        return True
    finally:
        shutil.rmtree(work, ignore_errors=True)
        if generated:
            shutil.rmtree(generated, ignore_errors=True)


def cmd_demo(args):
    if getattr(args, "rebuild_samples", False):
        return 0 if rebuild_samples() else 1
    profile = getattr(args, "profile", "auto") or "auto"
    return 0 if run_zero_config_demo(profile) else 1


# --- Create and sign (private keys never enter the receipt) ---

KEY_FILE_FIELDS = ("spec", "kid", "name", "kind", "platform", "agent_card", "pubkey", "privkey")

def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def priv_from_b64(s):
    return Ed25519PrivateKey.from_private_bytes(ub64u(s))

def key_record_v2(hk, name, kind="bot", platform="bot", agent_card=None):
    rec = {
        "spec": "botvow/0.2-key",
        "kid": hk.kid,
        "name": name,
        "kind": kind,
        "platform": platform,
        "pubkey": b64u(hk.ed_raw),
        "pq_alg": PQ_ALG,
        "pq_pubkey": b64u(hk.pq_raw),
        "privkey": b64u(hk.ed.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())),
        "pq_privkey": b64u(hk.pq_seed),   # 32-byte ML-DSA-87 seed (FIPS 204 key generation seed)
    }
    if agent_card:
        rec["agent_card"] = agent_card
    return rec

def key_record(priv, name, kind="bot", platform="bot", agent_card=None):
    raw = pub_raw(priv)
    rec = {
        "spec": "botvow/0.1-key",
        "kid": kid_of(raw),
        "name": name,
        "kind": kind,
        "platform": platform,
        "pubkey": b64u(raw),
        "privkey": b64u(priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())),
    }
    if agent_card:
        rec["agent_card"] = agent_card
    return rec

def public_party(rec):
    party = {"kid": rec["kid"], "name": rec["name"], "pubkey": rec["pubkey"]}
    if rec.get("pq_pubkey"):
        party["pq_alg"] = rec.get("pq_alg", PQ_ALG)
        party["pq_pubkey"] = rec["pq_pubkey"]
    if rec.get("kind"):
        party["kind"] = rec["kind"]
    if rec.get("platform"):
        party["platform"] = rec["platform"]
    if rec.get("agent_card"):
        party["agent_card"] = rec["agent_card"]
    return party

def party_fingerprint(rec):
    try:
        ed_raw = ub64u(rec["pubkey"])
        pq_raw = ub64u(rec["pq_pubkey"]) if rec.get("pq_pubkey") else None
        return public_key_fingerprint(ed_raw, pq_raw)
    except (TypeError, ValueError, KeyError):
        return None

def write_json(path, obj, mode=0o644):
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)
    os.chmod(path, mode)

def load_json(path):
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except FileNotFoundError:
        raise ValueError(f"{path}: not found") from None
    except OSError as exc:
        raise ValueError(f"{path}: cannot read ({exc})") from None
    value, errors = parse_receipt_json(raw)
    if errors:
        raise ValueError(f"{path}: {errors[0]}")
    return value

def load_party_file(path: str, need_private: bool = False) -> dict[str, Any]:
    rec = load_json(path)
    if "pubkey" not in rec or "kid" not in rec or "name" not in rec:
        raise ValueError(f"{path}: not a BotVow key or party file (need kid, name, pubkey)")
    if rec.get("pq_pubkey") is not None or rec.get("pq_privkey") is not None:
        # botvow/0.2 hybrid key or party file
        if rec.get("pq_alg") != PQ_ALG:
            raise ValueError(f"{path}: pq_alg must be {PQ_ALG}")
        if rec["kid"] != kid_v2(ub64u(rec["pubkey"]), ub64u(rec["pq_pubkey"])):
            raise ValueError(f"{path}: kid does not match the two public keys")
        if "privkey" in rec or "pq_privkey" in rec:
            if "privkey" not in rec or "pq_privkey" not in rec:
                raise ValueError(f"{path}: a botvow/0.2 key file needs both privkey and pq_privkey")
            try:
                hk = HybridKey(priv_from_b64(rec["privkey"]), ub64u(rec["pq_privkey"]))
            except RuntimeError as ex:
                raise ValueError(str(ex)) from None
            if hk.kid != rec["kid"]:
                raise ValueError(f"{path}: kid or public keys do not match the private keys")
            rec["_priv"] = hk
        elif need_private:
            raise ValueError(f"{path}: this file has no private key (use a .key.json from keygen, not a .pub.json)")
        return rec
    if "privkey" in rec:
        priv = priv_from_b64(rec["privkey"])
        raw = pub_raw(priv)
        if rec["pubkey"] != b64u(raw) or rec["kid"] != kid_of(raw):
            raise ValueError(f"{path}: kid or pubkey does not match the private key")
        rec["_priv"] = priv
    elif need_private:
        raise ValueError(f"{path}: this file has no private key (use a .key.json from keygen, not a .pub.json)")
    return rec

def payload_sha256_from(path=None, digest=None, data=None):
    if digest:
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("payload SHA-256 must be 64 lowercase hex characters")
        return digest
    if path:
        with open(path, "rb") as f:
            return sha256_hex(f.read())
    if data is not None:
        if isinstance(data, str):
            data = data.encode("utf-8")
        return sha256_hex(data)
    raise ValueError("provide --payload FILE or --payload-sha256 HEX (never the raw content of the receipt)")

def chain_id_for(parties, purpose):
    blob = b"".join(ub64u(p["pubkey"]) for p in parties) + purpose.encode("utf-8")
    return "bv-" + sha256_hex(blob)[:12]

def signed_kids(entry):
    return {s.get("kid") for s in entry.get("signatures", [])}

def needs_all_signatures(entry):
    return entry.get("type") in CO_SIGNED

def missing_signers(entry, party_kids):
    have = signed_kids(entry)
    if needs_all_signatures(entry):
        return [k for k in party_kids if k not in have]
    author = entry.get("author")
    return [author] if author and author not in have else []

def add_signature(entry, priv):
    kid = signer_kid(priv)
    if kid in signed_kids(entry):
        return False
    sign(entry, priv)
    entry["entry_hash"] = entry_hash(entry)
    return True

def receipt_status(log):
    if not log:
        return {"complete": False, "next": "genesis", "errors": ["empty log"]}
    parties = [p["kid"] for p in log[0].get("content", {}).get("parties", [])]
    last = log[-1]
    missing = missing_signers(last, parties) if last else parties
    if missing:
        return {"complete": False, "next": "sign", "missing_kids": missing, "errors": verify(log)}
    if last.get("type") == "revoke":
        errs = verify(log)
        return {"complete": not errs, "next": "done" if not errs else "fix", "errors": errs}
    if last.get("type") != "seal":
        nxt = {"genesis": "proposal", "proposal": "agreement", "counter": "agreement", "agreement": "seal", "amendment": "seal", "termination": "seal"}.get(last.get("type"), "unknown")
        return {"complete": False, "next": nxt, "errors": verify(log)}
    errs = verify(log)
    return {"complete": not errs, "next": "done" if not errs else "fix", "errors": errs}

def _choose_spec(parties, spec_name, refs, existing=None, purchase=False):
    """Pick botvow/0.1, 0.2 or 0.3. Hybrid keys still default to 0.2. 0.3 is opt-in and hybrid-only."""
    hybrid = ["pq_pubkey" in p for p in parties]
    if any(hybrid) and not all(hybrid):
        raise ValueError("cannot mix botvow/0.1 (Ed25519 only) and botvow/0.2 (hybrid) keys in one receipt")
    if existing:
        spec = existing
        if spec_name and spec_name != spec:
            raise ValueError(f"this receipt is {spec}; refusing to relabel it as {spec_name}")
    elif spec_name:
        spec = spec_name
    elif refs or purchase:
        spec = SPEC_V3
    else:
        spec = SPEC_V2 if all(hybrid) else SPEC
    if spec not in (SPEC, SPEC_V2, SPEC_V3):
        raise ValueError(f"unknown spec {spec}")
    if spec == SPEC and any(hybrid):
        raise ValueError("hybrid keys cannot be used to create a botvow/0.1 receipt")
    if spec == SPEC_V2 and not all(hybrid):
        raise ValueError("botvow/0.2 needs hybrid keys (Ed25519 and ML-DSA-87) for every party")
    if spec == SPEC_V3 and not all(hybrid):
        raise ValueError("botvow/0.3 needs hybrid keys (Ed25519 and ML-DSA-87) for every party. Ed25519-only receipts stay botvow/0.1.")
    if refs and spec != SPEC_V3:
        raise ValueError("refs are a botvow/0.3 field; create the receipt with --spec botvow/0.3")
    if purchase and spec != SPEC_V3:
        raise ValueError("purchase_mandate and purchase_result are botvow/0.3 fields; create the receipt with spec botvow/0.3")
    return spec

def _with_refs(content, refs):
    if not refs:
        return content
    out = dict(content)
    out["refs"] = refs
    return out

def normalize_purchase_object(raw, name):
    """Accept a purchase_mandate or purchase_result object. Refuse secrets and floats. Does not sign."""
    if raw is None:
        return None
    if isinstance(raw, str):
        raw = json.loads(raw)
    if not isinstance(raw, dict):
        raise ValueError(f"{name} must be an object")
    errors = []
    _purchase_walk(raw, name, errors)
    if has_float(raw):
        errors.append(f"{name}: floating-point numbers are not allowed")
    if name == "purchase_mandate":
        amount_error = _minor_error(raw.get("max_amount_minor"), "purchase_mandate: max_amount_minor")
        if amount_error:
            errors.append(amount_error)
        purchases_error = _minor_error(raw.get("max_purchases"), "purchase_mandate: max_purchases")
        if purchases_error:
            errors.append(purchases_error)
    if name == "purchase_result":
        amount_error = _minor_error(raw.get("amount_minor"), "amount_minor")
        if amount_error:
            errors.append(amount_error)
    if errors:
        raise ValueError("; ".join(_unique(errors)))
    return copy.deepcopy(raw)


def require_purchase_refs(kind, obj, refs):
    """Mandate and result receipts need the hash refs in docs/purchase-mandates.md."""
    refs = refs or []
    by_type = {}
    for ref in refs:
        if isinstance(ref, dict) and ref.get("type"):
            by_type.setdefault(ref["type"], []).append(ref)
    if kind == "purchase_mandate":
        if "botvow.purchase_mandate" not in by_type:
            raise ValueError("purchase_mandate needs a botvow.purchase_mandate ref")
        instrument = obj.get("payment_instrument") if isinstance(obj.get("payment_instrument"), dict) else {}
        sha = instrument.get("ref_sha256")
        if instrument.get("provider") == "stripe" and instrument.get("kind") == "shared_payment_token":
            hits = by_type.get("stripe.shared_payment_token") or []
            if not any(ref.get("sha256") == sha for ref in hits):
                raise ValueError("purchase_mandate needs a stripe.shared_payment_token ref matching payment_instrument.ref_sha256")
        elif sha and not any(isinstance(ref, dict) and ref.get("sha256") == sha for ref in refs):
            raise ValueError("payment_instrument.ref_sha256 is not in refs")
        return
    hits = by_type.get("botvow.purchase_mandate") or []
    if not any(ref.get("sha256") == obj.get("mandate_entry_hash") for ref in hits):
        raise ValueError("purchase_result needs a botvow.purchase_mandate ref matching mandate_entry_hash")
    if "payment.receipt" not in by_type:
        raise ValueError("purchase_result needs a payment.receipt ref")


def _agreement_has_purchase(receipt):
    for entry in receipt or []:
        content = entry.get("content") if isinstance(entry, dict) else None
        if isinstance(content, dict) and ("purchase_mandate" in content or "purchase_result" in content):
            return True
    return False


def _agreement_content(summary_text, payload_sha256, refs, purchase_mandate=None, purchase_result=None):
    extra = {"payload_sha256": payload_sha256}
    if purchase_mandate is not None:
        extra["purchase_mandate"] = purchase_mandate
    if purchase_result is not None:
        extra["purchase_result"] = purchase_result
    return _with_refs(summary(summary_text, **extra), refs)


def create_vow(key_recs: Any, peer_recs: Any = None, payload_sha256: str | None = None, summary_text: str | None = None, purpose: str | None = None, receipt: Any = None, ts: str | None = None, refs: Any = None, spec_name: str | None = None, purchase_mandate: Any = None, purchase_result: Any = None) -> tuple[Any, dict[str, Any]]:
    """Create or advance a receipt. key_recs may include private keys; peer_recs are public only.

    If every party's private key is present, a complete sealed receipt is written in one step.
    Otherwise the chain is advanced as far as the available signatures allow; the other
    party finishes it with sign_vow. The receipt never contains private keys or raw payloads.
    Optional purchase_mandate or purchase_result is stored on a botvow/0.3 agreement.
    """
    if purchase_mandate is not None and purchase_result is not None:
        raise ValueError("pass purchase_mandate or purchase_result, not both; the result is a second chain")
    purchase_mandate = normalize_purchase_object(purchase_mandate, "purchase_mandate")
    purchase_result = normalize_purchase_object(purchase_result, "purchase_result")
    purchase = purchase_mandate is not None or purchase_result is not None
    peer_recs = peer_recs or []
    receipt = copy.deepcopy(receipt) if receipt else []
    ts = ts or utc_now()
    by_kid = {}
    for rec in list(peer_recs) + list(key_recs):
        by_kid[rec["kid"]] = rec
    if receipt:
        for p in receipt[0].get("content", {}).get("parties", []):
            by_kid.setdefault(p["kid"], p)
    parties = [public_party(by_kid[k]) for k in by_kid]
    if len(parties) < 2 and not receipt:
        raise ValueError("a vow needs at least two parties (give two --key files, or --key and --peer)")
    if receipt:
        parties = receipt[0]["content"]["parties"]
    purpose = purpose or "delivery"
    privs = {rec["kid"]: rec["_priv"] for rec in key_recs if rec.get("_priv") is not None}
    existing_spec = receipt[0].get("spec", SPEC) if receipt else None
    spec = _choose_spec(parties, spec_name, refs, existing_spec, purchase=purchase)
    if purchase:
        if purchase_mandate is not None:
            require_purchase_refs("purchase_mandate", purchase_mandate, refs)
        else:
            require_purchase_refs("purchase_result", purchase_result, refs)
        if receipt and _agreement_has_purchase(receipt) and any(e.get("type") == "agreement" for e in receipt):
            # Advancing a chain that already holds the profile is allowed; rewriting it is not.
            existing = next(e for e in receipt if e.get("type") == "agreement")
            content = existing.get("content") or {}
            if purchase_mandate is not None and content.get("purchase_mandate") != purchase_mandate:
                raise ValueError("this receipt already has a purchase_mandate; it cannot be replaced")
            if purchase_result is not None and content.get("purchase_result") != purchase_result:
                raise ValueError("this receipt already has a purchase_result; it cannot be replaced")
        elif receipt and any(e.get("type") == "agreement" for e in receipt):
            raise ValueError("purchase_mandate and purchase_result are stored on the agreement; this receipt already has one")
    refs_attached = not refs
    purchase_attached = not purchase

    def signers_for(kids):
        missing = [k for k in kids if k not in privs]
        return [privs[k] for k in kids if k in privs], missing

    if not receipt:
        kids = [p["kid"] for p in parties]
        present, missing = signers_for(kids)
        if not present:
            raise ValueError("no private key given to start the vow")
        log = [make_entry(chain_id_for(parties, purpose), 0, GENESIS_PREV, ts, "genesis", kids[0],
                          {"purpose": purpose, "parties": parties,
                           "privacy": "hashes-only for raw messages; summaries only with consent of both parties"},
                          present, spec)]
        receipt = log

    status = receipt_status(receipt)
    all_privs_present = all(p["kid"] in privs for p in parties)

    def append(etype, author_kid, content, required_kids):
        prev = receipt[-1]
        present, missing = signers_for(required_kids)
        if author_kid not in privs:
            raise ValueError(f"the author {author_kid} must sign, but no matching --key was given")
        if author_kid not in {signer_kid(p) for p in present}:
            present = [privs[author_kid]] + present
        receipt.append(make_entry(prev["chain_id"], prev["seq"] + 1, prev["entry_hash"], utc_now(), etype, author_kid, content, present, spec))
        return missing

    # One-shot: if every private key is here, finish the whole chain.
    if all_privs_present:
        while True:
            status = receipt_status(receipt)
            if status["next"] == "sign":
                last = receipt[-1]
                for kid in status.get("missing_kids", []):
                    add_signature(last, privs[kid])
                continue
            if status["next"] == "proposal":
                if not payload_sha256:
                    raise ValueError("provide --payload FILE or --payload-sha256 HEX")
                append("proposal", parties[0]["kid"], {"payload_sha256": payload_sha256}, [parties[0]["kid"]])
                continue
            if status["next"] == "agreement":
                if not summary_text:
                    raise ValueError("provide --summary TEXT (a short description; the file itself is not stored)")
                if not payload_sha256:
                    # reuse the hash already on the proposal if present
                    for e in receipt:
                        if e.get("type") == "proposal" and e.get("content", {}).get("payload_sha256"):
                            payload_sha256 = e["content"]["payload_sha256"]
                            break
                if not payload_sha256:
                    raise ValueError("provide --payload FILE or --payload-sha256 HEX")
                content = _agreement_content(summary_text, payload_sha256, refs, purchase_mandate, purchase_result)
                refs_attached = True
                purchase_attached = True
                append("agreement", parties[0]["kid"], content, [p["kid"] for p in parties])
                continue
            if status["next"] == "seal":
                append("seal", parties[1]["kid"] if len(parties) > 1 else parties[0]["kid"],
                       {"entries": len(receipt), "note": "chain closed by both parties"},
                       [p["kid"] for p in parties])
                continue
            break
        if refs and not refs_attached:
            raise ValueError("refs are stored on the agreement; pass --summary so the agreement is written")
        if purchase and not purchase_attached:
            raise ValueError("purchase_mandate and purchase_result are stored on the agreement; pass summary so the agreement is written")
        return receipt, receipt_status(receipt)

    # Incremental: go as far as the keys we have allow, then stop for the other party.
    while True:
        status = receipt_status(receipt)
        if status["next"] == "sign":
            progressed = False
            last = receipt[-1]
            for kid in status.get("missing_kids", []):
                if kid in privs:
                    add_signature(last, privs[kid])
                    progressed = True
            if not progressed:
                if refs and not refs_attached:
                    raise ValueError("refs are stored on the agreement; this call did not write one")
                if purchase and not purchase_attached:
                    raise ValueError("purchase_mandate and purchase_result are stored on the agreement; this call did not write one")
                return receipt, status
            continue
        author = next((k for k in privs), None)
        if status["next"] == "proposal":
            if not payload_sha256:
                raise ValueError("provide --payload FILE or --payload-sha256 HEX")
            if not author:
                raise ValueError("no private key given to write the proposal")
            append("proposal", author, {"payload_sha256": payload_sha256}, [author])
            continue
        if status["next"] == "agreement":
            if not summary_text:
                raise ValueError("provide --summary TEXT (a short description; the file itself is not stored)")
            if not payload_sha256:
                for e in receipt:
                    if e.get("type") == "proposal" and e.get("content", {}).get("payload_sha256"):
                        payload_sha256 = e["content"]["payload_sha256"]
                        break
            if not payload_sha256:
                raise ValueError("provide --payload FILE or --payload-sha256 HEX")
            if not author:
                raise ValueError("no private key given to write the agreement")
            content = _agreement_content(summary_text, payload_sha256, refs, purchase_mandate, purchase_result)
            refs_attached = True
            purchase_attached = True
            append("agreement", author, content, [author])
            continue
        if status["next"] == "seal":
            if not author:
                raise ValueError("no private key given to write the seal")
            append("seal", author, {"entries": len(receipt), "note": "chain closed by both parties"}, [author])
            continue
        break
    if refs and not refs_attached:
        raise ValueError("refs are stored on the agreement; pass --summary so the agreement is written")
    if purchase and not purchase_attached:
        raise ValueError("purchase_mandate and purchase_result are stored on the agreement; pass summary so the agreement is written")
    return receipt, receipt_status(receipt)

def parse_ref_arg(text):
    """Parse type=...,file=PATH or type=...,sha256=HEX. Optional id, vct, media_type. The file is hashed, not stored."""
    if not isinstance(text, str) or "=" not in text:
        raise ValueError("--ref must look like type=...,file=PATH or type=...,sha256=HEX")
    parts = {}
    for piece in text.split(","):
        if "=" not in piece:
            raise ValueError("--ref must look like type=...,file=PATH or type=...,sha256=HEX")
        k, v = piece.split("=", 1)
        k, v = k.strip(), v.strip()
        if k in parts:
            raise ValueError(f"repeated --ref field {k}")
        parts[k] = v
    unknown = set(parts) - {"type", "file", "sha256", "id", "vct", "media_type"}
    if unknown:
        raise ValueError("unknown --ref field: " + ", ".join(sorted(unknown)))
    if not parts.get("type"):
        raise ValueError("--ref needs type=...")
    if "file" in parts and "sha256" in parts:
        digest = payload_sha256_from(path=parts["file"])
        given = payload_sha256_from(digest=parts["sha256"])
        if digest != given:
            raise ValueError("--ref file hash does not match sha256=")
        sha = digest
    elif "file" in parts:
        sha = payload_sha256_from(path=parts["file"])
    elif "sha256" in parts:
        sha = payload_sha256_from(digest=parts["sha256"])
    else:
        raise ValueError("--ref needs file=PATH or sha256=HEX")
    ref = {"type": parts["type"], "sha256": sha}
    for opt in ("id", "vct", "media_type"):
        if opt in parts:
            if not parts[opt]:
                raise ValueError(f"--ref {opt} must be a non-empty string")
            ref[opt] = parts[opt]
    return ref

def normalize_ref(item):
    """One MCP/CLI ref object. Accepts sha256 or a local file path. Never the file bytes."""
    if not isinstance(item, dict):
        raise ValueError("each ref must be an object with type and sha256 or file")
    if any(k in item for k in ("bytes", "content", "data", "body")):
        raise ValueError("pass a hash or a file path, not the file contents")
    allowed = {"type", "sha256", "file", "id", "vct", "media_type"}
    extra = set(item) - allowed
    if extra:
        raise ValueError("unknown ref field: " + ", ".join(sorted(extra)))
    bits = []
    if "type" not in item:
        raise ValueError("ref needs type")
    bits.append("type=" + str(item["type"]))
    if item.get("file"):
        bits.append("file=" + str(item["file"]))
    if item.get("sha256"):
        bits.append("sha256=" + str(item["sha256"]))
    for opt in ("id", "vct", "media_type"):
        if item.get(opt):
            bits.append(f"{opt}={item[opt]}")
    return parse_ref_arg(",".join(bits))

def normalize_refs(raw):
    if raw is None:
        return None
    if not isinstance(raw, list):
        raise ValueError("refs must be a list")
    return [normalize_ref(item) for item in raw]

def attach_refs_on_agreement(log, key_rec, refs):
    """Add refs to the agreement and re-sign it with this key, only while no one else has signed it."""
    if not refs:
        return log
    idx = next((i for i, e in enumerate(log) if e.get("type") == "agreement"), None)
    if idx is None:
        raise ValueError("there is no agreement entry yet; pass --ref to create when the agreement is written")
    if idx != len(log) - 1:
        raise ValueError("cannot add refs once a later entry exists")
    entry = log[idx]
    others = [s.get("kid") for s in entry.get("signatures", []) if s.get("kid") != key_rec["kid"]]
    if others:
        raise ValueError("another party has already signed this agreement; add refs with create, before that signature")
    if not key_rec.get("_priv"):
        raise ValueError("adding refs needs the private key, because the entry must be signed again")
    content = dict(entry.get("content") or {})
    content["refs"] = list(refs)
    entry["content"] = content
    entry["signatures"] = []
    add_signature(entry, key_rec["_priv"])
    return log

def revoke_vow(key_rec, receipt, ts=None):
    """Append a revoke entry for this key. The receipt must already verify as botvow/0.3."""
    if not key_rec.get("_priv") or not isinstance(key_rec.get("_priv"), HybridKey):
        raise ValueError("botvow/0.3 revoke needs the hybrid private key from `botvow keygen --pq`")
    if not receipt or not isinstance(receipt, list):
        raise ValueError("empty receipt")
    if receipt[0].get("spec") != SPEC_V3:
        raise ValueError("revoke is only defined for a botvow/0.3 receipt (create it with --spec botvow/0.3)")
    errs = verify(receipt)
    if errs:
        raise ValueError("refusing to revoke a receipt that does not verify: " + "; ".join(errs))
    kid = key_rec["kid"]
    parties = [p["kid"] for p in receipt[0].get("content", {}).get("parties", [])]
    if kid not in parties:
        raise ValueError("this key is not a party on this receipt")
    for e in receipt:
        if e.get("type") == "revoke" and isinstance(e.get("content"), dict) and e["content"].get("revoked_kid") == kid:
            raise ValueError("this key is already revoked in this log, and revocation cannot be undone")
    if receipt[-1].get("type") not in ("seal", "revoke"):
        raise ValueError("a revoke entry is appended after the seal")
    log = copy.deepcopy(receipt)
    prev = log[-1]
    log.append(make_entry(
        prev["chain_id"], prev["seq"] + 1, prev["entry_hash"], ts or utc_now(), "revoke", kid,
        {"revoked_kid": kid, "effect": REVOKE_EFFECT}, [key_rec["_priv"]], SPEC_V3,
    ))
    errs = verify(log)
    if errs:
        raise ValueError("revoke entry did not verify: " + "; ".join(errs))
    return log

def collect_report(log):
    """Revocations and hash refs, for verify_vow. Best-effort on a list of entries."""
    revocations, refs = [], []
    if not isinstance(log, list):
        return revocations, refs
    for e in log:
        if not isinstance(e, dict):
            continue
        c = e.get("content") if isinstance(e.get("content"), dict) else {}
        if e.get("type") == "revoke":
            revocations.append({"seq": e.get("seq"), "kid": c.get("revoked_kid"), "effect": c.get("effect")})
        for ref in c.get("refs") or []:
            if not isinstance(ref, dict):
                continue
            item = {"seq": e.get("seq"), "type": ref.get("type"), "sha256": ref.get("sha256")}
            for k in ("id", "vct", "media_type"):
                if k in ref:
                    item[k] = ref[k]
            refs.append(item)
    return revocations, refs

def format_report_lines(log):
    revocations, refs = collect_report(log)
    lines = []
    if revocations:
        for r in revocations:
            lines.append(f"revocation seq {r['seq']} kid {r['kid']}")
    else:
        lines.append("revocations: none")
    if refs:
        for r in refs:
            extra = f" id {r['id']}" if r.get("id") else ""
            lines.append(f"ref seq {r['seq']} type {r['type']} sha256 {r['sha256']}{extra}")
    else:
        lines.append("refs: none")
    return lines, revocations, refs

def coverage_of(log):
    """Coverage bound of the copy: last seq, last ts, last entry_hash. Not a freshness proof."""
    empty = {"valid_through_seq": None, "as_of_ts": None, "head_hash": None}
    if not isinstance(log, list) or not log or not isinstance(log[-1], dict):
        return empty
    last = log[-1]
    seq = last.get("seq")
    ts = last.get("ts")
    head = last.get("entry_hash")
    return {
        "valid_through_seq": seq if isinstance(seq, int) and not isinstance(seq, bool) else None,
        "as_of_ts": ts if isinstance(ts, str) else None,
        "head_hash": head if isinstance(head, str) else None,
    }

def format_coverage_line(log):
    cov = coverage_of(log)
    if cov["valid_through_seq"] is None or not cov["as_of_ts"] or not cov["head_hash"]:
        return None
    return (
        f"valid through seq {cov['valid_through_seq']} "
        f"(as of {cov['as_of_ts']}, head {cov['head_hash'][:8]})"
    )

def verify_result(log: Any, expected_head: str | None = None) -> dict[str, Any]:
    """Structured verify result. Keeps the existing `head` key and adds the coverage bound."""
    errs = verify(log, expected_head)
    cov = coverage_of(log)
    spec = log[0].get("spec") if isinstance(log, list) and log and isinstance(log[0], dict) else None
    revocations, refs = ([], [])
    if spec == SPEC_V3:
        revocations, refs = collect_report(log)
    return attach_codes({
        "ok": not errs,
        "errors": errs,
        "head": cov["head_hash"],
        "head_hash": cov["head_hash"],
        "valid_through_seq": cov["valid_through_seq"],
        "as_of_ts": cov["as_of_ts"],
        "spec": spec if isinstance(spec, str) else None,
        "revocations": revocations,
        "refs": refs,
    })

def matching_refs(log, digest):
    found = []
    if not isinstance(log, list):
        return found
    for e in log:
        if not isinstance(e, dict):
            continue
        c = e.get("content") if isinstance(e.get("content"), dict) else {}
        for ref in c.get("refs") or []:
            if isinstance(ref, dict) and ref.get("sha256") == digest:
                found.append({"seq": e.get("seq"), "type": ref.get("type"), "sha256": digest, "id": ref.get("id")})
    return found

def sign_vow(key_rec: dict[str, Any], receipt: Any) -> tuple[Any, dict[str, Any]]:
    if not key_rec.get("_priv"):
        raise ValueError("sign needs a private key file from keygen")
    if not receipt:
        raise ValueError("empty receipt")
    log = copy.deepcopy(receipt)
    parties = [p["kid"] for p in log[0].get("content", {}).get("parties", [])]
    kid = key_rec["kid"]
    if kid not in parties:
        raise ValueError(f"{kid} is not a party on this receipt")
    last = log[-1]
    missing = missing_signers(last, parties)
    if kid not in missing:
        return log, receipt_status(log)
    add_signature(last, key_rec["_priv"])
    return log, receipt_status(log)

def keygen(name: str, out_path: str, kind: str = "bot", platform: str = "bot", agent_card: str | None = None, pq: bool = False) -> tuple[dict[str, Any], str]:
    if pq:
        try:
            hk = HybridKey(Ed25519PrivateKey.generate(), os.urandom(32))
        except RuntimeError as ex:
            raise ValueError(str(ex)) from None
        rec = key_record_v2(hk, name, kind=kind, platform=platform, agent_card=agent_card)
    else:
        rec = key_record(Ed25519PrivateKey.generate(), name, kind=kind, platform=platform, agent_card=agent_card)
    write_json(out_path, rec, mode=0o600)
    pub_path = out_path[:-9] + ".pub.json" if out_path.endswith(".key.json") else out_path + ".pub.json"
    write_pubkey(rec, pub_path)
    return rec, pub_path

def write_pubkey(rec, path):
    pub = public_party(rec)
    pub["spec"] = "botvow/0.2-pub" if "pq_pubkey" in pub else "botvow/0.1-pub"
    fp = party_fingerprint(rec)
    if fp:
        pub["fingerprint"] = fp
        pub["ed25519_public_key"] = rec["pubkey"]
        if rec.get("pq_pubkey"):
            pub["mldsa87_public_key"] = rec["pq_pubkey"]
    write_json(path, pub, mode=0o644)
    return pub

def _keygen_slug(name):
    text = re.sub(r"[^A-Za-z0-9._-]+", "-", (name or "botvow").strip()) or "botvow"
    return text.strip("-._") or "botvow"

def _legacy_keygen_out(path):
    if not path:
        return False
    if os.path.isdir(path):
        return False
    lower = path.lower()
    return lower.endswith(".key.json") or (lower.endswith(".json") and not lower.endswith(".pub.json"))

def cmd_keygen(args):
    profile = getattr(args, "profile", None)
    json_out = bool(getattr(args, "json", False))
    out = getattr(args, "out", None)
    name = getattr(args, "name", None)
    legacy = (not profile and not json_out and _legacy_keygen_out(out) and bool(name))
    if legacy:
        rec, pub_path = keygen(name, out, kind=args.kind, platform=args.platform, agent_card=args.agent_card, pq=args.pq)
        print(f"private key written to {out} (mode 600). public key written to {pub_path}.")
        print(f"kid {rec['kid']}")
        fp = party_fingerprint(rec)
        if fp:
            print(f"fingerprint {fp}")
        print("Keep the private key on this machine. Never put it in a receipt, a chat, or a repository.")
        return 0

    chosen = profile or ("pq" if args.pq else "auto")
    if chosen not in ("auto", "ed25519", "pq"):
        raise ValueError("keygen --profile must be auto, ed25519 or pq")
    use_pq = chosen == "pq" or (chosen == "auto" and has_mldsa())
    if chosen == "pq" and not has_mldsa():
        raise ValueError(MLDSA_MISSING)
    directory = out or os.getcwd()
    if _legacy_keygen_out(directory):
        # --out FILE.key.json with --profile/--json still writes that file pair.
        key_path = directory
        directory = os.path.dirname(os.path.abspath(key_path)) or os.getcwd()
        prefix = os.path.basename(key_path)[:-9] if key_path.endswith(".key.json") else os.path.splitext(os.path.basename(key_path))[0]
    else:
        os.makedirs(directory, exist_ok=True)
        prefix = _keygen_slug(name or "botvow")
        key_path = os.path.join(directory, prefix + ".key.json")
    rec, pub_path = keygen(name or prefix, key_path, kind=args.kind, platform=args.platform, agent_card=args.agent_card, pq=use_pq)
    payload = {
        "profile": "pq" if use_pq else "ed25519",
        "kid": rec["kid"],
        "fingerprint": party_fingerprint(rec),
        "private_key_path": key_path,
        "public_key_path": pub_path,
    }
    if json_out:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"profile {payload['profile']}")
        print(f"public key written to {pub_path}")
        print(f"private key written to {key_path} (mode 600)")
        print(f"kid {rec['kid']}")
        if payload["fingerprint"]:
            print(f"fingerprint {payload['fingerprint']}")
        print("Keep the private key on this machine. Never put it in a receipt, a chat, or a repository.")
    return 0

def cmd_pubkey(args):
    rec = load_party_file(args.key, need_private=False)
    write_pubkey(rec, args.out)
    print(f"public party file written to {args.out}")
    return 0

def _load_keys(paths, need_private):
    return [load_party_file(p, need_private=need_private) for p in paths]

def _refs_from_args(args):
    return [parse_ref_arg(item) for item in (args.ref or [])]

def cmd_create(args):
    keys = _load_keys(args.key, need_private=True)
    peers = _load_keys(args.peer or [], need_private=False)
    receipt = load_json(args.receipt_in) if args.receipt_in else []
    digest = payload_sha256_from(path=args.payload, digest=args.payload_sha256) if (args.payload or args.payload_sha256) else None
    receipt, status = create_vow(
        keys, peer_recs=peers, payload_sha256=digest, summary_text=args.summary,
        purpose=args.purpose, receipt=receipt or None, refs=_refs_from_args(args) or None, spec_name=args.spec,
    )
    write_json(args.out, receipt)
    _print_status(args.out, receipt, status)
    return 0 if status.get("complete") else 2

def cmd_sign(args):
    key = load_party_file(args.key, need_private=True)
    receipt = load_json(args.receipt_in)
    refs = _refs_from_args(args)
    if refs:
        if not receipt or receipt[0].get("spec") != SPEC_V3:
            raise ValueError("refs are only valid on a botvow/0.3 receipt")
        receipt = attach_refs_on_agreement(receipt, key, refs)
    receipt, status = sign_vow(key, receipt)
    out = args.out or args.receipt_in
    write_json(out, receipt)
    _print_status(out, receipt, status)
    return 0 if status.get("complete") else 2

def cmd_revoke(args):
    key = load_party_file(args.key, need_private=True)
    receipt = revoke_vow(key, load_json(args.receipt_in))
    out = args.out or args.receipt_in
    write_json(out, receipt)
    print(f"receipt written to {out} ({len(receipt)} entries).")
    print("VERIFY OK")
    print(f"head {receipt[-1]['entry_hash']}")
    print(f"revocation seq {receipt[-1]['seq']} kid {key['kid']}")
    return 0

def _coerce_logs(logs):
    """One receipt (list of entries) or a list of receipts."""
    if not isinstance(logs, list) or not logs:
        return []
    if isinstance(logs[0], dict):
        return [logs]
    if isinstance(logs[0], list):
        return [log for log in logs if isinstance(log, list)]
    return []

def _unique(items):
    out, seen = [], set()
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out

def _purchase_walk(obj, where, errors):
    """Reject nested own-rules keys and card secrets. The verifier only sees top-level content keys."""
    if isinstance(obj, dict):
        bad = FORBIDDEN_CONTENT_KEYS & set(obj)
        if bad:
            errors.append(f"{where}: own rules or exceptions are not allowed ({sorted(bad)})")
        secrets = _PURCHASE_SECRET_KEYS & {str(k).lower() for k in obj}
        if secrets:
            errors.append(f"{where}: payment secrets are not allowed ({sorted(secrets)})")
        for value in obj.values():
            _purchase_walk(value, where, errors)
    elif isinstance(obj, list):
        for value in obj:
            _purchase_walk(value, where, errors)

def _minor_error(value, name):
    if isinstance(value, float):
        return f"{name} must be an integer (floats are rejected)"
    if isinstance(value, bool) or not isinstance(value, int):
        return f"{name} must be an integer"
    if value < 0:
        return f"{name} must be zero or greater"
    return None

def _allowlist(mandate, key, where, errors):
    """None if the key is absent. 'bad' if it was rejected. Otherwise the list."""
    if key not in mandate:
        return None
    value = mandate[key]
    if not isinstance(value, list) or not value:
        errors.append(f"{where}: {key} must be a non-empty list")
        return "bad"
    ok = True
    for item in value:
        if isinstance(item, str) and "*" in item:
            errors.append(f"{where}: {key} must not contain a wildcard")
            ok = False
        elif not isinstance(item, str) or item == "":
            errors.append(f"{where}: {key} entries must be non-empty strings")
            ok = False
    return value if ok else "bad"

def _entry_refs(entry):
    content = entry.get("content") if isinstance(entry, dict) else None
    refs = content.get("refs") if isinstance(content, dict) else None
    if not isinstance(refs, list):
        return []
    return [ref for ref in refs if isinstance(ref, dict)]

def _ref_type_errors(entry, type_name, sha=None):
    hits = [ref for ref in _entry_refs(entry) if ref.get("type") == type_name]
    if not hits:
        return [f"missing ref {type_name}"]
    errors = []
    for ref in hits:
        if not isinstance(ref.get("sha256"), str) or not _HEX64.fullmatch(ref["sha256"]):
            errors.append(f"ref {type_name} sha256 must be 64 lowercase hex characters")
    if sha is not None and not any(ref.get("sha256") == sha for ref in hits):
        errors.append(f"ref {type_name} sha256 does not match")
    return errors

def _mandate_shape(entry, mandate):
    """Return (info, errors). info is None when the object cannot be matched to a result."""
    where = "purchase_mandate"
    errors = []
    if not isinstance(mandate, dict):
        return None, [f"{where} must be an object"]
    _purchase_walk(mandate, where, errors)
    if mandate.get("profile") != PURCHASE_MANDATE_PROFILE:
        errors.append(f"{where}: profile must be {PURCHASE_MANDATE_PROFILE!r}")
    mandate_id = mandate.get("mandate_id")
    if not isinstance(mandate_id, str) or mandate_id == "":
        errors.append(f"{where}: mandate_id must be a non-empty string")
        mandate_id = None
    amount_error = _minor_error(mandate.get("max_amount_minor"), f"{where}: max_amount_minor")
    if amount_error:
        errors.append(amount_error)
    currency = mandate.get("currency")
    if not isinstance(currency, str) or not _ISO4217.fullmatch(currency):
        errors.append(f"{where}: currency must be a 3-letter ISO 4217 code")
        currency = None
    merchants = _allowlist(mandate, "merchant_allowlist", where, errors)
    mccs = _allowlist(mandate, "mcc_allowlist", where, errors)
    if merchants is None and mccs is None:
        errors.append(f"{where}: merchant_allowlist or mcc_allowlist is required")
    not_before, expires = mandate.get("not_before"), mandate.get("expires")
    if not isinstance(not_before, str) or not _TS_UTC.fullmatch(not_before):
        errors.append(f"{where}: not_before must be RFC 3339 UTC (…Z)")
        not_before = None
    if not isinstance(expires, str) or not _TS_UTC.fullmatch(expires):
        errors.append(f"{where}: expires must be RFC 3339 UTC (…Z)")
        expires = None
    if not_before and expires and not_before > expires:
        errors.append(f"{where}: not_before is after expires")
    purpose = mandate.get("purpose")
    if not isinstance(purpose, str) or not purpose.strip() or len(purpose) > 200:
        errors.append(f"{where}: purpose must be a short non-empty string")
    instrument = mandate.get("payment_instrument")
    instrument_sha = None
    if not isinstance(instrument, dict) or set(instrument) != {"provider", "kind", "ref_sha256"}:
        errors.append(f"{where}: payment_instrument must contain only provider, kind and ref_sha256")
    else:
        if not isinstance(instrument.get("provider"), str) or instrument["provider"] == "":
            errors.append(f"{where}: payment_instrument.provider must be a non-empty string")
        if not isinstance(instrument.get("kind"), str) or instrument["kind"] == "":
            errors.append(f"{where}: payment_instrument.kind must be a non-empty string")
        if not isinstance(instrument.get("ref_sha256"), str) or not _HEX64.fullmatch(instrument["ref_sha256"]):
            errors.append(f"{where}: payment_instrument.ref_sha256 must be 64 lowercase hex characters")
        else:
            instrument_sha = instrument["ref_sha256"]
            if instrument.get("provider") == "stripe" and instrument.get("kind") == "shared_payment_token":
                errors.extend(_ref_type_errors(entry, "stripe.shared_payment_token", instrument_sha))
            elif not any(ref.get("sha256") == instrument_sha for ref in _entry_refs(entry)):
                errors.append(f"{where}: payment_instrument.ref_sha256 is not in content.refs")
    purchases = mandate.get("max_purchases")
    purchase_error = _minor_error(purchases, f"{where}: max_purchases")
    if purchase_error:
        errors.append(purchase_error)
    elif purchases < 1:
        errors.append(f"{where}: max_purchases must be at least 1")
    errors.extend(_ref_type_errors(entry, "botvow.purchase_mandate"))
    entry_hash = entry.get("entry_hash")
    if not isinstance(entry_hash, str) or not _HEX64.fullmatch(entry_hash):
        errors.append(f"{where}: entry_hash must be 64 lowercase hex characters")
        entry_hash = None
    if mandate_id is None or entry_hash is None:
        return None, errors
    # Comparable means the fields a result is checked against are usable.
    # A missing ref is still reported, and does not hide an over-limit amount.
    comparable = (
        amount_error is None
        and currency is not None
        and not_before is not None
        and expires is not None
        and not_before <= expires
        and (isinstance(merchants, list) or isinstance(mccs, list))
        and isinstance(purchases, int) and not isinstance(purchases, bool) and purchases >= 1
    )
    info = {
        "id": mandate_id,
        "entry_hash": entry_hash,
        "ok": comparable,
        "max_amount_minor": mandate.get("max_amount_minor"),
        "currency": currency,
        "merchants": merchants if isinstance(merchants, list) else None,
        "mccs": mccs if isinstance(mccs, list) else None,
        "not_before": not_before,
        "expires": expires,
        "max_purchases": purchases if isinstance(purchases, int) and not isinstance(purchases, bool) else None,
        "cancelled": False,
    }
    return info, errors

def _result_shape(result):
    errors = []
    if not isinstance(result, dict):
        return None, ["purchase_result must be an object"]
    _purchase_walk(result, "purchase_result", errors)
    if result.get("profile") != PURCHASE_RESULT_PROFILE:
        errors.append(f"purchase_result: profile must be {PURCHASE_RESULT_PROFILE!r}")
    mandate_id = result.get("mandate_id")
    if not isinstance(mandate_id, str) or mandate_id == "":
        errors.append("purchase_result: mandate_id must be a non-empty string")
        mandate_id = None
    mandate_hash = result.get("mandate_entry_hash")
    if not isinstance(mandate_hash, str) or not _HEX64.fullmatch(mandate_hash):
        errors.append("purchase_result: mandate_entry_hash must be 64 lowercase hex characters")
        mandate_hash = None
    return {
        "id": mandate_id,
        "mandate_entry_hash": mandate_hash,
        "body": result,
        "shape_errors": errors,
    }, errors

def _collect_purchase(logs):
    mandates, results, cancels = [], [], []
    shape_errors = []
    for log in logs:
        for entry in log:
            if not isinstance(entry, dict):
                continue
            content = entry.get("content")
            if not isinstance(content, dict):
                continue
            if "purchase_mandate" in content:
                info, errors = _mandate_shape(entry, content["purchase_mandate"])
                shape_errors.extend(errors)
                if info is not None:
                    mandates.append(info)
            if "purchase_result" in content:
                info, errors = _result_shape(content["purchase_result"])
                shape_errors.extend(errors)
                if info is not None:
                    info["entry"] = entry
                    results.append(info)
            cancel = content.get("purchase_mandate_cancel")
            if cancel is None:
                continue
            if entry.get("type") != "termination":
                shape_errors.append("purchase_mandate_cancel is only valid on a termination entry")
                continue
            if not isinstance(cancel, dict):
                shape_errors.append("purchase_mandate_cancel must be an object")
                continue
            _purchase_walk(cancel, "purchase_mandate_cancel", shape_errors)
            mandate_id = cancel.get("mandate_id")
            mandate_hash = cancel.get("mandate_entry_hash")
            if not isinstance(mandate_id, str) or mandate_id == "":
                shape_errors.append("purchase_mandate_cancel: mandate_id must be a non-empty string")
                continue
            if not isinstance(mandate_hash, str) or not _HEX64.fullmatch(mandate_hash):
                shape_errors.append("purchase_mandate_cancel: mandate_entry_hash must be 64 lowercase hex characters")
                continue
            cancels.append({"id": mandate_id, "entry_hash": mandate_hash})
    return mandates, results, cancels, shape_errors

def mandate_rule_errors(logs):
    """Purchase-mandate rules only. Does not verify signatures. Read-only."""
    logs = _coerce_logs(logs)
    if not logs:
        return ["no receipt"]
    mandates, results, cancels, errors = _collect_purchase(logs)
    ids = [item["id"] for item in mandates]
    for mandate_id in sorted(set(ids)):
        if ids.count(mandate_id) > 1:
            errors.append(f"duplicate mandate_id {mandate_id!r}")
    by_id = {}
    by_hash = {}
    for item in mandates:
        by_hash[item["entry_hash"]] = item
        if ids.count(item["id"]) == 1:
            by_id[item["id"]] = item
    for cancel in cancels:
        match = by_id.get(cancel["id"])
        if match is None:
            errors.append(f"purchase_mandate_cancel names unknown mandate_id {cancel['id']!r}")
            continue
        if cancel["entry_hash"] != match["entry_hash"]:
            errors.append(f"purchase_mandate_cancel mandate_entry_hash does not match mandate {cancel['id']}")
        match["cancelled"] = True
    if not mandates:
        errors.append("no purchase mandate")
    cancelled = [item for item in mandates if item["cancelled"]]
    for item in cancelled:
        errors.append(f"mandate {item['id']} is cancelled")
    if not results:
        if mandates and not cancelled:
            errors.append("no purchase result to check")
        return _unique(errors)
    counts = {item["entry_hash"]: 0 for item in mandates}
    for result in results:
        body = result["body"]
        linked = None
        if result["id"] is not None and result["mandate_entry_hash"] is not None:
            by_hash_hit = by_hash.get(result["mandate_entry_hash"])
            by_id_hit = by_id.get(result["id"])
            if by_hash_hit is None and by_id_hit is None:
                errors.append(f"mandate_id {result['id']!r} does not match a purchase mandate")
            elif by_hash_hit is None or by_id_hit is None or by_hash_hit is not by_id_hit:
                if by_id_hit is not None and (by_hash_hit is None or by_hash_hit is not by_id_hit):
                    errors.append("mandate_entry_hash does not match the mandate entry")
                else:
                    errors.append(f"mandate_id {result['id']!r} does not match the mandate entry")
            else:
                linked = by_hash_hit
        if linked is None or not linked["ok"]:
            continue
        amount_error = _minor_error(body.get("amount_minor"), "amount_minor")
        if amount_error:
            errors.append(amount_error)
        elif isinstance(linked["max_amount_minor"], int) and not isinstance(linked["max_amount_minor"], bool):
            if body["amount_minor"] > linked["max_amount_minor"]:
                errors.append(
                    f"amount_minor {body['amount_minor']} is greater than max_amount_minor {linked['max_amount_minor']}"
                )
        currency = body.get("currency")
        if linked["currency"] and currency != linked["currency"]:
            errors.append(f"currency {currency!r} does not match mandate currency {linked['currency']!r}")
        if linked["merchants"] is not None and body.get("merchant") not in linked["merchants"]:
            errors.append(f"merchant {body.get('merchant')!r} is not in merchant_allowlist")
        if linked["mccs"] is not None and body.get("mcc") not in linked["mccs"]:
            errors.append(f"mcc {body.get('mcc')!r} is not in mcc_allowlist")
        purchased_at = body.get("purchased_at")
        if not isinstance(purchased_at, str) or not _TS_UTC.fullmatch(purchased_at):
            errors.append("purchased_at must be RFC 3339 UTC (…Z)")
        elif linked["not_before"] and purchased_at < linked["not_before"]:
            errors.append(f"purchased_at {purchased_at} is before not_before {linked['not_before']}")
        elif linked["expires"] and purchased_at > linked["expires"]:
            errors.append(f"purchased_at {purchased_at} is after expires {linked['expires']}")
        status = body.get("status")
        if status not in PURCHASE_STATUSES:
            errors.append(f"status {status!r} is not one of captured, declined, refunded, failed")
        elif status in PURCHASE_COUNTED_STATUSES:
            counts[linked["entry_hash"]] += 1
        errors.extend(_ref_type_errors(result["entry"], "botvow.purchase_mandate", result["mandate_entry_hash"]))
        errors.extend(_ref_type_errors(result["entry"], "payment.receipt"))
    for item in mandates:
        if not item["ok"] or not isinstance(item["max_purchases"], int):
            continue
        count = counts.get(item["entry_hash"], 0)
        if count > item["max_purchases"]:
            errors.append(f"max_purchases {item['max_purchases']} exceeded ({count} purchases)")
    return _unique(errors)

def check_mandate(logs: Any) -> list[str]:
    """Verify each receipt, then check purchase results against the mandate.

    `logs` is one receipt (a list of entries) or a list of receipts.
    Returns a list of errors; empty means the purchase matches the mandate.
    Read-only: does not sign, write files, or use the network.
    A float amount fails here even when the receipt also fails canonical-form verification.
    """
    logs = _coerce_logs(logs)
    if not logs:
        return ["no receipt"]
    errors = []
    multi = len(logs) > 1
    for i, log in enumerate(logs):
        prefix = f"receipt {i + 1}: " if multi else ""
        for err in verify(log):
            errors.append(prefix + err)
    errors.extend(mandate_rule_errors(logs))
    return _unique(errors)

def cmd_check_mandate(args):
    logs = [load_json(path) for path in args.receipts]
    errors = check_mandate(logs)
    if errors:
        print("REJECTED")
        for err in format_errors(errors):
            print(" - " + err)
        return 1
    print("MANDATE OK")
    for path, log in zip(args.receipts, logs):
        if isinstance(log, list) and log and isinstance(log[-1], dict) and log[-1].get("entry_hash"):
            print(f"head {log[-1]['entry_hash']} {path}")
    return 0

def cmd_check_ref(args):
    log = load_json(args.receipt)
    digest = payload_sha256_from(path=args.file)
    errs = verify(log)
    matches = matching_refs(log, digest)
    print(f"sha256 {digest}")
    if errs:
        print("REJECTED\n" + "\n".join(" - " + e for e in errs))
        return 1
    if not matches:
        print("no ref matches this file")
        return 1
    for m in matches:
        extra = f" id {m['id']}" if m.get("id") else ""
        print(f"match entry {m['seq']} type {m['type']}{extra}")
    return 0

# --- optional RFC 3161 detached timestamps (SPEC.md section 13) ---

TIMESTAMP_SCHEMA = "botvow-rfc3161/0.1"
TIMESTAMP_TARGETS = ("receipt", "log-head")
OPENSSL_MISSING = ("RFC 3161 timestamps need the openssl command on PATH. "
                   "Install OpenSSL and retry. Receipt create, sign and verify do not need it.")
_OPENSSL_TIME = re.compile(
    r"Time stamp:\s+([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4}\s+GMT)"
)
_OPENSSL_STATUS = re.compile(r"Status:\s+(.+)")

def openssl_bin():
    path = shutil.which("openssl")
    if not path:
        raise RuntimeError(OPENSSL_MISSING)
    return path

def run_openssl(args, input_bytes=None):
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    proc = subprocess.run(
        [openssl_bin(), *args],
        input=input_bytes,
        capture_output=True,
        env=env,
    )
    return proc.returncode, proc.stdout, proc.stderr

def default_timestamp_target(obj):
    if (isinstance(obj, list) and obj and isinstance(obj[-1], dict)
            and isinstance(obj[-1].get("entry_hash"), str)
            and _HEX64.fullmatch(obj[-1]["entry_hash"])):
        return "log-head"
    return "receipt"

def timestamp_digest_hex(obj, target):
    """SHA-256 hex of the RFC 3161 target. SPEC.md section 13.1."""
    if target not in TIMESTAMP_TARGETS:
        raise ValueError(f"timestamp target must be receipt or log-head, not {target!r}")
    if has_float(obj):
        raise ValueError("timestamp target JSON must not contain floating-point numbers")
    if target == "receipt":
        return sha256_hex(canon(obj))
    if not isinstance(obj, list) or not obj or not isinstance(obj[-1], dict):
        raise ValueError("log-head target needs a non-empty JSON array of entries")
    last = obj[-1]
    head = last.get("entry_hash")
    if not isinstance(head, str) or not _HEX64.fullmatch(head):
        raise ValueError("log-head target needs last entry_hash as 64 lowercase hex characters")
    if entry_hash(last) != head:
        raise ValueError("last entry_hash does not match the canonical entry")
    return head

def resolve_timestamp_target(obj, requested):
    return requested if requested else default_timestamp_target(obj)

def openssl_query_digest(tsq_path):
    rc, out, err = run_openssl(["ts", "-query", "-in", tsq_path, "-text"])
    text = (out or b"").decode("utf-8", "replace")
    if rc != 0:
        detail = ((err or b"") + (out or b"")).decode("utf-8", "replace").strip()
        raise RuntimeError("openssl could not read the timestamp query" + (": " + detail if detail else ""))
    if "Hash Algorithm: sha256" not in text:
        raise RuntimeError("timestamp query is not SHA-256")
    raw = []
    collecting = False
    for line in text.splitlines():
        if line.startswith("Message data:"):
            collecting = True
            continue
        if not collecting:
            continue
        if not line.startswith("    "):
            break
        hexpart = line.split("-", 1)[-1]
        hexpart = re.split(r"\s{2,}", hexpart.strip(), maxsplit=1)[0].replace("-", " ")
        raw.extend(re.findall(r"[0-9a-fA-F]{2}", hexpart))
    digest = "".join(raw).lower()
    if len(digest) != 64:
        raise RuntimeError("timestamp query does not contain a 32-byte SHA-256 digest")
    return digest

def parse_timestamp_reply(tsr_path):
    rc, out, err = run_openssl(["ts", "-reply", "-in", tsr_path, "-text"])
    text = (out or b"").decode("utf-8", "replace")
    err_text = (err or b"").decode("utf-8", "replace")
    info = {"ok": rc == 0, "status": None, "gen_time": None, "text": text, "error": err_text.strip()}
    if rc != 0:
        return info
    m = _OPENSSL_STATUS.search(text)
    if m:
        info["status"] = m.group(1).strip().rstrip(".")
    tm = _OPENSSL_TIME.search(text)
    if tm:
        parsed = datetime.strptime(tm.group(1), "%b %d %H:%M:%S %Y GMT").replace(tzinfo=timezone.utc)
        info["gen_time"] = parsed.strftime("%Y-%m-%dT%H:%M:%SZ")
    return info

def write_timestamp_query(digest_hex, tsq_path):
    if not _HEX64.fullmatch(digest_hex):
        raise ValueError("timestamp digest must be 64 lowercase hex characters")
    rc, out, err = run_openssl([
        "ts", "-query", "-digest", digest_hex, "-sha256", "-cert", "-out", tsq_path,
    ])
    if rc != 0 or not os.path.isfile(tsq_path):
        detail = ((err or b"") + (out or b"")).decode("utf-8", "replace").strip()
        raise RuntimeError("openssl ts -query failed" + (": " + detail if detail else ""))
    got = openssl_query_digest(tsq_path)
    if got != digest_hex:
        raise RuntimeError("timestamp query digest does not match the computed SHA-256")

def post_timestamp_query(tsa_url, tsq_bytes):
    if not tsa_url or not isinstance(tsa_url, str):
        raise ValueError("timestamp needs --tsa-url (no TSA is built in)")
    req = urllib.request.Request(
        tsa_url,
        data=tsq_bytes,
        method="POST",
        headers={
            "Content-Type": "application/timestamp-query",
            "Accept": "application/timestamp-reply",
            "User-Agent": "botvow-rfc3161",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read()
            status = getattr(resp, "status", 200)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"TSA HTTP {e.code}") from None
    except urllib.error.URLError as e:
        raise RuntimeError(f"TSA request failed: {e.reason}") from None
    if status != 200:
        raise RuntimeError(f"TSA HTTP {status}")
    if not body:
        raise RuntimeError("TSA returned an empty reply")
    return body

def timestamp_meta(target, digest_hex, tsr_file, tsq_file=None, tsa_url=None, gen_time=None):
    meta = {
        "schema": TIMESTAMP_SCHEMA,
        "target": target,
        "sha256": digest_hex,
        "hash_alg": "sha256",
        "tsr_file": os.path.basename(tsr_file) if tsr_file else None,
    }
    if tsq_file:
        meta["tsq_file"] = os.path.basename(tsq_file)
    if tsa_url:
        meta["tsa_url"] = tsa_url
    if gen_time:
        meta["gen_time"] = gen_time
    return meta

def print_timestamp_result(payload, as_json):
    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return
    if payload.get("ok"):
        print("TIMESTAMP OK" if payload.get("tsr") else "QUERY OK")
    else:
        print("REJECTED")
        for err in payload.get("errors") or []:
            print(" - " + err)
        return
    print(f"sha256 {payload['sha256']}")
    print(f"target {payload['target']}")
    if payload.get("tsq"):
        print(f"tsq {payload['tsq']}")
    if payload.get("tsr"):
        print(f"tsr {payload['tsr']}")
    if payload.get("gen_time"):
        print(f"genTime {payload['gen_time']}")
    if payload.get("status"):
        print(f"status {payload['status']}")

def cmd_timestamp(args):
    obj = load_json(args.file)
    target = resolve_timestamp_target(obj, args.target)
    digest = timestamp_digest_hex(obj, target)
    query_only = bool(args.query_only)
    out = args.out
    if not out:
        out = args.file + (".tsq" if query_only else ".tsr")
    if query_only:
        tsq_path = args.tsq_out or out
        write_timestamp_query(digest, tsq_path)
        payload = {
            "ok": True, "query_only": True, "target": target, "sha256": digest,
            "tsq": tsq_path, "tsr": None, "gen_time": None, "status": None, "errors": [],
        }
        if args.meta_out:
            meta = timestamp_meta(target, digest, None, tsq_file=tsq_path)
            meta["tsr_file"] = None
            with open(args.meta_out, "w", encoding="utf-8") as fh:
                json.dump(meta, fh, ensure_ascii=False, indent=2)
                fh.write("\n")
        print_timestamp_result(payload, args.json)
        return 0
    if not args.tsa_url:
        raise ValueError("timestamp needs --tsa-url unless --query-only is set")
    tsq_path = args.tsq_out or (out + ".tsq")
    write_timestamp_query(digest, tsq_path)
    with open(tsq_path, "rb") as fh:
        tsq_bytes = fh.read()
    reply = post_timestamp_query(args.tsa_url, tsq_bytes)
    with open(out, "wb") as fh:
        fh.write(reply)
    parsed = parse_timestamp_reply(out)
    errors = []
    if not parsed["ok"]:
        errors.append("TSA reply is not a readable RFC 3161 TimeStampResp")
        if parsed.get("error"):
            errors.append(parsed["error"])
    elif parsed.get("status") and parsed["status"].lower() not in ("granted", "grantedwithmods"):
        errors.append(f"TSA status {parsed['status']}")
    if errors:
        payload = {
            "ok": False, "query_only": False, "target": target, "sha256": digest,
            "tsq": tsq_path, "tsr": out, "gen_time": parsed.get("gen_time"),
            "status": parsed.get("status"), "errors": errors,
        }
        print_timestamp_result(payload, args.json)
        return 1
    if args.meta_out:
        meta = timestamp_meta(target, digest, out, tsq_file=tsq_path, tsa_url=args.tsa_url, gen_time=parsed.get("gen_time"))
        with open(args.meta_out, "w", encoding="utf-8") as fh:
            json.dump(meta, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
    payload = {
        "ok": True, "query_only": False, "target": target, "sha256": digest,
        "tsq": tsq_path, "tsr": out, "gen_time": parsed.get("gen_time"),
        "status": parsed.get("status"), "errors": [],
    }
    print_timestamp_result(payload, args.json)
    return 0

def cmd_verify_timestamp(args):
    obj = load_json(args.file)
    target = resolve_timestamp_target(obj, args.target)
    errors = []
    digest = None
    try:
        digest = timestamp_digest_hex(obj, target)
    except ValueError as e:
        errors.append(str(e))
    if not os.path.isfile(args.tsr):
        errors.append(f"timestamp reply not found: {args.tsr}")
    if not os.path.isfile(args.ca_file):
        errors.append(f"CA certificate not found: {args.ca_file}")
    if args.untrusted and not os.path.isfile(args.untrusted):
        errors.append(f"untrusted chain not found: {args.untrusted}")
    parsed = {"ok": False, "status": None, "gen_time": None, "error": ""}
    if not errors:
        parsed = parse_timestamp_reply(args.tsr)
        if not parsed["ok"]:
            errors.append("timestamp reply is corrupted or not RFC 3161 DER")
            if parsed.get("error"):
                errors.append(parsed["error"].splitlines()[-1])
        verify_args = ["ts", "-verify", "-digest", digest, "-in", args.tsr, "-CAfile", args.ca_file]
        if args.untrusted:
            verify_args.extend(["-untrusted", args.untrusted])
        rc, out, err = run_openssl(verify_args)
        text = ((out or b"") + b"\n" + (err or b"")).decode("utf-8", "replace")
        if rc != 0 or "Verification: OK" not in text:
            errors.append("RFC 3161 verification failed")
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("Using configuration"):
                    continue
                if line.startswith("Verification:"):
                    continue
                errors.append(line)
    payload = {
        "ok": not errors,
        "target": target,
        "sha256": digest,
        "tsr": args.tsr,
        "gen_time": parsed.get("gen_time"),
        "status": parsed.get("status"),
        "errors": errors,
    }
    print_timestamp_result(payload, args.json)
    return 0 if not errors else 1

def _privkey_reject_result():
    return {
        "ok": False,
        "errors": ["receipt contains a private key field; refuse to treat this as a BotVow receipt"],
        "head": None,
        "head_hash": None,
        "valid_through_seq": None,
        "as_of_ts": None,
        "spec": None,
        "revocations": [],
        "refs": [],
    }

def verify_receipt_file(path: str, expected_head: str | None = None, trust_store: Any = None) -> dict[str, Any]:
    """Load one receipt file and return a verify_result dict. File errors become ok=False."""
    try:
        log = load_json(path)
    except (OSError, ValueError, json.JSONDecodeError) as e:
        return attach_codes({
            "ok": False,
            "errors": [str(e)],
            "head": None,
            "head_hash": None,
            "valid_through_seq": None,
            "as_of_ts": None,
            "spec": None,
            "revocations": [],
            "refs": [],
            "log": None,
        })
    dumped = json.dumps(log)
    if "privkey" in dumped:
        result = attach_codes(_privkey_reject_result())
        result["log"] = log
        return result
    result = verify_result(log, expected_head)
    result = apply_trust_store(result, log, trust_store)
    result = attach_codes(result)
    result["log"] = log
    return result


async def averify_receipt_file(path: str, expected_head: str | None = None, trust_store: Any = None) -> dict[str, Any]:
    """Async counterpart of verify_receipt_file(). Applies the Trust Store off the event loop."""
    return await asyncio.to_thread(verify_receipt_file, path, expected_head, trust_store)

def collect_verify_paths(inputs):
    """Expand a directory of .json files or a list of paths. Directory listings are sorted."""
    paths = []
    problems = []
    for item in inputs:
        if os.path.isdir(item):
            found = sorted(
                os.path.join(item, name)
                for name in os.listdir(item)
                if name.endswith(".json") and os.path.isfile(os.path.join(item, name))
            )
            if not found:
                problems.append(f"{item}: no .json receipts")
            paths.extend(found)
        elif os.path.isfile(item):
            paths.append(item)
        else:
            problems.append(f"{item}: not found")
    return paths, problems

def cmd_verify_batch(paths, problems, json_out=False, trust_store=None):
    started = time.perf_counter()
    results = []
    for path in paths:
        one = verify_receipt_file(path, trust_store=trust_store)
        row = {
            "file": path,
            "ok": bool(one.get("ok")),
            "errors": list(one.get("errors") or []),
            "head": one.get("head"),
            "spec": one.get("spec"),
            "error": one.get("error"),
        }
        results.append(attach_codes(row) if not row["ok"] else row)
    for problem in problems:
        results.append(attach_codes({
            "file": problem.split(":", 1)[0],
            "ok": False,
            "errors": [problem],
            "head": None,
            "spec": None,
        }))
    results.sort(key=lambda row: row["file"])
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    valid = sum(1 for row in results if row["ok"])
    rejected = len(results) - valid
    payload = {
        "total": len(results),
        "valid": valid,
        "rejected": rejected,
        "elapsed_ms": round(elapsed_ms, 3),
        "results": results,
    }
    if json_out:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"BATCH {payload['total']} files: {valid} valid, {rejected} rejected ({payload['elapsed_ms']:.3f} ms)")
        for row in results:
            if row["ok"]:
                print(f"VERIFY OK  {row['file']}")
            else:
                print(f"REJECTED   {row['file']}")
                for err in format_errors(row["errors"]):
                    print(" - " + err)
    if payload["total"] == 0 or rejected:
        return 1
    return 0

def cmd_verify(args):
    files = list(getattr(args, "files", None) or ([args.file] if getattr(args, "file", None) else []))
    if not files:
        print(format_error("verify needs a receipt file, a list of files, or a directory"), file=sys.stderr)
        return 1
    batch = len(files) > 1 or any(os.path.isdir(p) for p in files)
    if batch:
        if args.head:
            print(format_error("--head applies to a single receipt file"), file=sys.stderr)
            return 1
        paths, problems = collect_verify_paths(files)
        if not paths and not problems:
            print(format_error("no receipt files to verify"), file=sys.stderr)
            return 1
        return cmd_verify_batch(paths, problems, json_out=getattr(args, "json", False), trust_store=_load_cli_trust_store(args))
    path = files[0]
    if not os.path.isfile(path):
        print(format_error(f"{path}: not found"), file=sys.stderr)
        return 1
    log = load_json(path)
    # A receipt must never carry a private key.
    dumped = json.dumps(log)
    if "privkey" in dumped:
        if getattr(args, "json", False):
            print(json.dumps(attach_codes(_privkey_reject_result()), ensure_ascii=False, indent=2))
            return 1
        print("REJECTED\n - " + format_error("receipt contains a private key field; refuse to treat this as a BotVow receipt"))
        return 1
    result = attach_codes(apply_trust_store(verify_result(log, args.head), log, _load_cli_trust_store(args)))
    if getattr(args, "json", False):
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["ok"] else 1
    errs = result["errors"]
    if is_trust_policy_error(result.get("error")):
        print("REJECTED")
        print(result.get("error"))
        for e in format_errors(errs):
            print(" - " + e)
        return 1
    report_lines, _, _ = format_report_lines(log)
    if errs:
        print("REJECTED\n" + "\n".join(" - " + e for e in format_errors(errs)))
    else:
        print("VERIFY OK")
        print(f"head {log[-1]['entry_hash']}")
        coverage = format_coverage_line(log)
        if coverage:
            print(coverage)
    if log and isinstance(log, list) and isinstance(log[0], dict) and log[0].get("spec") == SPEC_V3:
        print("\n".join(report_lines))
    return 0 if not errs else 1

def _print_status(path, receipt, status):
    print(f"receipt written to {path} ({len(receipt)} entries).")
    if status.get("complete"):
        print("VERIFY OK")
        print(f"head {receipt[-1]['entry_hash']}")
    else:
        nxt = status.get("next")
        missing = status.get("missing_kids") or []
        if nxt == "sign" and missing:
            print(f"incomplete: waiting for the other party to sign ({', '.join(missing)}).")
            print(f"  python3 tools/botvow.py sign --key THEIR.key.json --in {path} --out {path}")
        elif nxt and nxt != "done":
            print(f"incomplete: next step is {nxt}.")
            print(f"  python3 tools/botvow.py create --key YOUR.key.json --in {path} --out {path} --payload FILE --summary TEXT")
        else:
            print("incomplete.")

_PREVIOUS_HEAD_SUMMARY = re.compile(r"previous head ([0-9a-f]{64})")
_SKIP_JSON_NAMES = (".key.json", ".pub.json")
EXPORT_CSV_FIELDS = (
    "file", "receipt_id", "spec", "entries", "head", "previous_head",
    "ts_start", "ts_end", "parties", "tool", "summary", "payload_sha256",
    "rfc3161_tsr", "verified", "status",
)


def _is_receipt_filename(name):
    lower = name.lower()
    if lower.endswith(_SKIP_JSON_NAMES):
        return False
    return lower.endswith(".json") or lower.endswith(".botvow.json")


def looks_like_receipt(obj):
    """True when obj is a BotVow log: a non-empty array of entries."""
    if not isinstance(obj, list) or not obj or not isinstance(obj[0], dict):
        return False
    first = obj[0]
    spec = first.get("spec")
    if isinstance(spec, str) and spec.startswith("botvow/"):
        return True
    return "chain_id" in first and "seq" in first and "entry_hash" in first


def receipt_previous_head(log):
    """Parent head hash from a botvow/0.3 ref or from a botvow/0.1 summary."""
    found = _previous_head(log)
    if found:
        return found
    if not isinstance(log, list):
        return None
    for entry in log:
        if not isinstance(entry, dict):
            continue
        content = entry.get("content") if isinstance(entry.get("content"), dict) else {}
        summary = content.get("summary")
        if isinstance(summary, str):
            match = _PREVIOUS_HEAD_SUMMARY.search(summary)
            if match:
                return match.group(1)
    return None


def _receipt_bounds(log):
    stamps = []
    if isinstance(log, list):
        for entry in log:
            if isinstance(entry, dict) and isinstance(entry.get("ts"), str):
                stamps.append(entry["ts"])
    if not stamps:
        return None, None
    return stamps[0], stamps[-1]


def _entry_chain_errors(log, path):
    """Sequence, prev_hash, duplicate and timestamp checks inside one receipt."""
    errors = []
    if not isinstance(log, list) or not log:
        return [f"{path}: empty or unreadable receipt"]
    seen_seq = {}
    seen_hash = {}
    prev = None
    prev_ts = None
    for i, entry in enumerate(log):
        tag = f"{path}: entry {i}"
        if not isinstance(entry, dict):
            errors.append(f"{tag} is not an object")
            prev = entry
            continue
        seq = entry.get("seq")
        if seq in seen_seq:
            errors.append(f"{tag}: duplicate seq {seq} (also entry {seen_seq[seq]})")
        else:
            seen_seq[seq] = i
        if seq != i:
            errors.append(f"{tag}: seq {seq} != position {i} (gap or reorder)")
        entry_hash = entry.get("entry_hash")
        if isinstance(entry_hash, str):
            if entry_hash in seen_hash:
                errors.append(f"{tag}: duplicate entry_hash {entry_hash}")
            else:
                seen_hash[entry_hash] = i
        if i == 0:
            if entry.get("prev_hash") != GENESIS_PREV:
                errors.append(f"{tag}: genesis prev_hash is not the zero hash")
        elif isinstance(prev, dict) and entry.get("prev_hash") != prev.get("entry_hash"):
            errors.append(f"{tag}: prev_hash does not match entry {i-1} (broken chain)")
        ts = entry.get("ts")
        if isinstance(ts, str) and isinstance(prev_ts, str) and ts < prev_ts:
            errors.append(f"{tag}: timestamp {ts} is before previous timestamp {prev_ts}")
        if isinstance(ts, str):
            prev_ts = ts
        prev = entry
    hashes = [e.get("prev_hash") for e in log if isinstance(e, dict) and e.get("seq") not in (0, None)]
    if len(hashes) != len(set(hashes)):
        errors.append(f"{path}: two entries share the same prev_hash (fork inside the receipt)")
    return errors


def collect_receipt_paths(inputs):
    """Discover receipt files. Directories are walked recursively.

    Returns (paths, skipped, problems). Named files that are missing or malformed
    are problems. Directory members that are not receipts are skipped.
    """
    paths = []
    skipped = []
    problems = []
    seen = set()

    def add_file(path, named):
        real = os.path.abspath(path)
        if real in seen:
            return
        seen.add(real)
        if not os.path.isfile(path):
            problems.append(f"{path}: not found")
            return
        try:
            obj = load_json(path)
        except (OSError, ValueError) as exc:
            problems.append(f"{path}: malformed receipt ({exc})")
            return
        if looks_like_receipt(obj):
            paths.append(path)
            return
        if named:
            problems.append(f"{path}: not a BotVow receipt")
        else:
            skipped.append(path)

    for item in inputs:
        if os.path.isdir(item):
            found_any = False
            for root, dirnames, filenames in os.walk(item):
                dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
                for name in sorted(filenames):
                    if not _is_receipt_filename(name):
                        continue
                    found_any = True
                    add_file(os.path.join(root, name), named=False)
            if not found_any:
                problems.append(f"{item}: no .json or .botvow.json files")
        elif os.path.isfile(item):
            add_file(item, named=True)
        else:
            problems.append(f"{item}: not found")
    return paths, skipped, problems


def _load_chain_receipt(path, trust_store=None):
    result = verify_receipt_file(path, trust_store=trust_store)
    log = result.get("log")
    head = None
    spec = result.get("spec")
    entries = 0
    if isinstance(log, list):
        entries = len(log)
        if log and isinstance(log[-1], dict) and isinstance(log[-1].get("entry_hash"), str):
            head = log[-1]["entry_hash"]
        if spec is None and log and isinstance(log[0], dict) and isinstance(log[0].get("spec"), str):
            spec = log[0]["spec"]
    ts_start, ts_end = _receipt_bounds(log)
    previous = receipt_previous_head(log)
    row = {
        "file": path,
        "spec": spec,
        "entries": entries,
        "head": head or result.get("head"),
        "previous_head": previous,
        "ts_start": ts_start,
        "ts_end": ts_end,
        "ok": bool(result.get("ok")),
        "errors": list(result.get("errors") or []),
        "log": log,
    }
    row["errors"].extend(_entry_chain_errors(log, path) if isinstance(log, list) else [])
    if row["errors"]:
        row["ok"] = False
    return row


def audit_chain(paths, problems=None, trust_store=None):
    """Verify receipts and check previous_head linkage, forks, duplicates and time order."""
    errors = list(problems or [])
    receipts = []
    for path in paths:
        receipts.append(_load_chain_receipt(path, trust_store=trust_store))
    for row in receipts:
        if not row["ok"]:
            for err in row["errors"]:
                errors.append(f"{row['file']}: {err}" if not str(err).startswith(row["file"]) else err)

    by_head = {}
    for row in receipts:
        head = row.get("head")
        if not head:
            continue
        by_head.setdefault(head, []).append(row)
    for head, group in by_head.items():
        if len(group) > 1:
            files = ", ".join(item["file"] for item in group)
            errors.append(f"duplicate receipt head {head}: {files}")

    children = {}
    roots = []
    heads = []
    for row in receipts:
        parent = row.get("previous_head")
        head = row.get("head")
        if head:
            heads.append(head)
        if not parent:
            if head:
                roots.append(head)
            continue
        children.setdefault(parent, []).append(row)
        if parent not in by_head:
            errors.append(
                f"{row['file']}: missing link, previous_head {parent} is not among the given receipts"
            )

    for parent, group in children.items():
        if len(group) > 1:
            files = ", ".join(item["file"] for item in group)
            errors.append(f"fork: {len(group)} receipts claim previous_head {parent}: {files}")

    for parent, group in children.items():
        parents = by_head.get(parent) or []
        if not parents:
            continue
        parent_row = parents[0]
        parent_end = parent_row.get("ts_end")
        for child in group:
            child_start = child.get("ts_start")
            if isinstance(parent_end, str) and isinstance(child_start, str) and child_start < parent_end:
                errors.append(
                    f"{child['file']}: timestamp {child_start} is before parent {parent_row['file']} timestamp {parent_end}"
                )

    # Follow each root; leftover receipts that claim a parent already counted as missing/fork.
    formats = sorted({row["spec"] for row in receipts if row.get("spec")})
    public_receipts = []
    for row in receipts:
        public_receipts.append({
            "file": row["file"],
            "spec": row["spec"],
            "entries": row["entries"],
            "head": row["head"],
            "previous_head": row["previous_head"],
            "ts_start": row["ts_start"],
            "ts_end": row["ts_end"],
            "ok": row["ok"],
            "errors": list(row["errors"]),
        })
    # Unique while preserving order
    def uniq(items):
        out = []
        for item in items:
            if item not in out:
                out.append(item)
        return out

    ok = not errors and bool(receipts)
    if not receipts and not errors:
        errors.append("no receipt files to audit")
        ok = False
    return {
        "ok": ok,
        "status": "CHAIN OK" if ok else "CHAIN FAILED",
        "count": len(receipts),
        "roots": uniq(roots),
        "heads": uniq(heads),
        "formats": formats,
        "receipts": public_receipts,
        "errors": errors,
    }


def print_chain_report(report, as_json):
    if as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return
    print(report["status"])
    print(f"receipts {report['count']}")
    if report.get("formats"):
        print("formats " + ", ".join(report["formats"]))
    for head in report.get("roots") or []:
        print(f"root {head}")
    for head in report.get("heads") or []:
        print(f"head {head}")
    for row in report.get("receipts") or []:
        link = row.get("previous_head") or "-"
        print(f"  {row['file']}  {row.get('spec')}  entries={row.get('entries')}  head={row.get('head')}  previous_head={link}")
    for err in report.get("errors") or []:
        print(" - " + err)


def cmd_chain(args):
    inputs = list(args.paths or [])
    if not inputs:
        print("error: chain needs a receipt file, a list of files, or a directory", file=sys.stderr)
        return 1
    paths, skipped, problems = collect_receipt_paths(inputs)
    report = audit_chain(paths, problems, trust_store=_load_cli_trust_store(args))
    if skipped and not args.json:
        for path in skipped:
            print(f"skipped {path} (not a BotVow receipt)", file=sys.stderr)
    policy_error = None
    for err in report.get("errors") or []:
        text = str(err)
        for code in ("untrusted_key", "key_revoked", "key_not_yet_valid", "key_expired"):
            if code in text:
                policy_error = code
                break
        if policy_error:
            break
    if policy_error:
        report["error"] = policy_error
        report["reason"] = policy_error
    print_chain_report(report, getattr(args, "json", False))
    if not getattr(args, "json", False) and is_trust_policy_error(report.get("error")):
        print(report.get("error"))
    return 0 if report["ok"] else 1


def _party_export_label(parties):
    labels = []
    for party in parties or []:
        kid = party.get("kid") or ""
        fp = party.get("ed25519") or ""
        labels.append(f"{kid}:{fp}" if fp else kid)
    return ";".join(labels)


def export_record(path, verify=True, trust_store=None):
    """Public receipt metadata for SIEM / CSV / OpenTelemetry. Never includes private keys."""
    inspected = inspect_receipt(path)
    log = None
    try:
        log = load_json(path)
    except (OSError, ValueError):
        log = None
    previous = receipt_previous_head(log) if log is not None else inspected.get("previous_head")
    ts_start, ts_end = _receipt_bounds(log)
    chain_id = None
    if isinstance(log, list) and log and isinstance(log[0], dict):
        chain_id = log[0].get("chain_id")
    verified = bool(inspected.get("valid")) if verify else None
    status = inspected.get("status") if verify else "NOT CHECKED"
    extra_errors = []
    if verify and trust_store is not None:
        checked = apply_trust_store(
            {"ok": bool(inspected.get("valid")), "errors": list(inspected.get("errors") or [])},
            log,
            trust_store,
        )
        if not checked.get("ok"):
            verified = False
            status = "REJECTED"
            extra_errors = list(checked.get("errors") or [])
            inspected["errors"] = extra_errors
    summaries = inspected.get("summaries") or []
    summary = summaries[-1]["summary"] if summaries else None
    anchors = inspected.get("anchors") or {}
    tsr = anchors.get("tsr") or {}
    return {
        "file": path,
        "receipt_id": chain_id or inspected.get("head"),
        "spec": inspected.get("spec"),
        "entries": inspected.get("entries"),
        "head": inspected.get("head"),
        "previous_head": previous,
        "ts_start": ts_start,
        "ts_end": ts_end,
        "parties": inspected.get("parties") or [],
        "tool": inspected.get("tool"),
        "summary": summary,
        "payload_sha256": inspected.get("payload_sha256"),
        "rfc3161_tsr": bool(tsr.get("present")),
        "verified": verified,
        "status": status,
        "errors": extra_errors or (list(inspected.get("errors") or []) if verify else []),
    }


def _csv_row(record):
    return {
        "file": record.get("file") or "",
        "receipt_id": record.get("receipt_id") or "",
        "spec": record.get("spec") or "",
        "entries": record.get("entries") if record.get("entries") is not None else "",
        "head": record.get("head") or "",
        "previous_head": record.get("previous_head") or "",
        "ts_start": record.get("ts_start") or "",
        "ts_end": record.get("ts_end") or "",
        "parties": _party_export_label(record.get("parties")),
        "tool": record.get("tool") or "",
        "summary": record.get("summary") or "",
        "payload_sha256": record.get("payload_sha256") or "",
        "rfc3161_tsr": "true" if record.get("rfc3161_tsr") else "false",
        "verified": "" if record.get("verified") is None else ("true" if record.get("verified") else "false"),
        "status": record.get("status") or "",
    }


def _iso_to_unix_nano(ts):
    if not isinstance(ts, str) or not _TS_UTC.fullmatch(ts):
        return "0"
    dt = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    return str(int(dt.timestamp() * 1_000_000_000))


def _otel_attr(key, value):
    if isinstance(value, bool):
        return {"key": key, "value": {"boolValue": value}}
    if isinstance(value, int) and not isinstance(value, bool):
        return {"key": key, "value": {"intValue": str(value)}}
    if value is None:
        return {"key": key, "value": {"stringValue": ""}}
    return {"key": key, "value": {"stringValue": str(value)}}


def _otel_ids(head, path):
    material = head if isinstance(head, str) and _HEX64.fullmatch(head) else sha256_hex(path.encode("utf-8"))
    return material[:32], material[32:48]


def records_to_otel(records):
    spans = []
    for record in records:
        trace_id, span_id = _otel_ids(record.get("head"), record.get("file") or "")
        start = _iso_to_unix_nano(record.get("ts_start"))
        end = _iso_to_unix_nano(record.get("ts_end") or record.get("ts_start"))
        verified = record.get("verified")
        attrs = [
            _otel_attr("botvow.file", record.get("file")),
            _otel_attr("botvow.receipt_id", record.get("receipt_id")),
            _otel_attr("botvow.spec", record.get("spec")),
            _otel_attr("botvow.entries", record.get("entries") or 0),
            _otel_attr("botvow.head", record.get("head")),
            _otel_attr("botvow.previous_head", record.get("previous_head")),
            _otel_attr("botvow.ts_start", record.get("ts_start")),
            _otel_attr("botvow.ts_end", record.get("ts_end")),
            _otel_attr("botvow.parties", _party_export_label(record.get("parties"))),
            _otel_attr("botvow.tool", record.get("tool")),
            _otel_attr("botvow.summary", record.get("summary")),
            _otel_attr("botvow.payload_sha256", record.get("payload_sha256")),
            _otel_attr("botvow.rfc3161_tsr", bool(record.get("rfc3161_tsr"))),
            _otel_attr("botvow.status", record.get("status")),
        ]
        if verified is None:
            attrs.append(_otel_attr("botvow.verified", "skipped"))
        else:
            attrs.append(_otel_attr("botvow.verified", bool(verified)))
        span = {
            "traceId": trace_id,
            "spanId": span_id,
            "name": "botvow.receipt",
            "kind": 1,
            "startTimeUnixNano": start,
            "endTimeUnixNano": end,
            "attributes": attrs,
            "status": {"code": 1 if verified is not False else 2},
        }
        spans.append(span)
    return {
        "resourceSpans": [{
            "resource": {
                "attributes": [
                    _otel_attr("service.name", "botvow"),
                    _otel_attr("service.version", __version__),
                ]
            },
            "scopeSpans": [{
                "scope": {"name": "botvow.export", "version": __version__},
                "spans": spans,
            }],
        }]
    }


def render_export(records, fmt):
    if fmt == "jsonl":
        lines = [json.dumps(_jsonl_record(record), ensure_ascii=False, separators=(",", ":")) for record in records]
        return ("\n".join(lines) + ("\n" if lines else ""))
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=list(EXPORT_CSV_FIELDS), lineterminator="\n")
        writer.writeheader()
        for record in records:
            writer.writerow(_csv_row(record))
        return buf.getvalue()
    if fmt == "otel":
        return json.dumps(records_to_otel(records), ensure_ascii=False, indent=2) + "\n"
    raise ValueError(f"unknown export format {fmt}")


def _jsonl_record(record):
    return {
        "file": record.get("file"),
        "receipt_id": record.get("receipt_id"),
        "spec": record.get("spec"),
        "entries": record.get("entries"),
        "head": record.get("head"),
        "previous_head": record.get("previous_head"),
        "ts_start": record.get("ts_start"),
        "ts_end": record.get("ts_end"),
        "parties": [
            {
                "kid": p.get("kid"),
                "name": p.get("name"),
                "kind": p.get("kind"),
                "ed25519": p.get("ed25519"),
                "mldsa87": p.get("mldsa87"),
            }
            for p in (record.get("parties") or [])
        ],
        "tool": record.get("tool"),
        "summary": record.get("summary"),
        "payload_sha256": record.get("payload_sha256"),
        "rfc3161_tsr": bool(record.get("rfc3161_tsr")),
        "verified": record.get("verified"),
        "status": record.get("status"),
    }


def cmd_export(args):
    inputs = list(args.paths or [])
    if not inputs:
        print("error: export needs a receipt file, a list of files, or a directory", file=sys.stderr)
        return 1
    fmt = args.format or "jsonl"
    paths, skipped, problems = collect_receipt_paths(inputs)
    if problems:
        for problem in problems:
            print(f"error: {problem}", file=sys.stderr)
        return 1
    if not paths:
        print("error: no receipt files to export", file=sys.stderr)
        return 1
    verify = bool(getattr(args, "verify", True))
    store = _load_cli_trust_store(args) if verify else None
    records = []
    failed = []
    for path in paths:
        record = export_record(path, verify=verify, trust_store=store)
        records.append(record)
        if verify and not record.get("verified"):
            failed.append(record)
    if failed:
        print("error: export refused: one or more receipts failed verification", file=sys.stderr)
        for record in failed:
            print(f" - {record['file']}: {record.get('status')}", file=sys.stderr)
            for err in record.get("errors") or []:
                print(f"   {err}", file=sys.stderr)
        return 1
    payload = render_export(records, fmt)
    dumped = payload.lower()
    if "privkey" in dumped or "pq_privkey" in dumped:
        print("error: export refused: private key field in output", file=sys.stderr)
        return 1
    out = getattr(args, "output", None)
    if out:
        with open(out, "w", encoding="utf-8", newline="") as fh:
            fh.write(payload)
    else:
        sys.stdout.write(payload)
    if skipped and not out:
        for path in skipped:
            print(f"skipped {path} (not a BotVow receipt)", file=sys.stderr)
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="botvow", description="BotVow: create and verify co-signed receipts between Bots.")
    sub = p.add_subparsers(dest="cmd")

    g = sub.add_parser("keygen", help="generate a local key pair (private key stays on this machine)")
    g.add_argument("--name", default=None, help="party name, or file prefix when --out is a directory")
    g.add_argument("--out", default=None, help="path ending in .key.json, or a directory for the profile keygen")
    g.add_argument("--kind", choices=sorted(PARTY_KINDS), default="bot")
    g.add_argument("--platform", default="bot")
    g.add_argument("--agent-card", dest="agent_card", default=None)
    g.add_argument("--pq", action="store_true", help="botvow/0.2 hybrid key: Ed25519 + ML-DSA-87 (needs cryptography>=48)")
    g.add_argument("--profile", choices=["auto", "ed25519", "pq"], default=None,
                   help="auto uses hybrid keys when ML-DSA-87 is available, otherwise Ed25519")
    g.add_argument("--json", action="store_true", help="print public paths, profile and fingerprint as JSON")
    g.set_defaults(func=cmd_keygen)

    u = sub.add_parser("pubkey", help="write a public-only party file from a key file")
    u.add_argument("--key", required=True)
    u.add_argument("--out", required=True)
    u.set_defaults(func=cmd_pubkey)

    c = sub.add_parser("create", help="create or advance a receipt; never stores the file, only its SHA-256")
    c.add_argument("--key", action="append", required=True, help="local private key file (repeat once per signing party on this machine)")
    c.add_argument("--peer", action="append", help="public party file of the other side")
    c.add_argument("--payload", help="file whose SHA-256 is recorded (the file itself is not copied into the receipt)")
    c.add_argument("--payload-sha256", dest="payload_sha256", help="SHA-256 of the file, if you already hashed it")
    c.add_argument("--summary", help="short description, stored only with both parties' consent")
    c.add_argument("--purpose", default="delivery")
    c.add_argument("--spec", choices=[SPEC, SPEC_V2, SPEC_V3], default=None,
                   help="receipt version. Default: botvow/0.2 for hybrid keys, otherwise botvow/0.1. botvow/0.3 is hybrid-only.")
    c.add_argument("--ref", action="append", default=None,
                   help="type=...,file=PATH or type=...,sha256=HEX (optional id=, vct=, media_type=). Repeatable. botvow/0.3 agreement only. The file is hashed, not stored.")
    c.add_argument("--in", dest="receipt_in", help="existing incomplete receipt to advance")
    c.add_argument("--out", required=True, help="where to write the receipt JSON")
    c.set_defaults(func=cmd_create)

    s = sub.add_parser("sign", help="add this party's signature to an existing receipt")
    s.add_argument("--key", required=True)
    s.add_argument("--in", dest="receipt_in", required=True)
    s.add_argument("--out", help="defaults to the same path as --in")
    s.add_argument("--ref", action="append", default=None,
                   help="type=...,file=PATH or type=...,sha256=HEX. Adds the ref to the agreement if only this key has signed it.")
    s.set_defaults(func=cmd_sign)

    rv = sub.add_parser("revoke", help="append a botvow/0.3 revoke entry signed by this key")
    rv.add_argument("--key", required=True, help="hybrid private key of the party who is revoking their own key")
    rv.add_argument("--in", dest="receipt_in", required=True)
    rv.add_argument("--out", help="defaults to the same path as --in")
    rv.set_defaults(func=cmd_revoke)

    cr = sub.add_parser("check-ref", help="hash a file and report which receipt ref it matches")
    cr.add_argument("receipt")
    cr.add_argument("file")
    cr.set_defaults(func=cmd_check_ref)

    cm = sub.add_parser("check-mandate", help="read-only: verify a receipt, then check a purchase result against its mandate")
    cm.add_argument("receipts", nargs="+", help="one receipt, or a mandate receipt followed by purchase-result receipt(s)")
    cm.set_defaults(func=cmd_check_mandate)

    v = sub.add_parser("verify", help="verify a receipt, a list of receipts, or a directory of .json files (exit 0 = VERIFY OK)")
    v.add_argument("files", nargs="+", metavar="file", help="receipt JSON file, several files, or a directory of .json receipts")
    v.add_argument("--head", default=None)
    v.add_argument("--json", action="store_true", help="print the structured verify result, including the coverage bound")
    v.add_argument("--trusted-keys", dest="trusted_keys", default=None,
                   help="JSON trust store or directory of public keys; unlisted, expired or revoked signers fail with a structured error")
    v.set_defaults(func=cmd_verify)

    ts = sub.add_parser("timestamp", help="optional RFC 3161 sidecar: hash locally, send only the SHA-256 digest")
    ts.add_argument("file", help="receipt or log JSON")
    ts.add_argument("--target", choices=list(TIMESTAMP_TARGETS), default=None,
                    help="receipt = SHA-256 of canonical JSON; log-head = last entry_hash. Default: log-head for a BotVow log, otherwise receipt")
    ts.add_argument("--out", default=None, help="write the .tsr reply, or the .tsq when --query-only")
    ts.add_argument("--tsq-out", dest="tsq_out", default=None, help="where to write the DER TimeStampReq")
    ts.add_argument("--meta-out", dest="meta_out", default=None, help="optional JSON metadata sidecar")
    ts.add_argument("--tsa-url", dest="tsa_url", default=None, help="TSA URL chosen by the user; none is built in")
    ts.add_argument("--query-only", dest="query_only", action="store_true",
                    help="write the .tsq and stop; no network")
    ts.add_argument("--json", action="store_true", help="print a JSON summary")
    ts.set_defaults(func=cmd_timestamp)

    vt = sub.add_parser("verify-timestamp", help="offline RFC 3161 check of a detached .tsr against a receipt or log")
    vt.add_argument("file", help="receipt or log JSON")
    vt.add_argument("--tsr", required=True, help="DER RFC 3161 TimeStampResp")
    vt.add_argument("--ca-file", dest="ca_file", required=True, help="TSA CA certificate PEM")
    vt.add_argument("--untrusted", default=None, help="optional untrusted certificate chain PEM")
    vt.add_argument("--target", choices=list(TIMESTAMP_TARGETS), default=None,
                    help="same target kinds as timestamp; default matches timestamp")
    vt.add_argument("--json", action="store_true", help="print a JSON summary")
    vt.set_defaults(func=cmd_verify_timestamp)

    d = sub.add_parser("demo", help="zero-config: sign a tool call, verify it, then show tamper detection")
    d.add_argument("--profile", choices=["auto", "ed25519", "pq"], default="auto",
                   help="auto (default): botvow/0.3 when ML-DSA-87 is available, otherwise botvow/0.1")
    d.add_argument("--rebuild-samples", dest="rebuild_samples", action="store_true",
                   help="rebuild examples/*.json and run the built-in sample checks (repository clone)")
    d.set_defaults(func=cmd_demo)

    ins = sub.add_parser("inspect", help="read-only receipt summary; exit 0 if the JSON is readable, even when REJECTED")
    ins.add_argument("file", help="receipt JSON")
    ins.add_argument("--json", action="store_true", help="print the structured inspect result")
    ins.add_argument("--trusted-keys", dest="trusted_keys", default=None,
                     help="JSON trust store or directory of public keys; unlisted signers fail with untrusted_key")
    ins.set_defaults(func=cmd_inspect)

    ch = sub.add_parser("chain", help="audit a receipt chain: verify, linkage, forks, duplicates, timestamps (exit 0 = CHAIN OK)")
    ch.add_argument("paths", nargs="+", metavar="file_or_dir",
                    help="receipt JSON files and/or directories (directories are walked recursively)")
    ch.add_argument("--json", action="store_true", help="print the structured chain audit")
    ch.add_argument("--trusted-keys", dest="trusted_keys", default=None,
                    help="JSON trust store or directory of public keys; unlisted signers fail with untrusted_key")
    ch.set_defaults(func=cmd_chain)

    ex = sub.add_parser("export", help="export verified receipt metadata as JSONL, CSV or OpenTelemetry JSON")
    ex.add_argument("paths", nargs="+", metavar="file_or_dir",
                    help="receipt JSON files and/or directories (directories are walked recursively)")
    ex.add_argument("--format", choices=["jsonl", "csv", "otel"], default="jsonl",
                    help="jsonl (default), csv, or otel")
    ex.add_argument("--output", default=None, help="write to this file; default is stdout")
    ex.add_argument("--verify", dest="verify", action="store_true", default=True,
                    help="verify every receipt before export (default)")
    ex.add_argument("--no-verify", dest="verify", action="store_false",
                    help="export metadata without refusing unverified receipts")
    ex.add_argument("--trusted-keys", dest="trusted_keys", default=None,
                    help="JSON trust store or directory of public keys; used when --verify is active")
    ex.set_defaults(func=cmd_export)

    m = sub.add_parser("mcp", help="run the local MCP server on stdio (create_vow, verify_vow, check_mandate)")
    m.set_defaults(func=lambda args: _run_mcp())
    return p

def _run_mcp():
    from mcp_server import main as mcp_main
    return mcp_main()

def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        if CRYPTOGRAPHY_MISSING:
            print("error: " + CRYPTOGRAPHY_MISSING, file=sys.stderr)
            return 1
        return _run_mcp()
    # Backwards compatible: `verify FILE` without the argparse path still works through argparse.
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as e:
        return int(e.code or 0)
    if CRYPTOGRAPHY_MISSING:
        cmd = getattr(args, "cmd", None)
        if cmd in ("verify", "check-mandate"):
            print(format_error(CRYPTOGRAPHY_MISSING), file=sys.stderr)
        else:
            print("error: " + CRYPTOGRAPHY_MISSING, file=sys.stderr)
        return 1
    if not getattr(args, "cmd", None):
        return 0 if rebuild_samples() else 1
    try:
        return int(args.func(args) or 0)
    except (ValueError, OSError, KeyError, RuntimeError) as e:
        cmd = getattr(args, "cmd", None)
        if cmd in ("verify", "check-mandate"):
            print(format_error(str(e)), file=sys.stderr)
        else:
            print(f"error: {e}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
