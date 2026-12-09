#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Generate the fixed botvow/0.2 files ONCE (needs cryptography>=48): the demo example and the Python-made
cross vectors in tests/vectors/. ML-DSA signing is randomised, so these files are kept, not rebuilt on
every run. Existing files are left alone unless --force. DEMO KEYS ONLY (public seeds), fictional parties.

  python tools/make_v02_fixtures.py [--force]
"""
import copy, json, os, shutil, sys
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, HERE)
import botvow as bv

VEC = os.path.join(ROOT, "tests", "vectors")

# Expected results. browser = docs/js/verify.js result; python = substring of a tools/botvow.py error (None = VERIFY OK).
MANIFEST = [
    {"file": "v01-agent-purchase.json", "made_by": "python (botvow/0.1, unchanged example)", "browser": {"ok": True}, "python": None},
    {"file": "py-v02-valid.json", "made_by": "python", "browser": {"ok": True}, "python": None},
    {"file": "py-v02-pq-removed.json", "made_by": "python", "browser": {"code": "hybrid_incomplete", "detail": "ML-DSA-87"}, "python": "missing: ML-DSA-87"},
    {"file": "py-v02-ed-removed.json", "made_by": "python", "browser": {"code": "hybrid_incomplete", "detail": "Ed25519"}, "python": "missing: Ed25519"},
    {"file": "py-v02-spec-downgraded.json", "made_by": "python", "browser": {"code": "downgrade"}, "python": "downgrade"},
    {"file": "py-v02-mixed-spec.json", "made_by": "python", "browser": {"code": "mixed_spec"}, "python": "mixed or downgraded"},
    {"file": "py-v02-kid-swapped.json", "made_by": "python", "browser": {"code": "invalid", "detail": "kid does not match its two public keys"}, "python": "does not match its two public keys"},
    {"file": "py-v02-pq-key-swapped.json", "made_by": "python", "browser": {"code": "invalid", "detail": "kid does not match its two public keys"}, "python": "does not match its two public keys"},
    {"file": "py-v02-ed-sig-tampered.json", "made_by": "python", "browser": {"code": "invalid", "detail": "Ed25519 signature"}, "python": "INVALID Ed25519 signature"},
    {"file": "py-v02-pq-sig-tampered.json", "made_by": "python", "browser": {"code": "invalid", "detail": "ML-DSA-87 signature"}, "python": "INVALID ML-DSA-87 signature"},
    {"file": "py-v02-unknown-alg.json", "made_by": "python", "browser": {"code": "unknown_alg", "detail": "ML-DSA-65"}, "python": "unknown algorithm"},
    {"file": "py-v02-content-edited.json", "made_by": "python", "browser": {"code": "invalid", "detail": "entry_hash"}, "python": "entry_hash does not match"},
    {"file": "js-v02-valid.json", "made_by": "node (tests/vectors/make_js_vectors.mjs: WebCrypto Ed25519 + embedded noble ML-DSA-87)", "browser": {"ok": True}, "python": None},
    {"file": "js-v02-pq-sig-tampered.json", "made_by": "node", "browser": {"code": "invalid", "detail": "ML-DSA-87 signature"}, "python": "INVALID ML-DSA-87 signature"},
    {"file": "chrome-v02-valid.json", "made_by": "chrome (Playwright, same builder as node, run inside the page)", "browser": {"ok": True}, "python": None},
]

def relink(log, start=0):
    for i in range(start, len(log)):
        if i > 0: log[i]["prev_hash"] = log[i - 1]["entry_hash"]
        log[i]["entry_hash"] = bv.entry_hash(log[i])
    return log

def flip(s):
    raw = bytearray(bv.ub64u(s)); raw[0] ^= 1
    return bv.b64u(bytes(raw))

def write(path, obj, force):
    if os.path.exists(path) and not force:
        print(f"kept    {os.path.relpath(path, ROOT)}"); return
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False); f.write("\n")
    print(f"written {os.path.relpath(path, ROOT)}")

def main(force):
    if not bv.has_mldsa():
        sys.exit(bv.MLDSA_MISSING)
    ex = os.path.join(ROOT, "examples", "receipt-demo-v02.json")
    write(ex, bv.build_demo_v02(), force)
    shutil.copyfile(ex, os.path.join(ROOT, "docs", "examples", "receipt-demo-v02.json"))
    assert bv.verify(bv.load_json(ex)) == []

    os.makedirs(VEC, exist_ok=True)
    shutil.copyfile(os.path.join(ROOT, "docs", "examples", "receipt-demo.json"), os.path.join(VEC, "v01-agent-purchase.json"))
    path = os.path.join(VEC, "py-v02-valid.json")
    if os.path.exists(path) and not force:
        base = bv.load_json(path); print(f"kept    tests/vectors/py-v02-valid.json")
    else:
        a, b = bv.demo_hybrid("botvow-vector-v02-alice"), bv.demo_hybrid("botvow-vector-v02-bob")
        base = bv.build_chain(
            [(a, "Alice Vector Bot (fictional)", "bot", "bot"), (b, "Bob Vector Agent (fictional)", "agent", "other-ai")],
            [("2026-12-03T09:00:00Z", "genesis", 0, None, None),
             ("2026-12-03T09:01:00Z", "proposal", 1, {"payload_sha256": bv.sha256_hex("Proposta fictícia: entrega às 10:00 — ok?".encode())}, [1]),
             ("2026-12-03T09:02:00Z", "agreement", 0, bv.summary("Entrega fictícia às 10:00; accord « fictif » ✓."), [0, 1]),
             ("2026-12-03T09:03:00Z", "seal", 1, {"entries": 3}, [0, 1])],
            "botvow/0.2 cross-language test vector (fictional)")
        write(path, base, True)
    assert bv.verify(base) == []
    mallory = bv.demo_hybrid("botvow-vector-v02-mallory")
    bkid = base[0]["content"]["parties"][1]["kid"]
    neg = {}
    t = copy.deepcopy(base); t[2]["signatures"] = [s for s in t[2]["signatures"] if not (s["kid"] == bkid and s["alg"] == "ML-DSA-87")]; neg["py-v02-pq-removed.json"] = relink(t, 2)
    t = copy.deepcopy(base); t[1]["signatures"] = [s for s in t[1]["signatures"] if s["alg"] != "Ed25519"]; neg["py-v02-ed-removed.json"] = relink(t, 1)
    t = copy.deepcopy(base)
    for e in t: e["spec"] = "botvow/0.1"
    neg["py-v02-spec-downgraded.json"] = relink(t)
    t = copy.deepcopy(base); t[3]["spec"] = "botvow/0.1"; neg["py-v02-mixed-spec.json"] = relink(t, 3)
    t = copy.deepcopy(base); t[0]["content"]["parties"][1]["kid"] = mallory.kid; neg["py-v02-kid-swapped.json"] = relink(t)
    t = copy.deepcopy(base); t[0]["content"]["parties"][1]["pq_pubkey"] = bv.b64u(mallory.pq_raw); neg["py-v02-pq-key-swapped.json"] = relink(t)
    t = copy.deepcopy(base); s = next(s for s in t[2]["signatures"] if s["alg"] == "Ed25519"); s["sig"] = flip(s["sig"]); neg["py-v02-ed-sig-tampered.json"] = relink(t, 2)
    t = copy.deepcopy(base); s = next(s for s in t[2]["signatures"] if s["alg"] == "ML-DSA-87"); s["sig"] = flip(s["sig"]); neg["py-v02-pq-sig-tampered.json"] = relink(t, 2)
    t = copy.deepcopy(base); next(s for s in t[1]["signatures"] if s["alg"] == "ML-DSA-87")["alg"] = "ML-DSA-65"; neg["py-v02-unknown-alg.json"] = relink(t, 1)
    t = copy.deepcopy(base); t[2]["content"]["summary"] += "!"; neg["py-v02-content-edited.json"] = t
    for name, log in neg.items():
        write(os.path.join(VEC, name), log, force)
    with open(os.path.join(VEC, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump({"note": "Cross-language vectors for botvow/0.1 and botvow/0.2. Fictional parties, DEMO KEYS ONLY. "
                           "Checked by tests/test_vectors.py (Python), tests/verify_browser_unit.mjs (Node) and the Playwright run (Chrome).",
                   "vectors": MANIFEST}, f, indent=2, ensure_ascii=False); f.write("\n")
    print("written tests/vectors/manifest.json")

if __name__ == "__main__":
    main("--force" in sys.argv[1:])
