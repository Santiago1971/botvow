#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Write the Conformance Kit vectors once (needs cryptography>=48).

DEMO KEYS ONLY: fictional parties, keys derived from published seed strings.
Private keys stay in memory and are never written. ML-DSA-87 signing is hedged,
so a rebuild does not byte-match the committed receipts. Existing files are left
alone unless --force.

  python3 conformance/generate.py [--force]
"""
import copy
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow as bv

VEC = os.path.join(HERE, "vectors")
FORCE = "--force" in sys.argv


def write(name, obj):
    path = os.path.join(VEC, name)
    if os.path.exists(path) and not FORCE:
        return path
    os.makedirs(VEC, exist_ok=True)
    bv.write_json(path, obj)
    return path


def parties_v1(seed_a, seed_b):
    a, b = bv.demo_key(seed_a), bv.demo_key(seed_b)
    return [
        (a, "Buyer Demo Bot (fictional)", "bot", "bot"),
        (b, "Seller Demo Bot (fictional)", "bot", "bot"),
    ], a, b


def parties_hybrid(seed_a, seed_b):
    a, b = bv.demo_hybrid(seed_a), bv.demo_hybrid(seed_b)
    return [
        (a, "Buyer Demo Bot (fictional)", "bot", "bot"),
        (b, "Seller Demo Bot (fictional)", "bot", "bot"),
    ], a, b


def sealed_chain(group, spec, label, times, summary_text, refs=None, payload=b"fictional delivery bytes"):
    digest = bv.sha256_hex(payload)
    content = bv.summary(summary_text, payload_sha256=digest)
    if refs is not None:
        content["refs"] = refs
    return bv.build_chain(
        group,
        [
            (times[0], "genesis", 0, None, None),
            (times[1], "proposal", 0, {"payload_sha256": digest}, [0]),
            (times[2], "agreement", 0, content, [0, 1]),
            (times[3], "seal", 1, {"entries": 3, "note": "chain closed by both parties"}, [0, 1]),
        ],
        label,
        spec=spec,
    )


def resign_from(log, signers_for, start):
    """Re-sign and relink from `start` so a mutated earlier entry stays co-signed."""
    for i in range(start, len(log)):
        if i > 0:
            log[i]["prev_hash"] = log[i - 1]["entry_hash"]
        bv.rehash_resign(log[i], signers_for(log[i]))
    return log


def both_signers(a, b):
    def pick(entry):
        if entry.get("type") in bv.CO_SIGNED or entry.get("type") == "genesis":
            return [a, b]
        author = entry.get("author")
        if author == (a.kid if hasattr(a, "kid") else bv.kid_of(bv.pub_raw(a))):
            return [a]
        return [b]
    return pick


def mandate_parties():
    owner = bv.demo_hybrid("botvow-conformance-pm-owner")
    buyer = bv.demo_hybrid("botvow-conformance-pm-buyer")
    return [
        (owner, "Owner Demo (fictional)", "bot", "bot"),
        (buyer, "Buyer Demo Bot (fictional)", "agent", "bot"),
    ]


def base_mandate(**overrides):
    mandate = {
        "profile": bv.PURCHASE_MANDATE_PROFILE,
        "mandate_id": "pm-ck-0001",
        "max_amount_minor": 5000,
        "currency": "EUR",
        "merchant_allowlist": ["corner-shop.example"],
        "mcc_allowlist": ["5945"],
        "not_before": "2026-12-01T00:00:00Z",
        "expires": "2026-12-31T23:59:59Z",
        "purpose": "one fictional ceramic mug",
        "payment_instrument": {
            "provider": "stripe",
            "kind": "shared_payment_token",
            "ref_sha256": "ab" * 32,
        },
        "max_purchases": 1,
    }
    mandate.update(overrides)
    return mandate


def base_result(**overrides):
    result = {
        "profile": bv.PURCHASE_RESULT_PROFILE,
        "mandate_id": "pm-ck-0001",
        "merchant": "corner-shop.example",
        "mcc": "5945",
        "amount_minor": 2400,
        "currency": "EUR",
        "status": "captured",
        "purchased_at": "2026-12-17T15:04:00Z",
    }
    result.update(overrides)
    return result


def mandate_chain(group, mandate, label):
    inst = mandate["payment_instrument"]["ref_sha256"] if isinstance(mandate.get("payment_instrument"), dict) else "ab" * 32
    content = bv.summary(
        "Fictional conformance mandate.",
        payload_sha256="11" * 32,
        refs=[
            {"type": "botvow.purchase_mandate", "sha256": "22" * 32, "id": mandate.get("mandate_id", "pm-ck-0001")},
            {"type": "stripe.shared_payment_token", "sha256": inst},
        ],
        purchase_mandate=mandate,
    )
    return bv.build_chain(
        group,
        [
            ("2026-12-17T09:00:00Z", "genesis", 0, None, None),
            ("2026-12-17T09:01:00Z", "proposal", 0, {"payload_sha256": "11" * 32}, [0]),
            ("2026-12-17T09:02:00Z", "agreement", 0, content, [0, 1]),
            ("2026-12-17T09:03:00Z", "seal", 1, {"entries": 3, "note": "chain closed by both parties"}, [0, 1]),
        ],
        label,
        spec=bv.SPEC_V3,
    )


def result_chain(group, mandate_log, result, label):
    entry_hash = next(e["entry_hash"] for e in mandate_log if e["type"] == "agreement")
    body = dict(result)
    body["mandate_entry_hash"] = entry_hash
    content = bv.summary(
        "Fictional conformance purchase result.",
        payload_sha256="44" * 32,
        refs=[
            {"type": "botvow.purchase_mandate", "sha256": entry_hash, "id": body["mandate_id"]},
            {"type": "payment.receipt", "sha256": "44" * 32},
        ],
        purchase_result=body,
    )
    return bv.build_chain(
        group,
        [
            ("2026-12-17T15:00:00Z", "genesis", 0, None, None),
            ("2026-12-17T15:01:00Z", "proposal", 1, {"payload_sha256": "44" * 32}, [1]),
            ("2026-12-17T15:05:00Z", "agreement", 1, content, [0, 1]),
            ("2026-12-17T15:06:00Z", "seal", 0, {"entries": 3, "note": "chain closed by both parties"}, [0, 1]),
        ],
        label,
        spec=bv.SPEC_V3,
    )


def cancelled_chain(group, mandate):
    log = bv.build_chain(
        group,
        [
            ("2026-12-17T10:00:00Z", "genesis", 0, None, None),
            ("2026-12-17T10:01:00Z", "proposal", 0, {"payload_sha256": "11" * 32}, [0]),
            ("2026-12-17T10:02:00Z", "agreement", 0, bv.summary(
                "Fictional cancelled mandate.",
                payload_sha256="11" * 32,
                refs=[
                    {"type": "botvow.purchase_mandate", "sha256": "22" * 32, "id": mandate["mandate_id"]},
                    {"type": "stripe.shared_payment_token", "sha256": mandate["payment_instrument"]["ref_sha256"]},
                ],
                purchase_mandate=mandate,
            ), [0, 1]),
        ],
        "Fictional cancelled purchase mandate",
        spec=bv.SPEC_V3,
    )
    entry_hash = next(e["entry_hash"] for e in log if e["type"] == "agreement")
    prev = log[-1]
    kids = [p["kid"] for p in log[0]["content"]["parties"]]
    privs = [p[0] for p in group]
    log.append(bv.make_entry(
        prev["chain_id"], prev["seq"] + 1, prev["entry_hash"], "2026-12-17T16:00:00Z",
        "termination", kids[0],
        {"purchase_mandate_cancel": {"mandate_id": mandate["mandate_id"], "mandate_entry_hash": entry_hash}},
        privs, bv.SPEC_V3,
    ))
    prev = log[-1]
    log.append(bv.make_entry(
        prev["chain_id"], prev["seq"] + 1, prev["entry_hash"], "2026-12-17T16:01:00Z",
        "seal", kids[1],
        {"entries": len(log), "note": "chain closed by both parties"},
        privs, bv.SPEC_V3,
    ))
    return log


def vec(vid, file, spec, category, expect, reason, description, **extra):
    item = {
        "id": vid,
        "file": file,
        "spec": spec,
        "category": category,
        "expect": expect,
        "reason": reason,
        "description": description,
    }
    item.update(extra)
    return item


def main():
    if not bv.has_mldsa():
        raise SystemExit("conformance/generate.py needs ML-DSA-87 (cryptography>=48)")

    vectors = []

    # --- botvow/0.1 ---
    g1, a1, b1 = parties_v1("botvow-conformance-v01-a", "botvow-conformance-v01-b")
    v01 = sealed_chain(
        g1, bv.SPEC, "botvow/0.1 conformance sealed receipt (fictional)",
        ["2026-12-20T10:00:00Z", "2026-12-20T10:01:00Z", "2026-12-20T10:02:00Z", "2026-12-20T10:03:00Z"],
        "Seller Demo Bot delivered a fictional parcel to Buyer Demo Bot.",
    )
    write("v01-valid-sealed.json", v01)
    vectors.append(vec(
        "v01-valid-sealed", "vectors/v01-valid-sealed.json", "botvow/0.1", "verify", "pass", "ok",
        "Valid sealed botvow/0.1 receipt co-signed by both fictional parties.",
    ))

    t = copy.deepcopy(v01)
    t[2]["content"]["own_rules"] = {"cancel": "any time"}
    t[2]["content"]["exceptions"] = ["skip co-signature"]
    resign_from(t, both_signers(a1, b1), 2)
    write("v01-forbidden-own-rules.json", t)
    vectors.append(vec(
        "v01-forbidden-own-rules", "vectors/v01-forbidden-own-rules.json", "botvow/0.1", "verify", "fail",
        "forbidden_content",
        "Forbidden content keys own_rules and exceptions are rejected even when both parties re-sign.",
        python_contains="own rules or exceptions are not allowed",
    ))

    t = copy.deepcopy(v01)
    t[3]["signatures"] = t[3]["signatures"][:1]
    t[3]["entry_hash"] = bv.entry_hash(t[3])
    write("v01-missing-cosignature.json", t)
    vectors.append(vec(
        "v01-missing-cosignature", "vectors/v01-missing-cosignature.json", "botvow/0.1", "verify", "fail",
        "missing_cosignature",
        "Seal signed by only one party is rejected.",
        python_contains="needs signatures of ALL parties",
    ))

    t = copy.deepcopy(v01)
    sig = t[2]["signatures"][0]["sig"]
    t[2]["signatures"][0]["sig"] = ("A" if sig[0] != "A" else "B") + sig[1:]
    t[2]["entry_hash"] = bv.entry_hash(t[2])
    t[3]["prev_hash"] = t[2]["entry_hash"]
    bv.rehash_resign(t[3], [a1, b1])
    write("v01-invalid-signature.json", t)
    vectors.append(vec(
        "v01-invalid-signature", "vectors/v01-invalid-signature.json", "botvow/0.1", "verify", "fail",
        "invalid_signature",
        "Agreement with a flipped Ed25519 signature is rejected.",
        python_contains="INVALID signature",
    ))

    g1b, _, _ = parties_v1("botvow-conformance-v01-backdated-a", "botvow-conformance-v01-backdated-b")
    backdated_ok = sealed_chain(
        g1b, bv.SPEC, "botvow/0.1 conformance backdated ts (fictional)",
        ["2026-12-20T12:00:00Z", "2026-12-20T11:00:00Z", "2026-12-20T10:00:00Z", "2026-12-20T09:00:00Z"],
        "Seller Demo Bot delivered a fictional parcel; timestamps run backwards.",
    )
    write("v01-backdated-ts-chain-order.json", backdated_ok)
    vectors.append(vec(
        "v01-backdated-ts-chain-order", "vectors/v01-backdated-ts-chain-order.json", "botvow/0.1", "verify",
        "pass", "ok",
        "Backdated ts values still verify: chain order is seq and prev_hash, not ts (SPEC.md sections 1 and 4).",
        section="backdated-entry",
    ))

    t = copy.deepcopy(v01)
    t[2]["prev_hash"] = "11" * 32
    t[2]["entry_hash"] = bv.entry_hash(t[2])
    write("v01-tampered-prev-hash.json", t)
    vectors.append(vec(
        "v01-tampered-prev-hash", "vectors/v01-tampered-prev-hash.json", "botvow/0.1", "verify", "fail",
        "prev_hash",
        "Tampered prev_hash breaks the chain and is rejected.",
        python_contains="prev_hash does not match",
        section="backdated-entry",
    ))

    t = copy.deepcopy(v01)
    t[2]["content"]["summary"] = t[2]["content"]["summary"] + " edited"
    write("v01-tampered-content.json", t)
    vectors.append(vec(
        "v01-tampered-content", "vectors/v01-tampered-content.json", "botvow/0.1", "verify", "fail",
        "tampered_content",
        "Tampered agreement content without a matching entry_hash is rejected.",
        python_contains="entry_hash does not match",
        section="backdated-entry",
    ))

    # --- botvow/0.2 ---
    g2, a2, b2 = parties_hybrid("botvow-conformance-v02-a", "botvow-conformance-v02-b")
    v02 = sealed_chain(
        g2, bv.SPEC_V2, "botvow/0.2 conformance sealed receipt (fictional)",
        ["2026-12-20T10:00:00Z", "2026-12-20T10:01:00Z", "2026-12-20T10:02:00Z", "2026-12-20T10:03:00Z"],
        "Seller Demo Bot delivered a fictional parcel to Buyer Demo Bot.",
    )
    write("v02-valid-sealed.json", v02)
    vectors.append(vec(
        "v02-valid-sealed", "vectors/v02-valid-sealed.json", "botvow/0.2", "verify", "pass", "ok",
        "Valid sealed botvow/0.2 hybrid receipt co-signed by both fictional parties.",
    ))

    t = copy.deepcopy(v02)
    t[2]["content"]["rules"] = {"own": True}
    resign_from(t, both_signers(a2, b2), 2)
    write("v02-forbidden-rules.json", t)
    vectors.append(vec(
        "v02-forbidden-rules", "vectors/v02-forbidden-rules.json", "botvow/0.2", "verify", "fail",
        "forbidden_content",
        "Forbidden content key rules is rejected on a hybrid receipt even when both parties re-sign.",
        python_contains="own rules or exceptions are not allowed",
    ))

    t = copy.deepcopy(v02)
    t[3]["signatures"] = [s for s in t[3]["signatures"] if s["kid"] != t[0]["content"]["parties"][1]["kid"]]
    t[3]["entry_hash"] = bv.entry_hash(t[3])
    write("v02-missing-cosignature.json", t)
    vectors.append(vec(
        "v02-missing-cosignature", "vectors/v02-missing-cosignature.json", "botvow/0.2", "verify", "fail",
        "missing_cosignature",
        "Hybrid seal missing the second party's signatures is rejected.",
        python_contains="needs signatures of ALL parties",
    ))

    t = copy.deepcopy(v02)
    for e in t:
        e["spec"] = "botvow/0.1"
        e["entry_hash"] = bv.entry_hash(e)
    write("v02-spec-downgraded.json", t)
    vectors.append(vec(
        "v02-spec-downgraded", "vectors/v02-spec-downgraded.json", "botvow/0.2", "verify", "fail",
        "downgrade",
        "A botvow/0.2 receipt relabelled botvow/0.1 is rejected as a downgrade.",
        python_contains="downgrade",
        section="backdated-entry",
    ))

    t = copy.deepcopy(v02)
    t[1]["spec"] = "botvow/0.1"
    write("v02-mixed-spec.json", t)
    vectors.append(vec(
        "v02-mixed-spec", "vectors/v02-mixed-spec.json", "botvow/0.2", "verify", "fail",
        "mixed_spec",
        "A botvow/0.2 chain with one entry labelled botvow/0.1 is rejected.",
        python_contains="mixed or downgraded",
        section="backdated-entry",
    ))

    t = copy.deepcopy(v02)
    t[2]["content"]["summary"] = t[2]["content"]["summary"] + " edited"
    write("v02-tampered-content.json", t)
    vectors.append(vec(
        "v02-tampered-content", "vectors/v02-tampered-content.json", "botvow/0.2", "verify", "fail",
        "tampered_content",
        "Tampered hybrid agreement content is rejected.",
        python_contains="entry_hash does not match",
        section="backdated-entry",
    ))

    # --- botvow/0.3 ---
    g3, a3, b3 = parties_hybrid("botvow-conformance-v03-a", "botvow-conformance-v03-b")
    refs = [{"type": "ap2.intent_mandate", "sha256": bv.sha256_hex(b"fictional mandate bytes"), "id": "demo-ck-1"}]
    v03 = sealed_chain(
        g3, bv.SPEC_V3, "botvow/0.3 conformance sealed receipt with refs (fictional)",
        ["2026-12-20T10:00:00Z", "2026-12-20T10:01:00Z", "2026-12-20T10:02:00Z", "2026-12-20T10:03:00Z"],
        "Seller Demo Bot delivered a fictional parcel to Buyer Demo Bot.",
        refs=refs,
    )
    write("v03-valid-sealed-refs.json", v03)
    vectors.append(vec(
        "v03-valid-sealed-refs", "vectors/v03-valid-sealed-refs.json", "botvow/0.3", "verify", "pass", "ok",
        "Valid sealed botvow/0.3 receipt with content.refs on the agreement.",
    ))

    revoked = bv.revoke_vow({"kid": a3.kid, "_priv": a3}, v03, ts="2026-12-20T11:00:00Z")
    write("v03-revoke-after-seal.json", revoked)
    vectors.append(vec(
        "v03-revoke-after-seal", "vectors/v03-revoke-after-seal.json", "botvow/0.3", "verify", "pass",
        "revocation",
        "Valid revoke after seal, signed by the revoked key: verify passes and reports the revocation.",
        expect_revocation=True,
        section="revoke-after-seal",
    ))

    prev = revoked[-1]
    later = bv.make_entry(
        prev["chain_id"], prev["seq"] + 1, prev["entry_hash"], "2026-12-20T11:05:00Z",
        "proposal", a3.kid, {"payload_sha256": bv.sha256_hex(b"after revoke")}, [a3], bv.SPEC_V3,
    )
    write("v03-revoked-key-later-entry.json", revoked + [later])
    vectors.append(vec(
        "v03-revoked-key-later-entry", "vectors/v03-revoked-key-later-entry.json", "botvow/0.3", "verify",
        "fail", "revoked_key",
        "A later entry signed by the revoked key after revoke is rejected.",
        python_contains="signed by revoked key",
        section="revoke-after-seal",
    ))

    other = copy.deepcopy(v03)
    prev = other[-1]
    bad_revoke = bv.make_entry(
        prev["chain_id"], prev["seq"] + 1, prev["entry_hash"], "2026-12-20T11:00:00Z",
        "revoke", b3.kid,
        {"revoked_kid": a3.kid, "effect": bv.REVOKE_EFFECT},
        [b3], bv.SPEC_V3,
    )
    write("v03-revoke-signed-by-other-party.json", other + [bad_revoke])
    vectors.append(vec(
        "v03-revoke-signed-by-other-party", "vectors/v03-revoke-signed-by-other-party.json", "botvow/0.3",
        "verify", "fail", "revoke_wrong_signer",
        "A revoke that names the other party's key, signed by the remaining party, is rejected.",
        python_contains="author must be the revoked key",
        section="revoke-after-seal",
    ))

    prev = v03[-1]
    after_seal = bv.make_entry(
        prev["chain_id"], prev["seq"] + 1, prev["entry_hash"], "2026-12-20T10:04:00Z",
        "proposal", a3.kid, {"payload_sha256": bv.sha256_hex(b"after seal")}, [a3], bv.SPEC_V3,
    )
    write("v03-non-revoke-after-seal.json", v03 + [after_seal])
    vectors.append(vec(
        "v03-non-revoke-after-seal", "vectors/v03-non-revoke-after-seal.json", "botvow/0.3", "verify",
        "fail", "entry_after_seal",
        "A non-revoke entry after the seal is rejected.",
        python_contains="only a revoke entry may follow a seal",
        section="revoke-after-seal",
    ))

    # backdated-entry: later chain position, earlier ts, signed by the revoked key
    prev = revoked[-1]
    backdated_later = bv.make_entry(
        prev["chain_id"], prev["seq"] + 1, prev["entry_hash"], "2026-12-20T09:00:00Z",
        "proposal", a3.kid, {"payload_sha256": bv.sha256_hex(b"backdated after revoke")}, [a3], bv.SPEC_V3,
    )
    write("v03-backdated-entry-after-revoke.json", revoked + [backdated_later])
    vectors.append(vec(
        "v03-backdated-entry-after-revoke", "vectors/v03-backdated-entry-after-revoke.json", "botvow/0.3",
        "verify", "fail", "revoked_key",
        "An entry after revoke with an earlier ts, signed by the revoked key, is rejected: chain position wins.",
        python_contains="signed by revoked key",
        section="backdated-entry",
    ))

    g3b, a3b, b3b = parties_hybrid("botvow-conformance-v03-ts-before-a", "botvow-conformance-v03-ts-before-b")
    before = bv.build_chain(
        g3b,
        [
            ("2026-12-20T10:00:00Z", "genesis", 0, None, None),
            ("2026-12-20T12:00:00Z", "proposal", 0, {"payload_sha256": bv.sha256_hex(b"later ts, earlier position")}, [0]),
            ("2026-12-20T10:02:00Z", "agreement", 0, bv.summary(
                "Fictional delivery; proposal ts is later than the revoke ts.",
                payload_sha256=bv.sha256_hex(b"later ts, earlier position"),
                refs=[{"type": "other", "sha256": "cd" * 32}],
            ), [0, 1]),
            ("2026-12-20T10:03:00Z", "seal", 1, {"entries": 3, "note": "chain closed by both parties"}, [0, 1]),
        ],
        "botvow/0.3 conformance ts later before revoke (fictional)",
        spec=bv.SPEC_V3,
    )
    before = bv.revoke_vow({"kid": a3b.kid, "_priv": a3b}, before, ts="2026-12-20T11:00:00Z")
    write("v03-later-ts-before-revoke.json", before)
    vectors.append(vec(
        "v03-later-ts-before-revoke", "vectors/v03-later-ts-before-revoke.json", "botvow/0.3", "verify",
        "pass", "revocation",
        "An entry before revoke still counts when its ts is later than the revoke ts (SPEC.md section 12.2).",
        expect_revocation=True,
        section="backdated-entry",
    ))

    t = copy.deepcopy(v03)
    t[2]["prev_hash"] = "22" * 32
    t[2]["entry_hash"] = bv.entry_hash(t[2])
    write("v03-tampered-prev-hash.json", t)
    vectors.append(vec(
        "v03-tampered-prev-hash", "vectors/v03-tampered-prev-hash.json", "botvow/0.3", "verify", "fail",
        "prev_hash",
        "Tampered prev_hash on a botvow/0.3 agreement is rejected.",
        python_contains="prev_hash does not match",
        section="backdated-entry",
    ))

    t = copy.deepcopy(v03)
    t[2]["content"]["summary"] = t[2]["content"]["summary"] + " edited"
    write("v03-tampered-content.json", t)
    vectors.append(vec(
        "v03-tampered-content", "vectors/v03-tampered-content.json", "botvow/0.3", "verify", "fail",
        "tampered_content",
        "Tampered botvow/0.3 agreement content is rejected.",
        python_contains="entry_hash does not match",
        section="backdated-entry",
    ))

    t = copy.deepcopy(v03)
    t[1]["spec"] = "botvow/0.2"
    write("v03-mixed-spec.json", t)
    vectors.append(vec(
        "v03-mixed-spec", "vectors/v03-mixed-spec.json", "botvow/0.3", "verify", "fail",
        "mixed_spec",
        "A botvow/0.3 chain with one entry labelled botvow/0.2 is rejected.",
        python_contains="mixed or downgraded",
        section="backdated-entry",
    ))

    t = copy.deepcopy(v03)
    for e in t:
        e["spec"] = "botvow/0.2"
        e["entry_hash"] = bv.entry_hash(e)
    write("v03-spec-downgraded.json", t)
    vectors.append(vec(
        "v03-spec-downgraded", "vectors/v03-spec-downgraded.json", "botvow/0.3", "verify", "fail",
        "downgrade",
        "A botvow/0.3 receipt relabelled botvow/0.2 is rejected.",
        python_contains="INVALID",
        section="backdated-entry",
    ))

    write("v03-truncated-copy.json", v03)
    vectors.append(vec(
        "v03-truncated-copy-head-mismatch", "vectors/v03-truncated-copy.json", "botvow/0.3", "verify",
        "fail", "head_mismatch",
        "A copy that stops at the seal verifies alone; verify --head with the revoke log head reports a mismatch.",
        head=revoked[-1]["entry_hash"],
        python_contains="head hash differs from the published head",
        node="skip",
        section="backdated-entry",
    ))

    write("v03-truncated-before-revoke-no-head.json", v03)
    vectors.append(vec(
        "v03-truncated-before-revoke-no-head",
        "vectors/v03-truncated-before-revoke-no-head.json",
        "botvow/0.3", "verify", "pass", "ok",
        "Same truncated-at-seal copy as v03-truncated-copy-head-mismatch, verified without --head: pass through the copy's last entry, with the coverage bound reported and no revocation in this copy.",
        expect_coverage=True,
        valid_through_seq=v03[-1]["seq"],
        as_of_ts=v03[-1]["ts"],
        head_hash=v03[-1]["entry_hash"],
        expect_no_revocation=True,
        section="backdated-entry",
    ))

    t = copy.deepcopy(v03)
    t[2]["content"]["policy_override"] = "local"
    resign_from(t, both_signers(a3, b3), 2)
    write("v03-forbidden-policy-override.json", t)
    vectors.append(vec(
        "v03-forbidden-policy-override", "vectors/v03-forbidden-policy-override.json", "botvow/0.3",
        "verify", "fail", "forbidden_content",
        "Forbidden content key policy_override is rejected even when both parties re-sign.",
        python_contains="own rules or exceptions are not allowed",
    ))

    t = copy.deepcopy(v03)
    t[2]["signatures"] = [s for s in t[2]["signatures"] if s["alg"] == "Ed25519"]
    t[2]["entry_hash"] = bv.entry_hash(t[2])
    write("v03-invalid-hybrid-signature.json", t)
    vectors.append(vec(
        "v03-invalid-hybrid-signature", "vectors/v03-invalid-hybrid-signature.json", "botvow/0.3",
        "verify", "fail", "invalid_signature",
        "Agreement missing the ML-DSA-87 half of the hybrid signature is rejected.",
        python_contains="only half of the hybrid signature",
    ))

    # --- check-mandate ---
    pm = mandate_parties()
    mandate_ok = mandate_chain(pm, base_mandate(), "Fictional conformance mandate pm-ck-0001")
    result_ok = result_chain(pm, mandate_ok, base_result(), "Fictional conformance result pm-ck-0001")
    write("mandate-valid.json", mandate_ok)
    write("mandate-result-valid.json", result_ok)
    vectors.append(vec(
        "mandate-valid", "vectors/mandate-valid.json", "botvow/0.3", "check-mandate", "pass", "ok",
        "Valid mandate and purchase result: check-mandate prints MANDATE OK.",
        files=["vectors/mandate-valid.json", "vectors/mandate-result-valid.json"],
        node="skip",
    ))

    def mandate_fail(vid, mandate, result, reason, description, contains, mandate_name, result_name):
        mlog = mandate_chain(pm, mandate, "Fictional conformance " + vid)
        rlog = result_chain(pm, mlog, result, "Fictional conformance result " + vid)
        write(mandate_name, mlog)
        write(result_name, rlog)
        vectors.append(vec(
            vid, "vectors/" + mandate_name, "botvow/0.3", "check-mandate", "fail", reason, description,
            files=["vectors/" + mandate_name, "vectors/" + result_name],
            python_contains=contains,
            node="skip",
        ))

    mandate_fail(
        "mandate-over-limit", base_mandate(), base_result(amount_minor=6000),
        "over_limit", "Purchase amount 6000 is over max_amount_minor 5000.",
        "amount_minor 6000 is greater than max_amount_minor 5000",
        "mandate-over-limit.json", "mandate-result-over-limit.json",
    )
    mandate_fail(
        "mandate-wrong-currency", base_mandate(), base_result(currency="USD"),
        "wrong_currency", "Purchase currency USD does not match mandate currency EUR.",
        "currency 'USD' does not match mandate currency 'EUR'",
        "mandate-wrong-currency.json", "mandate-result-wrong-currency.json",
    )
    mandate_fail(
        "mandate-disallowed-merchant", base_mandate(), base_result(merchant="other.example"),
        "disallowed_merchant", "Merchant other.example is not in merchant_allowlist.",
        "merchant 'other.example' is not in merchant_allowlist",
        "mandate-disallowed-merchant.json", "mandate-result-disallowed-merchant.json",
    )
    mandate_fail(
        "mandate-disallowed-mcc", base_mandate(), base_result(mcc="5411"),
        "disallowed_mcc", "MCC 5411 is not in mcc_allowlist.",
        "mcc '5411' is not in mcc_allowlist",
        "mandate-disallowed-mcc.json", "mandate-result-disallowed-mcc.json",
    )
    mandate_fail(
        "mandate-wildcard-allowlist",
        base_mandate(merchant_allowlist=["*"], mcc_allowlist=["5945"]),
        base_result(),
        "wildcard_allowlist", "A merchant_allowlist wildcard is rejected.",
        "merchant_allowlist must not contain a wildcard",
        "mandate-wildcard-allowlist.json", "mandate-result-wildcard-allowlist.json",
    )
    mandate_fail(
        "mandate-outside-window", base_mandate(), base_result(purchased_at="2027-01-01T00:00:00Z"),
        "outside_window", "purchased_at after expires is outside the mandate time window.",
        "is after expires 2026-12-31T23:59:59Z",
        "mandate-outside-window.json", "mandate-result-outside-window.json",
    )

    cancelled = cancelled_chain(pm, base_mandate(mandate_id="pm-ck-cancel-0001"))
    write("mandate-cancelled.json", cancelled)
    vectors.append(vec(
        "mandate-cancelled", "vectors/mandate-cancelled.json", "botvow/0.3", "check-mandate", "fail",
        "cancelled",
        "Cancelled mandate (termination then seal) is rejected by check-mandate.",
        files=["vectors/mandate-cancelled.json"],
        python_contains="is cancelled",
        node="skip",
    ))

    mandate_fail(
        "mandate-float-amount", base_mandate(), base_result(amount_minor=2400.5),
        "float_amount", "A floating-point amount_minor is rejected.",
        "floats are rejected",
        "mandate-float-amount.json", "mandate-result-float-amount.json",
    )
    mandate_fail(
        "mandate-declined-out-of-bounds",
        base_mandate(),
        base_result(status="declined", amount_minor=6000),
        "declined_out_of_bounds",
        "Declined purchase of 6000 is still over max_amount_minor 5000: check-mandate judges the attempt.",
        "amount_minor 6000 is greater than max_amount_minor 5000",
        "mandate-declined-out-of-bounds.json",
        "mandate-result-declined-out-of-bounds.json",
    )

    manifest = {
        "kit": "botvow-conformance/1",
        "copyright": "Copyright (c) 2026 Helder Manuel Viana and BotVow contributors",
        "licence": "CC BY 4.0",
        "note": "Fictional parties. DEMO KEYS ONLY. Never use these receipts or the published demo seeds for a real vow. No private key is stored in this directory.",
        "specs": ["botvow/0.1", "botvow/0.2", "botvow/0.3"],
        "vectors": vectors,
    }
    man_path = os.path.join(HERE, "manifest.json")
    if FORCE or not os.path.exists(man_path):
        bv.write_json(man_path, manifest)
    print(f"wrote {len(vectors)} vectors under {VEC}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
