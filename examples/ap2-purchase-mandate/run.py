#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Owner-signed purchase mandate plus two linked buyer-agent results.

The in-bounds captured result prints MANDATE OK. The declined out-of-bounds
attempt still fails check-mandate: obedience is judged on the attempt, even
when no money moved (conformance vector mandate-declined-out-of-bounds).
"""
from __future__ import annotations

import os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow as bv  # noqa: E402

TOOL = os.path.join(ROOT, "tools", "botvow.py")
MANDATE_ID, MAX_AMOUNT, PRICE, OVER = "pm-ap2-0001", 5000, 2400, 6000
MERCHANT, MCC = "corner-shop.example", "5945"
NODE = (
    "import { readFileSync } from 'node:fs';"
    "import { checkMandate } from './js/botvow.mjs';"
    "const mandate = JSON.parse(readFileSync(process.argv[1], 'utf8'));"
    "const result = JSON.parse(readFileSync(process.argv[2], 'utf8'));"
    "const r = checkMandate(mandate, result);"
    "if (process.argv[3] === 'ok') { if (!r.ok) { console.error(r.errors.join('\\n')); process.exit(1); } console.log('NODE MANDATE OK'); }"
    "else { if (r.ok) { console.error('expected REJECTED'); process.exit(1); } console.log('NODE REJECTED'); console.log(r.errors.join('\\n')); }"
)


def mandate_object(instrument_sha):
    return {
        "profile": bv.PURCHASE_MANDATE_PROFILE, "mandate_id": MANDATE_ID,
        "max_amount_minor": MAX_AMOUNT, "currency": "EUR",
        "merchant_allowlist": [MERCHANT], "mcc_allowlist": [MCC],
        "not_before": "2026-12-01T00:00:00Z", "expires": "2026-12-31T23:59:59Z",
        "purpose": "one fictional ceramic mug",
        "payment_instrument": {"provider": "stripe", "kind": "shared_payment_token", "ref_sha256": instrument_sha},
        "max_purchases": 1,
    }


def result_object(entry_hash, amount, status):
    return {
        "profile": bv.PURCHASE_RESULT_PROFILE, "mandate_id": MANDATE_ID,
        "mandate_entry_hash": entry_hash, "merchant": MERCHANT, "mcc": MCC,
        "amount_minor": amount, "currency": "EUR", "status": status,
        "purchased_at": "2026-12-17T15:04:00Z",
    }


def seal(keys, payload_sha, summary, purpose, refs, mandate=None, result=None):
    receipt, status = bv.create_vow(
        keys, payload_sha256=payload_sha, summary_text=summary, purpose=purpose,
        spec_name="botvow/0.3", refs=refs, purchase_mandate=mandate, purchase_result=result,
    )
    if not status.get("complete"):
        raise SystemExit("receipt was not sealed")
    return receipt


def main():
    if not bv.has_mldsa():
        print("SKIP: botvow/0.3 needs cryptography>=48 (pip install 'botvow[pq]')", file=sys.stderr)
        return 0
    tmp = tempfile.mkdtemp(prefix="botvow-ap2-purchase-mandate-")
    try:
        owner, buyer = os.path.join(tmp, "owner.key.json"), os.path.join(tmp, "buyer.key.json")
        bv.keygen("Owner Demo (fictional)", owner, kind="bot", pq=True)
        bv.keygen("Buyer Demo Bot (fictional)", buyer, kind="agent", pq=True)
        keys = [bv.load_party_file(owner, True), bv.load_party_file(buyer, True)]
        instrument_sha = bv.sha256_hex(b"botvow-demo-salt:spt_fictional_ap2_0001")
        mandate = mandate_object(instrument_sha)
        mandate_file = os.path.join(tmp, "purchase-mandate.json")
        bv.write_json(mandate_file, mandate)
        mandate_sha = bv.sha256_hex(open(mandate_file, "rb").read())
        mandate_log = seal(
            keys, mandate_sha,
            f"Owner Demo (fictional) authorises Buyer Demo Bot (fictional) to make one purchase of up to {MAX_AMOUNT} EUR cents at {MERCHANT}.",
            "purchase-mandate",
            [
                {"type": "botvow.purchase_mandate", "sha256": mandate_sha, "id": MANDATE_ID, "media_type": "application/json"},
                {"type": "stripe.shared_payment_token", "sha256": instrument_sha},
            ],
            mandate=mandate,
        )
        mandate_path = os.path.join(tmp, "mandate.json")
        bv.write_json(mandate_path, mandate_log)
        entry_hash = next(e["entry_hash"] for e in mandate_log if e["type"] == "agreement")

        def write_result(name, amount, status, summary):
            rec_file = os.path.join(tmp, name + ".txt")
            with open(rec_file, "w", encoding="utf-8") as fh:
                fh.write(f"Fictional payment receipt\namount_minor: {amount}\nstatus: {status}\n")
            rec_sha = bv.sha256_hex(open(rec_file, "rb").read())
            log = seal(
                keys, rec_sha, summary, "purchase-result",
                [
                    {"type": "botvow.purchase_mandate", "sha256": entry_hash, "id": MANDATE_ID},
                    {"type": "payment.receipt", "sha256": rec_sha, "media_type": "text/plain"},
                ],
                result=result_object(entry_hash, amount, status),
            )
            path = os.path.join(tmp, name + ".json")
            bv.write_json(path, log)
            return path

        ok_path = write_result(
            "result", PRICE, "captured",
            f"Buyer Demo Bot (fictional) records a captured purchase of {PRICE} EUR cents under mandate {MANDATE_ID}.",
        )
        declined_path = write_result(
            "result-declined", OVER, "declined",
            f"Buyer Demo Bot (fictional) records a declined purchase of {OVER} EUR cents under mandate {MANDATE_ID}.",
        )
        subprocess.check_call([sys.executable, TOOL, "verify", mandate_path])
        subprocess.check_call([sys.executable, TOOL, "verify", ok_path])
        subprocess.check_call([sys.executable, TOOL, "verify", declined_path])
        subprocess.check_call([sys.executable, TOOL, "check-mandate", mandate_path, ok_path])
        bad = subprocess.run([sys.executable, TOOL, "check-mandate", mandate_path, declined_path], capture_output=True, text=True)
        print(bad.stdout.strip(), flush=True)
        if bad.returncode == 0 or "amount_minor 6000 is greater than max_amount_minor 5000" not in bad.stdout:
            raise SystemExit("declined out-of-bounds result was not rejected")
        print("check-mandate declined out-of-bounds: REJECTED", flush=True)
        subprocess.check_call(["node", "--input-type=module", "-e", NODE, mandate_path, ok_path, "ok"], cwd=ROOT)
        node_bad = subprocess.run(["node", "--input-type=module", "-e", NODE, mandate_path, declined_path, "fail"], cwd=ROOT, capture_output=True, text=True)
        print(node_bad.stdout.strip(), flush=True)
        if node_bad.returncode != 0:
            raise SystemExit(node_bad.stderr or "Node checkMandate did not reject the declined result")
        print("AP2 purchase-mandate example: in-bounds MANDATE OK, declined out-of-bounds REJECTED", flush=True)
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
