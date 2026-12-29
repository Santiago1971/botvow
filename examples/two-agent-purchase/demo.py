#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Two-minute demo: Buyer and Supplier co-sign a bounded purchase receipt.

Keys are generated at runtime and deleted on exit. Never commit a .key.json file.
botvow/0.3 is hybrid-only: each party has an Ed25519 key and an ML-DSA-87 key.
"""
from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow as bv  # noqa: E402

MAX_AMOUNT = 5000  # EUR cents
PRICE = 2400  # EUR cents
TOOL = os.path.join(ROOT, "tools", "botvow.py")


def say(step, text):
    print(f"[{step}] {text}", flush=True)


def verify_or_reject(path, expect_ok):
    proc = subprocess.run(
        [sys.executable, TOOL, "verify", path],
        cwd=ROOT, capture_output=True, text=True,
    )
    out = (proc.stdout + proc.stderr).strip()
    if expect_ok:
        if proc.returncode != 0 or "VERIFY OK" not in proc.stdout:
            raise SystemExit("expected VERIFY OK:\n" + out)
        print(out)
        return out
    if proc.returncode == 0 or "REJECTED" not in proc.stdout:
        raise SystemExit("expected REJECTED:\n" + out)
    print(out)
    return out


def node_verify(path, expect_ok):
    node = shutil.which("node")
    if not node:
        print("NODE SKIP: node is not installed")
        return
    script = (
        "import { readFileSync } from 'node:fs';"
        "import { verifyReceipt } from './js/botvow.mjs';"
        "const r = verifyReceipt(JSON.parse(readFileSync(process.argv[1], 'utf8')));"
        "if (!r.ok) { console.error(r.errors.join('\\n')); process.exit(1); }"
        "console.log('NODE VERIFY OK');"
    )
    proc = subprocess.run(
        [node, "--input-type=module", "-e", script, path],
        cwd=ROOT, capture_output=True, text=True,
    )
    if expect_ok:
        if proc.returncode != 0:
            raise SystemExit("Node verifier rejected a valid receipt:\n" + proc.stdout + proc.stderr)
        print("NODE VERIFY OK")
    else:
        if proc.returncode == 0:
            raise SystemExit("Node verifier accepted a tampered receipt")
        print("NODE REJECTED")


def go_verify(path, expect_ok):
    go = shutil.which("go")
    if not go:
        print("GO SKIP: go is not installed")
        return
    proc = subprocess.run(
        [go, "run", "./cmd/botvow-verify", "verify", path],
        cwd=os.path.join(ROOT, "go", "botvow"),
        capture_output=True, text=True,
    )
    if expect_ok:
        if proc.returncode != 0 or "VERIFY OK" not in proc.stdout:
            raise SystemExit("Go verifier rejected a valid receipt:\n" + proc.stdout + proc.stderr)
        print("GO VERIFY OK")
    else:
        if proc.returncode == 0:
            raise SystemExit("Go verifier accepted a tampered receipt")
        print("GO REJECTED")


def main():
    if not bv.has_mldsa():
        print("botvow/0.3 needs cryptography>=48 (pip install 'botvow[pq]')", file=sys.stderr)
        return 1
    tmp = tempfile.mkdtemp(prefix="botvow-two-agent-purchase-")
    try:
        buyer_key = os.path.join(tmp, "buyer.key.json")
        supplier_key = os.path.join(tmp, "supplier.key.json")
        receipt_path = os.path.join(tmp, "receipt.json")
        tampered_path = os.path.join(tmp, "receipt-tampered.json")
        revoked_path = os.path.join(tmp, "receipt-revoked.json")

        say(1, "Generate ephemeral keys for Buyer Demo Bot and Supplier Demo Bot.")
        buyer, _ = bv.keygen("Buyer Demo Bot (fictional)", buyer_key, pq=True)
        supplier, _ = bv.keygen("Supplier Demo Bot (fictional)", supplier_key, pq=True)
        print(f"    buyer kid {buyer['kid']}")
        print(f"    supplier kid {supplier['kid']}")
        print("    each party has an Ed25519 key and an ML-DSA-87 key (botvow/0.3)")

        order = {
            "item": "Demo ceramic mug (fictional)",
            "price_minor": PRICE,
            "max_price_minor": MAX_AMOUNT,
            "currency": "EUR",
        }
        if PRICE > MAX_AMOUNT:
            raise SystemExit("demo price exceeds the ceiling")
        payload = bv.sha256_hex(bv.canon(order))
        summary = (
            "Buyer Demo Bot (fictional) and Supplier Demo Bot (fictional) agree a bounded "
            f"purchase of one Demo ceramic mug for {PRICE} EUR cents, ceiling {MAX_AMOUNT} EUR cents."
        )

        say(2, f"Agree a bounded purchase order: price {PRICE} <= ceiling {MAX_AMOUNT} EUR cents.")
        receipt, status = bv.create_vow(
            [bv.load_party_file(buyer_key, True), bv.load_party_file(supplier_key, True)],
            payload_sha256=payload,
            summary_text=summary,
            purpose="bounded-purchase",
            spec_name="botvow/0.3",
            refs=[{
                "type": "purchase.order",
                "sha256": payload,
                "id": "demo-mug-order",
                "media_type": "application/json",
            }],
        )
        if not status.get("complete"):
            raise SystemExit("receipt was not sealed")
        bv.write_json(receipt_path, receipt)
        say(3, "Issue a bilateral botvow/0.3 receipt (package v0.3.3 rules).")
        print(f"    entries {len(receipt)}, head {receipt[-1]['entry_hash']}")

        say(4, "Verify the receipt offline.")
        verify_or_reject(receipt_path, True)
        node_verify(receipt_path, True)
        go_verify(receipt_path, True)

        say(5, "Tamper with one character of the agreement summary and verify again.")
        tampered = copy.deepcopy(receipt)
        summary_text = tampered[2]["content"]["summary"]
        tampered[2]["content"]["summary"] = summary_text[:-1] + ("X" if summary_text[-1] != "X" else "Y")
        bv.write_json(tampered_path, tampered)
        verify_or_reject(tampered_path, False)
        node_verify(tampered_path, False)
        go_verify(tampered_path, False)

        say(6, "Revoke the buyer key (SPEC.md section 12) and verify the revoked log.")
        revoked = bv.revoke_vow(bv.load_party_file(buyer_key, True), receipt)
        bv.write_json(revoked_path, revoked)
        verify_or_reject(revoked_path, True)
        node_verify(revoked_path, True)
        go_verify(revoked_path, True)
        last = revoked[-1]
        if last.get("type") != "revoke":
            raise SystemExit("revoked log does not end on a revoke entry")
        if last.get("content", {}).get("revoked_kid") != buyer["kid"]:
            raise SystemExit("revoke entry does not name the buyer key")
        print(f"    revoke seq {last['seq']} kid {last['content']['revoked_kid']}")
        print("    effect " + last["content"]["effect"])

        dumped = json.dumps(receipt) + json.dumps(revoked)
        if "privkey" in dumped or "pq_privkey" in dumped:
            raise SystemExit("private key field leaked into a receipt")

        print("Two-agent purchase demo: VERIFY OK, tamper REJECTED, revoke VERIFY OK")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
