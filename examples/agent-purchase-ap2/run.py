#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Fictional buyer and shop co-sign a botvow/0.3 receipt that references a fictional mandate by hash.

Demo keys are derived from fixed public seeds. Private keys stay in memory.
The mandate file is not an AP2 object. BotVow stores its SHA-256 and a label.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow as bv

MANDATE_PATH = os.path.join(HERE, "mandate.json")
RECEIPT_PATH = os.path.join(HERE, "receipt.json")
PURPOSE = "Fictional purchase referencing a mandate hash"


def mandate_bytes():
    with open(MANDATE_PATH, "rb") as fh:
        return fh.read()


def build_receipt():
    # DEMO KEYS ONLY. Fixed public seeds. Never use for anything real.
    buyer = bv.demo_hybrid("botvow-demo-ap2-buyer")
    shop = bv.demo_hybrid("botvow-demo-ap2-shop")
    raw = mandate_bytes()
    digest = bv.sha256_hex(raw)
    content = bv.summary(
        "Buyer Demo Bot and Corner Shop Demo Bot (both fictional) co-sign that the "
        "referenced mandate authorised one Demo ceramic mug and that the mug was delivered. "
        "The mandate bytes are not in this receipt.",
        payload_sha256=digest,
        refs=[{
            "type": "ap2.intent_mandate",
            "sha256": digest,
            "id": "demo-mandate-0001",
            "media_type": "application/json",
        }],
    )
    return bv.build_chain(
        [
            (buyer, "Buyer Demo Bot (fictional)", "agent", "bot"),
            (shop, "Corner Shop Demo Bot (fictional)", "agent", "bot"),
        ],
        [
            ("2026-12-08T12:00:00Z", "genesis", 0, None, None),
            ("2026-12-08T12:10:00Z", "proposal", 0, {"payload_sha256": digest}, [0]),
            ("2026-12-08T12:20:00Z", "agreement", 0, content, [0, 1]),
            ("2026-12-08T12:21:00Z", "seal", 1, {"entries": 3, "note": "chain closed by both bots"}, [0, 1]),
        ],
        PURPOSE,
        spec=bv.SPEC_V3,
    )


def main():
    if not bv.has_mldsa():
        print("SKIP: botvow/0.3 needs cryptography>=48 (pip install 'botvow[pq]')", file=sys.stderr)
        return 0
    log = build_receipt()
    bv.write_json(RECEIPT_PATH, log)
    errs = bv.verify(log)
    if errs:
        print("REJECTED")
        for e in errs:
            print(" - " + e)
        return 1
    digest = bv.sha256_hex(mandate_bytes())
    matches = bv.matching_refs(log, digest)
    if len(matches) != 1 or matches[0]["type"] != "ap2.intent_mandate":
        print("REJECTED: mandate hash is not the referenced ref", file=sys.stderr)
        return 1
    dumped = open(RECEIPT_PATH, encoding="utf-8").read()
    if "privkey" in dumped or "pq_privkey" in dumped:
        print("ERROR: private key field in the receipt", file=sys.stderr)
        return 1
    print(f"receipt written to {os.path.relpath(RECEIPT_PATH, ROOT)}")
    print("VERIFY OK")
    print(f"check-ref match entry {matches[0]['seq']} type {matches[0]['type']}")
    print("Fictional example. Compatible by reference with Google's AP2 (now at FIDO Alliance). The mandate was not parsed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
