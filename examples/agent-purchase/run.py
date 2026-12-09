#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Build and check the fictional agent-purchase receipt.

Demo keys are derived from fixed public seeds, as in the other sample logs.
Private keys stay in memory and are never written to the receipt or the repository.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow as bv

RECEIPT_PATH = os.path.join(HERE, "receipt.json")
PACKING_SLIP = os.path.join(HERE, "packing-slip.txt")
PURPOSE = "Fictional agent purchase of a demo ceramic mug"

# Fixed demo times: the purchase and delivery happen before the mandate expires.
AGREEMENT_TS = "2026-11-29T12:30:00Z"
DELIVERED_AT = "2026-11-29T12:25:00Z"
EXPIRES = "2026-11-29T18:00:00Z"
MAX_AMOUNT = 5000  # EUR cents
PRICE = 2400  # EUR cents


def authorized_by_ref():
    """Opaque private reference: SHA-256 of a fictional mandate id, not a name."""
    return "sha256:" + bv.sha256_hex(b"botvow-demo-mandate-0001")


def packing_slip_sha256():
    with open(PACKING_SLIP, "rb") as f:
        return bv.sha256_hex(f.read())


def authorization():
    return {
        "max_amount": MAX_AMOUNT,
        "currency": "EUR",
        "unit": "cent",
        "expires": EXPIRES,
        "authorized_by": authorized_by_ref(),
    }


def order():
    return {
        "item": "Demo ceramic mug (fictional)",
        "price": PRICE,
        "currency": "EUR",
        "unit": "cent",
        "shop": "Corner Shop Demo Bot (fictional)",
    }


def delivery():
    return {
        "item": "Demo ceramic mug (fictional)",
        "delivered_at": DELIVERED_AT,
    }


def agreement_summary():
    return (
        "Buyer Demo Bot purchased one Demo ceramic mug (fictional) from "
        "Corner Shop Demo Bot (fictional) for 2400 EUR cents, within the "
        "owner-authorised budget of 5000 EUR cents expiring 2026-11-29T18:00:00Z. "
        "The mug was handed over at 2026-11-29T12:25:00Z."
    )


def build_receipt():
    # DEMO KEYS ONLY — fixed public seeds for a reproducible example. Never use for anything real.
    buyer = bv.demo_key("botvow-demo-buyer-bot")
    shop = bv.demo_key("botvow-demo-shop-bot")
    digest = packing_slip_sha256()
    content = bv.summary(
        agreement_summary(),
        payload_sha256=digest,
        authorization=authorization(),
        order=order(),
        delivery=delivery(),
    )
    return bv.build_chain(
        [
            (buyer, "Buyer Demo Bot (fictional)", "bot", "bot"),
            (shop, "Corner Shop Demo Bot (fictional)", "bot", "bot"),
        ],
        [
            ("2026-11-29T12:00:00Z", "genesis", 0, None, None),
            ("2026-11-29T12:15:00Z", "proposal", 0, {"payload_sha256": digest}, [0]),
            ("2026-11-29T12:30:00Z", "agreement", 0, content, [0, 1]),
            ("2026-11-29T12:31:00Z", "seal", 1, {"entries": 3, "note": "chain closed by both Bots"}, [0, 1]),
        ],
        PURPOSE,
    )


def agreement_content(log):
    for entry in log:
        if entry.get("type") == "agreement":
            return entry, entry.get("content", {})
    raise ValueError("receipt has no agreement entry")


def mandate_errors(log):
    """Application checks that BotVow verify() does not itself perform."""
    entry, content = agreement_content(log)
    errors = []
    auth = content.get("authorization") or {}
    ord_ = content.get("order") or {}
    deliv = content.get("delivery") or {}
    price = ord_.get("price")
    budget = auth.get("max_amount")
    if not isinstance(price, int) or not isinstance(budget, int):
        errors.append("price and max_amount must be integers (minor currency units)")
    elif price > budget:
        errors.append(f"price {price} exceeds authorised max_amount {budget}")
    if ord_.get("currency") != auth.get("currency"):
        errors.append("order currency does not match authorised currency")
    expires = auth.get("expires")
    if not expires:
        errors.append("authorization is missing expires")
    else:
        if entry.get("ts") and entry["ts"] > expires:
            errors.append("agreement timestamp is after the authorisation deadline")
        if deliv.get("delivered_at") and deliv["delivered_at"] > expires:
            errors.append("delivery is after the authorisation deadline")
    return errors


def main():
    log = build_receipt()
    bv.write_json(RECEIPT_PATH, log)
    errs = bv.verify(log)
    if errs:
        print("REJECTED")
        for e in errs:
            print(f" - {e}")
        return 1
    mandate = mandate_errors(log)
    if mandate:
        print("REJECTED (mandate)")
        for e in mandate:
            print(f" - {e}")
        return 1
    with open(RECEIPT_PATH, encoding="utf-8") as f:
        dumped = f.read()
    marker = "Do not use this file as evidence of a real purchase."
    if marker in dumped or "Handed over: 29 November" in dumped:
        print("ERROR: raw packing slip leaked into the receipt", file=sys.stderr)
        return 1
    if "privkey" in dumped:
        print("ERROR: private key field present in the receipt", file=sys.stderr)
        return 1
    print(f"receipt written to {os.path.relpath(RECEIPT_PATH, ROOT)}")
    print("VERIFY OK")
    print(f"mandate OK: price {PRICE} <= max_amount {MAX_AMOUNT} EUR cents, delivery and agreement before {EXPIRES}.")
    print("Agent-purchase example: co-signed receipt verifies, price within budget, within deadline, packing slip not stored.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
