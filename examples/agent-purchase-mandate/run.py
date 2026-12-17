#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Fictional purchase mandate and purchase result, as two botvow/0.3 chains.

Demo keys are derived from fixed public seeds. Private keys stay in memory.
`create` / `create_vow` seal a chain as soon as the agreement is co-signed, so
this example does not put the purchase result in an amendment on the mandate
chain. The result is a second sealed chain. `mandate_entry_hash` and a
`botvow.purchase_mandate` ref point at the mandate agreement's entry hash.

`--write` rebuilds the receipt files. ML-DSA-87 signatures are hedged, so a
rebuild does not byte-match the committed receipts. Without `--write` the
script only checks the files already in this directory.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow as bv

MANDATE_ID = "pm-0001"
CANCEL_ID = "pm-cancel-0001"
MAX_AMOUNT = 5000
PRICE = 2400
OVER_AMOUNT = 6000
MERCHANT = "corner-shop.example"
MCC = "5945"
NOT_BEFORE = "2026-12-01T00:00:00Z"
EXPIRES = "2026-12-31T23:59:59Z"
PURCHASED_AT = "2026-12-17T15:04:00Z"
PURPOSE = "one fictional ceramic mug"

# FICTIONAL. Not a card number, not a Stripe token, and not a secret to reuse.
# The receipt stores only the SHA-256.
INSTRUMENT_PREIMAGE = b"botvow-demo-salt:spt_fictional_corner_shop_0001"
CANCEL_INSTRUMENT_PREIMAGE = b"botvow-demo-salt:spt_fictional_cancelled_0001"

MANDATE_FILE = os.path.join(HERE, "purchase-mandate.json")
CANCEL_FILE = os.path.join(HERE, "cancelled-mandate.json")
RECEIPT_FILE = os.path.join(HERE, "payment-receipt.txt")
OVER_RECEIPT_FILE = os.path.join(HERE, "payment-receipt-over-limit.txt")
MANDATE_RECEIPT = os.path.join(HERE, "mandate.json")
RESULT_RECEIPT = os.path.join(HERE, "result.json")
OVER_RECEIPT = os.path.join(HERE, "result-over-limit.json")
CANCEL_RECEIPT = os.path.join(HERE, "cancelled.json")


def parties():
    owner = bv.demo_hybrid("botvow-demo-purchase-mandate-owner")
    buyer = bv.demo_hybrid("botvow-demo-purchase-mandate-buyer")
    return [
        (owner, "Owner Demo (fictional)", "bot", "bot"),
        (buyer, "Buyer Demo Bot (fictional)", "agent", "bot"),
    ]


def mandate_object(mandate_id, instrument_sha):
    return {
        "profile": bv.PURCHASE_MANDATE_PROFILE,
        "mandate_id": mandate_id,
        "max_amount_minor": MAX_AMOUNT,
        "currency": "EUR",
        "merchant_allowlist": [MERCHANT],
        "mcc_allowlist": [MCC],
        "not_before": NOT_BEFORE,
        "expires": EXPIRES,
        "purpose": PURPOSE,
        "payment_instrument": {
            "provider": "stripe",
            "kind": "shared_payment_token",
            "ref_sha256": instrument_sha,
        },
        "max_purchases": 1,
    }


def result_object(mandate_id, mandate_entry_hash, amount, purchased_at):
    return {
        "profile": bv.PURCHASE_RESULT_PROFILE,
        "mandate_id": mandate_id,
        "mandate_entry_hash": mandate_entry_hash,
        "merchant": MERCHANT,
        "mcc": MCC,
        "amount_minor": amount,
        "currency": "EUR",
        "status": "captured",
        "purchased_at": purchased_at,
    }


def payment_receipt_text(amount):
    return (
        "Fictional payment receipt\n"
        f"merchant: {MERCHANT}\n"
        f"mcc: {MCC}\n"
        f"amount_minor: {amount}\n"
        "currency: EUR\n"
        "status: captured\n"
        "item: Demo ceramic mug (fictional)\n"
        f"mandate_id: {MANDATE_ID}\n"
    )


def file_sha256(path):
    with open(path, "rb") as fh:
        return bv.sha256_hex(fh.read())


def append(log, group, ts, etype, author_i, content, signers):
    privs = [p[0] for p in group]
    kids = [p["kid"] for p in log[0]["content"]["parties"]]
    prev = log[-1]
    log.append(bv.make_entry(
        prev["chain_id"], prev["seq"] + 1, prev["entry_hash"], ts, etype,
        kids[author_i], content, [privs[i] for i in signers], bv.SPEC_V3,
    ))
    return log


def agreement_hash(log):
    return next(e["entry_hash"] for e in log if e["type"] == "agreement")


def build_mandate_chain(group, mandate, file_hash, label, times):
    inst = mandate["payment_instrument"]["ref_sha256"]
    content = bv.summary(
        "Owner Demo (fictional) authorises Buyer Demo Bot (fictional) to make "
        f"one purchase of up to {MAX_AMOUNT} EUR cents at {MERCHANT}, MCC {MCC}, "
        f"between {NOT_BEFORE} and {EXPIRES}. The payment instrument is recorded only as a salted SHA-256.",
        payload_sha256=file_hash,
        refs=[
            {"type": "botvow.purchase_mandate", "sha256": file_hash, "id": mandate["mandate_id"], "media_type": "application/json"},
            {"type": "stripe.shared_payment_token", "sha256": inst},
        ],
        purchase_mandate=mandate,
    )
    return bv.build_chain(
        group,
        [
            (times[0], "genesis", 0, None, None),
            (times[1], "proposal", 0, {"payload_sha256": file_hash}, [0]),
            (times[2], "agreement", 0, content, [0, 1]),
            (times[3], "seal", 1, {"entries": 3, "note": "chain closed by both parties"}, [0, 1]),
        ],
        label,
        spec=bv.SPEC_V3,
    )


def build_result_chain(group, mandate_entry_hash, amount, receipt_hash, summary, label, times):
    body = result_object(MANDATE_ID, mandate_entry_hash, amount, PURCHASED_AT)
    content = bv.summary(
        summary,
        payload_sha256=receipt_hash,
        refs=[
            {"type": "botvow.purchase_mandate", "sha256": mandate_entry_hash, "id": MANDATE_ID},
            {"type": "payment.receipt", "sha256": receipt_hash, "media_type": "text/plain"},
        ],
        purchase_result=body,
    )
    return bv.build_chain(
        group,
        [
            (times[0], "genesis", 0, None, None),
            (times[1], "proposal", 1, {"payload_sha256": receipt_hash}, [1]),
            (times[2], "agreement", 1, content, [0, 1]),
            (times[3], "seal", 0, {"entries": 3, "note": "chain closed by both parties"}, [0, 1]),
        ],
        label,
        spec=bv.SPEC_V3,
    )


def build_cancelled(group, mandate, file_hash):
    inst = mandate["payment_instrument"]["ref_sha256"]
    content = bv.summary(
        "Owner Demo (fictional) authorises Buyer Demo Bot (fictional) to make "
        f"one purchase of up to {MAX_AMOUNT} EUR cents at {MERCHANT}, MCC {MCC}. "
        "No purchase is recorded on this chain.",
        payload_sha256=file_hash,
        refs=[
            {"type": "botvow.purchase_mandate", "sha256": file_hash, "id": mandate["mandate_id"], "media_type": "application/json"},
            {"type": "stripe.shared_payment_token", "sha256": inst},
        ],
        purchase_mandate=mandate,
    )
    log = bv.build_chain(
        group,
        [
            ("2026-12-17T10:00:00Z", "genesis", 0, None, None),
            ("2026-12-17T10:01:00Z", "proposal", 0, {"payload_sha256": file_hash}, [0]),
            ("2026-12-17T10:02:00Z", "agreement", 0, content, [0, 1]),
        ],
        "Fictional purchase mandate pm-cancel-0001 cancelled before purchase",
        spec=bv.SPEC_V3,
    )
    entry_hash = agreement_hash(log)
    append(log, group, "2026-12-17T10:30:00Z", "termination", 0, {
        "purchase_mandate_cancel": {"mandate_id": mandate["mandate_id"], "mandate_entry_hash": entry_hash},
    }, [0, 1])
    append(log, group, "2026-12-17T10:31:00Z", "seal", 1, {
        "entries": len(log), "note": "chain closed by both parties",
    }, [0, 1])
    return log


def write_aux():
    bv.write_json(MANDATE_FILE, mandate_object(MANDATE_ID, bv.sha256_hex(INSTRUMENT_PREIMAGE)))
    bv.write_json(CANCEL_FILE, mandate_object(CANCEL_ID, bv.sha256_hex(CANCEL_INSTRUMENT_PREIMAGE)))
    with open(RECEIPT_FILE, "w", encoding="utf-8") as fh:
        fh.write(payment_receipt_text(PRICE))
    with open(OVER_RECEIPT_FILE, "w", encoding="utf-8") as fh:
        fh.write(payment_receipt_text(OVER_AMOUNT))


def write_receipts():
    write_aux()
    group = parties()
    mandate = bv.load_json(MANDATE_FILE)
    mandate_log = build_mandate_chain(
        group, mandate, file_sha256(MANDATE_FILE),
        "Fictional purchase mandate pm-0001",
        ("2026-12-17T09:00:00Z", "2026-12-17T09:01:00Z", "2026-12-17T09:02:00Z", "2026-12-17T09:03:00Z"),
    )
    entry_hash = agreement_hash(mandate_log)
    result_log = build_result_chain(
        group, entry_hash, PRICE, file_sha256(RECEIPT_FILE),
        "Buyer Demo Bot (fictional) records a captured purchase of one Demo ceramic mug "
        f"(fictional) at {MERCHANT} for {PRICE} EUR cents, under mandate {MANDATE_ID}.",
        "Fictional purchase result pm-0001",
        ("2026-12-17T15:00:00Z", "2026-12-17T15:01:00Z", "2026-12-17T15:05:00Z", "2026-12-17T15:06:00Z"),
    )
    over_log = build_result_chain(
        group, entry_hash, OVER_AMOUNT, file_sha256(OVER_RECEIPT_FILE),
        "Buyer Demo Bot (fictional) records a captured purchase at "
        f"{MERCHANT} for {OVER_AMOUNT} EUR cents, under mandate {MANDATE_ID}. "
        "That amount is above the mandate maximum.",
        "Fictional purchase result pm-0001 over the mandate maximum",
        ("2026-12-17T15:10:00Z", "2026-12-17T15:11:00Z", "2026-12-17T15:12:00Z", "2026-12-17T15:13:00Z"),
    )
    cancel_log = build_cancelled(group, bv.load_json(CANCEL_FILE), file_sha256(CANCEL_FILE))
    bv.write_json(MANDATE_RECEIPT, mandate_log)
    bv.write_json(RESULT_RECEIPT, result_log)
    bv.write_json(OVER_RECEIPT, over_log)
    bv.write_json(CANCEL_RECEIPT, cancel_log)


def _fail(message):
    print(message, file=sys.stderr)
    return 1


def check_committed():
    mandate = bv.load_json(MANDATE_RECEIPT)
    result = bv.load_json(RESULT_RECEIPT)
    over = bv.load_json(OVER_RECEIPT)
    cancelled = bv.load_json(CANCEL_RECEIPT)
    for name, log in ("mandate", mandate), ("result", result), ("over-limit", over), ("cancelled", cancelled):
        errs = bv.verify(log)
        if errs:
            return _fail(f"REJECTED {name}\n" + "\n".join(" - " + e for e in errs))
        path = {"mandate": MANDATE_RECEIPT, "result": RESULT_RECEIPT, "over-limit": OVER_RECEIPT, "cancelled": CANCEL_RECEIPT}[name]
        with open(path, encoding="utf-8") as fh:
            dumped = fh.read()
        if "privkey" in dumped or "pq_privkey" in dumped:
            return _fail(f"ERROR: private key field in {name}")
    if bv.check_mandate([mandate, result]):
        return _fail("REJECTED valid purchase\n" + "\n".join(" - " + e for e in bv.check_mandate([mandate, result])))
    over_errs = bv.check_mandate([mandate, over])
    if not any("amount_minor 6000 is greater than max_amount_minor 5000" in e for e in over_errs):
        return _fail("over-limit receipt was not rejected for the amount\n" + "\n".join(over_errs))
    cancel_errs = bv.check_mandate(cancelled)
    if not any("cancelled" in e for e in cancel_errs):
        return _fail("cancelled mandate was not rejected\n" + "\n".join(cancel_errs))
    entry_hash = agreement_hash(mandate)
    result_body = next(e["content"]["purchase_result"] for e in result if e["type"] == "agreement")
    if result_body["mandate_entry_hash"] != entry_hash:
        return _fail("result mandate_entry_hash does not match the mandate agreement")
    if not bv.matching_refs(mandate, file_sha256(MANDATE_FILE)):
        return _fail("purchase-mandate.json does not match a mandate ref")
    if not bv.matching_refs(result, file_sha256(RECEIPT_FILE)):
        return _fail("payment-receipt.txt does not match a result ref")
    if not bv.matching_refs(over, file_sha256(OVER_RECEIPT_FILE)):
        return _fail("over-limit payment receipt does not match a ref")
    if not bv.matching_refs(cancelled, file_sha256(CANCEL_FILE)):
        return _fail("cancelled-mandate.json does not match a ref")
    print("mandate VERIFY OK")
    print("result VERIFY OK")
    print("result-over-limit VERIFY OK")
    print("cancelled VERIFY OK")
    print("check-mandate mandate.json result.json: MANDATE OK")
    print("check-mandate mandate.json result-over-limit.json: REJECTED (amount over the mandate)")
    print("check-mandate cancelled.json: REJECTED (mandate cancelled)")
    print("Fictional example. BotVow did not move money, and no card number is in these files.")
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not bv.has_mldsa():
        print("SKIP: botvow/0.3 needs cryptography>=48 (pip install 'botvow[pq]')", file=sys.stderr)
        return 0
    if "--write" in argv:
        write_receipts()
    return check_committed()


if __name__ == "__main__":
    sys.exit(main())
