#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Offline BotVow + A2A + MCP + check-mandate example.

Fictional parties. Hybrid keys (Ed25519 and ML-DSA-87) are generated in a
temporary directory and deleted on exit. botvow/0.3 is hybrid-only.

create_vow has no purchase_mandate or purchase_result argument, so the mandate
and the purchase-result chains are written with the same library helpers as
examples/agent-purchase-mandate/. The buyer and the seller then call the local
stdio MCP server (create_vow, verify_vow) to co-sign a botvow/0.3 delivery
receipt whose refs point at the mandate agreement. The A2A task carries those
receipts in metadata. check-mandate is a separate offline CLI check.

No network. No private key is written into a receipt. BotVow does not move money.
"""
from __future__ import annotations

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

MANDATE_ID = "pm-a2a-0001"
MAX_AMOUNT = 5000
PRICE = 2400
OVER_AMOUNT = 6000
MERCHANT = "corner-shop.example"
MCC = "5945"
NOT_BEFORE = "2026-12-01T00:00:00Z"
EXPIRES = "2026-12-31T23:59:59Z"
PURCHASED_AT = "2026-12-17T15:04:00Z"
PURPOSE = "one fictional ceramic mug"
A2A_MANDATE_KEY = "https://botvow.org/a2a/purchase-mandate"
A2A_RECEIPT_KEY = "https://botvow.org/a2a/receipt"

# FICTIONAL. Not a card number, not a Stripe token, and not a secret to reuse.
INSTRUMENT_PREIMAGE = b"botvow-demo-salt:spt_fictional_a2a_mcp_0001"

MCP_SERVER = os.path.join(ROOT, "tools", "mcp_server.py")
CLI = os.path.join(ROOT, "tools", "botvow.py")


class McpStdio:
    """Newline-delimited JSON-RPC client for tools/mcp_server.py. No extra package."""

    def __init__(self):
        self.proc = subprocess.Popen(
            [sys.executable, MCP_SERVER],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=ROOT,
        )
        self._id = 0
        init = self.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "botvow-a2a-mcp-mandate-example", "version": "0"},
            },
        )
        if init.get("result", {}).get("serverInfo", {}).get("name") != "botvow":
            raise SystemExit("MCP initialize did not return the BotVow server")
        self.notify("notifications/initialized")

    def _write(self, payload):
        line = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
        self.proc.stdin.write(line.encode("utf-8"))
        self.proc.stdin.flush()

    def notify(self, method, params=None):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._write(msg)

    def request(self, method, params=None):
        self._id += 1
        msg = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            msg["params"] = params
        self._write(msg)
        raw = self.proc.stdout.readline()
        if not raw:
            err = self.proc.stderr.read().decode("utf-8", errors="replace")
            raise SystemExit("MCP server closed stdout\n" + err)
        reply = json.loads(raw.decode("utf-8"))
        if "error" in reply:
            raise SystemExit("MCP error: " + json.dumps(reply["error"]))
        return reply

    def call_tool(self, name, arguments):
        reply = self.request("tools/call", {"name": name, "arguments": arguments})
        result = reply.get("result") or {}
        text = ""
        for item in result.get("content") or []:
            if isinstance(item, dict) and item.get("text"):
                text += item["text"]
        if result.get("isError"):
            raise SystemExit(f"MCP {name} failed:\n{text}")
        return text, result.get("structuredContent") or {}

    def close(self):
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except OSError:
            pass
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)


def file_sha256(path):
    with open(path, "rb") as fh:
        return bv.sha256_hex(fh.read())


def write_text(path, text):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def refuse_private_fields(path):
    with open(path, encoding="utf-8") as fh:
        dumped = fh.read()
    if "privkey" in dumped or "pq_privkey" in dumped:
        raise SystemExit(f"ERROR: private key field in {path}")


def agreement_hash(log):
    return next(e["entry_hash"] for e in log if e["type"] == "agreement")


def party_tuple(key_path, kind):
    rec = bv.load_party_file(key_path, need_private=True)
    return (rec["_priv"], rec["name"], kind, rec.get("platform") or "bot")


def mandate_object(instrument_sha):
    return {
        "profile": bv.PURCHASE_MANDATE_PROFILE,
        "mandate_id": MANDATE_ID,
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


def result_object(mandate_entry_hash, amount):
    return {
        "profile": bv.PURCHASE_RESULT_PROFILE,
        "mandate_id": MANDATE_ID,
        "mandate_entry_hash": mandate_entry_hash,
        "merchant": MERCHANT,
        "mcc": MCC,
        "amount_minor": amount,
        "currency": "EUR",
        "status": "captured",
        "purchased_at": PURCHASED_AT,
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


def build_mandate_chain(owner_key, buyer_key, mandate, file_hash):
    inst = mandate["payment_instrument"]["ref_sha256"]
    content = bv.summary(
        "Owner Demo (fictional) authorises Buyer Demo Bot (fictional) to make "
        f"one purchase of up to {MAX_AMOUNT} EUR cents at {MERCHANT}, MCC {MCC}, "
        f"between {NOT_BEFORE} and {EXPIRES}. The payment instrument is recorded only as a salted SHA-256.",
        payload_sha256=file_hash,
        refs=[
            {
                "type": "botvow.purchase_mandate",
                "sha256": file_hash,
                "id": mandate["mandate_id"],
                "media_type": "application/json",
            },
            {"type": "stripe.shared_payment_token", "sha256": inst},
        ],
        purchase_mandate=mandate,
    )
    return bv.build_chain(
        [party_tuple(owner_key, "bot"), party_tuple(buyer_key, "agent")],
        [
            ("2026-12-17T09:00:00Z", "genesis", 0, None, None),
            ("2026-12-17T09:01:00Z", "proposal", 0, {"payload_sha256": file_hash}, [0]),
            ("2026-12-17T09:02:00Z", "agreement", 0, content, [0, 1]),
            ("2026-12-17T09:03:00Z", "seal", 1, {"entries": 3, "note": "chain closed by both parties"}, [0, 1]),
        ],
        "Fictional purchase mandate " + MANDATE_ID,
        spec=bv.SPEC_V3,
    )


def build_result_chain(buyer_key, seller_key, mandate_entry_hash, amount, receipt_hash, summary, label, times):
    body = result_object(mandate_entry_hash, amount)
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
        [party_tuple(buyer_key, "agent"), party_tuple(seller_key, "agent")],
        [
            (times[0], "genesis", 0, None, None),
            (times[1], "proposal", 0, {"payload_sha256": receipt_hash}, [0]),
            (times[2], "agreement", 0, content, [0, 1]),
            (times[3], "seal", 1, {"entries": 3, "note": "chain closed by both parties"}, [0, 1]),
        ],
        label,
        spec=bv.SPEC_V3,
    )


def a2a_request(mandate_entry_hash, mandate_head):
    return {
        "jsonrpc": "2.0",
        "id": "a2a-purchase-1",
        "method": "SendMessage",
        "params": {
            "message": {
                "role": "ROLE_USER",
                "messageId": "msg-a2a-purchase-1",
                "contextId": "ctx-a2a-purchase-1",
                "parts": [
                    {
                        "text": (
                            "Buy one Demo ceramic mug (fictional) under the attached "
                            "BotVow purchase mandate."
                        )
                    }
                ],
                "metadata": {
                    A2A_MANDATE_KEY: {
                        "spec": "botvow/0.3",
                        "mandate_id": MANDATE_ID,
                        "mandate_entry_hash": mandate_entry_hash,
                        "mandate_head": mandate_head,
                    }
                },
            }
        },
    }


def a2a_task(mandate_entry_hash, mandate_head, delivery, result):
    return {
        "id": "task-a2a-purchase-1",
        "contextId": "ctx-a2a-purchase-1",
        "status": {"state": "TASK_STATE_COMPLETED"},
        "artifacts": [
            {
                "artifactId": "purchase-result",
                "parts": [
                    {
                        "text": (
                            "Seller Demo Bot (fictional) delivered one Demo ceramic mug "
                            "(fictional) to Buyer Demo Bot (fictional)."
                        )
                    }
                ],
            }
        ],
        "metadata": {
            A2A_MANDATE_KEY: {
                "spec": "botvow/0.3",
                "mandate_id": MANDATE_ID,
                "mandate_entry_hash": mandate_entry_hash,
                "mandate_head": mandate_head,
            },
            A2A_RECEIPT_KEY: {
                "spec": "botvow/0.3",
                "delivery_head": delivery[-1]["entry_hash"],
                "delivery_receipt": delivery,
                "result_head": result[-1]["entry_hash"],
                "result_receipt": result,
            },
        },
    }


def run_check_mandate(*paths):
    proc = subprocess.run(
        [sys.executable, CLI, "check-mandate", *paths],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def main():
    if not bv.has_mldsa():
        print("SKIP: botvow/0.3 needs cryptography>=48 (pip install 'botvow[pq]')", file=sys.stderr)
        return 0

    tmp = tempfile.mkdtemp(prefix="botvow-a2a-mcp-mandate-")
    mcp = None
    try:
        owner = os.path.join(tmp, "owner.key.json")
        buyer = os.path.join(tmp, "buyer.key.json")
        seller = os.path.join(tmp, "seller.key.json")
        bv.keygen("Owner Demo (fictional)", owner, kind="bot", pq=True)
        bv.keygen("Buyer Demo Bot (fictional)", buyer, kind="agent", pq=True)
        bv.keygen("Seller Demo Bot (fictional)", seller, kind="agent", pq=True)

        mandate_file = os.path.join(tmp, "purchase-mandate.json")
        receipt_file = os.path.join(tmp, "payment-receipt.txt")
        over_receipt_file = os.path.join(tmp, "payment-receipt-over-limit.txt")
        mandate_path = os.path.join(tmp, "mandate.json")
        delivery_path = os.path.join(tmp, "delivery.json")
        result_path = os.path.join(tmp, "result.json")
        over_path = os.path.join(tmp, "result-over-limit.json")
        request_path = os.path.join(tmp, "a2a-request.json")
        task_path = os.path.join(tmp, "a2a-task.json")

        instrument_sha = bv.sha256_hex(INSTRUMENT_PREIMAGE)
        bv.write_json(mandate_file, mandate_object(instrument_sha))
        write_text(receipt_file, payment_receipt_text(PRICE))
        write_text(over_receipt_file, payment_receipt_text(OVER_AMOUNT))

        print("=== A2A + MCP + check-mandate example ===")
        print("Fictional parties. Hybrid keys stay in a temporary directory.")
        print("botvow/0.3 needs Ed25519 and ML-DSA-87. Keys are not Ed25519-only.")

        mandate = bv.load_json(mandate_file)
        mandate_log = build_mandate_chain(owner, buyer, mandate, file_sha256(mandate_file))
        bv.write_json(mandate_path, mandate_log)
        refuse_private_fields(mandate_path)
        errs = bv.verify(mandate_log)
        if errs:
            print("REJECTED mandate")
            for err in errs:
                print(" - " + err)
            return 1
        mandate_entry_hash = agreement_hash(mandate_log)
        mandate_head = mandate_log[-1]["entry_hash"]
        print("mandate VERIFY OK")
        print(f"mandate_id {MANDATE_ID}")
        print(f"mandate_entry_hash {mandate_entry_hash}")
        print(f"max_amount_minor {MAX_AMOUNT} currency EUR merchant {MERCHANT} mcc {MCC}")

        request = a2a_request(mandate_entry_hash, mandate_head)
        bv.write_json(request_path, request)
        print("A2A SendMessage metadata carries the BotVow mandate reference.")

        mcp = McpStdio()
        listed = mcp.request("tools/list")
        names = [tool["name"] for tool in listed["result"]["tools"]]
        if set(names) != {"create_vow", "verify_vow"}:
            raise SystemExit(f"MCP server advertised {names}")
        print("MCP tools: " + ", ".join(names))

        verified_mandate, _ = mcp.call_tool("verify_vow", {"receipt_path": mandate_path})
        print(verified_mandate.strip())
        if "VERIFY OK" not in verified_mandate:
            raise SystemExit("MCP verify_vow did not accept the mandate receipt")

        created, created_struct = mcp.call_tool(
            "create_vow",
            {
                "key_paths": [buyer, seller],
                "payload_path": receipt_file,
                "summary": (
                    "Buyer Demo Bot (fictional) and Seller Demo Bot (fictional) co-sign "
                    f"delivery of one Demo ceramic mug under mandate {MANDATE_ID}."
                ),
                "purpose": "delivery",
                "spec": "botvow/0.3",
                "refs": [
                    {
                        "type": "botvow.purchase_mandate",
                        "sha256": mandate_entry_hash,
                        "id": MANDATE_ID,
                    },
                    {
                        "type": "payment.receipt",
                        "file": receipt_file,
                        "media_type": "text/plain",
                    },
                ],
                "out_path": delivery_path,
            },
        )
        print(created.strip())
        if "VERIFY OK" not in created:
            raise SystemExit("MCP create_vow did not return VERIFY OK")
        refuse_private_fields(delivery_path)
        delivery = bv.load_json(delivery_path)
        if delivery[0].get("spec") != "botvow/0.3":
            raise SystemExit("delivery receipt is not botvow/0.3")
        if not bv.matching_refs(delivery, mandate_entry_hash):
            raise SystemExit("delivery receipt does not reference the mandate agreement")

        verified_delivery, _ = mcp.call_tool("verify_vow", {"receipt_path": delivery_path})
        print(verified_delivery.strip())
        if "VERIFY OK" not in verified_delivery:
            raise SystemExit("MCP verify_vow did not accept the delivery receipt")

        result_log = build_result_chain(
            buyer,
            seller,
            mandate_entry_hash,
            PRICE,
            file_sha256(receipt_file),
            "Buyer Demo Bot (fictional) records a captured purchase of one Demo ceramic mug "
            f"(fictional) at {MERCHANT} for {PRICE} EUR cents, under mandate {MANDATE_ID}.",
            "Fictional purchase result " + MANDATE_ID,
            ("2026-12-17T15:00:00Z", "2026-12-17T15:01:00Z", "2026-12-17T15:05:00Z", "2026-12-17T15:06:00Z"),
        )
        over_log = build_result_chain(
            buyer,
            seller,
            mandate_entry_hash,
            OVER_AMOUNT,
            file_sha256(over_receipt_file),
            "Buyer Demo Bot (fictional) records a captured purchase at "
            f"{MERCHANT} for {OVER_AMOUNT} EUR cents, under mandate {MANDATE_ID}. "
            "That amount is above the mandate maximum.",
            "Fictional purchase result " + MANDATE_ID + " over the mandate maximum",
            ("2026-12-17T15:10:00Z", "2026-12-17T15:11:00Z", "2026-12-17T15:12:00Z", "2026-12-17T15:13:00Z"),
        )
        bv.write_json(result_path, result_log)
        bv.write_json(over_path, over_log)
        refuse_private_fields(result_path)
        refuse_private_fields(over_path)
        for name, log in ("result", result_log), ("result-over-limit", over_log):
            errs = bv.verify(log)
            if errs:
                print("REJECTED " + name)
                for err in errs:
                    print(" - " + err)
                return 1
            print(name + " VERIFY OK")

        task = a2a_task(mandate_entry_hash, mandate_head, delivery, result_log)
        bv.write_json(task_path, task)
        attached = task["metadata"][A2A_RECEIPT_KEY]
        if attached["delivery_receipt"][-1]["entry_hash"] != delivery[-1]["entry_hash"]:
            raise SystemExit("A2A task metadata is missing the delivery receipt")
        print("A2A task metadata carries the co-signed delivery receipt and the purchase-result receipt.")
        print(f"delivery head {created_struct.get('head') or delivery[-1]['entry_hash']}")

        ok_code, ok_out = run_check_mandate(mandate_path, result_path)
        print(ok_out.strip())
        if ok_code != 0 or "MANDATE OK" not in ok_out:
            print("in-bounds purchase was not accepted", file=sys.stderr)
            return 1
        print("check-mandate mandate.json result.json: MANDATE OK")

        bad_code, bad_out = run_check_mandate(mandate_path, over_path)
        print(bad_out.strip())
        if bad_code == 0 or "REJECTED" not in bad_out:
            print("out-of-bounds purchase was not rejected", file=sys.stderr)
            return 1
        if f"amount_minor {OVER_AMOUNT} is greater than max_amount_minor {MAX_AMOUNT}" not in bad_out:
            print("rejection did not name the amount limit", file=sys.stderr)
            return 1
        print(
            "check-mandate mandate.json result-over-limit.json: REJECTED "
            f"(amount_minor {OVER_AMOUNT} is greater than max_amount_minor {MAX_AMOUNT})"
        )
        print("Fictional example. BotVow did not move money, and no card number is in these files.")
        print("Private keys stayed in a temporary directory and are deleted on exit.")
        return 0
    finally:
        if mcp is not None:
            mcp.close()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
