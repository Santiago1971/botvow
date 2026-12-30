# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Async sign/verify and BotVowMCP.acall. Uses asyncio.run; no pytest-asyncio."""
import asyncio
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))

import botvow as bv
import botvow_trust
import mcp_middleware as mw

HAS = bv.has_mldsa()


def _payload():
    return "ab" * 32


class AsyncApiTests(unittest.TestCase):
    def test_asign_averify_round_trip_v01(self):
        async def run():
            with tempfile.TemporaryDirectory(prefix="botvow-async-01-") as tmp:
                a = os.path.join(tmp, "a.key.json")
                b = os.path.join(tmp, "b.key.json")
                bv.keygen("Async Bot A (fictional)", a, pq=False)
                bv.keygen("Async Bot B (fictional)", b, pq=False)
                rec_a = bv.load_party_file(a, need_private=True)
                rec_b = bv.load_party_file(b, need_private=True)
                receipt, status = bv.create_vow(
                    [rec_a, rec_b],
                    payload_sha256=_payload(),
                    summary_text="Async Bot A delivered a fictional payload to Async Bot B.",
                    spec_name=bv.SPEC,
                )
                self.assertTrue(status.get("complete"), status)
                entry = {
                    "spec": receipt[0]["spec"],
                    "chain_id": receipt[0]["chain_id"],
                    "seq": 0,
                    "prev_hash": receipt[0]["prev_hash"],
                    "ts": receipt[0]["ts"],
                    "type": receipt[0]["type"],
                    "author": receipt[0]["author"],
                    "content": receipt[0]["content"],
                }
                await bv.asign(entry, rec_a["_priv"])
                await bv.asign(entry, rec_b["_priv"])
                self.assertEqual(len(entry["signatures"]), 2)
                errs = await bv.averify(receipt)
                self.assertEqual(errs, [])
                self.assertEqual(await bv.averify(receipt), bv.verify(receipt))

        asyncio.run(run())

    @unittest.skipUnless(HAS, "cryptography without ML-DSA: botvow/0.3 async path not testable here")
    def test_asign_averify_round_trip_v03(self):
        async def run():
            with tempfile.TemporaryDirectory(prefix="botvow-async-03-") as tmp:
                a = os.path.join(tmp, "a.key.json")
                b = os.path.join(tmp, "b.key.json")
                bv.keygen("Async Hybrid A (fictional)", a, pq=True)
                bv.keygen("Async Hybrid B (fictional)", b, pq=True)
                rec_a = bv.load_party_file(a, need_private=True)
                rec_b = bv.load_party_file(b, need_private=True)
                receipt, status = bv.create_vow(
                    [rec_a, rec_b],
                    payload_sha256=_payload(),
                    summary_text="Async Hybrid A delivered a fictional payload to Async Hybrid B.",
                    spec_name=bv.SPEC_V3,
                )
                self.assertTrue(status.get("complete"), status)
                self.assertEqual(receipt[0]["spec"], "botvow/0.3")
                entry = {
                    "spec": receipt[-1]["spec"],
                    "chain_id": receipt[-1]["chain_id"],
                    "seq": receipt[-1]["seq"],
                    "prev_hash": receipt[-1]["prev_hash"],
                    "ts": receipt[-1]["ts"],
                    "type": receipt[-1]["type"],
                    "author": receipt[-1]["author"],
                    "content": receipt[-1]["content"],
                }
                await bv.asign(entry, rec_a["_priv"])
                await bv.asign(entry, rec_b["_priv"])
                self.assertGreaterEqual(len(entry["signatures"]), 4)
                self.assertEqual(await bv.averify(receipt), [])

        asyncio.run(run())

    def test_trust_store_via_async(self):
        async def run():
            with tempfile.TemporaryDirectory(prefix="botvow-async-trust-") as tmp:
                a = os.path.join(tmp, "a.key.json")
                b = os.path.join(tmp, "b.key.json")
                pq = HAS
                bv.keygen("Trust Async A (fictional)", a, pq=pq)
                bv.keygen("Trust Async B (fictional)", b, pq=pq)
                rec_a = bv.load_party_file(a, need_private=True)
                rec_b = bv.load_party_file(b, need_private=True)
                spec = bv.SPEC_V3 if pq else bv.SPEC
                receipt, status = bv.create_vow(
                    [rec_a, rec_b],
                    payload_sha256=_payload(),
                    summary_text="Trust Async A delivered a fictional payload to Trust Async B.",
                    spec_name=spec,
                )
                self.assertTrue(status.get("complete"), status)
                path = os.path.join(tmp, "receipt.json")
                bv.write_json(path, receipt)
                trusted = os.path.join(tmp, "trusted.json")
                other = os.path.join(tmp, "other.json")
                with open(trusted, "w", encoding="utf-8") as fh:
                    json.dump({"trusted_keys": receipt[0]["content"]["parties"]}, fh)
                with open(other, "w", encoding="utf-8") as fh:
                    json.dump({"trusted_keys": ["sha256:" + ("11" * 32)]}, fh)
                ok = await bv.averify_receipt_file(
                    path, trust_store=botvow_trust.load_trust_store(trusted)
                )
                self.assertTrue(ok["ok"], ok)
                bad = await bv.averify_receipt_file(
                    path, trust_store=botvow_trust.load_trust_store(other)
                )
                self.assertFalse(bad["ok"])
                self.assertEqual(bad.get("error") or bad.get("reason"), "untrusted_key")

        asyncio.run(run())

    def test_async_mcp_tool_through_botvowmcp(self):
        async def run():
            with tempfile.TemporaryDirectory(prefix="botvow-async-mcp-") as tmp:
                out = os.path.join(tmp, "receipt.json")
                profile = "pq" if HAS else "ed25519"
                vow = mw.BotVowMCP(out_path=out, profile=profile)

                async def search(arguments):
                    return {"hits": 1, "q": arguments["q"]}

                result = await vow.acall("search_catalog", {"q": "mug"}, search)
                self.assertEqual(result, {"hits": 1, "q": "mug"})
                receipt = vow.last_receipt
                self.assertIsNotNone(receipt)
                self.assertEqual(await bv.averify(receipt), [])
                wrapped = vow.wrap("search_catalog", search)
                self.assertTrue(asyncio.iscoroutinefunction(wrapped))
                second = await wrapped({"q": "bowl"})
                self.assertEqual(second, {"hits": 1, "q": "bowl"})
                self.assertEqual(bv.verify(vow.last_receipt), [])
                # Sync path stays available on the same recorder type.
                sync = vow.call("search_catalog", {"q": "pot"}, lambda args: {"hits": 2})
                self.assertEqual(sync, {"hits": 2})
                self.assertEqual(bv.verify(vow.last_receipt), [])

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
