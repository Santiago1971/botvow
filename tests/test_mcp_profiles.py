# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""BotVowMCP profiles: auto, ed25519, pq, invalid values, and 0.1 chaining."""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow as bv
import mcp_middleware as mw

HAS = bv.has_mldsa()


def agreement(receipt):
    return next(e for e in receipt if e.get("type") == "agreement")


class McpProfileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="botvow-mcp-profile-")
        self.out = os.path.join(self.tmp, "receipt.json")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _ed25519_keys(self):
        caller = os.path.join(self.tmp, "caller.key.json")
        server = os.path.join(self.tmp, "server.key.json")
        bv.keygen("Caller Demo Bot (fictional)", caller, pq=False)
        bv.keygen("MCP Server Demo (fictional)", server, pq=False)
        return caller, server

    def _hybrid_keys(self):
        caller = os.path.join(self.tmp, "pq-caller.key.json")
        server = os.path.join(self.tmp, "pq-server.key.json")
        bv.keygen("Caller Demo Bot (fictional)", caller, pq=True)
        bv.keygen("MCP Server Demo (fictional)", server, pq=True)
        return caller, server

    def test_invalid_profile_raises_value_error(self):
        with self.assertRaises(ValueError) as ctx:
            mw.BotVowMCP(profile="hybrid")
        self.assertIn("auto", str(ctx.exception))
        self.assertIn("ed25519", str(ctx.exception))
        self.assertIn("pq", str(ctx.exception))

    def test_profile_pq_missing_extra_message(self):
        with mock.patch.object(bv, "has_mldsa", return_value=False):
            with self.assertRaises(RuntimeError) as ctx:
                mw.BotVowMCP(profile="pq")
        self.assertIn('pip install "botvow[pq]"', str(ctx.exception))

    def test_profile_ed25519_writes_v01_and_chains(self):
        caller, server = self._ed25519_keys()
        vow = mw.BotVowMCP([caller, server], out_path=self.out, profile="ed25519")
        self.assertEqual(vow.spec, "botvow/0.1")
        vow.call("search_catalog", {"q": "mug"}, lambda args: {"hits": 1})
        first = vow.last_receipt
        self.assertEqual(first[0]["spec"], "botvow/0.1")
        self.assertEqual(bv.verify_log(first), [])
        vow.wrap("search_catalog", lambda args: {"hits": 2})({"q": "bowl"})
        second = vow.last_receipt
        self.assertEqual(bv.verify_log(second), [])
        self.assertEqual(second[0]["spec"], "botvow/0.1")
        summary = agreement(second)["content"]["summary"]
        self.assertIn(first[-1]["entry_hash"], summary)
        self.assertEqual(vow.previous_head, second[-1]["entry_hash"])
        self.assertTrue(os.path.isfile(self.out))
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, "receipt-2.json")))

    def test_profile_ed25519_generates_keys_when_none_passed(self):
        vow = mw.BotVowMCP(out_path=self.out, profile="ed25519")
        vow.call("search_catalog", {"q": "mug"}, lambda args: {"hits": 1})
        self.assertEqual(vow.last_receipt[0]["spec"], "botvow/0.1")
        self.assertEqual(bv.verify_log(vow.last_receipt), [])
        self.assertEqual(len(vow.key_paths), 2)

    def test_profile_auto_without_pq_falls_back_to_v01(self):
        caller, server = self._ed25519_keys()
        with mock.patch.object(bv, "has_mldsa", return_value=False):
            vow = mw.BotVowMCP([caller, server], out_path=self.out, profile="auto")
            self.assertEqual(vow.profile, "ed25519")
            self.assertEqual(vow.spec, "botvow/0.1")
            vow.call("search_catalog", {"q": "mug"}, lambda args: {"hits": 1})
            vow.call("search_catalog", {"q": "bowl"}, lambda args: {"hits": 2})
        self.assertEqual(vow.last_receipt[0]["spec"], "botvow/0.1")
        self.assertEqual(bv.verify_log(vow.receipts[0]), [])
        self.assertEqual(bv.verify_log(vow.receipts[1]), [])
        self.assertIn(vow.receipts[0][-1]["entry_hash"], agreement(vow.receipts[1])["content"]["summary"])

    def test_profile_auto_without_pq_generates_ed25519_keys(self):
        with mock.patch.object(bv, "has_mldsa", return_value=False):
            vow = mw.BotVowMCP(profile="auto", out_path=self.out)
            vow.call("search_catalog", {"q": "mug"}, lambda args: {"hits": 1})
        self.assertEqual(vow.spec, "botvow/0.1")
        self.assertEqual(bv.verify_log(vow.last_receipt), [])
        rec = bv.load_party_file(vow.key_paths[0], need_private=True)
        self.assertNotIn("pq_pubkey", rec)

    @unittest.skipUnless(HAS, "cryptography without ML-DSA")
    def test_profile_auto_with_pq_writes_v03(self):
        vow = mw.BotVowMCP(out_path=self.out, profile="auto")
        self.assertEqual(vow.profile, "pq")
        self.assertEqual(vow.spec, "botvow/0.3")
        vow.call("search_catalog", {"q": "mug"}, lambda args: {"hits": 1})
        vow.call("search_catalog", {"q": "bowl"}, lambda args: {"hits": 2})
        self.assertEqual(vow.last_receipt[0]["spec"], "botvow/0.3")
        self.assertEqual(bv.verify_log(vow.receipts[0]), [])
        self.assertEqual(bv.verify_log(vow.receipts[1]), [])
        refs = agreement(vow.receipts[1])["content"].get("refs") or []
        heads = [r["sha256"] for r in refs if r.get("type") == "botvow.previous_head"]
        self.assertEqual(heads, [vow.receipts[0][-1]["entry_hash"]])

    @unittest.skipUnless(HAS, "cryptography without ML-DSA")
    def test_profile_auto_with_ed25519_keys_uses_v01(self):
        caller, server = self._ed25519_keys()
        vow = mw.BotVowMCP([caller, server], out_path=self.out, profile="auto")
        self.assertEqual(vow.spec, "botvow/0.1")
        vow.call("search_catalog", {"q": "mug"}, lambda args: {"hits": 1})
        self.assertEqual(bv.verify_log(vow.last_receipt), [])

    @unittest.skipUnless(HAS, "cryptography without ML-DSA")
    def test_profile_pq_generates_hybrid_keys_from_ed25519_files(self):
        caller, server = self._ed25519_keys()
        vow = mw.BotVowMCP([caller, server], out_path=self.out, profile="pq")
        self.assertEqual(vow.spec, "botvow/0.3")
        vow.call("search_catalog", {"q": "mug"}, lambda args: {"hits": 1})
        vow.wrap("search_catalog", lambda args: {"hits": 2})({"q": "bowl"})
        self.assertEqual(bv.verify_log(vow.receipts[0]), [])
        self.assertEqual(bv.verify_log(vow.receipts[1]), [])
        rec = bv.load_party_file(vow.key_paths[0], need_private=True)
        self.assertIn("pq_pubkey", rec)

    @unittest.skipUnless(HAS, "cryptography without ML-DSA")
    def test_profile_pq_with_hybrid_keys(self):
        caller, server = self._hybrid_keys()
        vow = mw.BotVowMCP([caller, server], out_path=self.out, profile="pq")
        search = vow.wrap("search_catalog", lambda args: {"hits": 1})
        self.assertEqual(search({"q": "mug"}), {"hits": 1})
        self.assertEqual(vow.last_receipt[0]["spec"], "botvow/0.3")
        self.assertEqual(bv.verify_log(vow.last_receipt), [])

    @unittest.skipUnless(HAS, "cryptography without ML-DSA")
    def test_profile_ed25519_even_when_pq_is_installed(self):
        caller, server = self._ed25519_keys()
        vow = mw.BotVowMCP([caller, server], out_path=self.out, profile="ed25519")
        vow.call("search_catalog", {"q": "mug"}, lambda args: {"hits": 1})
        self.assertEqual(vow.last_receipt[0]["spec"], "botvow/0.1")
        self.assertEqual(bv.verify_log(vow.last_receipt), [])


if __name__ == "__main__":
    unittest.main()
