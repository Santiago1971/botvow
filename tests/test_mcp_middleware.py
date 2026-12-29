# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""MCP middleware: chained receipts, hash binding, errors, cross-verify."""
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow as bv
import mcp_middleware as mw

HAS = bv.has_mldsa()
NODE = shutil.which("node")


def agreement(receipt):
    return next(e for e in receipt if e.get("type") == "agreement")


@unittest.skipUnless(HAS, "cryptography without ML-DSA: botvow/0.3 middleware not testable here")
class McpMiddlewareTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="botvow-mcp-mw-")
        self.caller = os.path.join(self.tmp, "caller.key.json")
        self.server = os.path.join(self.tmp, "server.key.json")
        bv.keygen("Caller Demo Bot (fictional)", self.caller, pq=True)
        bv.keygen("MCP Server Demo (fictional)", self.server, pq=True)
        self.out = os.path.join(self.tmp, "receipt.json")
        self.vow = mw.BotVowMCP([self.caller, self.server], out_path=self.out)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_records_sealed_receipt_and_verifies(self):
        result = self.vow.call("search_catalog", {"q": "mug", "limit": 1}, lambda a: {"hits": 1, "q": a["q"]})
        self.assertEqual(result, {"hits": 1, "q": "mug"})
        receipt = self.vow.last_receipt
        self.assertEqual(bv.verify(receipt), [])
        self.assertEqual(receipt[0]["spec"], "botvow/0.3")
        self.assertEqual(receipt[-1]["type"], "seal")
        self.assertTrue(os.path.isfile(self.out))
        with open(self.out, encoding="utf-8") as fh:
            dumped = fh.read()
        self.assertNotIn("privkey", dumped)
        self.assertNotIn('"q": "mug"', dumped)

    def test_chain_prev_hash_continuity(self):
        self.vow.call("search_catalog", {"q": "mug"}, lambda a: {"ok": True})
        receipt = self.vow.last_receipt
        self.assertEqual(receipt[0]["prev_hash"], "0" * 64)
        for i in range(1, len(receipt)):
            self.assertEqual(receipt[i]["seq"], i)
            self.assertEqual(receipt[i]["prev_hash"], receipt[i - 1]["entry_hash"])
        self.vow.call("search_catalog", {"q": "bowl"}, lambda a: {"ok": True})
        second = self.vow.last_receipt
        self.assertEqual(bv.verify(second), [])
        refs = agreement(second)["content"].get("refs") or []
        heads = [r["sha256"] for r in refs if r.get("type") == "botvow.previous_head"]
        self.assertEqual(heads, [self.vow.receipts[0][-1]["entry_hash"]])

    def test_argument_and_response_sha256_binding(self):
        args = {"q": "ceramic mug", "limit": 1}
        response = {"hits": 1}
        self.vow.call("search_catalog", args, lambda a: response)
        record = self.vow.last_record
        self.assertEqual(record["arguments_sha256"], mw.canonical_sha256(args))
        self.assertEqual(record["response_sha256"], mw.canonical_sha256(response))
        self.assertEqual(record["payload_sha256"], mw.canonical_sha256({
            "tool": "search_catalog",
            "arguments_sha256": record["arguments_sha256"],
            "response_sha256": record["response_sha256"],
            "outcome": "ok",
        }))
        agr = agreement(self.vow.last_receipt)["content"]
        self.assertEqual(agr["payload_sha256"], record["payload_sha256"])
        self.assertIn(record["arguments_sha256"], agr["summary"])
        self.assertIn(record["response_sha256"], agr["summary"])
        refs = [r for r in agr.get("refs") or [] if r.get("type") == "mcp.tool_call"]
        self.assertEqual(refs[0]["sha256"], record["payload_sha256"])
        self.assertEqual(refs[0]["id"], "search_catalog")

    def test_tampered_arguments_hash_does_not_match(self):
        self.vow.call("search_catalog", {"q": "mug"}, lambda a: {"hits": 1})
        other = mw.canonical_sha256({"q": "changed"})
        self.assertNotEqual(self.vow.last_record["arguments_sha256"], other)

    def test_handler_exception_is_recorded_and_reraised(self):
        def boom(_args):
            raise RuntimeError("catalog unavailable")

        with self.assertRaises(RuntimeError):
            self.vow.call("search_catalog", {"q": "mug"}, boom)
        receipt = self.vow.last_receipt
        self.assertEqual(bv.verify(receipt), [])
        self.assertEqual(self.vow.last_record["outcome"], "error")
        expected = mw.canonical_sha256({"error": "RuntimeError", "message": "catalog unavailable"})
        self.assertEqual(self.vow.last_record["response_sha256"], expected)
        self.assertIn("outcome error", agreement(receipt)["content"]["summary"])

    def test_wrap_helper(self):
        search = self.vow.wrap("search_catalog", lambda a: {"hits": a.get("limit", 0)})
        self.assertEqual(search({"limit": 2}), {"hits": 2})
        self.assertEqual(bv.verify(self.vow.last_receipt), [])

    def test_rejects_floats_in_arguments(self):
        with self.assertRaises(ValueError):
            self.vow.call("search_catalog", {"price": 1.5}, lambda a: {"ok": True})

    def test_cross_verify_with_node(self):
        if not NODE:
            self.skipTest("node is not installed")
        self.vow.call("search_catalog", {"q": "mug"}, lambda a: {"hits": 1})
        script = (
            "import { readFileSync } from 'node:fs';"
            "import { verifyReceipt } from './js/botvow.mjs';"
            "const r = verifyReceipt(JSON.parse(readFileSync(process.argv[1], 'utf8')));"
            "if (!r.ok) { console.error(r.errors.join('\\n')); process.exit(1); }"
            "console.log('NODE VERIFY OK');"
        )
        proc = subprocess.run(
            [NODE, "--input-type=module", "-e", script, self.out],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("NODE VERIFY OK", proc.stdout)

    def test_python_verifies_node_middleware_receipt(self):
        if not NODE:
            self.skipTest("node is not installed")
        caller = os.path.join(self.tmp, "n-caller.key.json")
        server = os.path.join(self.tmp, "n-server.key.json")
        out = os.path.join(self.tmp, "node-receipt.json")
        script = f"""
import {{ generateParty, writeKeyFiles }} from './js/botvow-sign.mjs';
import {{ BotVowMCP }} from './js/mcp-middleware.mjs';
const caller = generateParty('Caller Demo Bot (fictional)');
const server = generateParty('MCP Server Demo (fictional)');
writeKeyFiles(caller, {json.dumps(caller)});
writeKeyFiles(server, {json.dumps(server)});
const vow = new BotVowMCP({{ keyPaths: [{json.dumps(caller)}, {json.dumps(server)}], outPath: {json.dumps(out)} }});
await vow.call('search_catalog', {{ q: 'mug' }}, async () => ({{ hits: 1 }}));
console.log('NODE MIDDLEWARE OK');
"""
        proc = subprocess.run(
            [NODE, "--input-type=module", "-e", script],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        with open(out, encoding="utf-8") as fh:
            receipt = json.load(fh)
        self.assertEqual(bv.verify(receipt), [])

    def test_tampered_receipt_rejected(self):
        self.vow.call("search_catalog", {"q": "mug"}, lambda a: {"hits": 1})
        tampered = copy.deepcopy(self.vow.last_receipt)
        tampered[2]["content"]["summary"] = tampered[2]["content"]["summary"] + "x"
        self.assertTrue(bv.verify(tampered))

    def test_one_shot_helper(self):
        result, receipt = mw.record_tool_call(
            "search_catalog", {"q": "mug"}, lambda a: {"hits": 1},
            [self.caller, self.server],
        )
        self.assertEqual(result, {"hits": 1})
        self.assertEqual(bv.verify(receipt), [])


if __name__ == "__main__":
    unittest.main()
