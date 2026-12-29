# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Official MCP SDK receipt example: FastMCP adapter, stub, sealed receipt."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
EXAMPLE = os.path.join(ROOT, "examples", "mcp-server-receipts")
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, EXAMPLE)

import botvow as bv
from mcp_middleware import BotVowMCP
from python_adapter import StubFastMCP, record_tools

HAS = bv.has_mldsa()


@unittest.skipUnless(HAS, "cryptography without ML-DSA: botvow/0.3 example not testable here")
class McpServerReceiptExampleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="botvow-mcp-sdk-test-")
        self.caller = os.path.join(self.tmp, "caller.key.json")
        self.server = os.path.join(self.tmp, "server.key.json")
        bv.keygen("Caller Demo Bot (fictional)", self.caller, pq=True)
        bv.keygen("MCP Server Demo (fictional)", self.server, pq=True)
        self.out = os.path.join(self.tmp, "receipt.json")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_stub_fastmcp_records_and_verifies(self):
        mcp = StubFastMCP("catalog")
        vow = BotVowMCP([self.caller, self.server], out_path=self.out)
        record_tools(mcp, vow)

        @mcp.tool()
        def search_catalog(q: str, limit: int = 1) -> dict:
            return {"hits": 1, "q": q, "limit": limit}

        result = mcp.tools["search_catalog"](q="mug", limit=1)
        self.assertEqual(result, {"hits": 1, "q": "mug", "limit": 1})
        self.assertEqual(bv.verify(vow.last_receipt), [])
        self.assertEqual(vow.last_receipt[0]["spec"], "botvow/0.3")
        self.assertTrue(os.path.isfile(self.out))
        with open(self.out, encoding="utf-8") as fh:
            dumped = fh.read()
        self.assertNotIn("privkey", dumped)
        self.assertNotIn('"q": "mug"', dumped)

    def test_named_tool_decorator(self):
        mcp = StubFastMCP("catalog")
        vow = BotVowMCP([self.caller, self.server], out_path=self.out)
        record_tools(mcp, vow)

        @mcp.tool(name="lookup")
        def search_catalog(q: str) -> dict:
            return {"q": q}

        self.assertEqual(mcp.tools["lookup"](q="bowl"), {"q": "bowl"})
        self.assertEqual(bv.verify(vow.last_receipt), [])
        self.assertEqual(vow.last_record["tool"], "lookup")

    def test_handler_error_is_recorded(self):
        mcp = StubFastMCP("catalog")
        vow = BotVowMCP([self.caller, self.server], out_path=self.out)
        record_tools(mcp, vow)

        @mcp.tool()
        def search_catalog(q: str) -> dict:
            raise RuntimeError("catalog unavailable")

        with self.assertRaises(RuntimeError):
            mcp.tools["search_catalog"](q="mug")
        self.assertEqual(bv.verify(vow.last_receipt), [])
        self.assertEqual(vow.last_record["outcome"], "error")

    def test_run_python_example(self):
        proc = subprocess.run(
            [sys.executable, os.path.join(EXAMPLE, "run_python.py")],
            cwd=ROOT, capture_output=True, text=True,
        )
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out)
        self.assertIn("VERIFY OK", proc.stdout)
        self.assertIn("MCP server receipts example: VERIFY OK", proc.stdout)
        self.assertNotIn("privkey", out)

    def test_example_directory_holds_no_key_file(self):
        for dirpath, dirnames, filenames in os.walk(EXAMPLE):
            dirnames[:] = [d for d in dirnames if d != "__pycache__"]
            for filename in filenames:
                self.assertFalse(filename.endswith(".key.json"), os.path.join(dirpath, filename))

    def test_readme_has_copy_paste_snippets(self):
        readme = os.path.join(EXAMPLE, "README.md")
        with open(readme, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("from mcp.server.fastmcp import FastMCP", text)
        self.assertIn("record_tools(mcp, vow)", text)
        self.assertIn("@modelcontextprotocol/sdk", text)
        self.assertIn("recordTools(server", text)
        for banned in ("Grátis", "Gratuit", "Versão de teste", "Test version", "Version de test", "fait maison"):
            self.assertNotIn(banned, text)


if __name__ == "__main__":
    unittest.main()
