# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Independent framework adapters: stubs, chained receipts, offline verify.

Does not import langchain, langgraph, openai-agents, or crewai.
"""
import asyncio
import importlib
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
ADAPTERS = os.path.join(ROOT, "examples", "framework-adapters")
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, ADAPTERS)

import botvow as bv
from common import BotVowMCP, canonical_result
from crewai_adapter import StubCrewTool, wrap_task, wrap_tool as wrap_crewai_tool
from langchain_adapter import StubLangChainTool, StubToolNode, wrap_tool, wrap_tool_node, wrap_tools
from mcp_middleware import canonical_sha256
from openai_agents_adapter import BotVowToolHooks, StubFunctionTool, wrap_function_tool

HAS = bv.has_mldsa()
FORBIDDEN = ("langchain", "langgraph", "agents", "crewai", "openai")


def _search(q="mug", limit=1):
    return {"hits": 1, "q": q, "limit": limit}


def _receipt_text(receipt):
    return json.dumps(receipt, ensure_ascii=False)


def _assert_tool_receipt(case, vow, tool_name, arguments, response):
    receipt = vow.last_receipt
    case.assertEqual(bv.verify(receipt), [])
    case.assertEqual(receipt[0]["spec"], "botvow/0.3")
    case.assertEqual(receipt[-1]["type"], "seal")
    record = vow.last_record
    case.assertEqual(record["tool"], tool_name)
    case.assertEqual(record["arguments_sha256"], canonical_sha256(arguments))
    case.assertEqual(record["response_sha256"], canonical_sha256(canonical_result(response)))
    dumped = _receipt_text(receipt)
    case.assertNotIn("privkey", dumped)
    case.assertNotIn('"q": "mug"', dumped)
    case.assertNotIn('"q": "bowl"', dumped)
    agreement = next(e for e in receipt if e.get("type") == "agreement")
    case.assertIn(record["arguments_sha256"], agreement["content"]["summary"])
    case.assertIn(record["response_sha256"], agreement["content"]["summary"])
    refs = [r for r in agreement["content"].get("refs") or [] if r.get("type") == "mcp.tool_call"]
    case.assertEqual(refs[0]["id"], tool_name)
    case.assertEqual(refs[0]["sha256"], record["payload_sha256"])


class AdapterImportTests(unittest.TestCase):
    def test_adapters_do_not_import_optional_frameworks(self):
        before = set(sys.modules)
        for name in (
            "common",
            "langchain_adapter",
            "openai_agents_adapter",
            "crewai_adapter",
        ):
            importlib.import_module(name)
        loaded = set(sys.modules) - before
        for name in loaded:
            root = name.split(".", 1)[0]
            self.assertNotIn(root, FORBIDDEN, name)


@unittest.skipUnless(HAS, "cryptography without ML-DSA: botvow/0.3 adapters not testable here")
class FrameworkAdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="botvow-fw-adapters-")
        self.caller = os.path.join(self.tmp, "caller.key.json")
        self.server = os.path.join(self.tmp, "server.key.json")
        bv.keygen("Caller Demo Bot (fictional)", self.caller, pq=True)
        bv.keygen("Catalog Demo Bot (fictional)", self.server, pq=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _vow(self, name):
        return BotVowMCP(
            [self.caller, self.server],
            out_path=os.path.join(self.tmp, name),
            purpose="framework-adapter",
        )

    def test_langchain_tool_records_and_chains(self):
        vow = self._vow("langchain.json")
        search = wrap_tool(vow, StubLangChainTool("search_catalog", _search))
        first = search.invoke({"q": "mug", "limit": 1})
        self.assertEqual(first, {"hits": 1, "q": "mug", "limit": 1})
        _assert_tool_receipt(self, vow, "search_catalog", {"q": "mug", "limit": 1}, first)
        first_head = vow.last_receipt[-1]["entry_hash"]
        second = search.invoke({"q": "bowl", "limit": 1})
        self.assertEqual(second["q"], "bowl")
        self.assertEqual(bv.verify(vow.last_receipt), [])
        refs = next(e for e in vow.last_receipt if e["type"] == "agreement")["content"].get("refs") or []
        heads = [r["sha256"] for r in refs if r.get("type") == "botvow.previous_head"]
        self.assertEqual(heads, [first_head])
        self.assertEqual(len(vow.receipts), 2)

    def test_langgraph_tool_node_records(self):
        vow = self._vow("langgraph.json")
        tools = wrap_tools(vow, [StubLangChainTool("search_catalog", _search)])
        node = wrap_tool_node(vow, StubToolNode(tools), name="catalog_tools")
        state = {"tool_calls": [{"name": "search_catalog", "args": {"q": "mug", "limit": 1}}]}
        out = node.invoke(state)
        self.assertEqual(out["results"][0]["result"]["hits"], 1)
        self.assertEqual(bv.verify(vow.receipts[0]), [])
        self.assertEqual(bv.verify(vow.last_receipt), [])
        self.assertEqual(vow.last_record["tool"], "catalog_tools")
        dumped = _receipt_text(vow.last_receipt)
        self.assertNotIn('"q": "mug"', dumped)

    def test_openai_function_and_function_tool(self):
        vow = self._vow("openai.json")
        search = wrap_function_tool(vow, _search, name="search_catalog")
        first = search(q="mug", limit=1)
        _assert_tool_receipt(self, vow, "search_catalog", {"q": "mug", "limit": 1}, first)
        stub = wrap_function_tool(vow, StubFunctionTool("search_catalog", _search))
        second = asyncio.run(stub.on_invoke_tool(None, '{"q": "bowl", "limit": 1}'))
        self.assertEqual(second["q"], "bowl")
        self.assertEqual(bv.verify(vow.last_receipt), [])
        self.assertEqual(len(vow.receipts), 2)
        self.assertEqual(vow.receipts[1][0]["spec"], "botvow/0.3")

    def test_openai_hooks_record_tool_end(self):
        vow = self._vow("openai-hooks.json")
        hooks = BotVowToolHooks(vow)
        tool = StubFunctionTool("search_catalog", _search)

        class Ctx:
            tool_arguments = {"q": "mug", "limit": 1}

        asyncio.run(hooks.on_tool_start(Ctx(), None, tool))
        result = asyncio.run(tool.on_invoke_tool(Ctx(), '{"q": "mug", "limit": 1}'))
        asyncio.run(hooks.on_tool_end(Ctx(), None, tool, result))
        _assert_tool_receipt(self, vow, "search_catalog", {"q": "mug", "limit": 1}, result)

    def test_crewai_tool_and_task_delegation_chain(self):
        vow = self._vow("crewai.json")
        tool = wrap_crewai_tool(vow, StubCrewTool("search_catalog", _search))
        first = tool.run(q="mug", limit=1)
        _assert_tool_receipt(self, vow, "search_catalog", {"q": "mug", "limit": 1}, first)
        delegated = wrap_task(vow, "catalog_lookup", lambda args: _search(**args))
        second = delegated({"q": "bowl", "limit": 1})
        self.assertEqual(second["q"], "bowl")
        self.assertEqual(bv.verify(vow.last_receipt), [])
        self.assertEqual(vow.last_record["tool"], "catalog_lookup")
        self.assertEqual(len(vow.receipts), 2)
        dumped = _receipt_text(vow.last_receipt)
        self.assertNotIn('"q": "bowl"', dumped)

    def test_run_script_without_framework_packages(self):
        import subprocess

        proc = subprocess.run(
            [sys.executable, os.path.join(ADAPTERS, "run.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout.count("VERIFY OK"), 3)
        self.assertNotIn("privkey", proc.stdout)


if __name__ == "__main__":
    unittest.main()
