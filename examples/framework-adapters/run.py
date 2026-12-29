#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Run the three independent framework adapters with duck-typed stubs.

Does not import langchain, langgraph, openai-agents, or crewai.
Keys are generated in a temporary directory and deleted on exit.
"""
from __future__ import annotations

import asyncio
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, HERE)

import botvow as bv  # noqa: E402
from common import BotVowMCP  # noqa: E402
from crewai_adapter import StubCrewTool, wrap_task, wrap_tool as wrap_crewai_tool  # noqa: E402
from langchain_adapter import StubLangChainTool, StubToolNode, wrap_tool, wrap_tool_node, wrap_tools  # noqa: E402
from openai_agents_adapter import StubFunctionTool, wrap_function_tool  # noqa: E402


def _search(q="mug", limit=1):
    return {"hits": 1, "q": q, "limit": limit}


def main():
    if not bv.has_mldsa():
        print("cryptography with ML-DSA is required for botvow/0.3 adapters", file=sys.stderr)
        return 1
    tmp = tempfile.mkdtemp(prefix="botvow-framework-adapters-")
    try:
        caller = os.path.join(tmp, "caller.key.json")
        server = os.path.join(tmp, "server.key.json")
        bv.keygen("Caller Demo Bot (fictional)", caller, pq=True)
        bv.keygen("Catalog Demo Bot (fictional)", server, pq=True)

        print("=== LangChain / LangGraph adapter (independent example) ===")
        vow = BotVowMCP([caller, server], out_path=os.path.join(tmp, "langchain.json"))
        tool = wrap_tool(vow, StubLangChainTool("search_catalog", _search))
        print(tool.invoke({"q": "mug", "limit": 1}))
        node = wrap_tool_node(vow, StubToolNode(wrap_tools(vow, [StubLangChainTool("search_catalog", _search)])))
        node.invoke({"tool_calls": [{"name": "search_catalog", "args": {"q": "bowl", "limit": 1}}]})
        if bv.verify(vow.last_receipt):
            print("REJECTED langchain receipt", file=sys.stderr)
            return 1
        print("VERIFY OK")

        print("=== OpenAI Agents SDK adapter (independent example) ===")
        vow = BotVowMCP([caller, server], out_path=os.path.join(tmp, "openai.json"))
        search = wrap_function_tool(vow, _search, name="search_catalog")
        print(search(q="mug", limit=1))
        stub = wrap_function_tool(vow, StubFunctionTool("search_catalog", _search))
        asyncio.run(stub.on_invoke_tool(None, '{"q": "bowl", "limit": 1}'))
        if bv.verify(vow.last_receipt):
            print("REJECTED openai agents receipt", file=sys.stderr)
            return 1
        print("VERIFY OK")

        print("=== CrewAI adapter (independent example) ===")
        vow = BotVowMCP([caller, server], out_path=os.path.join(tmp, "crewai.json"))
        crew_tool = wrap_crewai_tool(vow, StubCrewTool("search_catalog", _search))
        print(crew_tool.run(q="mug", limit=1))
        delegated = wrap_task(vow, "catalog_lookup", lambda args: _search(**args))
        delegated({"q": "bowl", "limit": 1})
        if bv.verify(vow.last_receipt):
            print("REJECTED crewai receipt", file=sys.stderr)
            return 1
        print("VERIFY OK")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
