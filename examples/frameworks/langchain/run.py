#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""LangChain: attach the local BotVow MCP server over stdio.

Documented integration: MCPAdapter (langchain.mcp, requires langchain[mcp]>=1.4.0)
https://docs.langchain.com/oss/python/langchain/mcp
https://docs.langchain.com/oss/python/langchain/mcp/connections

No API key is required unless you pass --agent.
"""
from __future__ import annotations

import asyncio
import os
import sys
import warnings

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import common


def mcp_config():
    command, args = common.mcp_stdio()
    return {
        "mcpServers": {
            "botvow": {
                "command": command,
                "args": args,
                "cwd": common.ROOT,
            }
        }
    }


def run_library(work):
    print("=== LangChain example ===")
    print(f"MCP command: {common.mcp_command_display()}")
    common.library_roundtrip(work)


async def run_mcp(work):
    try:
        from langchain.mcp import MCPAdapter
    except ImportError:
        print(
            "LangChain MCPAdapter is not installed; skipping. "
            'Install with: pip install "langchain[mcp]"  (langchain[mcp]>=1.4.0)'
        )
        return False

    create_args, verify_args = common.create_and_verify_args(work)
    if os.path.exists(work["receipt"]):
        os.remove(work["receipt"])
    # The langchain.mcp namespace is documented as beta and may warn once.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        async with MCPAdapter(mcp_config()) as adapter:
            tools = await adapter.list_tools()
            common.require_botvow_tools(common.names_of(tools))
            created = await common.pick_tool(tools, "create_vow").ainvoke(create_args)
            print(common.text_from_mcp_result(created).strip() or created)
            verified = await common.pick_tool(tools, "verify_vow").ainvoke(verify_args)
            text = common.text_from_mcp_result(verified)
            print(text.strip() or verified)
            if "VERIFY OK" not in text:
                raise SystemExit("MCP verify_vow did not return VERIFY OK")
    print("LangChain: MCPAdapter listed and called create_vow and verify_vow (no LLM).")
    return True


async def run_agent(work):
    if not common.found_llm_key():
        common.fail_without_llm_key("OPENAI_API_KEY or ANTHROPIC_API_KEY")
    from langchain.agents import create_agent
    from langchain.mcp import MCPAdapter

    create_args, _ = common.create_and_verify_args(work)
    model = "gpt-4o-mini" if os.environ.get("OPENAI_API_KEY") else "claude-sonnet-5"
    async with MCPAdapter(mcp_config()) as adapter:
        tools = await adapter.list_tools()
        agent = create_agent(model, tools)
        result = await agent.ainvoke(
            {
                "messages": [
                    {
                        "role": "user",
                        "content": (
                            "Call create_vow with these arguments, then call verify_vow "
                            f"on the receipt. Do not ask for or print private keys. "
                            f"create_vow arguments: {create_args}"
                        ),
                    }
                ]
            }
        )
        print(result)


async def main():
    with common.workspace() as work:
        run_library(work)
        await run_mcp(work)
        if common.want_agent():
            await run_agent(work)
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
