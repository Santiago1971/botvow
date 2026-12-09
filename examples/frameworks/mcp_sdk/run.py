#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Official MCP Python SDK: list BotVow tools, create a receipt, verify it.

Documented client: mcp.client.stdio.stdio_client and ClientSession
https://github.com/modelcontextprotocol/python-sdk

The published server command is ``uvx botvow mcp`` (``botvow mcp`` speaks MCP
on stdio). This script uses the same command helper as the other examples in
this folder, so a clone runs ``python3 tools/mcp_server.py`` unless
BOTVOW_MCP=uvx or BOTVOW_MCP=botvow-mcp is set.

No API key is required. --agent has no LLM loop here; without a key it exits 2,
like the other examples.
"""
from __future__ import annotations

import asyncio
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import common


def server_parameters():
    from mcp.client.stdio import StdioServerParameters

    command, args = common.mcp_stdio()
    return StdioServerParameters(
        command=command,
        args=args,
        cwd=common.ROOT,
        env=os.environ.copy(),
    )


def run_library(work):
    print("=== MCP Python SDK example ===")
    print(f"MCP command: {common.mcp_command_display()}")
    common.library_roundtrip(work)


async def run_mcp(work):
    try:
        from mcp import ClientSession
        from mcp.client.stdio import stdio_client
    except ImportError:
        print(
            "The MCP Python SDK is not installed; skipping the stdio client. "
            "Install with: pip install mcp"
        )
        return False

    create_args, verify_args = common.create_and_verify_args(work)
    if os.path.exists(work["receipt"]):
        os.remove(work["receipt"])

    async with stdio_client(server_parameters()) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            listed = await session.list_tools()
            names = [tool.name for tool in listed.tools]
            common.require_botvow_tools(names)
            created = await session.call_tool("create_vow", create_args)
            created_text = common.text_from_mcp_result(created)
            print(created_text.strip() or created)
            if getattr(created, "isError", False) or "VERIFY OK" not in created_text:
                raise SystemExit("MCP create_vow did not return VERIFY OK")
            verified = await session.call_tool("verify_vow", verify_args)
            verified_text = common.text_from_mcp_result(verified)
            print(verified_text.strip() or verified)
            if getattr(verified, "isError", False) or "VERIFY OK" not in verified_text:
                raise SystemExit("MCP verify_vow did not return VERIFY OK")
    print("MCP Python SDK: stdio client listed tools, called create_vow and verify_vow.")
    print("VERIFY OK")
    return True


async def main():
    with common.workspace() as work:
        run_library(work)
        await run_mcp(work)
        if common.want_agent():
            if not common.found_llm_key():
                common.fail_without_llm_key()
            print(
                "This example has no LLM agent loop. The MCP client already "
                "called create_vow and verify_vow."
            )
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
