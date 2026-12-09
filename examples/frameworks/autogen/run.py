#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""AutoGen: attach the local BotVow MCP server over stdio.

Documented integration: StdioServerParams and mcp_server_tools
https://microsoft.github.io/autogen/stable/reference/python/autogen_ext.tools.mcp.html

No API key is required unless you pass --agent.
"""
from __future__ import annotations

import asyncio
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import common


def server_params():
    from autogen_ext.tools.mcp import StdioServerParams

    command, args = common.mcp_stdio()
    return StdioServerParams(command=command, args=args, cwd=common.ROOT)


def run_library(work):
    print("=== AutoGen example ===")
    print(f"MCP command: {common.mcp_command_display()}")
    common.library_roundtrip(work)


async def run_mcp(work):
    try:
        from autogen_ext.tools.mcp import create_mcp_server_session, mcp_server_tools
    except ImportError as exc:
        print(
            "autogen-ext MCP adapters are not usable in this environment "
            f"({exc}). Install with: pip install \"autogen-ext[mcp]\" "
            "autogen-agentchat. Current autogen-ext MCP code targets the "
            "MCP Python SDK 1.x API (`pip install 'mcp>=1.19,<2'`). The "
            "Python library path already ran."
        )
        return False

    create_args, verify_args = common.create_and_verify_args(work)
    if os.path.exists(work["receipt"]):
        os.remove(work["receipt"])
    params = server_params()
    # Official pattern: share one session (create_mcp_server_session), list and
    # call tools. mcp_server_tools builds AutoGen adapters for --agent; that
    # step is optional here because AutoGen's schema converter rejects the
    # untyped `receipt` argument on verify_vow (use receipt_path instead).
    async with create_mcp_server_session(params) as session:
        await session.initialize()
        listed = await session.list_tools()
        common.require_botvow_tools([tool.name for tool in listed.tools])
        created = await session.call_tool("create_vow", create_args)
        print(common.text_from_mcp_result(created).strip() or created)
        verified = await session.call_tool("verify_vow", verify_args)
        text = common.text_from_mcp_result(verified)
        print(text.strip() or verified)
        if "VERIFY OK" not in text:
            raise SystemExit("MCP verify_vow did not return VERIFY OK")
        try:
            await mcp_server_tools(server_params=params, session=session)
            print("AutoGen: mcp_server_tools also built tool adapters.")
        except Exception as exc:
            print(
                "AutoGen: create_mcp_server_session listed and called "
                "create_vow and verify_vow (no LLM). mcp_server_tools could "
                "not build adapters because AutoGen's JSON-schema converter "
                f"does not accept the untyped `receipt` argument ({exc}). "
                "The --agent path can still call verify_vow with receipt_path "
                "if you wrap the tools yourself; the documented factory is "
                "left here as the official entry point."
            )
    print("AutoGen: MCP tools listed and called (no LLM).")
    return True


async def run_agent(work):
    if not common.found_llm_key():
        common.fail_without_llm_key("OPENAI_API_KEY")
    from autogen_agentchat.agents import AssistantAgent
    from autogen_ext.models.openai import OpenAIChatCompletionClient
    from autogen_ext.tools.mcp import StdioServerParams, mcp_server_tools

    create_args, _ = common.create_and_verify_args(work)
    try:
        tools = await mcp_server_tools(server_params())
    except Exception as exc:
        raise SystemExit(
            "AutoGen's mcp_server_tools could not wrap verify_vow "
            f"({exc}). This is a limitation of AutoGen's schema converter "
            "on the untyped `receipt` argument; the no-LLM path already "
            "called the tools through create_mcp_server_session."
        ) from exc
    agent = AssistantAgent(
        name="botvow_demo",
        model_client=OpenAIChatCompletionClient(model="gpt-4o-mini"),
        tools=tools,
    )
    result = await agent.run(
        task=(
            "Call create_vow with these arguments, then verify the receipt. "
            "Do not ask for or print private keys. "
            f"create_vow arguments: {create_args}"
        )
    )
    print(result.messages[-1] if getattr(result, "messages", None) else result)


async def main():
    with common.workspace() as work:
        run_library(work)
        await run_mcp(work)
        if common.want_agent():
            await run_agent(work)
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
