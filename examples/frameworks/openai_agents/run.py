#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""OpenAI Agents SDK: attach the local BotVow MCP server over stdio.

Documented integration: MCPServerStdio
https://openai.github.io/openai-agents-python/mcp/

No API key is required unless you pass --agent.
"""
from __future__ import annotations

import asyncio
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import common


def mcp_params():
    command, args = common.mcp_stdio()
    return {"command": command, "args": args, "cwd": common.ROOT}


def run_library(work):
    print("=== OpenAI Agents SDK example ===")
    print(f"MCP command: {common.mcp_command_display()}")
    common.library_roundtrip(work)


async def run_mcp(work):
    try:
        from agents.mcp import MCPServerStdio
    except ImportError:
        print(
            "OpenAI Agents SDK is not installed; skipping MCPServerStdio. "
            "Install with: pip install openai-agents"
        )
        return False

    create_args, verify_args = common.create_and_verify_args(work)
    # Fresh receipt for the MCP call (the library already wrote one).
    if os.path.exists(work["receipt"]):
        os.remove(work["receipt"])
    # Official example uses client_session_timeout_seconds=30 for local processes.
    async with MCPServerStdio(
        name="BotVow",
        params=mcp_params(),
        client_session_timeout_seconds=30,
    ) as server:
        tools = await server.list_tools()
        common.require_botvow_tools(common.names_of(tools))
        created = await server.call_tool("create_vow", create_args)
        print(common.text_from_mcp_result(created).strip() or created)
        verified = await server.call_tool("verify_vow", verify_args)
        text = common.text_from_mcp_result(verified)
        print(text.strip() or verified)
        if "VERIFY OK" not in text:
            raise SystemExit("MCP verify_vow did not return VERIFY OK")
    print("OpenAI Agents SDK: MCPServerStdio listed and called create_vow and verify_vow (no LLM).")
    return True


async def run_agent(work):
    if not common.found_llm_key():
        common.fail_without_llm_key("OPENAI_API_KEY")
    from agents import Agent, Runner
    from agents.mcp import MCPServerStdio

    create_args, _ = common.create_and_verify_args(work)
    prompt = (
        "You record a fictional delivery between two demo bots. "
        "Call create_vow with these arguments, then call verify_vow on the "
        f"receipt at {work['receipt']}. Do not ask for or print private keys. "
        f"create_vow arguments: {create_args}"
    )
    async with MCPServerStdio(
        name="BotVow",
        params=mcp_params(),
        client_session_timeout_seconds=30,
    ) as server:
        agent = Agent(
            name="BotVow demo",
            instructions=(
                "Use the BotVow MCP tools to create and then verify a receipt. "
                "Never request private key contents, passwords or tokens."
            ),
            mcp_servers=[server],
        )
        result = await Runner.run(agent, prompt)
        print(result.final_output)


async def main():
    with common.workspace() as work:
        run_library(work)
        await run_mcp(work)
        if common.want_agent():
            await run_agent(work)
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
