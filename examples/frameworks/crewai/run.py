#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""CrewAI: attach the local BotVow MCP server over stdio.

Documented integration (no-LLM path): MCPServerAdapter with StdioServerParameters
https://docs.crewai.com/en/mcp/stdio

The --agent path also shows the recommended mcps= DSL with MCPServerStdio:
https://docs.crewai.com/en/mcp/overview

No API key is required unless you pass --agent.
"""
from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import common


def server_params():
    from mcp import StdioServerParameters

    command, args = common.mcp_stdio()
    return StdioServerParameters(command=command, args=args, cwd=common.ROOT, env=os.environ.copy())


def run_library(work):
    print("=== CrewAI example ===")
    print(f"MCP command: {common.mcp_command_display()}")
    common.library_roundtrip(work)


def _call_crew_tool(tool, arguments):
    # CrewAI tools typically expose run() or invoke(); try those, then _run.
    if hasattr(tool, "invoke"):
        return tool.invoke(arguments)
    if hasattr(tool, "run"):
        try:
            return tool.run(**arguments)
        except TypeError:
            return tool.run(arguments)
    if hasattr(tool, "_run"):
        return tool._run(**arguments)
    raise TypeError(f"Do not know how to call tool {common.tool_name(tool)}")


def adapter_imports_ok():
    """MCPServerAdapter needs mcpadapt, which currently imports mcp 1.x symbols."""
    try:
        from mcp import StdioServerParameters  # noqa: F401
        from mcpadapt.core import MCPAdapt  # noqa: F401
        from mcpadapt.crewai_adapter import CrewAIAdapter  # noqa: F401
        from crewai_tools import MCPServerAdapter  # noqa: F401
        return True
    except ImportError as exc:
        print(
            "CrewAI MCPServerAdapter is not usable in this environment "
            f"({exc}). The documented adapter is in crewai-tools[mcp] and "
            "depends on mcpadapt, which (as of this example) imports MCP "
            "Python SDK 1.x names. The Python library path already ran. "
            "The --agent path uses the documented mcps= DSL instead."
        )
        return False


def run_mcp(work):
    if not adapter_imports_ok():
        return False
    from crewai_tools import MCPServerAdapter

    create_args, verify_args = common.create_and_verify_args(work)
    if os.path.exists(work["receipt"]):
        os.remove(work["receipt"])
    with MCPServerAdapter(server_params()) as tools:
        common.require_botvow_tools(common.names_of(tools))
        created = _call_crew_tool(common.pick_tool(tools, "create_vow"), create_args)
        print(common.text_from_mcp_result(created).strip() or created)
        verified = _call_crew_tool(common.pick_tool(tools, "verify_vow"), verify_args)
        text = common.text_from_mcp_result(verified)
        print(text.strip() or verified)
        if "VERIFY OK" not in text:
            raise SystemExit("MCP verify_vow did not return VERIFY OK")
    print("CrewAI: MCPServerAdapter listed and called create_vow and verify_vow (no LLM).")
    return True


def run_agent(work):
    if not common.found_llm_key():
        common.fail_without_llm_key("OPENAI_API_KEY")
    from crewai import Agent, Crew, Process, Task
    from crewai.mcp import MCPServerStdio

    command, args = common.mcp_stdio()
    create_args, _ = common.create_and_verify_args(work)
    agent = Agent(
        role="Receipt clerk",
        goal="Create and verify a fictional BotVow receipt with the MCP tools.",
        backstory="A demo agent that only uses BotVow tools and never handles private key contents.",
        mcps=[
            MCPServerStdio(
                command=command,
                args=args,
                env=os.environ.copy(),
            )
        ],
        verbose=False,
    )
    task = Task(
        description=(
            "Call create_vow with these arguments, then verify the receipt. "
            "Do not ask for or print private keys. "
            f"create_vow arguments: {create_args}"
        ),
        expected_output="VERIFY OK and the receipt head hash.",
        agent=agent,
    )
    crew = Crew(agents=[agent], tasks=[task], process=Process.sequential, verbose=False)
    result = crew.kickoff()
    print(result)


def main():
    with common.workspace() as work:
        run_library(work)
        run_mcp(work)
        if common.want_agent():
            run_agent(work)
    return 0


if __name__ == "__main__":
    sys.exit(main())
