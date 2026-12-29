#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Independent CrewAI adapter. Not affiliated with CrewAI.

Wrap a BaseTool-style object (_run / run) or a task delegation callable.
Receipts reuse tools/mcp_middleware.py. The crewai package is not required.
"""
from __future__ import annotations

from common import BotVowMCP, arguments_from_call, canonical_result, record_handler, tool_name_of


def wrap_tool(vow, tool, name=None):
    """Wrap a CrewAI BaseTool (or duck-typed stand-in).

    Copy-paste:

        vow = BotVowMCP(["caller.key.json", "server.key.json"], out_path="receipt.json")
        search = wrap_tool(vow, SearchCatalogTool())
        result = search.run(q="mug")
    """
    tool_name = name or tool_name_of(tool, "crewai_tool")

    class Wrapped:
        def __init__(self):
            self._tool = tool
            self.name = tool_name
            self.description = getattr(tool, "description", "")

        def _run(self, *args, **kwargs):
            arguments = arguments_from_call(args, kwargs)

            def handler(_recorded):
                if hasattr(self._tool, "_run"):
                    result = self._tool._run(*args, **kwargs)
                elif hasattr(self._tool, "run"):
                    result = self._tool.run(*args, **kwargs)
                else:
                    result = self._tool(*args, **kwargs)
                return canonical_result(result)

            return vow.call(tool_name, arguments, handler)

        def run(self, *args, **kwargs):
            return self._run(*args, **kwargs)

        def __call__(self, *args, **kwargs):
            return self._run(*args, **kwargs)

    return Wrapped()


def wrap_task(vow, task_name, handler):
    """Record a CrewAI task delegation as a co-signed receipt."""
    return record_handler(vow, task_name, handler)


class StubCrewTool:
    """Duck-typed CrewAI BaseTool used when crewai is not installed."""

    def __init__(self, name, fn, description=""):
        self.name = name
        self.description = description
        self._fn = fn

    def _run(self, *args, **kwargs):
        arguments = arguments_from_call(args, kwargs)
        return self._fn(**arguments) if arguments else self._fn()

    def run(self, *args, **kwargs):
        return self._run(*args, **kwargs)


__all__ = [
    "BotVowMCP",
    "StubCrewTool",
    "wrap_task",
    "wrap_tool",
]
