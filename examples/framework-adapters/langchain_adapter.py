#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Independent LangChain / LangGraph adapter. Not affiliated with LangChain.

Wrap a tool, a callable, or a ToolNode-style invoke. Receipts reuse
tools/mcp_middleware.py (botvow/0.3 hybrid co-signatures). langchain and
langgraph are not required.
"""
from __future__ import annotations

from typing import Any, Protocol

from common import BotVowMCP, arguments_from_call, canonical_result, record_handler, tool_name_of


class LangChainToolLike(Protocol):
    name: str
    description: str

    def invoke(self, input: Any = None, config: Any = None, **kwargs: Any) -> Any: ...


def wrap_tool(vow: BotVowMCP, tool: Any, name: str | None = None) -> Any:
    """Wrap a LangChain tool or a plain callable.

    Copy-paste:

        vow = BotVowMCP(["caller.key.json", "server.key.json"], out_path="receipt.json")
        search = wrap_tool(vow, search_catalog)
        result = search.invoke({"q": "mug"})
    """
    tool_name = name or tool_name_of(tool, "langchain_tool")
    if callable(tool) and not hasattr(tool, "invoke") and not hasattr(tool, "_run"):
        return record_handler(vow, tool_name, tool)

    class Wrapped:
        def __init__(self) -> None:
            self._tool = tool
            self.name = tool_name
            self.description = getattr(tool, "description", "")

        def invoke(self, input: Any = None, config: Any = None, **kwargs: Any) -> Any:
            arguments = arguments_from_call((input,) if input is not None else (), kwargs)

            def handler(_recorded: Any) -> Any:
                if hasattr(self._tool, "invoke"):
                    try:
                        result = self._tool.invoke(input, config=config, **kwargs)
                    except TypeError:
                        result = self._tool.invoke(input)
                elif hasattr(self._tool, "_run"):
                    result = self._tool._run(**arguments) if arguments else self._tool._run()
                else:
                    result = self._tool(input)
                return canonical_result(result)

            return vow.call(tool_name, arguments, handler)

        def _run(self, *args: Any, **kwargs: Any) -> Any:
            return self.invoke(arguments_from_call(args, kwargs))

        def __call__(self, *args: Any, **kwargs: Any) -> Any:
            return self.invoke(arguments_from_call(args, kwargs))

    return Wrapped()


def wrap_tools(vow: BotVowMCP, tools: list[Any]) -> list[Any]:
    """Wrap every tool before handing the list to a LangGraph ToolNode."""
    return [wrap_tool(vow, tool) for tool in tools]


def wrap_tool_node(vow: BotVowMCP, node: Any, name: str = "tool_node") -> Any:
    """Wrap a LangGraph ToolNode.invoke / ainvoke-style object."""

    class WrappedNode:
        def invoke(self, state: Any, config: Any = None, **kwargs: Any) -> Any:
            arguments = arguments_from_call((state,), kwargs)

            def handler(_recorded: Any) -> Any:
                if hasattr(node, "invoke"):
                    try:
                        result = node.invoke(state, config=config, **kwargs)
                    except TypeError:
                        result = node.invoke(state)
                else:
                    result = node(state)
                return canonical_result(result)

            return vow.call(name, arguments, handler)

        def __call__(self, state: Any) -> Any:
            return self.invoke(state)

    return WrappedNode()


class StubLangChainTool:
    """Duck-typed LangChain tool used when langchain is not installed."""

    def __init__(self, name: str, fn: Any, description: str = "") -> None:
        self.name = name
        self.description = description
        self._fn = fn

    def invoke(self, input: Any = None, config: Any = None, **kwargs: Any) -> Any:
        arguments = arguments_from_call((input,) if input is not None else (), kwargs)
        return self._fn(**arguments) if arguments else self._fn()

    def _run(self, **kwargs: Any) -> Any:
        return self._fn(**kwargs)


class StubToolNode:
    """Duck-typed LangGraph ToolNode used when langgraph is not installed."""

    def __init__(self, tools: list[Any]) -> None:
        self.tools = list(tools)

    def invoke(self, state: Any, config: Any = None, **kwargs: Any) -> Any:
        calls: list[Any] = []
        if isinstance(state, dict):
            calls = state.get("tool_calls") or state.get("calls") or []
        results = []
        by_name = {tool_name_of(t): t for t in self.tools}
        for call in calls:
            name = call.get("name")
            args = call.get("args") or call.get("arguments") or {}
            tool = by_name[name]
            results.append({"name": name, "result": tool.invoke(args)})
        return {"results": results}


__all__ = [
    "BotVowMCP",
    "StubLangChainTool",
    "StubToolNode",
    "wrap_tool",
    "wrap_tool_node",
    "wrap_tools",
]
