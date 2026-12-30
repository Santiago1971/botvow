#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Independent OpenAI Agents SDK adapter. Not affiliated with OpenAI.

Wrap a @function_tool handler, a FunctionTool-like object, or a tool hook.
Receipts reuse tools/mcp_middleware.py. The openai-agents package is not
required.
"""
from __future__ import annotations

import inspect
import json
from typing import Any, Protocol

from common import BotVowMCP, arguments_from_call, canonical_result, record_handler, tool_name_of


class FunctionToolLike(Protocol):
    name: str

    async def on_invoke_tool(self, ctx: Any, input_json: Any) -> Any: ...


def wrap_function_tool(vow: BotVowMCP, tool: Any, name: str | None = None) -> Any:
    """Wrap a function or a FunctionTool with on_invoke_tool.

    Copy-paste:

        vow = BotVowMCP(["caller.key.json", "server.key.json"], out_path="receipt.json")
        search = wrap_function_tool(vow, search_catalog)
        result = search(q="mug")
    """
    tool_name = name or tool_name_of(tool, "function_tool")
    if hasattr(tool, "on_invoke_tool"):
        original = tool.on_invoke_tool
        original_call = tool.__call__ if callable(tool) else None

        async def on_invoke_tool(ctx: Any, input_json: Any) -> Any:
            arguments = arguments_from_call((input_json,), {})
            result = original(ctx, input_json)
            if inspect.isawaitable(result):
                result = await result
            recorded = canonical_result(result)
            vow.call(tool_name, arguments, lambda _a: recorded)
            return result

        def wrapped_call(*args: Any, **kwargs: Any) -> Any:
            arguments = arguments_from_call(args, kwargs)
            result = original_call(*args, **kwargs) if original_call else original(None, arguments)
            if inspect.isawaitable(result):
                raise TypeError("await the FunctionTool on_invoke_tool for async handlers")
            recorded = canonical_result(result)
            vow.call(tool_name, arguments, lambda _a: recorded)
            return result

        tool.on_invoke_tool = on_invoke_tool
        if original_call:
            tool.__call__ = wrapped_call
        tool.botvow = vow
        return tool

    if inspect.iscoroutinefunction(tool):
        async def wrapped(*args: Any, **kwargs: Any) -> Any:
            arguments = arguments_from_call(args, kwargs)
            result = tool(*args, **kwargs)
            if inspect.isawaitable(result):
                result = await result
            recorded = canonical_result(result)
            vow.call(tool_name, arguments, lambda _a: recorded)
            return result

        wrapped.__name__ = getattr(tool, "__name__", tool_name)
        wrapped.__doc__ = getattr(tool, "__doc__", None)
        return wrapped

    return record_handler(vow, tool_name, tool)


def recorded_function_tool(vow: BotVowMCP, name: str | None = None) -> Any:
    """Decorator: @recorded_function_tool(vow) above a tool function."""

    def decorator(fn: Any) -> Any:
        return wrap_function_tool(vow, fn, name=name or getattr(fn, "__name__", None))

    return decorator


class BotVowToolHooks:
    """Duck-typed run hooks. on_tool_end records hashes of args and result.

    Prefer wrap_function_tool so the receipt is written even if a hook is skipped.
    """

    def __init__(self, vow: BotVowMCP) -> None:
        self.vow = vow
        self._pending: dict[int, str] = {}

    async def on_tool_start(self, context: Any, agent: Any, tool: Any) -> None:
        name = tool_name_of(tool, "function_tool")
        self._pending[id(tool)] = name

    async def on_tool_end(self, context: Any, agent: Any, tool: Any, result: Any) -> None:
        name = self._pending.pop(id(tool), tool_name_of(tool, "function_tool"))
        arguments = {}
        if context is not None:
            raw = getattr(context, "tool_arguments", None) or getattr(context, "arguments", None)
            if raw is not None:
                arguments = arguments_from_call((raw,), {})
        recorded = canonical_result(result)
        self.vow.call(name, arguments, lambda _a: recorded)


class StubFunctionTool:
    """Duck-typed OpenAI Agents FunctionTool used when openai-agents is absent."""

    def __init__(self, name: str, fn: Any) -> None:
        self.name = name
        self._fn = fn

    async def on_invoke_tool(self, ctx: Any, input_json: Any) -> Any:
        if isinstance(input_json, str):
            args = json.loads(input_json) if input_json.strip() else {}
        elif isinstance(input_json, dict):
            args = input_json
        else:
            args = {}
        result = self._fn(**args) if isinstance(args, dict) else self._fn(args)
        if inspect.isawaitable(result):
            result = await result
        return result

    def __call__(self, **kwargs: Any) -> Any:
        return self._fn(**kwargs)


__all__ = [
    "BotVowMCP",
    "BotVowToolHooks",
    "StubFunctionTool",
    "recorded_function_tool",
    "wrap_function_tool",
]
