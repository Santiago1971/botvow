#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Shared helpers for the independent framework adapters.

These adapters reuse tools/mcp_middleware.py. They do not import LangChain,
LangGraph, the OpenAI Agents SDK, or CrewAI. No affiliation or endorsement
by those projects is implied.
"""
from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
TOOLS = os.path.join(ROOT, "tools")
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

from mcp_middleware import BotVowMCP  # noqa: E402


def arguments_from_call(args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
    """Normalise a single arguments dict, kwargs, or mixed tool input."""
    if kwargs and not args:
        return _as_dict(dict(kwargs))
    if len(args) == 1 and not kwargs:
        return _as_arguments(args[0])
    if not args and not kwargs:
        return {}
    out = {}
    if args:
        first = _as_arguments(args[0])
        out.update(first)
        if len(args) > 1:
            out["_args"] = [_jsonable(a) for a in args[1:]]
    out.update(kwargs)
    return _as_dict(out)


def _as_arguments(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, dict):
        return _as_dict(dict(value))
    if isinstance(value, str):
        text = value.strip()
        if text.startswith("{") or text.startswith("["):
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                return {"input": value}
            if isinstance(parsed, dict):
                return _as_dict(parsed)
            return {"input": parsed}
        return {"input": value}
    return {"input": _jsonable(value)}


def _as_dict(value: Any) -> dict[str, Any]:
    converted = _jsonable(value)
    if isinstance(converted, dict):
        return converted
    return {"input": converted}


def _jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, bool)):
        return value
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if hasattr(value, "model_dump"):
        return _jsonable(value.model_dump())
    if hasattr(value, "dict") and callable(value.dict):
        try:
            return _jsonable(value.dict())
        except TypeError:
            pass
    return str(value)


def canonical_result(value: Any) -> Any:
    """JSON-serializable result for hashing. Raw values are not stored."""
    if value is None or isinstance(value, (str, int, bool)):
        return value
    if isinstance(value, (dict, list, tuple)):
        return _jsonable(value)
    if hasattr(value, "model_dump"):
        return _jsonable(value.model_dump())
    if hasattr(value, "content"):
        content = value.content
        if isinstance(content, (dict, list, str, int, bool)) or content is None:
            return canonical_result(content)
    return {"result": str(value)}


def record_handler(vow: BotVowMCP, tool_name: str, handler: Callable[..., Any]) -> Callable[..., Any]:
    """Return a handler that records the call through BotVowMCP, then runs."""

    def wrapped(*args: Any, **kwargs: Any) -> Any:
        arguments = arguments_from_call(args, kwargs)

        def invoke(_recorded: Any) -> Any:
            if args or kwargs:
                try:
                    result = handler(*args, **kwargs)
                except TypeError:
                    if arguments:
                        result = handler(**arguments)
                    else:
                        result = handler(arguments)
            else:
                result = handler()
            return canonical_result(result)

        recorded = vow.call(tool_name, arguments, invoke)
        return recorded

    wrapped.__name__ = getattr(handler, "__name__", tool_name)
    wrapped.__doc__ = getattr(handler, "__doc__", None)
    return wrapped


def tool_name_of(tool: object, fallback: str = "tool") -> str:
    name = getattr(tool, "name", None)
    if isinstance(name, str) and name.strip():
        return name
    return getattr(tool, "__name__", fallback)


__all__ = [
    "BotVowMCP",
    "arguments_from_call",
    "canonical_result",
    "record_handler",
    "tool_name_of",
]
