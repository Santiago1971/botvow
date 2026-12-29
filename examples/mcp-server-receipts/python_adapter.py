#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Thin adapter that records FastMCP tool calls as BotVow receipts.

Works with mcp.server.fastmcp.FastMCP when the official MCP Python SDK is
installed, and with a duck-typed stub that implements .tool(). The optional
mcp package is not required.
"""
from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
TOOLS = os.path.join(ROOT, "tools")
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

from mcp_middleware import BotVowMCP  # noqa: E402


def arguments_from_call(args, kwargs):
    """Normalise FastMCP kwargs or a single arguments dict."""
    if kwargs and not args:
        return dict(kwargs)
    if len(args) == 1 and isinstance(args[0], dict) and not kwargs:
        return dict(args[0])
    if not args and not kwargs:
        return {}
    out = {}
    if args and isinstance(args[0], dict):
        out.update(args[0])
    out.update(kwargs)
    return out


def wrap_handler(vow, tool_name, handler):
    """Return a handler that records the call, then runs the original."""

    def wrapped(*args, **kwargs):
        arguments = arguments_from_call(args, kwargs)

        def invoke(_recorded):
            if args or kwargs:
                try:
                    return handler(*args, **kwargs)
                except TypeError:
                    if arguments:
                        return handler(**arguments)
                    return handler(arguments)
            return handler()

        return vow.call(tool_name, arguments, invoke)

    wrapped.__name__ = getattr(handler, "__name__", tool_name)
    wrapped.__doc__ = getattr(handler, "__doc__", None)
    return wrapped


def record_tools(mcp, vow):
    """Patch mcp.tool so every registered FastMCP handler is recorded.

    Copy-paste:

        vow = BotVowMCP(["server.key.json"], peer_paths=["caller.pub.json"])
        record_tools(mcp, vow)
    """
    original = mcp.tool

    def tool(*dargs, **dkwargs):
        if len(dargs) == 1 and callable(dargs[0]) and not dkwargs:
            fn = dargs[0]
            name = getattr(fn, "__name__", "tool")
            return original(wrap_handler(vow, name, fn))
        decorator = original(*dargs, **dkwargs)

        def apply(fn):
            name = dkwargs.get("name")
            if not name and dargs and isinstance(dargs[0], str):
                name = dargs[0]
            name = name or getattr(fn, "__name__", "tool")
            return decorator(wrap_handler(vow, name, fn))

        return apply

    mcp.tool = tool
    mcp.botvow = vow
    return mcp


class StubFastMCP:
    """Minimal FastMCP stand-in used when the official mcp package is absent."""

    def __init__(self, name="botvow-demo"):
        self.name = name
        self.tools = {}

    def tool(self, *args, **kwargs):
        def deco(fn):
            tool_name = kwargs.get("name")
            if not tool_name and args and isinstance(args[0], str):
                tool_name = args[0]
            tool_name = tool_name or getattr(fn, "__name__", "tool")
            self.tools[tool_name] = fn
            return fn

        if args and callable(args[0]) and not kwargs:
            return deco(args[0])
        return deco


def make_fastmcp(name="catalog"):
    """Return a real FastMCP server when mcp is installed, else the stub."""
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError:
        return StubFastMCP(name), False
    return FastMCP(name), True


__all__ = [
    "BotVowMCP",
    "StubFastMCP",
    "arguments_from_call",
    "make_fastmcp",
    "record_tools",
    "wrap_handler",
]
