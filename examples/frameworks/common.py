#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Shared helpers for the framework examples.

Private keys are written only under a temporary directory and deleted on
exit. Never commit a .key.json file. Demo parties are fictional.
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
from contextlib import contextmanager

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow as bv  # noqa: E402

PAYLOAD = os.path.join(ROOT, "examples", "two-agents", "inspection-report.txt")
SUMMARY = (
    "Buyer Demo Bot delivered the fictional inspection report to "
    "Shop Demo Bot."
)
PURPOSE = "delivery"

# Typical env vars used by the four frameworks' official quickstarts.
LLM_KEY_ENV = ("OPENAI_API_KEY", "ANTHROPIC_API_KEY")


def mcp_stdio():
    """Return (command, args) for the local BotVow MCP server.

    The published command is ``uvx botvow`` (see AGENTS.md). These examples
    default to this clone's ``tools/mcp_server.py`` so they run without a
    PyPI download. Set BOTVOW_MCP=uvx to use ``uvx botvow`` instead, or
    BOTVOW_MCP=botvow-mcp for an installed console script.
    """
    mode = os.environ.get("BOTVOW_MCP", "local").strip().lower()
    if mode == "uvx":
        uvx = shutil.which("uvx")
        if not uvx:
            raise SystemExit("BOTVOW_MCP=uvx is set, but uvx is not on PATH.")
        return uvx, ["botvow"]
    if mode in {"botvow-mcp", "installed"}:
        exe = shutil.which("botvow-mcp")
        if not exe:
            raise SystemExit("botvow-mcp is not on PATH; pip install botvow")
        return exe, []
    return sys.executable, [os.path.join(ROOT, "tools", "mcp_server.py")]


def mcp_command_display():
    command, args = mcp_stdio()
    return " ".join([command, *args])


@contextmanager
def workspace():
    tmp = tempfile.mkdtemp(prefix="botvow-framework-")
    try:
        buyer = os.path.join(tmp, "buyer.key.json")
        shop = os.path.join(tmp, "shop.key.json")
        bv.keygen("Buyer Demo Bot (fictional)", buyer)
        bv.keygen("Shop Demo Bot (fictional)", shop)
        yield {
            "tmp": tmp,
            "buyer": buyer,
            "shop": shop,
            "payload": PAYLOAD,
            "receipt": os.path.join(tmp, "receipt.json"),
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def library_roundtrip(work):
    """Create and verify a receipt with the BotVow Python library. No LLM."""
    keys = [
        bv.load_party_file(work["buyer"], need_private=True),
        bv.load_party_file(work["shop"], need_private=True),
    ]
    digest = bv.payload_sha256_from(path=work["payload"])
    receipt, status = bv.create_vow(
        keys,
        payload_sha256=digest,
        summary_text=SUMMARY,
        purpose=PURPOSE,
    )
    # Write through the library helper, then refuse if a private key leaked.
    bv.write_json(work["receipt"], receipt)
    with open(work["receipt"], encoding="utf-8") as fh:
        text = fh.read()
    if "privkey" in text or "pq_privkey" in text:
        raise SystemExit("ERROR: private key field present in the receipt")
    with open(work["payload"], encoding="utf-8") as fh:
        payload = fh.read().strip()
    if payload and payload in text:
        raise SystemExit("ERROR: raw payload leaked into the receipt")
    errors = bv.verify(receipt)
    if errors or not status.get("complete"):
        print("REJECTED")
        for err in errors or status.get("errors") or ["receipt is incomplete"]:
            print(f" - {err}")
        raise SystemExit(1)
    head = receipt[-1]["entry_hash"]
    print("Python library: create_vow + verify_vow")
    print("VERIFY OK")
    print(f"head {head}")
    print("receipt written under a temporary directory (deleted on exit)")
    return receipt, head


def create_and_verify_args(work):
    """Arguments for the MCP tools. Paths only — never key material."""
    create = {
        "key_paths": [work["buyer"], work["shop"]],
        "payload_path": work["payload"],
        "summary": SUMMARY,
        "purpose": PURPOSE,
        "out_path": work["receipt"],
    }
    verify = {"receipt_path": work["receipt"]}
    return create, verify


def want_agent():
    return "--agent" in sys.argv[1:]


def found_llm_key():
    return [name for name in LLM_KEY_ENV if os.environ.get(name)]


def fail_without_llm_key(needed="OPENAI_API_KEY"):
    looked = []
    for name in [needed, *LLM_KEY_ENV]:
        for part in name.replace(",", " ").split():
            if part not in looked:
                looked.append(part)
    print(
        "The agent loop was requested (--agent) but no LLM API key is set "
        f"(looked for {', '.join(looked)}).",
        file=sys.stderr,
    )
    print(
        "The library receipt, and the MCP listing or tool calls if the "
        "framework is installed, already ran without a key. Install the "
        "framework, set the key in the environment if you want the agent "
        "loop, and do not put a key in the repository or on the command line.",
        file=sys.stderr,
    )
    raise SystemExit(2)


def tool_name(tool):
    name = getattr(tool, "name", None)
    if name:
        return name
    if isinstance(tool, dict):
        return tool.get("name") or tool.get("name", "")
    return str(tool)


def names_of(tools):
    return [tool_name(t) for t in tools]


def require_botvow_tools(names):
    # LangChain MCPConfig may prefix tools with the server key (botvow_create_vow).
    def has(expected):
        return any(
            n == expected or n.endswith("_" + expected) or n.endswith("." + expected)
            for n in names
        )

    missing = [n for n in ("create_vow", "verify_vow") if not has(n)]
    if missing:
        raise SystemExit(f"MCP server did not advertise {missing}; got {names}")
    print(f"MCP tools: {names}")


def pick_tool(tools, expected):
    for tool in tools:
        name = tool_name(tool)
        if name == expected or name.endswith("_" + expected) or name.endswith("." + expected):
            return tool
    raise KeyError(expected)


def text_from_mcp_result(result):
    """Best-effort text from an MCP or adapter tool result."""
    if result is None:
        return ""
    if isinstance(result, str):
        return result
    if isinstance(result, dict):
        if "content" in result:
            parts = []
            content = result["content"]
            if isinstance(content, list):
                for item in content:
                    if isinstance(item, dict) and "text" in item:
                        parts.append(item["text"])
                    elif getattr(item, "text", None) is not None:
                        parts.append(item.text)
                    else:
                        parts.append(str(item))
            else:
                parts.append(str(content))
            return "\n".join(parts)
        return str(result)
    content = getattr(result, "content", None)
    if content is not None:
        return text_from_mcp_result({"content": content} if not isinstance(content, str) else content)
    return str(result)
