#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Record one FastMCP-style tool call as a co-signed BotVow receipt.

The adapter wraps FastMCP-style .tool() registration. This runner uses a
duck-typed stub so it works when the optional mcp package is not installed.
Keys are generated in a temporary directory and deleted on exit. Never
commit a .key.json file.
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, HERE)

import botvow as bv  # noqa: E402
from mcp_middleware import BotVowMCP  # noqa: E402
from python_adapter import StubFastMCP, record_tools  # noqa: E402


def main():
    if not bv.has_mldsa():
        raise SystemExit("botvow/0.3 needs cryptography>=48 (pip install 'botvow[pq]')")

    tmp = tempfile.mkdtemp(prefix="botvow-mcp-sdk-")
    try:
        caller = os.path.join(tmp, "caller.key.json")
        server = os.path.join(tmp, "server.key.json")
        receipt_path = os.path.join(tmp, "receipt.json")
        bv.keygen("Caller Demo Bot (fictional)", caller, pq=True)
        bv.keygen("MCP Server Demo (fictional)", server, pq=True)

        mcp = StubFastMCP("catalog")
        vow = BotVowMCP([caller, server], out_path=receipt_path)
        record_tools(mcp, vow)

        @mcp.tool()
        def search_catalog(q: str, limit: int = 1) -> dict:
            return {"hits": 1, "q": q, "limit": limit}

        result = search_catalog(q="mug", limit=1)
        if result != {"hits": 1, "q": "mug", "limit": 1}:
            raise SystemExit("tool result mismatch: %r" % (result,))
        errs = bv.verify(vow.last_receipt)
        if errs:
            raise SystemExit("REJECTED: " + "; ".join(errs))
        print("Python MCP SDK example (FastMCP adapter)")
        print("VERIFY OK")
        print("head", vow.last_receipt[-1]["entry_hash"])
        print("MCP server receipts example: VERIFY OK")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
