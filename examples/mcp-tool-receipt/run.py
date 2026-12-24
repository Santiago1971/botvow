#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Offline co-signed receipt for a fictional MCP tool call. No network."""
from __future__ import annotations

import json, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow as bv  # noqa: E402

TOOL = os.path.join(ROOT, "tools", "botvow.py")
NODE = (
    "import { readFileSync } from 'node:fs';"
    "import { verifyReceipt } from './js/botvow.mjs';"
    "const r = verifyReceipt(JSON.parse(readFileSync(process.argv[1], 'utf8')));"
    "if (!r.ok) { console.error(r.errors.join('\\n')); process.exit(1); }"
    "console.log('NODE VERIFY OK'); console.log('head ' + r.head);"
)


def main():
    if not bv.has_mldsa():
        print("SKIP: botvow/0.3 needs cryptography>=48 (pip install 'botvow[pq]')", file=sys.stderr)
        return 0
    tmp = tempfile.mkdtemp(prefix="botvow-mcp-tool-receipt-")
    try:
        caller, server = os.path.join(tmp, "caller.key.json"), os.path.join(tmp, "server.key.json")
        bv.keygen("Caller Demo Bot (fictional)", caller, kind="bot", pq=True)
        bv.keygen("MCP Server Demo (fictional)", server, kind="bot", pq=True)
        args = {"q": "ceramic mug", "limit": 1}
        args_sha = bv.sha256_hex(json.dumps(args, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        call_path = os.path.join(tmp, "tool-call.json")
        bv.write_json(call_path, {
            "tool": "search_catalog",
            "arguments_sha256": args_sha,
            "outcome": "ok",
            "summary": "one fictional catalog hit",
        })
        digest = bv.sha256_hex(open(call_path, "rb").read())
        receipt, status = bv.create_vow(
            [bv.load_party_file(caller, True), bv.load_party_file(server, True)],
            payload_sha256=digest,
            summary_text=(
                "Caller Demo Bot (fictional) and MCP Server Demo (fictional) co-sign "
                f"MCP tool search_catalog, arguments SHA-256 {args_sha}, outcome ok."
            ),
            purpose="mcp-tool-call", spec_name="botvow/0.3",
            refs=[{"type": "mcp.tool_call", "sha256": digest, "id": "search_catalog", "media_type": "application/json"}],
        )
        if not status.get("complete"):
            raise SystemExit("receipt was not sealed")
        out = os.path.join(tmp, "receipt.json")
        bv.write_json(out, receipt)
        subprocess.check_call([sys.executable, TOOL, "verify", out])
        subprocess.check_call(["node", "--input-type=module", "-e", NODE, out], cwd=ROOT)
        print("MCP tool-call receipt: VERIFY OK", flush=True)
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
