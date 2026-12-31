#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0
"""Start BotVow MCP, create_vow a sample tool call, save the receipt, verify_vow."""
from __future__ import annotations
import hashlib, json, os, shutil, subprocess, sys, tempfile

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out", "receipt.json")
PAYLOAD = b'{"tool":"search_catalog","arguments":{"q":"mug"}}'

def botvow_argv(*args):
    if shutil.which("botvow"):
        return ["botvow", *args]
    if shutil.which("uvx"):
        return ["uvx", "botvow", *args]
    raise SystemExit("need `botvow` or `uvx` on PATH (docs/mcp-clients.md)")

class Mcp:
    def __init__(self):
        self.proc = subprocess.Popen(botvow_argv("mcp"), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.n = 0
        self.req("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "botvow-mcp-ci", "version": "0"}})
        self._write({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _write(self, msg):
        self.proc.stdin.write((json.dumps(msg, separators=(",", ":")) + "\n").encode()); self.proc.stdin.flush()

    def req(self, method, params=None):
        self.n += 1
        msg = {"jsonrpc": "2.0", "id": self.n, "method": method}
        if params is not None:
            msg["params"] = params
        self._write(msg)
        raw = self.proc.stdout.readline()
        if not raw:
            raise SystemExit("MCP server closed stdout\n" + self.proc.stderr.read().decode("utf-8", "replace"))
        reply = json.loads(raw)
        if "error" in reply:
            raise SystemExit(json.dumps(reply["error"]))
        return reply

    def tool(self, name, arguments):
        result = self.req("tools/call", {"name": name, "arguments": arguments}).get("result") or {}
        text = "".join(i.get("text", "") for i in result.get("content") or [] if isinstance(i, dict))
        if result.get("isError") or "VERIFY OK" not in text:
            raise SystemExit(text or f"{name} failed")
        return text

    def close(self):
        if self.proc.stdin:
            self.proc.stdin.close()
        self.proc.terminate(); self.proc.wait(timeout=5)

def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="botvow-mcp-ci-")
    try:
        keys = [os.path.join(tmp, "caller.key.json"), os.path.join(tmp, "server.key.json")]
        subprocess.check_call(botvow_argv("keygen", "--pq", "--name", "Caller Demo Bot (fictional)", "--out", keys[0]))
        subprocess.check_call(botvow_argv("keygen", "--pq", "--name", "MCP Server Demo (fictional)", "--out", keys[1]))
        mcp = Mcp()
        try:
            print(mcp.tool("create_vow", {"key_paths": keys, "payload_sha256": hashlib.sha256(PAYLOAD).hexdigest(),
                "summary": "Caller Demo Bot recorded MCP tool search_catalog.", "purpose": "mcp-tool-call", "out_path": OUT}))
            print(mcp.tool("verify_vow", {"receipt_path": OUT}))
        finally:
            mcp.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return 0

if __name__ == "__main__":
    sys.exit(main())
