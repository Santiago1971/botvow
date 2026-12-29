#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Two fictional agents exchange an A2A JSON-RPC task on loopback HTTP.

The receiving agent verifies the BotVow receipt offline before accepting the
result. A tampered receipt is rejected. Keys are generated in a temporary
directory and deleted on exit. Never commit a .key.json file.

This is an independent open-source example of the public A2A JSON-RPC pattern.
It is not affiliated with or endorsed by Google or the Linux Foundation.

profile="auto": botvow/0.3 when ML-DSA-87 is available, otherwise botvow/0.1.
The server binds 127.0.0.1 on an ephemeral port. No paid API keys.
"""
from __future__ import annotations

import copy
import json
import os
import shutil
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow as bv  # noqa: E402
from mcp_middleware import BotVowMCP  # noqa: E402

RECEIPT_KEY = "https://botvow.org/a2a/receipt"
TASK_ID = "task-a2a-receipts-1"
NON_AFFILIATION = (
    "Independent open-source example of the public A2A JSON-RPC pattern. "
    "Not affiliated with or endorsed by Google or the Linux Foundation."
)


def say(text):
    print(text, flush=True)


def choose_profile():
    return "auto"


def rpc(url, payload):
    body = json.dumps(payload).encode("utf-8")
    req = Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            raise RuntimeError(f"HTTP {exc.code}: {raw}") from None
    except URLError as exc:
        raise RuntimeError(f"loopback request failed: {exc.reason}") from None


def verify_receipt(receipt):
    errors = bv.verify(receipt)
    return not errors, errors


class AgentB:
    """Receiving agent: verify the inbound receipt, then return a signed result."""

    def __init__(self, work):
        self.work = work
        self.profile = choose_profile()
        os.makedirs(work, exist_ok=True)
        self.out_path = os.path.join(work, "result.json")
        self.vow = BotVowMCP(out_path=self.out_path, profile=self.profile)

    def handle_task(self, params):
        metadata = params.get("metadata") if isinstance(params.get("metadata"), dict) else {}
        inbound = metadata.get(RECEIPT_KEY)
        if inbound is None:
            return None, "missing BotVow receipt on the A2A task"
        ok, errors = verify_receipt(inbound)
        if not ok:
            return None, "inbound receipt REJECTED: " + "; ".join(errors)
        result_text = "Agent B Demo (fictional) completed the catalogue lookup for a ceramic mug."
        self.vow.call(
            "lookup_item",
            {"sku": "mug-demo"},
            lambda args: {"sku": args["sku"], "available": True, "note": result_text},
        )
        outbound = bv.load_json(self.vow.out_path)
        ok, errors = verify_receipt(outbound)
        if not ok:
            return None, "result receipt REJECTED: " + "; ".join(errors)
        task = {
            "id": params.get("id") or TASK_ID,
            "status": {"state": "completed"},
            "artifacts": [
                {
                    "name": "lookup-result",
                    "parts": [{"type": "text", "text": result_text}],
                    "metadata": {RECEIPT_KEY: outbound},
                }
            ],
            "metadata": {RECEIPT_KEY: outbound, "botvow.spec": self.vow.spec},
        }
        return task, None


def make_handler(agent):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length)
            try:
                req = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError:
                self._write(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
                return
            req_id = req.get("id")
            method = req.get("method")
            if method not in ("tasks/send", "message/send"):
                self._write(200, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}})
                return
            params = req.get("params") if isinstance(req.get("params"), dict) else {}
            task, err = agent.handle_task(params)
            if err:
                self._write(200, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": err}})
                return
            self._write(200, {"jsonrpc": "2.0", "id": req_id, "result": task})

        def _write(self, status, payload):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def start_server(agent):
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(agent))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, f"http://{host}:{port}/"


def agreement_receipt(work, profile):
    os.makedirs(work, exist_ok=True)
    out = os.path.join(work, "agreement.json")
    vow = BotVowMCP(out_path=out, profile=profile)
    vow.call(
        "propose_lookup",
        {"sku": "mug-demo"},
        lambda args: {"accepted": True, "sku": args["sku"]},
    )
    receipt = bv.load_json(vow.out_path)
    ok, errors = verify_receipt(receipt)
    if not ok:
        raise SystemExit("agreement receipt REJECTED: " + "; ".join(errors))
    return receipt, vow.spec, getattr(vow, "_generated_dir", None)


def tamper(receipt):
    bad = copy.deepcopy(receipt)
    agreement = next(entry for entry in bad if entry.get("type") == "agreement")
    summary = agreement["content"]["summary"]
    agreement["content"]["summary"] = summary[:-1] + ("X" if summary[-1] != "X" else "Y")
    return bad


def extract_receipt(response):
    result = response.get("result") if isinstance(response, dict) else None
    if not isinstance(result, dict):
        return None
    metadata = result.get("metadata") if isinstance(result.get("metadata"), dict) else {}
    if RECEIPT_KEY in metadata:
        return metadata[RECEIPT_KEY]
    for artifact in result.get("artifacts") or []:
        meta = artifact.get("metadata") if isinstance(artifact, dict) else None
        if isinstance(meta, dict) and RECEIPT_KEY in meta:
            return meta[RECEIPT_KEY]
    return None


def main():
    say(NON_AFFILIATION)
    work = tempfile.mkdtemp(prefix="botvow-a2a-receipts-")
    server = None
    generated = []
    try:
        profile = choose_profile()
        agent_b = AgentB(os.path.join(work, "b"))
        if getattr(agent_b.vow, "_generated_dir", None):
            generated.append(agent_b.vow._generated_dir)
        server, url = start_server(agent_b)
        say(f"Agent B listening on {url} (loopback only)")
        agreement, spec, generated_a = agreement_receipt(os.path.join(work, "a"), profile)
        if generated_a:
            generated.append(generated_a)
        say(f"Agent A signed agreement receipt spec={spec}")

        request = {
            "jsonrpc": "2.0",
            "id": "req-1",
            "method": "tasks/send",
            "params": {
                "id": TASK_ID,
                "message": {
                    "role": "user",
                    "parts": [{"type": "text", "text": "Look up the fictional ceramic mug and return a signed receipt."}],
                },
                "metadata": {RECEIPT_KEY: agreement},
            },
        }
        response = rpc(url, request)
        if response.get("error"):
            raise SystemExit("valid task was rejected: " + json.dumps(response["error"]))
        receipt = extract_receipt(response)
        if receipt is None:
            raise SystemExit("response did not carry a BotVow receipt")
        ok, errors = verify_receipt(receipt)
        if not ok:
            raise SystemExit("Agent A rejected the result receipt: " + "; ".join(errors))
        say("Agent A verified the result receipt offline: VERIFY OK")
        say(f"head {receipt[-1]['entry_hash']}")

        bad_request = copy.deepcopy(request)
        bad_request["id"] = "req-2"
        bad_request["params"]["metadata"][RECEIPT_KEY] = tamper(agreement)
        rejected = rpc(url, bad_request)
        if not rejected.get("error") or "REJECTED" not in rejected["error"].get("message", ""):
            raise SystemExit("tampered receipt was not rejected: " + json.dumps(rejected))
        say("tampered receipt REJECTED over the wire")
        say("A2A receipts example: VERIFY OK, tamper REJECTED")
        return 0
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        shutil.rmtree(work, ignore_errors=True)
        for path in generated:
            shutil.rmtree(path, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
