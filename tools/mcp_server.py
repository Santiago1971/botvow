#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""BotVow MCP server (stdio). Local helper only: it is not the source of truth.

Two tools: create_vow and verify_vow. Private keys stay in local key files the
user generates with `botvow keygen`. The receipt JSON is the proof; anyone can
verify it offline with tools/botvow.py, even if this process is not running.

Transport: JSON-RPC 2.0 on stdin/stdout. The official MCP stdio transport (specification 2025-06-18) delimits messages with newlines. This server also accepts the LSP-style Content-Length framing used in this repository's tests, and replies in the same style as the first request.

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors.
Licence: Apache License 2.0 (see LICENSE).
SPDX-License-Identifier: Apache-2.0
"""
import json, os, sys, traceback

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import botvow as bv

PROTOCOL_VERSION = "2025-06-18"
SERVER_NAME = "botvow"
SERVER_VERSION = "0.3.0"

# Refused as object keys by the input schema (`not` / `required`), not by searching argument text.
# public_argument_names() is the source of truth for the argument lists in AGENTS.md, llms.txt and the agent card.
REFUSED_SECRET_FIELDS = ("privkey", "pq_privkey", "token", "api_key")

def input_schema(properties):
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": properties,
        "not": {"anyOf": [{"required": [name]} for name in REFUSED_SECRET_FIELDS]},
    }

def refused_secret_fields(schema):
    names = []
    for sub in (schema.get("not") or {}).get("anyOf") or []:
        names.extend(sub.get("required") or [])
    return names

def public_argument_names(schema):
    return list((schema.get("properties") or {}).keys())

CREATE_SCHEMA = input_schema({
    "key_paths": {
        "type": "array",
        "items": {"type": "string"},
        "description": "Absolute or relative paths to local .key.json files from `botvow keygen`. Private keys are read from disk and never copied into the receipt or the tool result.",
    },
    "peer_paths": {
        "type": "array",
        "items": {"type": "string"},
        "description": "Public-only party files (.pub.json) for the other side, when their private key is not on this machine.",
    },
    "payload_path": {
        "type": "string",
        "description": "Path of the delivered file. Only its SHA-256 is recorded.",
    },
    "payload_sha256": {
        "type": "string",
        "description": "SHA-256 of the delivered file, if you already hashed it (64 lowercase hex characters).",
    },
    "summary": {
        "type": "string",
        "description": "Short description of the commitment or delivery. Stored only with both parties' consent. Do not put personal data here.",
    },
    "purpose": {"type": "string", "description": "Short purpose label for a new chain. Default: delivery."},
    "receipt_path": {
        "type": "string",
        "description": "Path of an existing receipt to advance or co-sign.",
    },
    "out_path": {
        "type": "string",
        "description": "Where to write the receipt JSON. Each party should keep their own copy.",
    },
    "refs": {
        "type": "array",
        "description": "botvow/0.3 only. Hash references stored on the agreement. Each item has type (string) and sha256 (64 lowercase hex) or file (a local path to hash). Optional id, vct, media_type. The file bytes are not stored and must not be passed as an argument.",
        "items": {
            "type": "object",
            "additionalProperties": False,
            "required": ["type"],
            "properties": {
                "type": {"type": "string"},
                "sha256": {"type": "string"},
                "file": {"type": "string"},
                "id": {"type": "string"},
                "vct": {"type": "string"},
                "media_type": {"type": "string"},
            },
        },
    },
    "spec": {
        "type": "string",
        "enum": ["botvow/0.1", "botvow/0.2", "botvow/0.3"],
        "description": "Receipt version. Default: botvow/0.2 when every key is hybrid, otherwise botvow/0.1. botvow/0.3 is hybrid-only. refs require botvow/0.3.",
    },
})

VERIFY_SCHEMA = input_schema({
    "receipt_path": {"type": "string", "description": "Path of the receipt JSON to verify."},
    "receipt": {
        "description": "The receipt JSON itself (an array of entries), if you are not reading a file.",
    },
    "head": {
        "type": "string",
        "description": "Optional expected head hash (64 lowercase hex characters).",
    },
})

TOOLS = [
    {
        "name": "create_vow",
        "description": (
            "Create or advance a BotVow receipt for a commitment or a delivery between two agents. "
            "Records identifiers, the SHA-256 of the file, a short summary and the date; never stores "
            "the file, personal data or private keys. If both local key files are given, the receipt is "
            "sealed in one step. If only one key is given, the other party later calls create_vow or "
            "signs with the CLI. The receipt file is the proof; this server is not the source of truth."
        ),
        "inputSchema": CREATE_SCHEMA,
    },
    {
        "name": "verify_vow",
        "description": (
            "Verify a BotVow receipt. Checks the hash chain and the signatures with the public keys listed "
            "in the genesis: Ed25519 for botvow/0.1; Ed25519 AND ML-DSA-87 for botvow/0.2 and botvow/0.3 "
            "(both required, needs cryptography>=48). For botvow/0.3, also reports revocations and hash refs. "
            "Returns VERIFY OK or REJECTED with reasons. Does not need private keys or this server to remain running afterwards."
        ),
        "inputSchema": VERIFY_SCHEMA,
    },
]


def _decode_line(line):
    return line.decode("utf-8") if isinstance(line, bytes) else line


def _read_message(stdin, framing=None):
    """Read one JSON-RPC message. Detect newline-delimited or Content-Length framing.

    Isolated empty lines are ignored. They are not treated as an LSP header
    block without Content-Length (which would shut the server down).
    """
    while True:
        first = stdin.readline()
        if first in ("", b""):
            return None
        text = _decode_line(first)
        if text.strip():
            break
    if text.lstrip("\ufeff \t").startswith("{"):
        if framing is not None:
            framing["style"] = "ndjson"
        return json.loads(text)
    if framing is not None:
        framing["style"] = "lsp"
    headers = {}
    line = text
    while True:
        if line in ("\r\n", "\n"):
            break
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
        nxt = stdin.readline()
        if nxt in ("", b""):
            return None
        line = _decode_line(nxt)
    length = int(headers.get("content-length", "0"))
    if length <= 0:
        return None
    body = stdin.read(length)
    if isinstance(body, bytes):
        body = body.decode("utf-8")
    return json.loads(body)


def _encode_message(payload, style="lsp"):
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if style == "ndjson":
        if b"\n" in body:
            raise RuntimeError("MCP stdio newline-delimited message must not contain a raw newline")
        return body + b"\n"
    return f"Content-Length: {len(body)}\r\n\r\n".encode("utf-8") + body


def _write_message(stdout, payload, framing=None):
    style = (framing or {}).get("style") or "lsp"
    stdout.write(_encode_message(payload, style))
    stdout.flush()


def _tool_result(text, structured=None, is_error=False):
    out = {"content": [{"type": "text", "text": text}], "isError": bool(is_error)}
    if structured is not None:
        out["structuredContent"] = structured
    return out


def _refuse_secrets(obj, path="$"):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k.lower() in {"privkey", "private_key", "secret", "password"}:
                raise ValueError("private keys and secrets must not be passed as tool arguments; use a local key file path")
            _refuse_secrets(v, path + "." + k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _refuse_secrets(v, f"{path}[{i}]")


def _enforce_tool_arguments(args, schema):
    """Apply the input schema: no extra properties, and the refused secret names are object keys.

    The walk matches the whole key (case-insensitive). It does not search substrings of values,
    so a summary may mention those words. Nested objects are included: a secret field inside
    `receipt` is still a tool argument. `_refuse_secrets` still runs for its own key set.
    """
    if not isinstance(args, dict):
        raise ValueError("tool arguments must be a JSON object")
    refused = {name.lower() for name in refused_secret_fields(schema)}
    def walk(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if k.lower() in refused:
                    raise ValueError("private keys and secrets must not be passed as tool arguments; use a local key file path")
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
    walk(args)
    if schema.get("additionalProperties") is False:
        allowed = set((schema.get("properties") or {}))
        extra = sorted(set(args) - allowed)
        if extra:
            raise ValueError("unexpected tool arguments: " + ", ".join(extra))


def call_create_vow(args):
    _refuse_secrets(args)
    _enforce_tool_arguments(args, CREATE_SCHEMA)
    key_paths = args.get("key_paths") or []
    if not key_paths:
        raise ValueError("key_paths is required (local .key.json files from botvow keygen)")
    keys = [bv.load_party_file(p, need_private=True) for p in key_paths]
    peers = [bv.load_party_file(p, need_private=False) for p in (args.get("peer_paths") or [])]
    receipt = None
    if args.get("receipt_path"):
        receipt = bv.load_json(args["receipt_path"])
    digest = None
    if args.get("payload_path") or args.get("payload_sha256"):
        digest = bv.payload_sha256_from(path=args.get("payload_path"), digest=args.get("payload_sha256"))
    receipt, status = bv.create_vow(
        keys,
        peer_recs=peers,
        payload_sha256=digest,
        summary_text=args.get("summary"),
        purpose=args.get("purpose") or "delivery",
        receipt=receipt,
        refs=bv.normalize_refs(args.get("refs")),
        spec_name=args.get("spec"),
    )
    dumped = json.dumps(receipt)
    if "privkey" in dumped:
        raise RuntimeError("refusing to return a receipt that contains a private key")
    out_path = args.get("out_path")
    if out_path:
        bv.write_json(out_path, receipt)
    report_lines, revocations, refs = bv.format_report_lines(receipt)
    structured = {
        "complete": bool(status.get("complete")),
        "next": status.get("next"),
        "head": receipt[-1]["entry_hash"] if receipt else None,
        "entries": len(receipt),
        "out_path": out_path,
        "receipt": receipt,
        "errors": status.get("errors") or [],
        "revocations": revocations,
        "refs": refs,
    }
    if status.get("complete"):
        text = "VERIFY OK\nhead " + structured["head"]
        if report_lines:
            text += "\n" + "\n".join(report_lines)
        if out_path:
            text += f"\nreceipt written to {out_path}"
        text += "\nKeep this receipt. This server is not the source of truth."
        return _tool_result(text, structured, is_error=False)
    missing = status.get("missing_kids") or []
    text = "incomplete receipt: next step is " + str(status.get("next"))
    if missing:
        text += "; waiting for " + ", ".join(missing)
    if out_path:
        text += f"\nreceipt written to {out_path}"
    return _tool_result(text, structured, is_error=False)


def call_verify_vow(args):
    _refuse_secrets(args)
    _enforce_tool_arguments(args, VERIFY_SCHEMA)
    if args.get("receipt_path"):
        receipt = bv.load_json(args["receipt_path"])
    elif "receipt" in args:
        receipt = args["receipt"]
        if isinstance(receipt, str):
            receipt = json.loads(receipt)
    else:
        raise ValueError("provide receipt_path or receipt")
    if "privkey" in json.dumps(receipt):
        return _tool_result(
            "REJECTED\n - receipt contains a private key field; refuse to treat this as a BotVow receipt",
            {"complete": False, "errors": ["private key in receipt"]},
            is_error=True,
        )
    errs = bv.verify(receipt, args.get("head"))
    report_lines, revocations, refs = bv.format_report_lines(receipt)
    report = {"revocations": revocations, "refs": refs}
    if errs:
        text = "REJECTED\n" + "\n".join(" - " + e for e in errs)
        if report_lines:
            text += "\n" + "\n".join(report_lines)
        return _tool_result(text, {"complete": False, "errors": errs, **report}, is_error=False)
    head = receipt[-1]["entry_hash"]
    text = f"VERIFY OK\nhead {head}"
    if report_lines:
        text += "\n" + "\n".join(report_lines)
    return _tool_result(text, {"complete": True, "errors": [], "head": head, **report}, is_error=False)


def handle(msg):
    if not isinstance(msg, dict):
        return None
    method = msg.get("method")
    mid = msg.get("id", None)
    is_notification = "id" not in msg
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                "instructions": (
                    "BotVow records a co-signed receipt of a commitment or delivery. "
                    "Generate keys with `python3 tools/botvow.py keygen`. "
                    "Use create_vow and verify_vow. Never send private keys, file contents or personal data "
                    "as tool arguments. Keep the receipt JSON; this process is not the source of truth."
                ),
            },
        }
    if method == "notifications/initialized" or is_notification:
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name")
        arguments = params.get("arguments") or {}
        try:
            if name == "create_vow":
                result = call_create_vow(arguments)
            elif name == "verify_vow":
                result = call_verify_vow(arguments)
            else:
                result = _tool_result(f"unknown tool: {name}", is_error=True)
        except Exception as e:
            result = _tool_result(f"error: {e}", is_error=True)
        return {"jsonrpc": "2.0", "id": mid, "result": result}
    if mid is not None:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {method}"}}
    return None


def serve(stdin=None, stdout=None):
    stdin = stdin or sys.stdin.buffer
    stdout = stdout or sys.stdout.buffer
    framing = {"style": "lsp"}
    while True:
        try:
            msg = _read_message(stdin, framing)
        except Exception:
            traceback.print_exc(file=sys.stderr)
            break
        if msg is None:
            break
        try:
            reply = handle(msg)
        except Exception as e:
            if isinstance(msg, dict) and "id" in msg:
                reply = {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32603, "message": str(e)}}
            else:
                reply = None
        if reply is not None:
            _write_message(stdout, reply, framing)


def main(argv=None):
    serve()
    return 0


if __name__ == "__main__":
    sys.exit(main())
