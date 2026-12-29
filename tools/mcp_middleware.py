#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Drop-in wrapper that records MCP tool calls as BotVow receipts.

Each call writes a hash-chained receipt with the tool name, the SHA-256 of the
canonical arguments, and the SHA-256 of the canonical response or error state.
Raw arguments and responses are not stored. Signing, canonical JSON and
verification reuse tools/botvow.py.
"""
from __future__ import annotations

import json
import os

import botvow as bv

DEFAULT_SPEC = bv.SPEC_V3
DEFAULT_PURPOSE = "mcp-tool-call"
REF_TYPE = "mcp.tool_call"


def canonical_sha256(value):
    """SHA-256 of BotVow canonical JSON (SPEC.md section 3)."""
    if value is None:
        value = {}
    try:
        blob = bv.canon(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("MCP arguments and responses must be JSON-serializable") from exc
    if bv.has_float(value):
        raise ValueError("MCP arguments and responses must not contain floating-point numbers")
    return bv.sha256_hex(blob)


def tool_call_record(tool_name, arguments, response, outcome):
    """Public record of one tool call: names and hashes only."""
    if not isinstance(tool_name, str) or not tool_name.strip():
        raise ValueError("tool name must be a non-empty string")
    arguments_sha256 = canonical_sha256(arguments)
    response_sha256 = canonical_sha256(response)
    record = {
        "tool": tool_name,
        "arguments_sha256": arguments_sha256,
        "response_sha256": response_sha256,
        "outcome": outcome,
    }
    record["payload_sha256"] = canonical_sha256(record)
    return record


def _load_keys(key_paths, peer_paths):
    key_recs = [bv.load_party_file(path, need_private=True) for path in (key_paths or [])]
    peer_recs = [bv.load_party_file(path, need_private=False) for path in (peer_paths or [])]
    if len(key_recs) + len(peer_recs) < 2:
        raise ValueError("a BotVow receipt needs two parties (key_paths and optional peer_paths)")
    return key_recs, peer_recs


def _choose_spec(key_recs, peer_recs, spec_name):
    parties = key_recs + peer_recs
    hybrid = all(rec.get("pq_pubkey") for rec in parties)
    if spec_name:
        return spec_name
    return DEFAULT_SPEC if hybrid else bv.SPEC


class BotVowMCP:
    """Record MCP tool calls as co-signed BotVow receipts.

    key_paths: local .key.json files. If both parties' private keys are present,
    each call seals a complete receipt. peer_paths are public .pub.json files
    when the other party's private key is not on this machine.
    """

    def __init__(
        self,
        key_paths,
        peer_paths=None,
        out_path=None,
        spec=None,
        purpose=None,
        summary_prefix=None,
    ):
        self.key_paths = list(key_paths or [])
        self.peer_paths = list(peer_paths or [])
        self.out_path = out_path
        self.purpose = purpose or DEFAULT_PURPOSE
        self.summary_prefix = summary_prefix
        self.key_recs, self.peer_recs = _load_keys(self.key_paths, self.peer_paths)
        self.spec = _choose_spec(self.key_recs, self.peer_recs, spec)
        self.receipts = []
        self.last_receipt = None
        self.last_record = None
        self.previous_head = None

    def wrap(self, tool_name, handler):
        """Return a callable that records each invocation of handler."""

        def wrapped(arguments=None):
            return self.call(tool_name, arguments, handler)

        wrapped.__name__ = getattr(handler, "__name__", "wrapped_tool")
        wrapped.__doc__ = getattr(handler, "__doc__", None)
        return wrapped

    def call(self, tool_name, arguments, handler):
        """Run handler(arguments), record the call, and return the handler result.

        If handler raises, the error state is recorded and the exception is re-raised.
        """
        arguments = {} if arguments is None else arguments
        error = None
        try:
            response = handler(arguments)
            outcome = "ok"
        except Exception as exc:
            error = exc
            outcome = "error"
            response = {"error": type(exc).__name__, "message": str(exc)}
        record = tool_call_record(tool_name, arguments, response, outcome)
        receipt = self._record(record)
        self.last_record = record
        self.last_receipt = receipt
        self.receipts.append(receipt)
        if error is not None:
            raise error
        return response

    def _record(self, record):
        payload_sha256 = record["payload_sha256"]
        prefix = self.summary_prefix or "MCP tool call"
        summary = (
            f"{prefix} {record['tool']}, arguments SHA-256 {record['arguments_sha256']}, "
            f"response SHA-256 {record['response_sha256']}, outcome {record['outcome']}."
        )
        refs = None
        if self.spec == bv.SPEC_V3:
            refs = [{
                "type": REF_TYPE,
                "sha256": payload_sha256,
                "id": record["tool"],
                "media_type": "application/json",
            }]
            if self.previous_head:
                refs.append({
                    "type": "botvow.previous_head",
                    "sha256": self.previous_head,
                    "media_type": "application/json",
                })
        receipt, status = bv.create_vow(
            self.key_recs,
            peer_recs=self.peer_recs,
            payload_sha256=payload_sha256,
            summary_text=summary,
            purpose=self.purpose,
            refs=refs,
            spec_name=self.spec,
        )
        if self.out_path:
            path = self._out_path_for(len(self.receipts) + 1)
            bv.write_json(path, receipt)
            receipt = bv.load_json(path)
        errs = bv.verify(receipt) if status.get("complete") else []
        if status.get("complete") and errs:
            raise ValueError("recorded receipt did not verify: " + "; ".join(errs))
        if receipt:
            self.previous_head = receipt[-1].get("entry_hash")
        return receipt

    def _out_path_for(self, index):
        if not self.out_path:
            return None
        if index <= 1 and not self.receipts:
            return self.out_path
        root, ext = os.path.splitext(self.out_path)
        ext = ext or ".json"
        return f"{root}-{index}{ext}"


def record_tool_call(tool_name, arguments, handler, key_paths, peer_paths=None, out_path=None, spec=None):
    """One-shot helper: wrap a single tool call and return (result, receipt)."""
    recorder = BotVowMCP(key_paths, peer_paths=peer_paths, out_path=out_path, spec=spec)
    result = recorder.call(tool_name, arguments, handler)
    return result, recorder.last_receipt


def agreement_hashes(receipt):
    """Return the agreement payload_sha256 and any mcp.tool_call refs."""
    payload = None
    refs = []
    for entry in receipt or []:
        content = entry.get("content") if isinstance(entry, dict) else None
        if not isinstance(content, dict):
            continue
        if entry.get("type") == "agreement" and content.get("payload_sha256"):
            payload = content["payload_sha256"]
        for ref in content.get("refs") or []:
            if isinstance(ref, dict) and ref.get("type") == REF_TYPE:
                refs.append(ref)
    return payload, refs


def dumps_canonical(value):
    """Canonical JSON text, for tests and debugging. Does not sign."""
    return bv.canon(value).decode("utf-8")


# json is imported so callers can load receipts without a second helper.
def load_receipt(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)
