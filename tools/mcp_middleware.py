#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Drop-in wrapper that records MCP tool calls as BotVow receipts.

Each call writes a hash-chained receipt with the tool name, the SHA-256 of the
canonical arguments, and the SHA-256 of the canonical response or error state.
Raw arguments and responses are not stored. Signing, canonical JSON and
verification reuse the botvow package.

profile="auto" (default) writes hybrid botvow/0.3 when ML-DSA-87 is available
and falls back to classic Ed25519 botvow/0.1 otherwise. profile="ed25519"
always writes botvow/0.1. profile="pq" requires botvow/0.3 and the pq extra.
"""
from __future__ import annotations

import asyncio
import inspect
import json
import os
import tempfile
from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Any, TypeAlias

import botvow as bv

DEFAULT_SPEC = bv.SPEC_V3
DEFAULT_PURPOSE = "mcp-tool-call"
REF_TYPE = "mcp.tool_call"
PROFILES = ("auto", "ed25519", "pq")
PQ_INSTALL_HINT = 'pip install "botvow[pq]"'
PQ_MISSING_MESSAGE = (
    'profile="pq" needs hybrid botvow/0.3 (Ed25519 + ML-DSA-87). '
    f"The [pq] extra is not installed. Run: {PQ_INSTALL_HINT}"
)
PARTY_NAMES = ("Caller Demo Bot (fictional)", "MCP Server Demo (fictional)")

JsonValue: TypeAlias = Any
ToolHandler: TypeAlias = Callable[[Any], Any]
AsyncToolHandler: TypeAlias = Callable[[Any], Awaitable[Any] | Any]
PartyRecord: TypeAlias = dict[str, Any]
Receipt: TypeAlias = list[dict[str, Any]]
ToolRecord: TypeAlias = dict[str, Any]


def canonical_sha256(value: JsonValue) -> str:
    """SHA-256 of BotVow canonical JSON (SPEC.md section 3)."""
    if value is None:
        value = {}
    try:
        blob = bv.canon(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("MCP arguments and responses must be JSON-serializable") from exc
    if bv.has_float(value):
        raise ValueError("MCP arguments and responses must not contain floating-point numbers")
    return str(bv.sha256_hex(blob))


def tool_call_record(tool_name: str, arguments: JsonValue, response: JsonValue, outcome: str) -> ToolRecord:
    """Public record of one tool call: names and hashes only."""
    if not isinstance(tool_name, str) or not tool_name.strip():
        raise ValueError("tool name must be a non-empty string")
    arguments_sha256 = canonical_sha256(arguments)
    response_sha256 = canonical_sha256(response)
    record: ToolRecord = {
        "tool": tool_name,
        "arguments_sha256": arguments_sha256,
        "response_sha256": response_sha256,
        "outcome": outcome,
    }
    record["payload_sha256"] = canonical_sha256(record)
    return record


def pq_available() -> bool:
    """True when cryptography can sign and verify ML-DSA-87."""
    return bool(bv.has_mldsa())


def resolve_profile(profile: str) -> tuple[str, str]:
    """Return (resolved_profile, spec) for auto, ed25519 or pq."""
    if profile not in PROFILES:
        raise ValueError('profile must be "auto", "ed25519" or "pq"')
    if profile == "ed25519":
        return "ed25519", bv.SPEC
    if profile == "pq":
        if not pq_available():
            raise RuntimeError(PQ_MISSING_MESSAGE)
        return "pq", bv.SPEC_V3
    if pq_available():
        return "pq", bv.SPEC_V3
    return "ed25519", bv.SPEC


def _is_hybrid(rec: Mapping[str, Any] | None) -> bool:
    return bool(rec and rec.get("pq_pubkey"))


def _try_load(path: str | None, need_private: bool) -> PartyRecord | None:
    if not path or not os.path.isfile(path):
        return None
    return bv.load_party_file(path, need_private=need_private)


def _generate_key(path: str, name: str, pq: bool) -> PartyRecord:
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    bv.keygen(name, path, pq=pq)
    return bv.load_party_file(path, need_private=True)


def _existing_records(
    key_paths: Sequence[str], peer_paths: Sequence[str]
) -> tuple[list[PartyRecord], list[PartyRecord]]:
    keys: list[PartyRecord] = []
    for path in key_paths:
        rec = _try_load(path, need_private=True)
        if rec is not None:
            keys.append(rec)
    peers: list[PartyRecord] = []
    for path in peer_paths:
        rec = _try_load(path, need_private=False)
        if rec is None:
            raise ValueError(f"{path}: peer public key file not found")
        peers.append(rec)
    return keys, peers


def _needs_generated_keys(
    key_paths: Sequence[str],
    peer_paths: Sequence[str],
    loaded_keys: Sequence[PartyRecord],
    loaded_peers: Sequence[PartyRecord],
    want_pq: bool,
) -> bool:
    if len(loaded_keys) + len(loaded_peers) < 2:
        return True
    parties = list(loaded_keys) + list(loaded_peers)
    if want_pq and any(not _is_hybrid(rec) for rec in parties):
        return True
    if not want_pq and any(_is_hybrid(rec) for rec in parties):
        raise ValueError(
            "botvow/0.1 needs Ed25519 keys from botvow keygen (without --pq); "
            "hybrid keys cannot create a botvow/0.1 receipt"
        )
    missing = [path for path in key_paths if not os.path.isfile(path)]
    return bool(missing) and len(loaded_keys) + len(loaded_peers) < 2


def _generate_pair(
    want_pq: bool, directory: str | None = None
) -> tuple[list[PartyRecord], list[str], str]:
    directory = directory or tempfile.mkdtemp(prefix="botvow-mcp-keys-")
    os.makedirs(directory, exist_ok=True)
    paths = [
        os.path.join(directory, "caller.key.json"),
        os.path.join(directory, "server.key.json"),
    ]
    recs = [
        _generate_key(paths[0], PARTY_NAMES[0], pq=want_pq),
        _generate_key(paths[1], PARTY_NAMES[1], pq=want_pq),
    ]
    return recs, paths, directory


def prepare_parties(
    key_paths: Sequence[str] | None,
    peer_paths: Sequence[str] | None,
    want_pq: bool,
) -> tuple[list[PartyRecord], list[PartyRecord], list[str], list[str], str | None]:
    """Load caller keys, or generate a matching pair when needed."""
    key_paths_list = list(key_paths or [])
    peer_paths_list = list(peer_paths or [])
    loaded_keys, loaded_peers = _existing_records(key_paths_list, peer_paths_list)

    if not key_paths_list and not peer_paths_list:
        recs, paths, generated_dir = _generate_pair(want_pq)
        return recs, [], paths, [], generated_dir

    if _needs_generated_keys(key_paths_list, peer_paths_list, loaded_keys, loaded_peers, want_pq):
        recs, paths, generated_dir = _generate_pair(want_pq)
        return recs, [], paths, [], generated_dir

    key_recs: list[PartyRecord] = []
    out_paths: list[str] = []
    name_i = 0
    for path in key_paths_list:
        rec = _try_load(path, need_private=True)
        if rec is None:
            rec = _generate_key(path, PARTY_NAMES[min(name_i, 1)], pq=want_pq)
            name_i += 1
        key_recs.append(rec)
        out_paths.append(path)

    if len(key_recs) + len(loaded_peers) < 2:
        recs, paths, generated_dir = _generate_pair(want_pq)
        return recs, [], paths, [], generated_dir

    parties = key_recs + loaded_peers
    if want_pq and any(not _is_hybrid(rec) for rec in parties):
        raise ValueError("botvow/0.3 needs hybrid keys (Ed25519 and ML-DSA-87) for every party")
    if not want_pq and any(_is_hybrid(rec) for rec in parties):
        raise ValueError("hybrid keys cannot be used to create a botvow/0.1 receipt")
    return key_recs, loaded_peers, out_paths, peer_paths_list, None


def _is_async_handler(handler: Callable[..., Any]) -> bool:
    if inspect.iscoroutinefunction(handler):
        return True
    call = getattr(handler, "__call__", None)
    return bool(call is not None and inspect.iscoroutinefunction(call))


class BotVowMCP:
    """Record MCP tool calls as co-signed BotVow receipts.

    key_paths: local .key.json files. If both parties' private keys are present,
    each call seals a complete receipt. peer_paths are public .pub.json files
    when the other party's private key is not on this machine. If no key files
    are passed, or a listed key file is missing, matching keys are generated.

    profile: "auto" (default), "ed25519" or "pq".
    """

    def __init__(
        self,
        key_paths: Sequence[str] | None = None,
        peer_paths: Sequence[str] | None = None,
        out_path: str | None = None,
        spec: str | None = None,
        purpose: str | None = None,
        summary_prefix: str | None = None,
        profile: str = "auto",
    ) -> None:
        if profile not in PROFILES:
            raise ValueError('profile must be "auto", "ed25519" or "pq"')
        self.profile_requested = profile
        resolved, default_spec = resolve_profile(profile)

        key_paths_in = list(key_paths or [])
        peer_paths_in = list(peer_paths or [])
        loaded_keys: list[PartyRecord] = []
        loaded_peers: list[PartyRecord] = []
        if key_paths_in or peer_paths_in:
            loaded_keys, loaded_peers = _existing_records(key_paths_in, peer_paths_in)
        existing = loaded_keys + loaded_peers
        classic_keys = bool(existing) and all(not _is_hybrid(rec) for rec in existing)

        spec_name = spec or default_spec
        if profile == "auto" and spec is None and resolved == "pq" and classic_keys:
            resolved, spec_name = "ed25519", bv.SPEC
        if profile == "ed25519":
            spec_name = spec or bv.SPEC
            if spec_name != bv.SPEC:
                raise ValueError('profile="ed25519" writes botvow/0.1 receipts')
        if profile == "pq":
            spec_name = spec or bv.SPEC_V3
            if spec_name not in (bv.SPEC_V2, bv.SPEC_V3):
                raise ValueError('profile="pq" writes hybrid botvow/0.3 receipts')
        if spec_name in (bv.SPEC_V2, bv.SPEC_V3) and not pq_available():
            raise RuntimeError(PQ_MISSING_MESSAGE)

        want_pq = spec_name in (bv.SPEC_V2, bv.SPEC_V3)
        if profile == "pq" and classic_keys:
            key_paths_in, peer_paths_in = [], []

        self.key_recs, self.peer_recs, self.key_paths, self.peer_paths, self._generated_dir = prepare_parties(
            key_paths_in, peer_paths_in, want_pq
        )
        self.profile = "pq" if want_pq else "ed25519"
        self.out_path = out_path
        self.purpose = purpose or DEFAULT_PURPOSE
        self.summary_prefix = summary_prefix
        self.spec = spec_name
        self.receipts: list[Receipt] = []
        self.last_receipt: Receipt | None = None
        self.last_record: ToolRecord | None = None
        self.previous_head: str | None = None

    def wrap(self, tool_name: str, handler: ToolHandler) -> Callable[[Any], Any]:
        """Return a callable that records each invocation of handler."""

        if _is_async_handler(handler):

            async def wrapped_async(arguments: Any = None) -> Any:
                return await self.acall(tool_name, arguments, handler)

            wrapped_async.__name__ = getattr(handler, "__name__", "wrapped_tool")
            wrapped_async.__doc__ = getattr(handler, "__doc__", None)
            return wrapped_async

        def wrapped(arguments: Any = None) -> Any:
            return self.call(tool_name, arguments, handler)

        wrapped.__name__ = getattr(handler, "__name__", "wrapped_tool")
        wrapped.__doc__ = getattr(handler, "__doc__", None)
        return wrapped

    def call(self, tool_name: str, arguments: Any, handler: ToolHandler) -> Any:
        """Run handler(arguments), record the call, and return the handler result.

        If handler raises, the error state is recorded and the exception is re-raised.
        Coroutine functions belong on acall() so the event loop can await them.
        """
        arguments = {} if arguments is None else arguments
        error: BaseException | None = None
        try:
            response = handler(arguments)
            outcome = "ok"
        except Exception as exc:
            error = exc
            outcome = "error"
            response = {"error": type(exc).__name__, "message": str(exc)}
        record = tool_call_record(tool_name, arguments, response, outcome)
        receipt = self.record(record)
        self.last_record = record
        self.last_receipt = receipt
        self.receipts.append(receipt)
        if error is not None:
            raise error
        return response

    async def acall(self, tool_name: str, arguments: Any, handler: AsyncToolHandler) -> Any:
        """Async counterpart of call(). Awaits coroutine handlers and records off the loop."""
        arguments = {} if arguments is None else arguments
        error: BaseException | None = None
        try:
            response = handler(arguments)
            if inspect.isawaitable(response):
                response = await response
            outcome = "ok"
        except Exception as exc:
            error = exc
            outcome = "error"
            response = {"error": type(exc).__name__, "message": str(exc)}
        record = tool_call_record(tool_name, arguments, response, outcome)
        receipt = await self.arecord(record)
        self.last_record = record
        self.last_receipt = receipt
        self.receipts.append(receipt)
        if error is not None:
            raise error
        return response

    def record(self, record: ToolRecord) -> Receipt:
        """Sign and store one tool-call record. Returns the receipt."""
        return self._record(record)

    async def arecord(self, record: ToolRecord) -> Receipt:
        """Async counterpart of record(). Signing and verification run in a worker thread."""
        return await asyncio.to_thread(self._record, record)

    def _record(self, record: ToolRecord) -> Receipt:
        payload_sha256 = record["payload_sha256"]
        prefix = self.summary_prefix or "MCP tool call"
        summary = (
            f"{prefix} {record['tool']}, arguments SHA-256 {record['arguments_sha256']}, "
            f"response SHA-256 {record['response_sha256']}, outcome {record['outcome']}."
        )
        refs: list[dict[str, str]] | None = None
        if self.previous_head:
            summary = f"{summary} previous head {self.previous_head}."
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
            if path is None:
                raise ValueError("receipt output path is missing")
            bv.write_json(path, receipt)
            receipt = bv.load_json(path)
        errs = bv.verify_log(receipt) if status.get("complete") else []
        if status.get("complete") and errs:
            raise ValueError("recorded receipt did not verify: " + "; ".join(errs))
        if receipt:
            self.previous_head = receipt[-1].get("entry_hash")
        if not isinstance(receipt, list):
            raise ValueError("recorded receipt is not a log")
        return receipt

    def _out_path_for(self, index: int) -> str | None:
        if not self.out_path:
            return None
        if index <= 1 and not self.receipts:
            return self.out_path
        root, ext = os.path.splitext(self.out_path)
        ext = ext or ".json"
        return f"{root}-{index}{ext}"


def record_tool_call(
    tool_name: str,
    arguments: Any,
    handler: ToolHandler,
    key_paths: Sequence[str] | None = None,
    peer_paths: Sequence[str] | None = None,
    out_path: str | None = None,
    spec: str | None = None,
    profile: str = "auto",
) -> tuple[Any, Receipt | None]:
    """One-shot helper: wrap a single tool call and return (result, receipt)."""
    recorder = BotVowMCP(
        key_paths, peer_paths=peer_paths, out_path=out_path, spec=spec, profile=profile
    )
    result = recorder.call(tool_name, arguments, handler)
    return result, recorder.last_receipt


async def arecord_tool_call(
    tool_name: str,
    arguments: Any,
    handler: AsyncToolHandler,
    key_paths: Sequence[str] | None = None,
    peer_paths: Sequence[str] | None = None,
    out_path: str | None = None,
    spec: str | None = None,
    profile: str = "auto",
) -> tuple[Any, Receipt | None]:
    """Async one-shot helper: wrap a single tool call and return (result, receipt)."""
    recorder = BotVowMCP(
        key_paths, peer_paths=peer_paths, out_path=out_path, spec=spec, profile=profile
    )
    result = await recorder.acall(tool_name, arguments, handler)
    return result, recorder.last_receipt


def agreement_hashes(receipt: Receipt | None) -> tuple[str | None, list[dict[str, Any]]]:
    """Return the agreement payload_sha256 and any mcp.tool_call refs."""
    payload: str | None = None
    refs: list[dict[str, Any]] = []
    for entry in receipt or []:
        content = entry.get("content") if isinstance(entry, dict) else None
        if not isinstance(content, dict):
            continue
        if entry.get("type") == "agreement" and content.get("payload_sha256"):
            payload = str(content["payload_sha256"])
        for ref in content.get("refs") or []:
            if isinstance(ref, dict) and ref.get("type") == REF_TYPE:
                refs.append(ref)
    return payload, refs


def dumps_canonical(value: JsonValue) -> str:
    """Canonical JSON text, for tests and debugging. Does not sign."""
    return bv.canon(value).decode("utf-8")


def load_receipt(path: str) -> Any:
    """Load a receipt JSON file. Does not verify."""
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


__all__ = [
    "BotVowMCP",
    "agreement_hashes",
    "arecord_tool_call",
    "canonical_sha256",
    "dumps_canonical",
    "load_receipt",
    "pq_available",
    "prepare_parties",
    "record_tool_call",
    "resolve_profile",
    "tool_call_record",
]

