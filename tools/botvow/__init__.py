# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Public BotVow Python API.

Typed wrappers cover the documented SDK surface. Remaining names from the
reference implementation are re-exported so existing `import botvow` callers
keep working. Receipt wire formats botvow/0.1 and botvow/0.3 are unchanged.
"""
from __future__ import annotations

import sys
from types import ModuleType
from typing import Any

from . import _impl

__version__: str = _impl.__version__
SPEC: str = _impl.SPEC
SPEC_V2: str = _impl.SPEC_V2
SPEC_V3: str = _impl.SPEC_V3
GENESIS_PREV: str = _impl.GENESIS_PREV
PQ_ALG: str = _impl.PQ_ALG

HybridKey = _impl.HybridKey

ReceiptLog = list[dict[str, Any]]
PartyRecord = dict[str, Any]
VerifyResult = dict[str, Any]
Signer = Any


def canon(obj: Any) -> bytes:
    blob = _impl.canon(obj)
    if not isinstance(blob, (bytes, bytearray)):
        raise TypeError("canon() must return bytes")
    return bytes(blob)


def sha256_hex(data: bytes) -> str:
    digest = _impl.sha256_hex(data)
    if not isinstance(digest, str):
        raise TypeError("sha256_hex() must return str")
    return digest


def has_mldsa() -> bool:
    return bool(_impl.has_mldsa())


def demo_key(seed: str) -> Any:
    return _impl.demo_key(seed)


def demo_hybrid(seed: str) -> Any:
    return _impl.demo_hybrid(seed)


def sign(e: dict[str, Any], priv: Signer) -> None:
    _impl.sign(e, priv)


async def asign(e: dict[str, Any], priv: Signer) -> None:
    await _impl.asign(e, priv)


def verify(log: Any, expected_head: str | None = None) -> list[str]:
    return list(_impl.verify(log, expected_head))


def verify_log(log: Any, expected_head: str | None = None) -> list[str]:
    return list(_impl.verify_log(log, expected_head))


async def averify(log: Any, expected_head: str | None = None) -> list[str]:
    return list(await _impl.averify(log, expected_head))


def verify_result(log: Any, expected_head: str | None = None) -> VerifyResult:
    return dict(_impl.verify_result(log, expected_head))


def verify_receipt_file(
    path: str,
    expected_head: str | None = None,
    trust_store: Any = None,
) -> VerifyResult:
    return dict(_impl.verify_receipt_file(path, expected_head, trust_store))


async def averify_receipt_file(
    path: str,
    expected_head: str | None = None,
    trust_store: Any = None,
) -> VerifyResult:
    return dict(await _impl.averify_receipt_file(path, expected_head, trust_store))


def parse_receipt_json(raw: bytes | str | None) -> tuple[Any, list[str]]:
    value, errors = _impl.parse_receipt_json(raw)
    return value, list(errors)


def create_vow(
    key_recs: Any,
    peer_recs: Any = None,
    payload_sha256: str | None = None,
    summary_text: str | None = None,
    purpose: str | None = None,
    receipt: Any = None,
    ts: str | None = None,
    refs: Any = None,
    spec_name: str | None = None,
    purchase_mandate: Any = None,
    purchase_result: Any = None,
) -> tuple[Any, dict[str, Any]]:
    log, status = _impl.create_vow(
        key_recs,
        peer_recs=peer_recs,
        payload_sha256=payload_sha256,
        summary_text=summary_text,
        purpose=purpose,
        receipt=receipt,
        ts=ts,
        refs=refs,
        spec_name=spec_name,
        purchase_mandate=purchase_mandate,
        purchase_result=purchase_result,
    )
    return log, dict(status)


def sign_vow(key_rec: dict[str, Any], receipt: Any) -> tuple[Any, dict[str, Any]]:
    log, status = _impl.sign_vow(key_rec, receipt)
    return log, dict(status)


def keygen(
    name: str,
    out_path: str,
    kind: str = "bot",
    platform: str = "bot",
    agent_card: str | None = None,
    pq: bool = False,
) -> tuple[dict[str, Any], str]:
    rec, pub_path = _impl.keygen(
        name, out_path, kind=kind, platform=platform, agent_card=agent_card, pq=pq
    )
    return dict(rec), str(pub_path)


def load_party_file(path: str, need_private: bool = False) -> dict[str, Any]:
    return dict(_impl.load_party_file(path, need_private=need_private))


def has_float(value: Any) -> bool:
    return bool(_impl.has_float(value))


def write_json(path: str, obj: Any, mode: int = 0o644) -> None:
    _impl.write_json(path, obj, mode=mode)


def load_json(path: str) -> Any:
    return _impl.load_json(path)


def entry_hash(entry: dict[str, Any]) -> str:
    return str(_impl.entry_hash(entry))


def check_mandate(logs: Any) -> list[str]:
    return list(_impl.check_mandate(logs))


def main(argv: list[str] | None = None) -> int:
    return int(_impl.main(argv))


class _BotVowModule(ModuleType):
    """Keep monkeypatches such as botvow._mldsa visible to the implementation."""

    def __getattr__(self, name: str) -> Any:
        try:
            return getattr(_impl, name)
        except AttributeError as exc:
            raise AttributeError(f"module 'botvow' has no attribute {name!r}") from exc

    def __setattr__(self, name: str, value: Any) -> None:
        if name.startswith("__"):
            super().__setattr__(name, value)
            return
        # Wrappers stay on the package. Patching an implementation name such as
        # _mldsa must reach botvow._impl, which is what the original module did.
        if name not in __all__:
            setattr(_impl, name, value)
        super().__setattr__(name, value)

    def __delattr__(self, name: str) -> None:
        if hasattr(_impl, name) and not name.startswith("__"):
            delattr(_impl, name)
        super().__delattr__(name)

    def __dir__(self) -> list[str]:
        return sorted(set(super().__dir__()) | {n for n in dir(_impl) if not n.startswith("__")})


sys.modules[__name__].__class__ = _BotVowModule


__all__ = [
    "GENESIS_PREV",
    "HybridKey",
    "PQ_ALG",
    "PartyRecord",
    "ReceiptLog",
    "SPEC",
    "SPEC_V2",
    "SPEC_V3",
    "Signer",
    "VerifyResult",
    "__version__",
    "asign",
    "averify",
    "averify_receipt_file",
    "canon",
    "check_mandate",
    "create_vow",
    "demo_hybrid",
    "demo_key",
    "entry_hash",
    "has_float",
    "has_mldsa",
    "keygen",
    "load_json",
    "load_party_file",
    "main",
    "parse_receipt_json",
    "sha256_hex",
    "sign",
    "sign_vow",
    "verify",
    "verify_log",
    "verify_receipt_file",
    "verify_result",
    "write_json",
]
