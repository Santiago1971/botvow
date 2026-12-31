# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Public BotVow Python API.

Typed wrappers cover the documented SDK surface. Remaining names from the
reference implementation are re-exported so existing `import botvow` callers
keep working. Receipt wire formats botvow/0.1 and botvow/0.3 are unchanged.

Callers typically load party files, create or sign a receipt, then verify it:

    rec_a = load_party_file("a.key.json", need_private=True)
    rec_b = load_party_file("b.key.json", need_private=True)
    receipt, status = create_vow(
        [rec_a, rec_b],
        payload_sha256="ab" * 32,
        summary_text="Agent A delivered a fictional payload to Agent B.",
    )
    errors = verify(receipt)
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
    """Return BotVow canonical JSON bytes (SPEC.md section 3).

    Raises TypeError or ValueError when the value cannot be canonicalised,
    including when it contains a float.
    """
    blob = _impl.canon(obj)
    if not isinstance(blob, (bytes, bytearray)):
        raise TypeError("canon() must return bytes")
    return bytes(blob)


def sha256_hex(data: bytes) -> str:
    """Return the lowercase hex SHA-256 of ``data``."""
    digest = _impl.sha256_hex(data)
    if not isinstance(digest, str):
        raise TypeError("sha256_hex() must return str")
    return digest


def has_mldsa() -> bool:
    """True when the installed cryptography package can use ML-DSA-87."""
    return bool(_impl.has_mldsa())


def demo_key(seed: str) -> Any:
    """Deterministic Ed25519 demo key from a public seed. Never use for a real vow."""
    return _impl.demo_key(seed)


def demo_hybrid(seed: str) -> Any:
    """Deterministic hybrid demo key from a public seed. Never use for a real vow."""
    return _impl.demo_hybrid(seed)


def sign(e: dict[str, Any], priv: Signer) -> None:
    """Append this signer's signature or hybrid pair to entry ``e`` in place."""
    _impl.sign(e, priv)


async def asign(e: dict[str, Any], priv: Signer) -> None:
    """Async counterpart of sign(). Runs the signature work off the event loop."""
    await _impl.asign(e, priv)


def verify(log: Any, expected_head: str | None = None) -> list[str]:
    """Verify a receipt log. An empty list means VERIFY OK.

    ``expected_head`` is the published last entry hash, when the caller has one.
    Needs no private keys. Raises RuntimeError when cryptography is missing.
    """
    return list(_impl.verify(log, expected_head))


def verify_log(log: Any, expected_head: str | None = None) -> list[str]:
    """Offline verification of a receipt log. Same result as verify()."""
    return list(_impl.verify_log(log, expected_head))


async def averify(log: Any, expected_head: str | None = None) -> list[str]:
    """Async counterpart of verify(). Runs the checks off the event loop."""
    return list(await _impl.averify(log, expected_head))


def verify_result(log: Any, expected_head: str | None = None) -> VerifyResult:
    """Structured verify result with ok, errors, head, coverage, code and codes."""
    return dict(_impl.verify_result(log, expected_head))


def verify_receipt_file(
    path: str,
    expected_head: str | None = None,
    trust_store: Any = None,
) -> VerifyResult:
    """Load one receipt file and return a verify_result dict.

    File errors become ok=False. ``trust_store`` is a loaded TrustStore, or None.
    """
    return dict(_impl.verify_receipt_file(path, expected_head, trust_store))


async def averify_receipt_file(
    path: str,
    expected_head: str | None = None,
    trust_store: Any = None,
) -> VerifyResult:
    """Async counterpart of verify_receipt_file()."""
    return dict(await _impl.averify_receipt_file(path, expected_head, trust_store))


def parse_receipt_json(raw: bytes | str | None) -> tuple[Any, list[str]]:
    """Parse receipt JSON bytes or text. Returns (value, errors). Never raises."""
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
    """Create or advance a receipt.

    ``key_recs`` are party records from load_party_file and may include private
    keys. ``peer_recs`` are public only. If every party's private key is present,
    the receipt is sealed in one step. Otherwise the other party finishes it
    with sign_vow. The receipt never contains private keys or raw payloads.

    Returns ``(receipt, status)``. ``status["complete"]`` is True when sealed.
    Raises ValueError when parties, payload, summary or purchase fields are missing
    or invalid.
    """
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
    """Add this party's missing signature to the last receipt entry.

    ``key_rec`` must come from load_party_file(..., need_private=True).
    Returns ``(receipt, status)``. Raises ValueError when the key or receipt
    cannot sign.
    """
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
    """Write a private key file (mode 600) and a public .pub.json file.

    ``pq=True`` writes a hybrid Ed25519 + ML-DSA-87 key and needs ML-DSA-87.
    Returns ``(private_record, public_path)``. The private record stays on this
    machine; do not copy it into a receipt.
    """
    rec, pub_path = _impl.keygen(
        name, out_path, kind=kind, platform=platform, agent_card=agent_card, pq=pq
    )
    return dict(rec), str(pub_path)


def load_party_file(path: str, need_private: bool = False) -> dict[str, Any]:
    """Load a .key.json or .pub.json party file.

    Set ``need_private=True`` when this process will sign. Raises ValueError
    when the file is missing, malformed, or has no private key.
    """
    return dict(_impl.load_party_file(path, need_private=need_private))


def has_float(value: Any) -> bool:
    """True when ``value`` contains a floating-point number."""
    return bool(_impl.has_float(value))


def write_json(path: str, obj: Any, mode: int = 0o644) -> None:
    """Write ``obj`` as UTF-8 JSON, creating parent directories when needed."""
    _impl.write_json(path, obj, mode=mode)


def load_json(path: str) -> Any:
    """Load a JSON file. Raises ValueError when the path is missing or unreadable."""
    return _impl.load_json(path)


def entry_hash(entry: dict[str, Any]) -> str:
    """SHA-256 of the canonical entry without the entry_hash field."""
    return str(_impl.entry_hash(entry))


def check_mandate(logs: Any) -> list[str]:
    """Verify receipts, then check purchase results against the mandate.

    ``logs`` is one receipt or a list of receipts. An empty list means MANDATE OK.
    Read-only: does not sign, write files, or use the network.
    """
    return list(_impl.check_mandate(logs))


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. ``None`` reads sys.argv. Returns the process exit code."""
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
