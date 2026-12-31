# BotVow Python API

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. This document is CC BY 4.0 (see LICENSE-docs).

`pip install botvow` installs the typed `botvow` package (`py.typed`), the trust-store helpers in `botvow_trust`, the MCP middleware `BotVowMCP` in `mcp_middleware`, and the error-code helpers in `botvow.errors`. Call these from Python. The CLI (`botvow create`, `botvow verify`) uses the same functions.

Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged. Verification still returns the historical reason strings; map them to `[BV-…]` codes with [`botvow.errors`](#botvowerrors) and [`docs/errors.md`](errors.md).

## Install

```bash
pip install botvow
```

`pip install botvow` is enough for botvow/0.1 (Ed25519). Hybrid botvow/0.2 and botvow/0.3 need ML-DSA-87 (`cryptography` already provides it on a current install). `pip install "botvow[pq]"` is the documented extra. Python 3.10 or later.

Keep private `.key.json` files on this machine. Pass file paths or loaded party records. Do not put private key material in a receipt, a summary, or a chat.

## Sign then verify

<!-- doc-test -->
```python
import os, tempfile, botvow
keys = tempfile.mkdtemp(prefix="botvow-")
a, b = os.path.join(keys, "a.key.json"), os.path.join(keys, "b.key.json")
botvow.keygen("Agent A (fictional)", a)
botvow.keygen("Agent B (fictional)", b)
receipt, status = botvow.create_vow(
    [botvow.load_party_file(a, need_private=True),
     botvow.load_party_file(b, need_private=True)],
    payload_sha256="ab" * 32,
    summary_text="Agent A delivered a fictional payload to Agent B.",
)
assert status["complete"]
assert botvow.verify(receipt) == []
botvow.write_json(os.path.join(keys, "receipt.json"), receipt)
print("VERIFY OK", receipt[-1]["entry_hash"])
```

`create_vow` writes a sealed receipt when both private keys are present. `verify` returns an empty list on success. The receipt JSON is the proof; save it.

## Package names

`import botvow` exposes the names in `botvow.__all__`. Companion modules shipped in the same wheel:

| Import | Role |
| --- | --- |
| `botvow` | Create, sign, verify, key files, mandate check |
| `botvow.errors` | Stable `[BV-…]` codes for verifier reasons |
| `botvow_trust` | Additive `--trusted-keys` policy |
| `mcp_middleware` | `BotVowMCP` tool-call receipts |

## `__version__`

Package version string, currently the installed BotVow release.

```python
import botvow
print(botvow.__version__)
```

## `SPEC`, `SPEC_V2`, `SPEC_V3`

Receipt spec labels: `"botvow/0.1"`, `"botvow/0.2"`, `"botvow/0.3"`.

```python
import botvow
print(botvow.SPEC, botvow.SPEC_V2, botvow.SPEC_V3)
```

## `GENESIS_PREV`

The `prev_hash` of entry 0 (64 zero hex characters).

## `PQ_ALG`

Hybrid signature algorithm name: `"ML-DSA-87"`.

## `ReceiptLog`, `PartyRecord`, `VerifyResult`, `Signer`

Type aliases used by the public wrappers. A receipt is a `ReceiptLog` (list of entry dicts). A party file loads as a `PartyRecord`. `verify_result` returns a `VerifyResult` dict. `Signer` is an Ed25519 private key or a `HybridKey`.

## `HybridKey`

```python
HybridKey(ed_priv, pq_seed)
```

Hybrid signing identity: one Ed25519 private key and one ML-DSA-87 seed, used together. Attributes: `ed`, `pq`, `pq_seed`, `ed_raw`, `pq_raw`, `kid`. `load_party_file(..., need_private=True)` puts a `HybridKey` in `record["_priv"]` for a hybrid `.key.json` file. Constructing a hybrid key needs ML-DSA-87; otherwise `RuntimeError` ([BV-CRYPTO](errors.md#bv-crypto)).

`demo_hybrid(seed)` builds a deterministic demo `HybridKey`. Demo keys must never be used for a real vow.

## `has_mldsa`

```python
has_mldsa() -> bool
```

`True` when the installed `cryptography` package can sign and verify ML-DSA-87.

<!-- doc-test -->
```python
import botvow
print("ML-DSA-87", botvow.has_mldsa())
```

## `keygen`

```python
keygen(name, out_path, kind="bot", platform="bot", agent_card=None, pq=False) -> tuple[dict, str]
```

**Parameters.** `name` is the party label. `out_path` is the private `.key.json` path. `pq=True` writes a hybrid key.

**Returns.** `(private_record, public_path)`. The private file is mode 600. The public `.pub.json` file includes the fingerprint `sha256:<hex>`.

**Errors.** `ValueError` when hybrid keys need ML-DSA-87 and it is missing ([BV-CRYPTO](errors.md#bv-crypto)).

<!-- doc-test -->
```python
import os, tempfile, botvow
path = os.path.join(tempfile.mkdtemp(prefix="botvow-"), "agent.key.json")
rec, pub = botvow.keygen("Agent A (fictional)", path)
assert os.path.isfile(path) and os.path.isfile(pub)
assert "privkey" in rec and rec["name"].startswith("Agent A")
print("KEYGEN OK", pub)
```

## `load_party_file`

```python
load_party_file(path, need_private=False) -> dict
```

**Parameters.** `path` is a `.key.json` or `.pub.json` file. Set `need_private=True` when this process will sign.

**Returns.** Party record. A private file includes `_priv` (Ed25519 key or `HybridKey`). Public receipts never contain `_priv`.

**Errors.** `ValueError` when the file is missing, the kid does not match the keys, or a private key is required and absent ([BV-FILE](errors.md#bv-file)).

## `load_json` and `write_json`

```python
load_json(path) -> Any
write_json(path, obj, mode=0o644) -> None
```

`load_json` reads UTF-8 JSON. Missing or unreadable paths and malformed JSON raise `ValueError` ([BV-FILE](errors.md#bv-file), [BV-JSON](errors.md#bv-json)). `write_json` creates parent directories and replaces the file atomically.

## `parse_receipt_json`

```python
parse_receipt_json(raw) -> tuple[Any, list[str]]
```

Parse receipt JSON bytes or text. Returns `(value, errors)`. Never raises. Empty input, invalid UTF-8 and malformed JSON produce [BV-JSON](errors.md#bv-json) reasons.

<!-- doc-test -->
```python
import botvow
value, errors = botvow.parse_receipt_json("{not json")
assert value is None and errors
print(errors[0])
```

## `create_vow`

```python
create_vow(
    key_recs,
    peer_recs=None,
    payload_sha256=None,
    summary_text=None,
    purpose=None,
    receipt=None,
    ts=None,
    refs=None,
    spec_name=None,
    purchase_mandate=None,
    purchase_result=None,
) -> tuple[receipt, status]
```

Create or advance a receipt.

**Parameters.**

- `key_recs`: party records from `load_party_file`. Private keys may be present.
- `peer_recs`: public party records when the other private key is not on this machine.
- `payload_sha256`: 64 lowercase hex characters. The file itself is not stored.
- `summary_text`: short description, no personal data.
- `purpose`: chain purpose. Default `delivery`.
- `receipt`: an existing incomplete receipt to advance.
- `ts`: optional RFC 3339 UTC timestamp for genesis.
- `refs`: optional botvow/0.3 hash references (`type` and `sha256`).
- `spec_name`: `botvow/0.1`, `botvow/0.2` or `botvow/0.3`. Hybrid keys default to botvow/0.2 unless `spec_name` or `refs` selects botvow/0.3.
- `purchase_mandate` / `purchase_result`: optional botvow/0.3 agreement objects. Amounts are integers. Pass a salted SHA-256 for a payment instrument, never a card number.

**Returns.** `(receipt, status)`. `status` has `complete`, `next` and `errors`. A sealed two-party call with both private keys returns `complete=True`.

**Errors.** `ValueError` when there are fewer than two parties, the payload hash or summary is missing, specs would be mixed, or purchase fields are invalid ([BV-MANDATE-SHAPE](errors.md#bv-mandate-shape), [BV-SPEC](errors.md#bv-spec)).

The [sign then verify](#sign-then-verify) snippet is the minimal example.

## `sign_vow`

```python
sign_vow(key_rec, receipt) -> tuple[receipt, status]
```

Add this party's missing signature to the last entry of an incomplete receipt.

**Parameters.** `key_rec` from `load_party_file(..., need_private=True)`. `receipt` is the log to co-sign.

**Returns.** `(receipt, status)`.

**Errors.** `ValueError` when the record has no private key, the receipt is empty, or the kid is not a party ([BV-SIG](errors.md#bv-sig)).

<!-- doc-test -->
```python
import os, tempfile, botvow
d = tempfile.mkdtemp(prefix="botvow-")
a, b = os.path.join(d, "a.key.json"), os.path.join(d, "b.key.json")
botvow.keygen("Agent A (fictional)", a)
botvow.keygen("Agent B (fictional)", b)
rec_a = botvow.load_party_file(a, need_private=True)
pub_b = botvow.load_party_file(os.path.join(d, "b.pub.json"))
receipt, status = botvow.create_vow(
    [rec_a], peer_recs=[pub_b],
    payload_sha256="ab" * 32,
    summary_text="Agent A delivered a fictional payload to Agent B.",
)
assert status["complete"] is False
rec_b = botvow.load_party_file(b, need_private=True)
receipt, status = botvow.sign_vow(rec_b, receipt)
receipt, status = botvow.create_vow(
    [rec_a, rec_b], receipt=receipt,
    payload_sha256="ab" * 32,
    summary_text="Agent A delivered a fictional payload to Agent B.",
)
assert status["complete"] and botvow.verify(receipt) == []
print("COSIGN OK", receipt[-1]["entry_hash"])
```

When the two keys are on different machines, party A calls `create_vow` with its key and B's `.pub.json`, sends the incomplete receipt, and party B finishes with `sign_vow` / `create_vow`. See `examples/two-agents/run.sh`.

## `sign` and `asign`

```python
sign(entry, priv) -> None
await asign(entry, priv) -> None
```

Append this signer's signature (or hybrid pair) to `entry` in place. `priv` is an Ed25519 private key or a `HybridKey`. `asign` is the async counterpart and matches `sign`. These helpers sign one entry; `create_vow` builds and seals a full receipt.

## `verify` and `verify_log`

```python
verify(log, expected_head=None) -> list[str]
verify_log(log, expected_head=None) -> list[str]
```

Offline verification. Same rules for every party.

**Parameters.** `log` is the receipt list. `expected_head` is the published last `entry_hash`, when known.

**Returns.** A list of reason strings. Empty means VERIFY OK. Map reasons with `botvow.errors.classify` ([docs/errors.md](errors.md)).

**Errors.** Does not raise for a rejected receipt. `RuntimeError` when `cryptography` is missing ([BV-CRYPTO](errors.md#bv-crypto)). Unknown spec, broken hashes, bad signatures and a missing seal are returned as reasons ([BV-SPEC](errors.md#bv-spec), [BV-CHAIN-HASH](errors.md#bv-chain-hash), [BV-SIG-ED25519](errors.md#bv-sig-ed25519), [BV-SEAL](errors.md#bv-seal)).

<!-- doc-test -->
```python
import botvow
log = botvow.load_json("examples/bot2bot-log.json")
assert botvow.verify(log) == []
assert botvow.verify_log(log) == []
print("VERIFY OK")
```

## `averify`

```python
await averify(log, expected_head=None) -> list[str]
```

Async counterpart of `verify`. Same return value.

## `verify_result`

```python
verify_result(log, expected_head=None) -> dict
```

Structured result. Fields include `ok`, `errors`, `head`, `head_hash`, `valid_through_seq`, `as_of_ts`, `spec`, `revocations`, `refs`, `code` and `codes`. `code` is `None` when `ok` is true. Otherwise `code` is the first `[BV-…]` value ([docs/errors.md](errors.md)).

<!-- doc-test -->
```python
import botvow
result = botvow.verify_result(botvow.load_json("examples/bot2bot-log.json"))
assert result["ok"] is True and result["code"] is None
print("HEAD", result["head"])
```

## `verify_receipt_file` and `averify_receipt_file`

```python
verify_receipt_file(path, expected_head=None, trust_store=None) -> dict
await averify_receipt_file(path, expected_head=None, trust_store=None) -> dict
```

Load one receipt file and return a `verify_result` dict, plus `log`. File errors become `ok=False` ([BV-FILE](errors.md#bv-file), [BV-JSON](errors.md#bv-json)). A receipt that contains a private key field is rejected ([BV-PRIVKEY](errors.md#bv-privkey)). Pass a `TrustStore` from `botvow_trust.load_trust_store` to apply pinning after cryptographic verification.

<!-- doc-test -->
```python
import botvow
result = botvow.verify_receipt_file("examples/bot2bot-log.json")
assert result["ok"] is True
print("FILE OK", result["head"])
```

## `check_mandate`

```python
check_mandate(logs) -> list[str]
```

Read-only purchase-mandate check. Same offline rules as `botvow check-mandate`.

**Parameters.** `logs` is one receipt or a list of receipts (mandate, optional result).

**Returns.** A list of reason strings. Empty means MANDATE OK.

**Errors.** Does not raise for a rejected mandate. Reasons include over-limit amounts, currency mismatch, cancelled mandates and missing refs ([BV-MANDATE-OVER-LIMIT](errors.md#bv-mandate-over-limit), [BV-MANDATE-CURRENCY](errors.md#bv-mandate-currency), [BV-MANDATE-CANCELLED](errors.md#bv-mandate-cancelled), [BV-MANDATE-REF](errors.md#bv-mandate-ref)). Floats are rejected ([BV-MANDATE-FLOAT](errors.md#bv-mandate-float)).

<!-- doc-test -->
```python
import botvow
mandate = botvow.load_json("conformance/vectors/mandate-valid.json")
result = botvow.load_json("conformance/vectors/mandate-result-valid.json")
assert botvow.check_mandate([mandate, result]) == []
print("MANDATE OK")
```

## `canon`, `sha256_hex`, `entry_hash`, `has_float`

```python
canon(obj) -> bytes
sha256_hex(data) -> str
entry_hash(entry) -> str
has_float(value) -> bool
```

`canon` returns BotVow canonical JSON (SPEC.md section 3). Floats are rejected ([BV-CANON](errors.md#bv-canon)). `sha256_hex` returns lowercase hex. `entry_hash` hashes the canonical entry without the `entry_hash` field. `has_float` walks dicts and lists.

<!-- doc-test -->
```python
import botvow
blob = botvow.canon({"b": 1, "a": 2})
assert botvow.has_float({"n": 1.5}) is True
print(botvow.sha256_hex(blob))
```

## `demo_key` and `demo_hybrid`

```python
demo_key(seed) -> Ed25519 private key
demo_hybrid(seed) -> HybridKey
```

Deterministic keys derived from a public seed string, used by published samples. Never use them for a real vow. `demo_hybrid` needs ML-DSA-87.

## `main`

```python
main(argv=None) -> int
```

CLI entry point used by the `botvow` console script. `None` reads `sys.argv`. Returns the process exit code. With no arguments it starts the MCP server.

## `botvow.errors`

Import: `from botvow.errors import classify, format_error, attach_codes`.

Verification outcomes stay VALID or REJECTED. These helpers only name the reason.

| Name | Role |
| --- | --- |
| `CODES` | Documented code → meaning and hint |
| `DOC_PATH` | `"docs/errors.md"` |
| `classify(message)` | Stable code for one reason string |
| `hint_for(code)` | One-line fix hint |
| `doc_anchor(code)` | Anchor such as `bv-json` |
| `format_error(message)` | `error [BV-…]: … Hint: … See docs/errors.md#…` |
| `format_errors(errors)` | Format every reason |
| `codes_for(errors)` | Code for every reason |
| `primary_code(errors)` | First code, or `None` |
| `allowlisted_code(value)` | Copy a documented code, else `BV-REJECTED` |
| `public_summary(code)` | Meaning and hint with no receipt content |
| `attach_codes(result)` | Add `code` / `codes` without removing existing fields |

Unknown reasons map to [BV-REJECTED](errors.md#bv-rejected). Full catalogue: [docs/errors.md](errors.md).

<!-- doc-test -->
```python
from botvow.errors import classify, format_error
assert classify("prev_hash does not match hash of entry 1") == "BV-CHAIN-HASH"
line = format_error("empty log")
assert "[BV-EMPTY]" in line and "docs/errors.md#bv-empty" in line
print(line)
```

## Trust store (`botvow_trust`)

Import: `import botvow_trust`. Pinning is additive. The receipt is verified as usual; then every genesis signer must match a pinned key or fingerprint. Wire formats are unchanged.

| Name | Role |
| --- | --- |
| `TrustStore` | Pinned keys and fingerprints |
| `TrustEntry` | One pinned key, with optional lifecycle |
| `load_trust_store(path)` | Load a JSON file or a directory of public-key files |
| `apply_trust_store(result, log, store)` | Apply policy after cryptographic verification |
| `trust_policy_errors(log, store)` | `(code, messages)` |
| `untrusted_key_errors(log, store)` | `untrusted_key` messages only |
| `public_key_fingerprint(ed_raw, pq_raw=None)` | Canonical `sha256:<hex>` fingerprint |
| `fingerprint_hex(fingerprint)` | Hex digest without the prefix |
| `decode_key_bytes(value)` | Decode hex, base64 or base64url public keys |
| `receipt_parties(log)` | Genesis parties |
| `receipt_timestamps(log)` | Parseable entry timestamps |
| `parse_iso8601_utc(value, field)` | ISO-8601 UTC; raises `ValueError` when unreadable |
| `parse_receipt_ts(value)` | Receipt `ts`, or `None` |
| `is_trust_policy_error(code)` | True for the four policy codes |
| `UNTRUSTED_KEY` | `untrusted_key` ([BV-TRUST-UNKNOWN-KEY](errors.md#bv-trust-unknown-key)) |
| `KEY_NOT_YET_VALID` | `key_not_yet_valid` ([BV-TRUST-NOT-YET-VALID](errors.md#bv-trust-not-yet-valid)) |
| `KEY_EXPIRED` | `key_expired` ([BV-TRUST-EXPIRED](errors.md#bv-trust-expired)) |
| `KEY_REVOKED` | `key_revoked` ([BV-TRUST-REVOKED](errors.md#bv-trust-revoked)) |
| `TRUST_POLICY_ERRORS` | Those four codes |
| `sha256_hex(data)` | Hex SHA-256 used by fingerprints |

`load_trust_store` raises `ValueError` when the path is empty, missing, or a timestamp field is not ISO-8601 UTC ([BV-TRUST-STORE](errors.md#bv-trust-store)).

<!-- doc-test -->
```python
import os, tempfile, botvow, botvow_trust
log = botvow.load_json("examples/bot2bot-log.json")
assert botvow.verify(log) == []
path = os.path.join(tempfile.mkdtemp(prefix="botvow-"), "trust.json")
botvow.write_json(path, {"trusted_keys": log[0]["content"]["parties"]})
store = botvow_trust.load_trust_store(path)
result = botvow_trust.apply_trust_store(botvow.verify_result(log), log, store)
assert result["ok"] is True and result.get("trusted") is True
print("TRUST OK")
```

## MCP middleware (`BotVowMCP`)

Import: `from mcp_middleware import BotVowMCP`.

```python
BotVowMCP(
    key_paths=None,
    peer_paths=None,
    out_path=None,
    spec=None,
    purpose=None,
    summary_prefix=None,
    profile="auto",
)
```

Record MCP tool calls as co-signed receipts. The receipt stores the tool name and the SHA-256 of the canonical arguments and response. Raw arguments are not stored.

**Parameters.** `key_paths` are local `.key.json` files. `peer_paths` are public `.pub.json` files. If no keys are passed, matching keys are generated. `profile` is `"auto"` (default), `"ed25519"` or `"pq"`. `auto` writes botvow/0.3 when ML-DSA-87 is available and botvow/0.1 otherwise.

**Methods.** `call(tool_name, arguments, handler)` runs the handler and records the call. `acall` is the async counterpart. `wrap(tool_name, handler)` returns a recorded callable. `record` / `arecord` sign one tool-call record.

**Errors.** `ValueError` for an unknown profile or mixed key types. `RuntimeError` when `profile="pq"` needs ML-DSA-87 ([BV-CRYPTO](errors.md#bv-crypto)). Handler exceptions are recorded, then re-raised.

Helpers in the same module: `record_tool_call`, `arecord_tool_call`, `canonical_sha256`, `tool_call_record`, `pq_available`, `resolve_profile`, `prepare_parties`, `agreement_hashes`, `dumps_canonical`, `load_receipt`.

<!-- doc-test -->
```python
import botvow
from mcp_middleware import BotVowMCP
vow = BotVowMCP()
result = vow.call("search_catalog", {"q": "mug"}, lambda args: {"hits": 1})
assert result == {"hits": 1}
assert vow.last_receipt is not None
assert botvow.verify(vow.last_receipt) == []
print("MCP RECEIPT OK", vow.spec)
```

## Editor type hints

The wheel ships `botvow/py.typed`. Public wrappers carry type hints. Point the editor at the installed package; no extra stub package is required.
