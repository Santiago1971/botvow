# Record MCP tool calls and A2A tasks as BotVow receipts

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. This guide is CC BY 4.0 ([LICENSE-docs](../../LICENSE-docs)).

This page is for developers who already run an MCP server, an MCP client, or an A2A agent and want one signed receipt per tool call or per task. Anyone can later verify that receipt offline with the public keys listed in it.

MCP (Model Context Protocol) and A2A (Agent2Agent) are public protocols. This repository is not affiliated with the MCP project, the A2A project, Google, or the Linux Foundation. The names appear here only to describe where a receipt hook can sit.

Receipt wire formats `botvow/0.1`, `botvow/0.2` and `botvow/0.3` are unchanged. [SPEC.md](../../SPEC.md) stays the normative source. This guide documents APIs and CLIs that already exist in this repository. It adds no adapter, example, or language.

Until the Board of 14 January 2027, or until an external challenge entry, this repository does not add a new language, adapter, or example. Read [POLICY.md](../../POLICY.md) before you record anything.

## Where the receipt hook sits

Put the hook next to the code that sees the tool arguments and the tool result. Hash those bytes. Sign a receipt. Save the JSON. Do not put private keys, raw arguments, or personal data in the receipt.

| Place | Existing hook | What it records |
| --- | --- | --- |
| MCP server | `mcp_middleware.BotVowMCP` (`call`, `acall`, `wrap`) and Node `BotVowMCP` in [`js/mcp-middleware.mjs`](../../js/mcp-middleware.mjs) | One co-signed receipt per tool call: tool name, SHA-256 of the canonical arguments, SHA-256 of the canonical response |
| MCP client | Local stdio server in [mcp-clients.md](../mcp-clients.md): `create_vow`, `verify_vow`, `check_mandate` | A receipt the client asks BotVow to create or verify after a tool result is saved |
| A2A task | [`examples/a2a-receipts/`](../../examples/a2a-receipts/) | Inbound receipt on `tasks/send` metadata, then a result receipt on the completed task |
| HTTP | Go `SignMiddleware`, `ReceiptMiddleware`, `VerifyMiddleware`, `ReceiptTransport` in [`go/botvow`](../../go/botvow/) | Request and response body hashes on `X-BotVow-Receipt` |

Python and Node ship `BotVowMCP` tool-call wrappers. HTTP middleware in this repository is the Go `net/http` API. Async Python helpers `await botvow.asign(entry, key)` and `await botvow.averify(log)` match `sign` and `verify`.

`BotVowMCP` `profile="auto"` (the default) writes hybrid `botvow/0.3` when ML-DSA-87 is available and classic Ed25519 `botvow/0.1` otherwise. `profile="ed25519"` always writes `botvow/0.1`. `profile="pq"` requires `botvow/0.3` and `pip install "botvow[pq]"`.

Each `BotVowMCP` call writes a new sealed receipt. Later receipts from the same recorder carry the previous receipt's head hash in the summary and, on `botvow/0.3`, a `botvow.previous_head` ref. Save every receipt file.

## Flow

```mermaid
sequenceDiagram
    participant Agent
    participant Middleware as Receipt middleware
    participant Tool as Tool or peer agent
    participant Auditor

    Agent->>Middleware: tool call or A2A task
    Middleware->>Middleware: sign receipt entry, chain to previous head
    Middleware->>Tool: run the tool or accept the task
    Tool->>Middleware: result
    Middleware->>Middleware: hash the result and seal the receipt
    Middleware->>Agent: result plus receipt JSON
    Note over Auditor: later, offline
    Auditor->>Auditor: verify with Python, Node, Go, Rust, or WASM in the browser
```

The middleware signs with keys that stay on the operator's machine. The auditor needs the receipt file and the public keys already listed in it.

## MCP server

Wrap the handler that already runs the tool. `call` is the sync path. `acall` awaits an async handler. `wrap` returns a recorded callable and picks `acall` when the handler is a coroutine function.

From a clone, with the checkout installed:

<!-- doc-test -->
```python
import asyncio
import botvow
from mcp_middleware import BotVowMCP

vow = BotVowMCP(profile="pq")
result = vow.call("search_catalog", {"q": "mug"}, lambda args: {"hits": 1})
assert result == {"hits": 1}
assert vow.last_receipt is not None
assert botvow.verify(vow.last_receipt) == []

async def search(arguments):
    return {"hits": 1, "q": arguments["q"]}

async def run():
    recorded = await vow.acall("search_catalog", {"q": "bowl"}, search)
    assert recorded == {"hits": 1, "q": "bowl"}
    wrapped = vow.wrap("search_catalog", search)
    second = await wrapped({"q": "pot"})
    assert second == {"hits": 1, "q": "pot"}
    errors = await botvow.averify(vow.last_receipt)
    assert errors == []

asyncio.run(run())
print("MCP SERVER RECEIPT OK", vow.spec, vow.previous_head)
```

<!-- doc-test -->
```python
import asyncio
import os
import tempfile
import botvow

async def run():
    work = tempfile.mkdtemp(prefix="botvow-async-")
    a = os.path.join(work, "a.key.json")
    b = os.path.join(work, "b.key.json")
    botvow.keygen("Async Bot A (fictional)", a, pq=True)
    botvow.keygen("Async Bot B (fictional)", b, pq=True)
    rec_a = botvow.load_party_file(a, need_private=True)
    rec_b = botvow.load_party_file(b, need_private=True)
    receipt, status = botvow.create_vow(
        [rec_a, rec_b],
        payload_sha256="ab" * 32,
        summary_text="Async Bot A delivered a fictional payload to Async Bot B.",
        spec_name=botvow.SPEC_V3,
    )
    assert status["complete"]
    last = receipt[-1]
    entry = {k: last[k] for k in ("spec", "chain_id", "seq", "prev_hash", "ts", "type", "author", "content")}
    await botvow.asign(entry, rec_a["_priv"])
    await botvow.asign(entry, rec_b["_priv"])
    assert await botvow.averify(receipt) == []
    print("ASYNC SIGN VERIFY OK", receipt[-1]["entry_hash"])

asyncio.run(run())
```

`await botvow.asign(entry, key)` matches `botvow.sign`. `await botvow.averify(log)` matches `botvow.verify`. These helpers sign or check one log. `BotVowMCP` builds the tool-call receipt.

Pass existing key files when the keys already exist: `BotVowMCP(["caller.key.json", "server.key.json"], out_path="receipt.json")`. When the other party's private key is not on this machine, pass `peer_paths=["caller.pub.json"]`. If both private keys are present, each call seals a complete receipt.

The existing FastMCP-style runner uses the same `BotVowMCP` class:

<!-- doc-test -->
```bash
python3 examples/mcp-server-receipts/run_python.py
```

Node `BotVowMCP` in [`js/mcp-middleware.mjs`](../../js/mcp-middleware.mjs) uses `call` and `wrap`. From a clone (Node 20 or later):

<!-- doc-test -->
```bash
node examples/mcp-server-receipts/run_node.mjs
```

`record_tool_call` and `arecord_tool_call` wrap one call and return `(result, receipt)`. Public method names and parameters: [python-api.md](../python-api.md#mcp-middleware-botvowmcp).

The BotVow MCP server itself (`create_vow`, `verify_vow`, `check_mandate`) is a separate stdio helper. Start it from a clone with `python3 tools/mcp_server.py`. It does not keep receipts. Save the JSON the tool returns.

<!-- doc-test mcp -->
```bash
python3 tools/mcp_server.py
```

## MCP client

Configure a local stdio client as in [mcp-clients.md](../mcp-clients.md). After the client receives a tool result, call `create_vow` with local `key_paths` and a `payload_path` or `payload_sha256`. Then call `verify_vow` on the saved receipt. Pass file paths. Do not paste `.key.json` contents into the chat.

`create_vow` arguments: `key_paths`, `peer_paths`, `payload_path` or `payload_sha256`, `summary`, `purpose`, `receipt_path`, `out_path`, `refs`, `spec`, `purchase_mandate`, `purchase_result`. Full list: [AGENTS.md](../../AGENTS.md).

## A2A task send and complete

[`examples/a2a-receipts/demo.py`](../../examples/a2a-receipts/demo.py) is the existing loopback flow:

1. Agent A seals an agreement receipt with `BotVowMCP`.
2. Agent A sends JSON-RPC `tasks/send` with that receipt in task metadata under `https://botvow.org/a2a/receipt`.
3. Agent B verifies the inbound receipt offline. A missing or tampered receipt is rejected.
4. Agent B runs the task, seals a result receipt, and returns it on the completed task metadata.
5. Agent A verifies the result receipt offline.

From the repository root:

<!-- doc-test -->
```bash
python3 examples/a2a-receipts/demo.py
```

Expected lines include `VERIFY OK` and `tampered receipt REJECTED over the wire`. A related purchase-mandate flow is [`examples/a2a-mcp-mandate/`](../../examples/a2a-mcp-mandate/): MCP `create_vow`, an A2A task reference, `verify_vow`, then `check_mandate`.

## HTTP middleware

Go `net/http` helpers in [`go/botvow`](../../go/botvow/):

- `SignMiddleware` (alias `ReceiptMiddleware`) wraps an `http.Handler`, hashes the request and response bodies, seals a receipt, and sets `X-BotVow-Receipt` (base64url JSON).
- `ReceiptTransport` does the same for an outbound request.
- `VerifyMiddleware` reads that header, calls `VerifyWithOptions`, and stores the result on the request context.
- `VerifiedReceiptFromContext` returns the verified receipt.
- A missing, malformed, or tampered receipt returns 401. An untrusted, expired, or revoked key returns 403 when a `*TrustStore` is set. `AllowUnsigned` and `AuditOnly` are optional.

Library notes and the `SignConfig` / `VerifyConfig` fields: [go/botvow/README.md](../../go/botvow/README.md). The runnable program is [`examples/go-http/`](../../examples/go-http/). Hybrid `botvow/0.3` receipts are large; raise proxy header limits if a hop drops `X-BotVow-Receipt`.

## Human approval

SPEC.md already defines the fields an approval record can use. This section does not add a field, an entry type, or a verifier rule.

Existing fields:

- SPEC.md section 1: entry `type` may be `amendment`. The author signs that entry (section 5). `genesis`, `agreement`, and `seal` are signed by every party.
- SPEC.md section 7: store `content.payload_sha256`, the SHA-256 of the approval or denial bytes. Keep the raw record outside the receipt. `content.summary` may appear only with `consent_to_publish_summary` true and a matching `summary_sha256`, and only when the summary holds no personal data.
- SPEC.md section 12.4 (`botvow/0.3`): `content.refs` items have `type` and `sha256`, plus optional `id`, `vct`, and `media_type`. A later result receipt can carry a ref whose `sha256` is the hash of the approval record.

`python3 tools/botvow.py create` and MCP `create_vow` write `genesis`, `proposal`, `agreement`, and `seal`. They have no argument that appends an `amendment` ([purchase-mandates.md](../purchase-mandates.md)). The existing path is therefore two sealed receipts:

1. **Before execution.** Write one receipt whose `payload_sha256` is the hash of the approval or denial record. On `botvow/0.3`, add a `content.refs` item for those same bytes.
2. **If the decision is allow.** Run the tool. Write a second receipt for the tool result. Keep both files.
3. **If the decision is deny.** Keep the denial receipt. Do not invent an output hash for a tool that did not run.

<!-- doc-test -->
```python
import hashlib
import json
import os
import tempfile
import botvow
from mcp_middleware import BotVowMCP

work = tempfile.mkdtemp(prefix="botvow-approve-")
approval = {"decision": "allow", "tool": "search_catalog"}
approval_bytes = json.dumps(approval, separators=(",", ":"), sort_keys=True).encode("utf-8")
approval_sha256 = hashlib.sha256(approval_bytes).hexdigest()
approver = os.path.join(work, "approver.key.json")
executor = os.path.join(work, "executor.key.json")
botvow.keygen("Approver Demo (fictional)", approver, pq=True)
botvow.keygen("Executor Demo (fictional)", executor, pq=True)
approval_receipt, status = botvow.create_vow(
    [botvow.load_party_file(approver, need_private=True),
     botvow.load_party_file(executor, need_private=True)],
    payload_sha256=approval_sha256,
    summary_text="Approver Demo recorded an allow decision for a fictional catalog lookup.",
    purpose="human-approval",
    spec_name=botvow.SPEC_V3,
    refs=[{"type": "other", "sha256": approval_sha256, "id": "approval"}],
)
assert status["complete"]
assert botvow.verify(approval_receipt) == []
approval_path = os.path.join(work, "approval.json")
botvow.write_json(approval_path, approval_receipt)

approval_file = os.path.join(work, "approval-record.json")
with open(approval_file, "wb") as fh:
    fh.write(approval_bytes)
vow = BotVowMCP([approver, executor], out_path=os.path.join(work, "tool.json"), profile="pq")
result = vow.call("search_catalog", {"q": "mug"}, lambda args: {"hits": 1})
assert result == {"hits": 1}
assert botvow.verify(vow.last_receipt) == []
print("APPROVAL THEN TOOL OK", approval_receipt[-1]["entry_hash"])
```

`check-ref` reports which `botvow/0.3` ref a file's SHA-256 matches. A related design note for approval on customer-controlled compute is [aws-bedrock-managed-agents.md](aws-bedrock-managed-agents.md).

## Keys, trust store, rotation, and revocation

Private keys stay on the operator's machine. `botvow keygen` writes a `.key.json` file with mode 600 and a public `.pub.json` file. Pass paths. Do not commit a `.key.json` file. Demo keys in `examples/` are fictional.

`--trusted-keys PATH` is an additive verification policy. Cryptographic checks still run first. An unlisted genesis signer fails with `untrusted_key`. `PATH` is a JSON trust store or a directory of public-key files. Python `verify_receipt_file` and `averify_receipt_file` take a `TrustStore` from `botvow_trust.load_trust_store`.

Trust-store lifecycle fields (`not_before`, `not_after`, `revoked_at`, `revoked`) are documented in [SECURITY.md](../../SECURITY.md). To rotate a key, pin the old key and the new key together and overlap their time windows. To revoke a compromised key and keep historical receipts auditable, set `revoked_at` to the compromise time.

`botvow/0.3` also has a `revoke` entry in the receipt log (SPEC.md section 12). `revoke` appends that entry. Verifiers reject any later entry signed by the revoked key. The revoke is visible only to holders of a copy of the log that includes it. It does not stop a running agent. See [What this does not protect](https://botvow.org/dev/#limits).

From a clone, these commands write keys and receipts under a temporary directory:

<!-- doc-test -->
```bash
WORKDIR=$(mktemp -d)
python3 tools/botvow.py keygen --name "Approver Demo (fictional)" --pq --out "$WORKDIR/approver.key.json"
python3 tools/botvow.py keygen --name "Executor Demo (fictional)" --pq --out "$WORKDIR/executor.key.json"
printf '%s\n' '{"decision":"allow","tool":"search_catalog"}' > "$WORKDIR/approval-record.json"
python3 tools/botvow.py create --key "$WORKDIR/approver.key.json" --key "$WORKDIR/executor.key.json" \
  --spec botvow/0.3 --payload "$WORKDIR/approval-record.json" \
  --ref type=other,file="$WORKDIR/approval-record.json" \
  --summary "Approver Demo recorded an allow decision for a fictional catalog lookup." \
  --out "$WORKDIR/approval.json"
python3 tools/botvow.py verify "$WORKDIR/approval.json"
python3 tools/botvow.py check-ref "$WORKDIR/approval.json" "$WORKDIR/approval-record.json"
python3 tools/botvow.py create --key "$WORKDIR/approver.key.json" --key "$WORKDIR/executor.key.json" \
  --spec botvow/0.3 --payload-sha256 abababababababababababababababababababababababababababababababab \
  --summary "Executor Demo recorded a fictional catalog lookup result." \
  --out "$WORKDIR/tool.json"
python3 tools/botvow.py chain "$WORKDIR/approval.json" "$WORKDIR/tool.json"
python3 tools/botvow.py revoke --key "$WORKDIR/approver.key.json" --in "$WORKDIR/approval.json" --out "$WORKDIR/approval.json"
python3 tools/botvow.py verify "$WORKDIR/approval.json"
```

## Offline verification

Verification needs the receipt file and the public keys listed in it. It needs no private key and no network.

From a clone:

<!-- doc-test -->
```bash
python3 tools/botvow.py verify examples/bot2bot-log.json
python3 tools/botvow.py verify examples/bot2bot-log.json --head ee5be8bb328d1e8465a80c4ae7e04647a61abcbbbc2c38fa1c0bd693c9e9d3c4
node js/cli.mjs verify examples/bot2bot-log.json
python3 - <<'PY'
import json, os, tempfile, subprocess, sys
log = json.load(open("examples/bot2bot-log.json", encoding="utf-8"))
path = os.path.join(tempfile.mkdtemp(prefix="botvow-trust-"), "trust.json")
json.dump({"trusted_keys": log[0]["content"]["parties"]}, open(path, "w", encoding="utf-8"))
subprocess.check_call([sys.executable, "tools/botvow.py", "verify", "examples/bot2bot-log.json", "--trusted-keys", path])
PY
```

The same receipts are checked by the verifiers already in this repository:

- Python: [python-api.md](../python-api.md)
- Node: [js/README.md](../../js/README.md)
- Go: [go/botvow/README.md](../../go/botvow/README.md)
- Rust: [rust/botvow/README.md](../../rust/botvow/README.md)
- Browser WASM: [https://botvow.org/verify](https://botvow.org/verify) loads the module in [rust/botvow-wasm/README.md](../../rust/botvow-wasm/README.md)

A valid result prints `VERIFY OK` and the head hash. `REJECTED` prints a `[BV-…]` code.

## Error handling

When verification fails, read the `[BV-…]` code, the original reason, and the hint. Look the code up in [errors.md](../errors.md). Common cases for this flow:

| Code | Typical cause |
| --- | --- |
| [BV-FILE](../errors.md#bv-file) | Receipt path missing or unreadable |
| [BV-JSON](../errors.md#bv-json) | Truncated or invalid JSON |
| [BV-CRYPTO](../errors.md#bv-crypto) | `cryptography` missing, or ML-DSA-87 unavailable for a hybrid receipt |
| [BV-CHAIN-HASH](../errors.md#bv-chain-hash) | Receipt edited or entries reordered |
| [BV-SIG-ED25519](../errors.md#bv-sig-ed25519) / [BV-SIG-MLDSA](../errors.md#bv-sig-mldsa) | Tampered entry or wrong key |
| [BV-SEAL](../errors.md#bv-seal) | Incomplete receipt, still waiting for a co-signature |
| [BV-HEAD](../errors.md#bv-head) | `--head` does not match the last `entry_hash` |
| [BV-TRUST-UNKNOWN-KEY](../errors.md#bv-trust-unknown-key) | Genesis signer missing from `--trusted-keys` |
| [BV-REVOKE](../errors.md#bv-revoke) | Later entry signed by a revoked `botvow/0.3` key |
| [BV-PRIVKEY](../errors.md#bv-privkey) | Private key field found in a receipt |

`BotVowMCP` re-raises a handler exception after it records the error state. `profile="pq"` without ML-DSA-87 raises `RuntimeError` and asks for `pip install "botvow[pq]"`.

## Limits

Same limits as [What this does not protect](https://botvow.org/dev/#limits):

- Verification is offline.
- A stolen signing key lets an attacker append valid receipts.
- BotVow does not prevent attacks and does not replace the service.
- It is not incident response and not a DORA control.

Also:

- The receipt records what the hook saw and signed. It does not prove what a model intended.
- `ts` is the author's claim. A key id is not bound to a real organisation or a real person (SPEC.md section 9).
- A receipt is technical evidence, with no guaranteed legal value.
- There is no blockchain.
