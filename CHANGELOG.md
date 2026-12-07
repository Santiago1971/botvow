# Changelog

## 0.2.1 — 2026-12-07

Package and MCP server release. The botvow/0.2 receipt format is unchanged.

- **Secret refusal:** `create_vow` and `verify_vow` reject extra and secret tool arguments (`privkey`, `pq_privkey`, `token`, `api_key`). A receipt that carries a private key field is refused.
- **Key scan in CI:** `tools/scan_private_keys.py` runs on every push and pull request so a private key is not committed.
- **Official stdio transport:** the local MCP server speaks the official newline-delimited MCP stdio transport (specification 2025-06-18) as well as the existing LSP-style Content-Length framing, and replies in the same style as the first request.
- **Framework examples:** `examples/frameworks/` shows `create_vow` and `verify_vow` through the OpenAI Agents SDK, CrewAI, LangChain and AutoGen. `docs/where-it-fits.md` places BotVow next to agent-payment standards and states that BotVow is not a payment protocol and does not use blockchain.
- **Docs:** the package is on PyPI (`uvx botvow` / `pip install botvow`); the old “prepared, not published” wording is removed.
- **Empty-line fix:** `_read_message` ignores an isolated empty line instead of treating it as an LSP header without Content-Length and shutting the server down.

## 0.2.0 — 2026-12-03

Adds botvow/0.2, a hybrid post-quantum version of the format. botvow/0.1 is unchanged.

- **Format botvow/0.2** (SPEC.md section 11, `schema/record-0.2.schema.json`): every party has an Ed25519 key and an ML-DSA-87 key (NIST FIPS 204) and signs every entry with both, over the same canonical body; ML-DSA uses the context string `botvow/0.2`. A party counts as having signed only if both signatures verify. The key id `bv2:...` is a hash of both public keys. Mixed versions and downgrades to 0.1 are rejected.
- **CLI:** `botvow keygen --pq` writes a hybrid key (`botvow/0.2-key`). `create`, `sign` and `verify` detect the version. Mixing 0.1 and 0.2 keys in one receipt is refused.
- **MCP:** `create_vow` and `verify_vow` handle 0.2 receipts made from hybrid key files.
- **Dependency:** new extra `pq` (`cryptography>=48`). Without it, 0.1 keeps working and 0.2 commands stop with a clear message.
- **Browser verifier** (`docs/js/verify.js`, `/criar/`): verifies 0.2 receipts with native WebCrypto ML-DSA when present, otherwise with an embedded copy of `@noble/post-quantum` 0.7.1 (not independently audited). New example `examples/receipt-demo-v02.json` and the shortcut `/criar/?demo=v02`. New clear refusals: downgrade, mixed versions, missing half of a hybrid signature.
- **Tests:** Python tests for 0.2, cross-language vectors in `tests/vectors/` (Python, Node and Chrome), more Node tests for the browser verifier.
- `tools/check_schema.py` picks the schema from the receipt's `spec`.

## 0.1.1 and earlier

See the git history.
