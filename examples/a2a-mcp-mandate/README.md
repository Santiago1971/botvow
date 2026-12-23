# A2A task, local MCP, and a purchase mandate

Fictional owner, buyer and seller. The script runs offline. Hybrid keys (`botvow keygen --pq`: Ed25519 and ML-DSA-87) are written under a temporary directory and deleted on exit. Never commit a `.key.json` file. botvow/0.3 is hybrid-only, so this example does not use Ed25519-only keys.

```bash
./examples/a2a-mcp-mandate/run.sh
```

The script needs `cryptography>=48` (`pip install "botvow[pq]"`). Without it, the script prints SKIP and exits 0. It talks to `python3 tools/mcp_server.py` over stdio with newline-delimited JSON-RPC. It does not need the MCP Python SDK package.

## What it does

1. **Mandate.** Owner Demo (fictional) and Buyer Demo Bot (fictional) call the local MCP tool `create_vow` with `purchase_mandate`: `max_amount_minor` 5000, `currency` EUR, `merchant_allowlist` `corner-shop.example`, `mcc_allowlist` `5945`, `expires` `2026-12-31T23:59:59Z`. The sealed botvow/0.3 receipt stores hash refs for the mandate bytes and the salted payment-instrument SHA-256. The limits of the profile are in [docs/purchase-mandates.md](../../docs/purchase-mandates.md).
2. **A2A request.** The buyer builds a `SendMessage` envelope. Task metadata under `https://botvow.org/a2a/purchase-mandate` carries `mandate_id` and the mandate agreement `entry_hash`. No network call is made.
3. **MCP delivery and result.** Buyer and seller call `create_vow` and `verify_vow` for a delivery receipt, then `create_vow` with `purchase_result` for an in-bounds purchase and for a second purchase whose `amount_minor` is 6000. The completed A2A task attaches the delivery receipt and the purchase-result receipt under metadata key `https://botvow.org/a2a/receipt`.
4. **MCP check_mandate.** The same stdio server accepts the in-bounds result (`MANDATE OK`) and rejects the over-limit result (`REJECTED`, amount over `max_amount_minor`). The over-limit receipt still verifies as a BotVow chain. The mandate check is what fails.

`create_vow` seals a chain as soon as the agreement is co-signed, so the purchase result is a second chain. `check_mandate` does not sign, does not write a file, and does not use the network.

BotVow does not move money, issue a card, store a card number, or call Stripe. The payment instrument in the mandate is a salted SHA-256. The preimage is a fictional string in `run.py`.

When the two keys of a real delivery are on different machines, pass one `key_paths` entry and the other party's `.pub.json` as `peer_paths`, then have the other party co-sign. This script keeps every fictional key on one machine so the run stays offline and self-contained.
