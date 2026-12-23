# A2A task, local MCP, and a purchase mandate

Fictional owner, buyer and seller. The script runs offline. Hybrid keys (`botvow keygen --pq`: Ed25519 and ML-DSA-87) are written under a temporary directory and deleted on exit. Never commit a `.key.json` file. botvow/0.3 is hybrid-only, so this example does not use Ed25519-only keys.

```bash
./examples/a2a-mcp-mandate/run.sh
```

The script needs `cryptography>=48` (`pip install "botvow[pq]"`). Without it, the script prints SKIP and exits 0. It talks to `python3 tools/mcp_server.py` over stdio with newline-delimited JSON-RPC. It does not need the MCP Python SDK package.

## What it does

1. **Mandate.** Owner Demo (fictional) and Buyer Demo Bot (fictional) co-sign a botvow/0.3 receipt whose agreement holds `purchase_mandate`: `max_amount_minor` 5000, `currency` EUR, `merchant_allowlist` `corner-shop.example`, `mcc_allowlist` `5945`, `expires` `2026-12-31T23:59:59Z`. `create_vow` has no argument for that object, so this chain is written with the same library helpers as [`examples/agent-purchase-mandate/`](../agent-purchase-mandate/). The limits of the profile are in [docs/purchase-mandates.md](../../docs/purchase-mandates.md).
2. **A2A request.** The buyer builds a `SendMessage` envelope. Task metadata under `https://botvow.org/a2a/purchase-mandate` carries `mandate_id` and the mandate agreement `entry_hash`. No network call is made.
3. **MCP delivery.** Buyer and seller call the local MCP tools `create_vow` and `verify_vow`. The sealed botvow/0.3 receipt stores hash refs for the mandate agreement and the payment-receipt bytes. The completed A2A task attaches that receipt, and the purchase-result receipt, under metadata key `https://botvow.org/a2a/receipt`.
4. **check-mandate.** `python3 tools/botvow.py check-mandate` accepts the in-bounds result (`MANDATE OK`) and rejects a second result whose `amount_minor` is 6000 (`REJECTED`, amount over `max_amount_minor`). The over-limit receipt still verifies as a BotVow chain. The mandate check is what fails.

`create_vow` writes a delivery receipt. It does not write `purchase_result`. The result chains used by `check-mandate` are therefore built with the library, the same way as the committed purchase-mandate example. `check-mandate` does not sign, does not write a file, and does not use the network.

BotVow does not move money, issue a card, store a card number, or call Stripe. The payment instrument in the mandate is a salted SHA-256. The preimage is a fictional string in `run.py`.

When the two keys of a real delivery are on different machines, pass one `key_paths` entry and the other party's `.pub.json` as `peer_paths`, then have the other party co-sign. This script keeps every fictional key on one machine so the run stays offline and self-contained.
