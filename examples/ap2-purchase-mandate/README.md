# AP2-style purchase mandate

Owner Demo (fictional) and Buyer Demo Bot (fictional) co-sign a botvow/0.3 `purchase_mandate` receipt. The buyer then records two linked `purchase_result` receipts:

1. **Approved and in-bounds.** `status: "captured"`, `amount_minor` 2400. `check-mandate` prints `MANDATE OK`.
2. **Declined and out-of-bounds.** `status: "declined"`, `amount_minor` 6000, over `max_amount_minor` 5000. `check-mandate` prints `REJECTED`. The receipt still verifies as a chain. Mandate obedience is judged on the attempt, even when the processor declined and no money moved. That is the same rule as the 37th conformance vector `mandate-declined-out-of-bounds`.

BotVow does not move money, store a card number, or call a payment network. The payment instrument is a salted SHA-256. Fictional keys stay in a temporary directory. Never commit a `.key.json` file. botvow/0.3 is hybrid-only (`cryptography>=48`). The CLI `create` command has no purchase-mandate flags; this script uses the same `create_vow` library path as MCP.

From the repository root:

```bash
python3 examples/ap2-purchase-mandate/run.py
```

After the three receipts exist, the offline checks are:

```bash
python3 tools/botvow.py check-mandate mandate.json result.json
# MANDATE OK

python3 tools/botvow.py check-mandate mandate.json result-declined.json
# REJECTED — amount_minor 6000 is greater than max_amount_minor 5000

node --input-type=module -e '
import { readFileSync } from "node:fs";
import { checkMandate } from "./js/botvow.mjs";
const mandate = JSON.parse(readFileSync("mandate.json", "utf8"));
const result = JSON.parse(readFileSync("result.json", "utf8"));
console.log(checkMandate(mandate, result));
'
```

The limits of this profile are in [docs/purchase-mandates.md](../../docs/purchase-mandates.md).
