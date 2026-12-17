# Fictional purchase mandate

Owner Demo (fictional) authorises Buyer Demo Bot (fictional) to buy once, up to 5000 EUR cents, at `corner-shop.example`, MCC `5945`. The buyer then records a Demo ceramic mug for 2400 EUR cents. A second result records 6000 EUR cents, which is over that limit. A third receipt cancels a mandate before any purchase.

The receipts are botvow/0.3. `create` seals a chain as soon as the agreement is co-signed, and it has no step that appends an `amendment`, so the purchase result is a second sealed chain. `mandate_entry_hash` and a `botvow.purchase_mandate` ref point at the mandate agreement. The limits of this profile are in [docs/purchase-mandates.md](../../docs/purchase-mandates.md).

BotVow does not move money, issue a card, store a card number, or call Stripe. The payment instrument in the mandate is a salted SHA-256. The preimage is a fictional string in `run.py`, not a token and not a PAN, and it is not stored in the receipt.

Demo keys are derived from fixed public seeds when `--write` runs. They are fictional. Never use them for a real vow, and do not commit a `.key.json` file. ML-DSA-87 signatures are hedged, so `--write` does not reproduce the committed receipt bytes. Check the files in this directory.

```bash
./examples/agent-purchase-mandate/run.sh
```

The script needs `cryptography>=48` (`pip install "botvow[pq]"`). Without it, the script prints SKIP and exits 0.

From the repository root:

```bash
python3 tools/botvow.py verify examples/agent-purchase-mandate/mandate.json
python3 tools/botvow.py verify examples/agent-purchase-mandate/result.json
python3 tools/botvow.py check-ref \
  examples/agent-purchase-mandate/mandate.json \
  examples/agent-purchase-mandate/purchase-mandate.json
python3 tools/botvow.py check-ref \
  examples/agent-purchase-mandate/result.json \
  examples/agent-purchase-mandate/payment-receipt.txt
python3 tools/botvow.py check-mandate \
  examples/agent-purchase-mandate/mandate.json \
  examples/agent-purchase-mandate/result.json
```

`check-mandate` prints `MANDATE OK` and exits 0.

The over-limit result still verifies. The mandate check does not:

```bash
python3 tools/botvow.py verify examples/agent-purchase-mandate/result-over-limit.json
python3 tools/botvow.py check-ref \
  examples/agent-purchase-mandate/result-over-limit.json \
  examples/agent-purchase-mandate/payment-receipt-over-limit.txt
python3 tools/botvow.py check-mandate \
  examples/agent-purchase-mandate/mandate.json \
  examples/agent-purchase-mandate/result-over-limit.json
```

Exit 1, `REJECTED`, because `amount_minor` 6000 is greater than `max_amount_minor` 5000.

The cancelled mandate verifies, and the mandate check rejects it:

```bash
python3 tools/botvow.py verify examples/agent-purchase-mandate/cancelled.json
python3 tools/botvow.py check-ref \
  examples/agent-purchase-mandate/cancelled.json \
  examples/agent-purchase-mandate/cancelled-mandate.json
python3 tools/botvow.py check-mandate examples/agent-purchase-mandate/cancelled.json
```

Exit 1, `REJECTED`, because the mandate is cancelled (`termination`, then `seal`).

`check-mandate` does not sign, does not write a file, and does not use the network.
