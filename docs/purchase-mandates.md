# Purchase mandates

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. Licence: CC BY 4.0.

A purchase mandate is an application profile inside a botvow/0.3 receipt. The official JSON Schema for the standalone objects is [purchase-mandate.schema.json](https://botvow.org/schemas/purchase-mandate.schema.json) (`$defs` `PurchaseMandate` and `PurchaseResult`). It records the spending limit a human owner set for a buyer agent, and, in a second receipt, the purchase result the two parties say happened. Anyone with the files can check both offline. The profile does not change botvow/0.3: no new spec version, no new entry type, and no `rules` key in `content`.

BotVow does not call a payment network. Stripe Shared Payment Tokens, Visa Trusted Agent Protocol, Mastercard Agent Pay / Verifiable Intent, and Google AP2 (now at the FIDO Alliance) are the rails and the agent-recognition or checkout credentials. BotVow sits beside them as an open, neutral, offline-verifiable audit trail. A factual comparison of those systems, with their own sources, is in [where-it-fits.md](where-it-fits.md). This repository does not implement them.

| System | What it is for | What this profile stores |
|---|---|---|
| Stripe Shared Payment Token (via the Agentic Commerce Protocol) | A payment credential the provider can charge under its own limits | `payment_instrument.ref_sha256` and a `stripe.shared_payment_token` ref: a salted SHA-256 of an external id. Not the token. |
| Visa Trusted Agent Protocol | Recognise the agent on the HTTP request to the merchant | Nothing from the HTTP signature. The receipt is not a TAP message. |
| Mastercard Agent Pay and Verifiable Intent | Network authorisation and a proof of intent for the payment | No card credential and no Verifiable Intent object. A `payment.receipt` ref is a hash of whatever bytes the parties name. |
| Google AP2 / FIDO Alliance | Checkout and payment mandates for agent commerce | Not an AP2 mandate. AP2 bytes, when used, stay behind a hash ref, as in [the AP2 example](../examples/agent-purchase-ap2/). |

## Two sealed chains

`botvow create` and `create_vow`, once the agreement is co-signed, write the seal next. They have no argument that appends an `amendment` or a `termination`. `create_vow` can store `purchase_mandate` or `purchase_result` on the agreement. The published example therefore uses two botvow/0.3 chains, both hybrid (`bv2:` keys), both sealed:

1. **Mandate.** `agreement.content.purchase_mandate` with `profile` `botvow-purchase-mandate/0.1`. The parties are the owner and the buyer agent. Amounts are integers in minor currency units (`max_amount_minor` 5000 means 50.00 EUR, never a float). At least one of `merchant_allowlist` and `mcc_allowlist` is a non-empty list with no `*` wildcard. `content.refs` includes `botvow.purchase_mandate` (the hash of the mandate bytes) and `stripe.shared_payment_token` (the same hash as `payment_instrument.ref_sha256`).
2. **Result.** A second chain. `agreement.content.purchase_result` with `profile` `botvow-purchase-result/0.1`, the same `mandate_id`, and `mandate_entry_hash` equal to the mandate agreement's `entry_hash`. `content.refs` includes `botvow.purchase_mandate` (that entry hash) and `payment.receipt` (the hash of the payment-receipt bytes). Then `seal`.
3. **Cancellation before any purchase.** On the mandate chain, a `termination` entry co-signed by both parties, `content.purchase_mandate_cancel` with `mandate_id` and `mandate_entry_hash`, then `seal`.

`check-mandate` also accepts both objects in one receipt, linked the same way. `create` does not write that receipt. Party `kind` is only `bot` or `agent`. In the example the owner's key is `kind: bot` and the name is "Owner Demo (fictional)"; the buyer is `kind: agent`.

`captured` and `refunded` count toward `max_purchases`. `declined` and `failed` do not. A result outside the merchant, category, amount, currency or time window is still a violation when the status is `declined` or `failed`.

## Check the fictional example

Demo keys only. Do not use them for a real vow. No private key is in the directory.

```bash
python3 tools/botvow.py verify examples/agent-purchase-mandate/mandate.json
python3 tools/botvow.py verify examples/agent-purchase-mandate/result.json
python3 tools/botvow.py verify examples/agent-purchase-mandate/result-over-limit.json
python3 tools/botvow.py verify examples/agent-purchase-mandate/cancelled.json

python3 tools/botvow.py check-mandate \
  examples/agent-purchase-mandate/mandate.json \
  examples/agent-purchase-mandate/result.json
# MANDATE OK

python3 tools/botvow.py check-mandate \
  examples/agent-purchase-mandate/mandate.json \
  examples/agent-purchase-mandate/result-over-limit.json
# REJECTED — amount_minor 6000 is greater than max_amount_minor 5000

python3 tools/botvow.py check-mandate examples/agent-purchase-mandate/cancelled.json
# REJECTED — mandate pm-cancel-0001 is cancelled

python3 tools/botvow.py check-ref \
  examples/agent-purchase-mandate/mandate.json \
  examples/agent-purchase-mandate/purchase-mandate.json
python3 tools/botvow.py check-ref \
  examples/agent-purchase-mandate/result.json \
  examples/agent-purchase-mandate/payment-receipt.txt
python3 tools/botvow.py check-ref \
  examples/agent-purchase-mandate/cancelled.json \
  examples/agent-purchase-mandate/cancelled-mandate.json
```

`check-mandate` verifies the receipt first (signatures, hashes, the chain, revocations), then the profile. It does not sign, does not write a file, and does not use the network. Exit 0 is `MANDATE OK`. Any verification failure or profile violation is `REJECTED` and exit 1.

The story in the example: Owner Demo (fictional) authorises Buyer Demo Bot (fictional) to spend at most 5000 EUR cents, once, at `corner-shop.example`, MCC `5945`. The buyer records a mug at 2400 EUR cents. A second result receipt records 6000 EUR cents so the checker has an over-limit file. A third receipt cancels a mandate before purchase.

## Limits

- BotVow is evidence. It does not handle money, issue cards, store a card number, PAN or CVV, or process a payment.
- It does not block or freeze a card, and it does not cancel a payment token. That happens at the provider or the issuer. A `termination` entry is a line in this log.
- It does not stop a running agent. SPEC.md section 12.5: a revoke entry does not control the agent, tokens, or compute.
- `ts` and `purchased_at` are the author's claim. They are not a trusted timestamp (SPEC.md section 9).
- A key id is not bound to a real organisation or a real person (SPEC.md section 9). The names in a receipt are whatever the genesis says.
- A copy that ends at the `seal` still verifies and hides a later `revoke`. Compare `verify --head` with the head of the longer log to see that the shorter copy was cut. Holding the shorter file does not distribute the revoke (SPEC.md section 12.5).
