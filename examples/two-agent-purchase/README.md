# Two-agent purchase demo

A fictional Buyer Demo Bot and a fictional Supplier Demo Bot agree a bounded purchase: one mug, price 2400 EUR cents, ceiling 5000 EUR cents. They co-sign a botvow/0.3 receipt, verify it offline, show that a one-character edit is rejected, then revoke the buyer key (SPEC.md section 12) and verify the revoked log.

Keys are generated at runtime in a temporary directory and deleted on exit. Never commit a `.key.json` file. botvow/0.3 is hybrid-only (`cryptography>=48`): each party has an Ed25519 key and an ML-DSA-87 key.

From the repository root:

```bash
python3 examples/two-agent-purchase/demo.py
```

The script prints each step. A successful run ends with:

```text
Two-agent purchase demo: VERIFY OK, tamper REJECTED, revoke VERIFY OK
```

If Node or Go is installed, the same receipts are also checked with `js/botvow.mjs` and `go/botvow`.

A receipt is technical evidence, with no guaranteed legal value. The names and keys in this demo are fictional.
