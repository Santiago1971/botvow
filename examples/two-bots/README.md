# Two-bots example (Casa and Loja)

Two fictional bots, Casa (home) and Loja (shop), co-sign a hybrid `botvow/0.3` receipt with the `botvow` CLI. Each bot keeps its own private key. The receipt stores the SHA-256 of `encomenda.txt`, not the file itself. After `VERIFY OK`, the script shows two tamper checks: a changed payload file no longer matches `payload_sha256`, and a changed receipt is `REJECTED`.

The run finishes in under 60 seconds. Keys and receipts stay in a temporary directory and are deleted on exit. Never commit a `.key.json` file.

## Run

Install the CLI, then from the repository root:

```bash
pip install botvow
sh examples/two-bots/run.sh
```

`botvow/0.3` needs hybrid keys (`botvow keygen --pq`) and ML-DSA-87. The published package pulls a `cryptography` release that provides it.

## Expected output

Step lines vary with temporary paths and timestamps. A successful run prints `VERIFY OK`, then the payload-hash mismatch, then `REJECTED` for the edited receipt, and exits 0. The last line is:

```text
Two-bots example: VERIFY OK, payload mismatch, receipt REJECTED
```

Incomplete `create` / `sign` steps exit 2 until the other bot signs; the script treats that as the expected hand-off. `verify` of the sealed receipt exits 0. `verify` of the tampered copy exits non-zero; the script catches that status and still exits 0 when `REJECTED` is printed.

A receipt is technical evidence, with no guaranteed legal value. The names and keys in this example are fictional.
