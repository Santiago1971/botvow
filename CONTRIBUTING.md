# Contributing to BotVow

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors.

Thank you for helping. BotVow is a small, open project. Pull requests, bug reports, and documentation fixes are welcome.

## How to contribute

1. Open a pull request against `main` on [Santiago1971/botvow](https://github.com/Santiago1971/botvow).
2. Keep the change focused, and describe what you changed and why.
3. Run the test suite before you submit:

```bash
python3 -m unittest discover -s tests
python3 tools/scan_private_keys.py
python3 tools/check_docs.py commands
python3 tools/check_docs.py links
```

4. Keep `conformance/` and `tools/botvow.py` clean unless you are intentionally changing core behavior. If you do change that behavior, update the matching tests and explain the change in the pull request.

Please read [POLICY.md](POLICY.md) before recording receipts. Do not commit private keys (`.key.json` files), passwords, or tokens.

## Licensing and DCO

BotVow uses inbound=outbound licensing. There is no Contributor License Agreement.

By submitting a pull request or other contribution to `Santiago1971/botvow`, you certify that you have the right to submit it under the Developer Certificate of Origin 1.1, and you agree that the contribution is licensed under the repository's Apache License 2.0 (`LICENSE`).

The Developer Certificate of Origin 1.1 is a statement that:

- the contribution is your original work, or you have the right to submit it under the license indicated in the file;
- you understand that the contribution and a record of it, including any sign-off, are public.

The full DCO 1.1 text is at https://developercertificate.org/.
