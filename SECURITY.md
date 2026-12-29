# Security

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. This document is CC BY 4.0 (see LICENSE-docs).

BotVow receipts are verified offline. A malformed or hostile document must be rejected with a structured error. The verifier must not panic, crash, or raise an unhandled exception.

## Reporting

Report a suspected vulnerability privately to `hmv@mail.grokbot.com`. Do not open a public issue for an unfixed security problem.

## Go fuzz targets

The independent Go verifier in [`go/botvow`](go/botvow/) ships two native fuzz targets:

- `FuzzVerify` feeds arbitrary bytes to `VerifyChain`.
- `FuzzCanonicalize` feeds arbitrary bytes to `CanonicalizeJSON` (parse + RFC 8785 canonical form).

The seed corpus covers truncated JSON, trailing garbage, deep nesting, corrupt signatures and keys, algorithm and format confusion, broken `prev_hash` links, missing fields, invalid UTF-8, floats, and duplicate keys.

```bash
cd go/botvow
go test ./...
go test -fuzz=FuzzVerify -fuzztime=5s
go test -fuzz=FuzzCanonicalize -fuzztime=5s
```

`go test ./...` runs the seed corpus. A crash is a test failure.

## Cross-runtime adversarial suites

Python and Node run the same classes of hostile input:

```bash
python3 -m pytest tests/test_adversarial.py
node --test tests/test_adversarial.mjs
```

Each case must produce a structured rejection. The playground signer interoperability check is:

```bash
node tests/test_playground_interop.mjs
```

That test signs a `botvow/0.1` receipt with [`js/botvow-sign-browser.mjs`](js/botvow-sign-browser.mjs) and verifies it in Python, Node, Go and the browser verifier, then confirms that a 1-character tamper is rejected by all four.

A receipt is technical evidence, with no guaranteed legal value. Demo keys are fictional.
