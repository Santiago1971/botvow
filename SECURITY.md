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

## Key pinning (`--trusted-keys`)

`--trusted-keys PATH` is an additive verification policy. It does not change botvow/0.1 or botvow/0.3 receipts. The verifier first checks signatures, hashes and chain rules. If that succeeds, every genesis signer must match a pinned public key or `sha256:<hex>` fingerprint. A missing signer fails with `untrusted_key` and a non-zero exit. The same policy is available on the Python CLI, the Go CLI, the Node CLI (`npx botvow verify`) and the GitHub Action input `trusted-keys`.

The canonical fingerprint is SHA-256 of the normalised public key material: the 32-byte Ed25519 key, or Ed25519 concatenated with ML-DSA-87 for a hybrid party. Python, Go and Node print and accept the same `sha256:<hex>` value.

`botvow keygen --profile auto|ed25519|pq` writes the private key with mode 600 and prints only paths, the profile and the fingerprint.

A receipt is technical evidence, with no guaranteed legal value. Demo keys are fictional.
