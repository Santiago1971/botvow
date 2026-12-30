# Rust verifier

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. Code is Apache License 2.0 (LICENSE). This note is CC BY 4.0 (LICENSE-docs).

`rust/botvow` is the fourth independent BotVow implementation. It is a pure-Rust offline verifier: no C, no CGO, and no Python or Node runtime. It checks the same rules as `python3 tools/botvow.py verify` and `check-mandate`.

- `botvow/0.1` (Ed25519), `botvow/0.2` and `botvow/0.3` (Ed25519 and ML-DSA-87, both required)
- RFC 8785 canonical JSON, co-signatures, hash chain, forbidden `content` keys
- `revoke` after `seal`; later entries signed by the revoked key are rejected
- purchase mandates: integer amounts, currency, merchant and MCC allowlists, time window, cancellation
- additive `--trusted-keys` policy with `untrusted_key`, `key_not_yet_valid`, `key_expired` and `key_revoked`

## CLI

From `rust/botvow`:

```bash
cargo build --release
./target/release/botvow-verify verify ../../conformance/vectors/v01-valid-sealed.json
./target/release/botvow-verify verify ../../docs/verify/examples/valid-chain.json --trusted-keys ./trust.json --json
./target/release/botvow-verify check-mandate \
  ../../conformance/vectors/mandate-valid.json \
  ../../conformance/vectors/mandate-result-valid.json
```

`verify` prints `VERIFY OK` or `REJECTED`. `--json` prints the structured result, including the exact trust-store error code.

## Tests

```bash
cd rust/botvow
cargo test --release
```

The tests load `conformance/manifest.json` (38 vectors), `tests/jcs_vectors.json` (25 valid + 7 reject) and `tests/trust_store_vectors.json` (9 lifecycle cases).

Benchmark the 38 official vectors:

```bash
cargo run --release --example bench_conformance
```

A receipt is technical evidence, with no guaranteed legal value. Demo keys in `examples/` and `conformance/` are fictional.
