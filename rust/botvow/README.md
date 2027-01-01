# Rust signer, verifier and chain auditor

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. Code is Apache License 2.0 (LICENSE). This note is CC BY 4.0 (LICENSE-docs).

`rust/botvow` is the fourth independent BotVow implementation. It is pure Rust: no C, no CGO, and no Python or Node runtime. It generates keys, signs botvow/0.1 and botvow/0.3 receipts, verifies receipts, audits chains, and checks the same rules as `python3 tools/botvow.py verify`, `chain` and `check-mandate`.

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
./target/release/botvow keygen --name "Rust Demo Bot A (fictional)" --out /tmp/rust-a.key.json
./target/release/botvow keygen --name "Rust Demo Bot B (fictional)" --out /tmp/rust-b.key.json
./target/release/botvow create --key /tmp/rust-a.key.json --key /tmp/rust-b.key.json \
  --payload-sha256 0000000000000000000000000000000000000000000000000000000000000000 \
  --summary "Rust Demo Bot A delivered a fictional payload to Rust Demo Bot B." \
  --spec botvow/0.1 --out /tmp/rust-receipt.json
./target/release/botvow chain /tmp/rust-receipt.json --json
```

`verify` prints `VERIFY OK` or `REJECTED`. A rejection keeps the original reason and adds a `[BV-…]` code, a one-line hint and an absolute `docs/errors.md` link. `chain` prints `CHAIN OK` or `CHAIN FAILED`. `--json` prints the structured result, including the exact trust-store error code and the BV-* `code` / `codes`. The codes come from the generated table `errors.json`, the same mapping as Python and Node. `classify`, `error_codes` and `format_error` are the library entry points. `keygen --pq` writes a hybrid Ed25519 + ML-DSA-87 key for botvow/0.3. Private key material is not printed.

## Tests

```bash
cd rust/botvow
cargo test --release
```

The tests load `conformance/manifest.json` (38 vectors), `tests/jcs_vectors.json` (25 valid + 7 reject) and `tests/trust_store_vectors.json` (9 lifecycle cases). They also sign native botvow/0.1 and botvow/0.3 receipts and run `audit_chain`.

Benchmark the 38 official vectors:

```bash
cargo run --release --example bench_conformance
```

The same verifier also builds to WebAssembly for [https://botvow.org/verify/](https://botvow.org/verify/):

```bash
bash ../../scripts/build_wasm.sh
node ../../tests/test_wasm_verifier.mjs
```

A receipt is technical evidence, with no guaranteed legal value. Demo keys in `examples/` and `conformance/` are fictional.
