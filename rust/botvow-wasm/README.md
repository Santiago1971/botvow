# BotVow WebAssembly verifier

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. Code is Apache License 2.0 (LICENSE). This note is CC BY 4.0 (LICENSE-docs).

`rust/botvow-wasm` is a thin `wasm-bindgen` binding of the pure-Rust verifier in [`rust/botvow`](../botvow/). It targets `wasm32-unknown-unknown`. There is no C, no CGO, and no network. Verification does not draw randomness.

The site build writes the module to [`docs/verify/wasm/`](../../docs/verify/wasm/):

```bash
bash scripts/build_wasm.sh
```

Exports:

- `verify(receipt_json, trusted_keys_json?, expected_head?)` — same verdicts and Trust Store codes as the Python, Go, Node and Rust verifiers
- `jcs(json)` / `jcs_sha256(json)` — RFC 8785 canonical form
- `check_mandate(mandate_json, result_json?)` — purchase-mandate profile

[https://botvow.org/verify/](https://botvow.org/verify/) loads this module first and falls back to the Web Crypto verifier if WebAssembly is unavailable.
