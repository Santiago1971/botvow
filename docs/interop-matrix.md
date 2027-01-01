# Interop matrix

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. This document is CC BY 4.0 (see LICENSE-docs).

One command reproduces the cross-implementation result of BotVow's own verifiers. It reads the 38 published vectors in [`conformance/manifest.json`](https://github.com/Santiago1971/botvow/blob/main/conformance/manifest.json) (28 `verify` and 10 `check-mandate`) and runs each vector through every BotVow verifier available on this machine.

```bash
python3 tools/interop_matrix.py
```

The script uses the Python standard library only. It needs no network, no private key, and no vendor service. Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged.

## What it runs

| Column | Verifier |
|---|---|
| python | In-repo Python CLI: `python3 tools/botvow.py verify` and `check-mandate` |
| node | Node CLI `node js/cli.mjs verify` for a receipt with no `--head`. The same Node verifier in [`js/botvow.mjs`](https://github.com/Santiago1971/botvow/blob/main/js/botvow.mjs) covers `check-mandate` and the `--head` vector, because the Node CLI has no `check-mandate` or `--head` flag |
| go | [`go/botvow`](https://github.com/Santiago1971/botvow/blob/main/go/botvow/) `cmd/botvow-verify`, from a prebuilt binary or `go build` |
| rust | [`rust/botvow`](https://github.com/Santiago1971/botvow/blob/main/rust/botvow/) `botvow-verify`, from a prebuilt binary or `cargo build` |
| wasm | The committed WebAssembly build under [`docs/verify/wasm/`](verify/wasm/), loaded by the existing runner [`docs/verify/wasm-engine.mjs`](verify/wasm-engine.mjs) |

A missing toolchain prints `SKIPPED (toolchain not found)` for that column and does not fail the run. `--require-all` fails if Python, Node, Go, Rust or WASM is missing.

For each vector the script compares the outcome (`VALID` or `REJECTED`) with the expected one and records the primary `BV-*` code. Exit 0 only when every available verifier matches every expected outcome and those verifiers agree on the codes.

```bash
python3 tools/interop_matrix.py --require-all --json interop-matrix.json
```

`--json PATH` writes the machine-readable result. The Markdown table (vectors × verifiers, plus a totals row) is printed on stdout.

CI job **Interop matrix** runs the `--require-all` command, uploads `interop-matrix.json`, and writes the table to the job summary. That job is not one of the five required jobs. The same job regenerates the result and fails if the committed site snapshot [`docs/interop-matrix.json`](interop-matrix.json) has different outcomes or `BV-*` codes. The snapshot records the commit sha and date; those two fields are ignored in the comparison. The `/dev/` page reads that snapshot.

## What it proves

BotVow's four independent implementations — Python, Node, Go and Rust — agree on the 38 vectors, offline, with no blockchain and no vendor service. The WASM column is the WebAssembly build of the Rust verifier, checked through the runner already in this repository.

## What it does not prove

This matrix makes no claim about third-party implementations. An external verifier is invited through [issue 111](https://github.com/Santiago1971/botvow/issues/111) and [`docs/challenge/check.py`](challenge/check.py):

```bash
python3 docs/challenge/check.py --verifier COMMAND
```

A stolen signing key still lets an attacker append valid receipts. Verification is offline. There is no blockchain.
