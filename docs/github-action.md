# GitHub Action: BotVow Verify

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. This note is CC BY 4.0 (LICENSE-docs).

The root composite action [`action.yml`](../action.yml) verifies BotVow receipt chains and a `purchase_mandate` + `purchase_result` pair in one workflow step. It runs the offline verifier in [`js/botvow.mjs`](../js/botvow.mjs). The runner needs Node 20+. The action needs no extra packages, no Python install, and no network.

This page documents the action for a later Marketplace listing. It does **not** list the action. Sample receipts are in [`examples/action/`](../examples/action/). Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged.

## Copy-paste workflow

Pin `Santiago1971/botvow@v0.6.1`. Pinning the full commit SHA of that tag is recommended.

<!-- documented-snippet -->
```yaml
name: Verify BotVow receipts

on:
  push:
  pull_request:

permissions:
  contents: read

jobs:
  botvow-verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "22"
      - name: Verify receipts
        id: botvow
        uses: Santiago1971/botvow@v0.6.1
        with:
          files: examples/action/valid.json
          strict: "true"
      - name: Read verification outputs
        env:
          VALID: ${{ steps.botvow.outputs.valid }}
          CHECKED: ${{ steps.botvow.outputs.checked }}
          SUMMARY: ${{ steps.botvow.outputs.summary }}
          VERIFIED: ${{ steps.botvow.outputs.verified }}
          REJECTED: ${{ steps.botvow.outputs.rejected }}
        run: |
          echo "valid=${VALID} checked=${CHECKED} verified=${VERIFIED} rejected=${REJECTED}"
          echo "${SUMMARY}"
          test "${VALID}" = "true"
```

Replace `examples/action/valid.json` with the receipt paths in the calling repository. `files` also accepts newline- or comma-separated paths and simple globs such as `receipts/*.json`.

The Action self-test job in this repository runs the same inputs and reads the same outputs, with `uses: ./` on the checkout under test.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `files` | `""` | Newline- or comma-separated paths, or simple globs, of BotVow JSON receipt chains. |
| `mandate` | `""` | Optional path to a `purchase_mandate` receipt chain. Used with `result`. |
| `result` | `""` | Optional path to a `purchase_result` receipt chain. Used with `mandate`. |
| `strict` | `"true"` | When `true`, fail if `files` is set and no receipt files matched. When `false`, an unmatched `files` pattern is allowed if a mandate pair is checked. |
| `trusted-keys` | `""` | Optional path to a trust store JSON file or a directory of public keys. After cryptographic verification, every signer must be in this store. An unlisted signer fails with `untrusted_key`. |

All inputs are optional. Provide `files`, or both `mandate` and `result`, or both.

## Outputs

| Output | Meaning |
|---|---|
| `valid` | `"true"` if every checked receipt and mandate pair passed, otherwise `"false"`. |
| `checked` | Integer count of verified receipt chains (`files` plus mandate/result chains). |
| `summary` | Short single-line summary of the verification run. A rejected run includes the `[BV-…]` codes. |
| `verified` | Count of checks whose result is OK. |
| `rejected` | Count of checks whose result is REJECTED. |

The step also writes a markdown table of file, `OK` / `REJECTED`, and the `[BV-…]` code to the job summary. A rejected receipt keeps the original reason and adds the code, a one-line hint, and a link to [`docs/errors.md`](errors.md). The step fails if a receipt is invalid or a mandate is violated.

## Trusted keys and a mandate pair

```yaml
- name: Verify a pinned sample receipt
  id: botvow
  uses: Santiago1971/botvow@v0.6.1
  with:
    files: examples/action/valid.json
    trusted-keys: examples/action
    strict: "true"
```

`examples/action` holds the public party files for the sample receipts. Use a trust store that lists the signers of the receipts you check. Cryptographic verification still runs first.

```yaml
- name: Check a purchase-mandate pair
  id: botvow
  uses: Santiago1971/botvow@v0.6.1
  with:
    mandate: docs/verify/examples/mandate-valid.json
    result: docs/verify/examples/mandate-result-valid.json
    strict: "true"
```

## Read outputs in later steps

Give the verify step an `id`, then read `steps.<id>.outputs.<name>`:

```yaml
- name: Verify receipts
  id: botvow
  uses: Santiago1971/botvow@v0.6.1
  with:
    files: examples/action/valid.json

- name: Read verification outputs
  env:
    VALID: ${{ steps.botvow.outputs.valid }}
    CHECKED: ${{ steps.botvow.outputs.checked }}
    SUMMARY: ${{ steps.botvow.outputs.summary }}
    VERIFIED: ${{ steps.botvow.outputs.verified }}
    REJECTED: ${{ steps.botvow.outputs.rejected }}
  run: |
    echo "valid=${VALID} checked=${CHECKED} verified=${VERIFIED} rejected=${REJECTED}"
    echo "${SUMMARY}"
```

A later job can read the same values if the verify job sets them as job outputs.

## Offline

Verification is offline. The action reads local files and the public keys in each receipt. It makes no network call and needs no account and no central server.

## Limits

- Verification is offline.
- A stolen signing key lets an attacker append valid receipts.
- BotVow does not prevent attacks and does not replace the service.
- It is not incident response and not a DORA control.
- A receipt is technical evidence, with no guaranteed legal value.
- There is no blockchain.

See [What this does not protect](https://botvow.org/dev/#limits).

A second composite action, [`.github/actions/verify`](../.github/actions/verify), verifies a file, directory or glob and writes a JSON report. The Marketplace metadata in the repository root describes **BotVow Verify** (`action.yml`).
