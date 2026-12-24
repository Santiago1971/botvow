# BotVow Conformance Kit

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. This document, `manifest.json` and the vector files are CC BY 4.0 (LICENSE-docs). The runners `run.py` and `run.mjs`, and `generate.py`, are Apache License 2.0. The Go verifier in [`go/botvow`](../go/botvow/) is Apache License 2.0.

This directory is an offline kit of BotVow receipts. A third-party verifier, in any language, can check itself against `manifest.json` without an account, a server, or this repository's Python package. The receipts use fictional parties and demo keys derived from published seed strings. Never use them for a real vow. No private key is stored here.

The kit covers `botvow/0.1`, `botvow/0.2`, `botvow/0.3` and the read-only `check-mandate` profile. It does not change those specs, the reference verifier, or the MCP tools `create_vow` and `verify_vow`. Cross-language fixtures used by this repository's own tests stay in [`tests/vectors/`](../tests/vectors/).

## What a vector records

Each object in `manifest.json` `vectors` lists:

| Field | Meaning |
|---|---|
| `id` | Stable vector name |
| `file` | Receipt path relative to this directory. `check-mandate` vectors also list `files` |
| `spec` | `botvow/0.1`, `botvow/0.2` or `botvow/0.3` |
| `category` | `verify` or `check-mandate` |
| `expect` | `pass` or `fail` |
| `reason` | Short class: `ok`, `revocation`, `forbidden_content`, `revoked_key`, `head_mismatch`, `over_limit`, … |
| `description` | One line |
| `head` | Optional expected head hash for `verify --head` |
| `python_contains` | Substring the reference Python verifier prints on a `fail` |
| `expect_revocation` | On a `pass`, the verifier must report the revoke entry |
| `expect_coverage` | On a `pass`, the verifier must report `valid_through_seq`, `as_of_ts` and `head_hash` for this copy |
| `valid_through_seq` / `as_of_ts` / `head_hash` | Expected coverage bound of the copy (last `seq`, last `ts`, last `entry_hash`) |
| `expect_no_revocation` | On a `pass`, the copy must report no revoke entry |
| `node` | `skip` when the browser verifier (`docs/js/verify.js`) does not apply (`--head`, `check-mandate`). The independent Node verifier in `js/botvow.mjs` still runs those vectors. |

`pass` means `VERIFY OK` (or `MANDATE OK`). `fail` means `REJECTED`.

## Run the reference tools

From the repository root, with `cryptography>=48` for hybrid receipts:

```bash
python3 conformance/run.py
```

The Python runner calls `python3 tools/botvow.py verify` or `check-mandate` for every vector, and `docs/js/verify.js` for `verify` vectors that do not need `--head`. It prints a pass/fail table and exits 0 only when every expected outcome matches.

## Run the independent Node verifier

From the repository root, with Node 20+ and no `npm install`:

```bash
node conformance/run.mjs
node conformance/run-browser.mjs
```

`run.mjs` loads `manifest.json` and checks all 38 vectors (28 `verify` and 10 `check-mandate`) with `js/botvow.mjs` only. `run-browser.mjs` checks the same 38 vectors with the Web Crypto verifier in `js/botvow-browser.mjs` (`globalThis.crypto.subtle` for SHA-256 and Ed25519). Neither runner starts Python. They cover `--head` and `check-mandate`. Exit 0 only when every expected accept or reject matches. Types: `js/botvow.d.ts`. Usage: `js/README.md`. The same browser verifier runs at [https://botvow.org/verify](https://botvow.org/verify).

## Run the independent Go verifier

From `go/botvow`, with Go 1.22+ and no third-party modules:

```bash
go vet ./...
go test -v -race ./...
```

The tests load `manifest.json` and check all 38 vectors with `VerifyChain` / `VerifyChainHead` and `CheckMandate`. Usage: [`go/botvow/README.md`](../go/botvow/README.md).

## Check another implementation

1. Read `manifest.json`.
2. For each `category: verify` vector, load the JSON receipt named by `file` and run your verifier offline. Public keys are inside the genesis. If `head` is present, also require that the receipt's last `entry_hash` equals that value (the same check as `botvow verify FILE --head HEX`).
3. For each `category: check-mandate` vector, load every receipt in `files` and apply the purchase-mandate profile in [docs/purchase-mandates.md](../docs/purchase-mandates.md).
4. Compare your outcome with `expect`. A conforming verifier accepts every `pass` vector and rejects every `fail` vector. The `reason` class is the rule under test; the exact error text may differ.

No vector needs a private key, a network call, or a blockchain.

## revoke-after-seal

SPEC.md section 12: a `revoke` entry may follow the seal. It is signed only by the revoked key. From that entry on, a later entry signed by that key is rejected. These vectors are the cases named in the [A2A #2576](https://github.com/a2aproject/A2A/issues/2576) review of BotVow:

| Vector | Expected |
|---|---|
| [`v03-revoke-after-seal`](vectors/v03-revoke-after-seal.json) | `pass`, and the verifier reports the revocation |
| [`v03-revoked-key-later-entry`](vectors/v03-revoked-key-later-entry.json) | `fail` (`revoked_key`) |
| [`v03-revoke-signed-by-other-party`](vectors/v03-revoke-signed-by-other-party.json) | `fail` (`revoke_wrong_signer`) |
| [`v03-non-revoke-after-seal`](vectors/v03-non-revoke-after-seal.json) | `fail` (`entry_after_seal`) |

A copy that stops at the seal still verifies. Without `--head`, that copy is valid through its own last entry: [`v03-truncated-before-revoke-no-head`](vectors/v03-truncated-before-revoke-no-head.json) expects `pass` and requires the verifier to report `valid_through_seq`, `as_of_ts` and `head_hash`, with no revocation in the truncated copy. Compare the same copy with the published head of the longer log: [`v03-truncated-copy-head-mismatch`](vectors/v03-truncated-copy.json). Internal order is settled inside the copy; freshness is the external coverage bound.

## backdated-entry

`ts` is the author's claim (SPEC.md sections 1, 9 and 12.2). Chain order is `seq` and `prev_hash`, not `ts`.

| Vector | Expected |
|---|---|
| [`v01-backdated-ts-chain-order`](vectors/v01-backdated-ts-chain-order.json) | `pass`: timestamps run backwards; the chain is intact |
| [`v03-later-ts-before-revoke`](vectors/v03-later-ts-before-revoke.json) | `pass`: an entry before the revoke still counts if its `ts` is later than the revoke |
| [`v03-backdated-entry-after-revoke`](vectors/v03-backdated-entry-after-revoke.json) | `fail`: an entry after the revoke, signed by the revoked key, is rejected even with an earlier `ts` |
| [`v01-tampered-prev-hash`](vectors/v01-tampered-prev-hash.json), [`v03-tampered-prev-hash`](vectors/v03-tampered-prev-hash.json) | `fail` (`prev_hash`) |
| [`v01-tampered-content`](vectors/v01-tampered-content.json), [`v02-tampered-content`](vectors/v02-tampered-content.json), [`v03-tampered-content`](vectors/v03-tampered-content.json) | `fail` (`tampered_content`) |
| [`v02-mixed-spec`](vectors/v02-mixed-spec.json), [`v03-mixed-spec`](vectors/v03-mixed-spec.json), [`v02-spec-downgraded`](vectors/v02-spec-downgraded.json), [`v03-spec-downgraded`](vectors/v03-spec-downgraded.json) | `fail` (`mixed_spec` or `downgrade`) |
| [`v03-truncated-before-revoke-no-head`](vectors/v03-truncated-before-revoke-no-head.json) | `pass` without `--head`: valid through the copy's last `seq` / `ts` / `entry_hash`, and no revocation is visible in this copy |
| [`v03-truncated-copy-head-mismatch`](vectors/v03-truncated-copy.json) | `fail` (`head_mismatch`) when the expected head is the revoke log |

## Other rules in the kit

- Valid sealed receipts: `botvow/0.1`, `botvow/0.2`, and `botvow/0.3` with `refs`.
- Forbidden `content` keys (`rules`, `own_rules`, `exceptions`, `policy_override`) are rejected even if every party signed.
- A missing co-signature or an invalid signature is rejected.
- `check-mandate`: one valid mandate and result (`MANDATE OK`); over-limit amount, wrong currency, disallowed merchant, disallowed MCC, wildcard allowlist, outside time window, cancelled mandate (`termination` then `seal`), a float amount, and a declined out-of-bounds attempt (all `REJECTED`). A `declined` or `failed` status does not excuse an amount, merchant, MCC, currency or time-window violation.

## Regenerating

`python3 conformance/generate.py --force` rebuilds the receipts from demo seeds. ML-DSA-87 signing is hedged, so a rebuild does not byte-match the committed files. The committed vectors are the kit.
