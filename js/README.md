# Node.js / TypeScript verifier

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. Code is Apache License 2.0 (LICENSE). This note is CC BY 4.0 (LICENSE-docs).

`js/botvow.mjs` is an independent offline verifier for BotVow receipts. It does not call Python. TypeScript types are in `js/botvow.d.ts`, `js/botvow-shared.d.ts`, `js/botvow-sign.d.ts` and `js/mcp-middleware.d.ts`. `js/mcp-middleware.mjs` wraps an MCP tool call and writes a co-signed receipt. `js/botvow-sign.mjs` creates and seals receipts in Node. `js/botvow-sign-browser.mjs` creates sealed `botvow/0.1` receipts in the browser playground (WebCrypto Ed25519, with a local `@noble/ed25519` fallback).

It checks the same rules as `python3 tools/botvow.py verify` and `check-mandate`:

- `botvow/0.1` (Ed25519), `botvow/0.2` and `botvow/0.3` (Ed25519 and ML-DSA-87, both required)
- co-signatures, hash chain, forbidden `content` keys, private-key fields in a receipt
- `revoke` after `seal`; later entries signed by the revoked key are rejected
- chain order is `seq` and `prev_hash`, not `ts`
- `expectedHead` / `head`: the last `entry_hash` must match a published head (anti-truncation)
- purchase mandates: integer `max_amount_minor` (floats rejected), currency, merchant and MCC allowlists, time window, cancellation

## Run (Node 20+, from a clone)

From a clone, with no network:

```bash
node --input-type=module -e '
import { readFileSync } from "node:fs";
import { verifyReceipt, checkMandate } from "./js/botvow.mjs";
const receipt = JSON.parse(readFileSync("examples/bot2bot-log.json", "utf8"));
console.log(verifyReceipt(receipt));
'
```

```js
import { verifyReceipt, checkMandate } from "./js/botvow.mjs";

const verified = verifyReceipt(receipt, { expectedHead: publishedHead });
// { ok: true, errors: [], head, spec, revocations, refs, valid_through_seq, as_of_ts, head_hash, code: null, codes: [] }

const checked = checkMandate(mandateReceipt, resultReceipt);
// { ok: true, errors: [] }  or  { ok: false, errors: ["amount_minor …"], code: "BV-MANDATE-OVER-LIMIT", codes: ["BV-MANDATE-OVER-LIMIT"] }
```

When a receipt is `REJECTED`, the Node CLI prints the original reason plus a `[BV-…]` code, a one-line hint, and a link to [`docs/errors.md`](../docs/errors.md). `--json` keeps the existing fields and adds `code` and `codes`. The codes come from the generated table [`js/errors.json`](errors.json).

SHA-256 and Ed25519 use Node's built-in `node:crypto`. ML-DSA-87 uses the vendored copy of `@noble/post-quantum` 0.7.1 in `docs/js/vendor/` (no CDN). That library has not been independently audited.

The Node CLI is `node js/cli.mjs verify|inspect|demo`. `--trusted-keys PATH` pins authorized keys after the usual cryptographic check. An unlisted signer fails with `untrusted_key`. Optional `not_before`, `not_after`, `revoked_at` and `revoked` fields apply the same lifecycle rules as the Python and Go CLIs.

<!--
TODO: enable when botvow is published on npm
The Node CLI is `npx botvow verify|inspect|demo`.
-->

The browser verifier is [`js/botvow-browser.mjs`](botvow-browser.mjs). It shares canonical JSON, chain-rule helpers and `checkMandate` with the Node verifier through [`js/botvow-shared.mjs`](botvow-shared.mjs). SHA-256 and Ed25519 use the Web Crypto API (`globalThis.crypto.subtle`). `verifyReceipt` and `checkMandate` are async. GitHub Pages serves a copy at `/js/botvow-browser.mjs` for [https://botvow.org/verify](https://botvow.org/verify).

## Conformance Kit

```bash
node conformance/run.mjs
node conformance/run-browser.mjs
```

`run.mjs` loads `conformance/manifest.json` and checks all 38 vectors (28 `verify` and 10 `check-mandate`) with the Node verifier. `run-browser.mjs` checks the same 38 vectors with the Web Crypto browser verifier. Exit 0 only when every expected accept or reject matches. See [conformance/README.md](../conformance/README.md).

A receipt is technical evidence, with no guaranteed legal value. Demo keys in `examples/` and `conformance/` are fictional.
