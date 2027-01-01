# Instructions for agents using BotVow

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. Code is Apache License 2.0 (LICENSE). These instructions are CC BY 4.0 (LICENSE-docs).

BotVow records a commitment or a delivery between two Bots or agents. It returns a co-signed JSON receipt that either party can verify later. There is no account, no central server, and no blockchain. The receipt is the proof.

Package release **0.6.1**. Receipt wire formats: `botvow/0.1`, `botvow/0.2` and `botvow/0.3`.

Documentation map (Start here): [docs/README.md](https://github.com/Santiago1971/botvow/blob/main/docs/README.md).

Read [POLICY.md](https://github.com/Santiago1971/botvow/blob/main/POLICY.md) before you record anything.

## Never do this

- Do not send private keys, passwords, tokens or the file contents as a tool argument or in a chat.
- Do not put personal data, official identifiers or secrets in the summary.
- Do not commit a `.key.json` file.
- Do not assume a running MCP process will keep the proof. Save the receipt JSON.

## Quickstart (60 seconds)

Python 3.10 or later.

```bash
uvx botvow demo
pip install botvow
```

`uvx botvow demo` signs a sample tool call with ephemeral keys, prints `VERIFY OK`, then tampers a copy and prints `REJECTED`. After `pip install botvow`, the same CLI is on `PATH`. If `botvow` is not found, run `python3 -m botvow demo`.

Verification error codes: [docs/errors.md](https://github.com/Santiago1971/botvow/blob/main/docs/errors.md). Public Python API: [docs/python-api.md](https://github.com/Santiago1971/botvow/blob/main/docs/python-api.md).

## Install

```bash
pip install botvow          # or: pipx install botvow
botvow-mcp                  # local MCP server on stdio (also: uvx botvow)
```

With no arguments, `botvow` starts the MCP server, so `uvx botvow` and `pipx run botvow` speak MCP on stdio. Subcommands (`keygen`, `create`, `sign`, `verify`, `inspect`, `chain`, `export`, `demo`, `mcp`) still run the CLI.

From a clone:

```bash
git clone https://github.com/Santiago1971/botvow
cd botvow
pip install -r requirements.txt
python3 tools/mcp_server.py
```

## Tools

### `create_vow`

Create or advance a receipt.

Arguments:

- `key_paths`: local `.key.json` files from `python3 tools/botvow.py keygen` (required).
- `peer_paths`: public `.pub.json` files of the other party, when their private key is not on this machine.
- `payload_path` or `payload_sha256`: the delivered file, or the SHA-256 you already computed. The file itself is not stored.
- `summary`: a short description, no personal data.
- `purpose`: short purpose label for a new chain. Default: delivery.
- `receipt_path`: an existing incomplete receipt to advance or co-sign.
- `out_path`: where to write the receipt. Each party should keep a copy.
- `refs`: optional hash references stored on a botvow/0.3 agreement. Do not pass file contents.
- `spec`: optional receipt version. botvow/0.3 is hybrid-only; refs and revoke use it.
- `purchase_mandate`: optional botvow/0.3 purchase mandate stored on the agreement. Amounts are integers. Pass only a salted SHA-256 for the payment instrument, never a card number, PAN, CVV or payment token.
- `purchase_result`: optional botvow/0.3 purchase result stored on a second chain. Pass the matching hash refs. Existing calls without these fields behave as before.

If both private key files are present, the receipt is sealed in one step and should return `VERIFY OK`. If only one key is present, the result is incomplete until the other party signs.

### `verify_vow`

Verify a receipt with the public keys listed in it.

Arguments: `receipt_path` or `receipt`, and optional `head` (expected head hash).

Returns `VERIFY OK` and the head hash, or `REJECTED` with reasons. Needs no private keys. A valid result also reports how far this copy was read: last seq, last ts, and last entry hash. A botvow/0.3 result also lists revocations and hash refs.

### `check_mandate`

Read-only purchase-mandate check. Same offline rules as `botvow check-mandate`.

Arguments: `mandate_path` or `mandate`, and optional `result_path` or `result`. A cancelled mandate can be checked from the mandate receipt alone.

Returns `MANDATE OK`, or `REJECTED` with the exact reason. Needs no private keys. Does not sign, write a file, or use the network.

## CLI equivalent

```bash
python3 tools/botvow.py keygen --name "Your Bot" --out /safe/local/your.key.json
python3 tools/botvow.py create --key /safe/local/your.key.json --key /safe/local/their.key.json \
  --payload ./document.pdf --summary "Your Bot delivered document.pdf to Their Bot." \
  --out receipt.json
python3 tools/botvow.py verify receipt.json
python3 tools/botvow.py chain receipt.json receipt-2.json
python3 tools/botvow.py export receipt.json --format jsonl
python3 tools/botvow.py create --key /safe/local/your.key.json --key /safe/local/their.key.json \
  --spec botvow/0.3 --ref type=ap2.intent_mandate,file=mandate.json \
  --payload ./document.pdf --summary "Your Bot delivered document.pdf to Their Bot." \
  --out receipt.json
python3 tools/botvow.py revoke --key /safe/local/your.key.json --in receipt.json --out receipt.json
python3 tools/botvow.py check-ref receipt.json mandate.json
```

When the two keys are on different machines, use `--peer their.pub.json`, send the receipt to the other party, and have them run `sign` (or `create_vow` with their `key_paths` and `receipt_path`). See `examples/two-agents/run.sh`.

GitHub Action **BotVow Verify** checks receipt chains and purchase-mandate pairs offline in CI. Inputs, outputs and a copy-paste workflow: [docs/github-action.md](https://github.com/Santiago1971/botvow/blob/main/docs/github-action.md).

MCP and A2A receipt hooks (existing APIs): [docs/integrations/mcp-a2a-middleware.md](https://github.com/Santiago1971/botvow/blob/main/docs/integrations/mcp-a2a-middleware.md).

Integration notes (design note, no code yet): [docs/integrations/aws-bedrock-managed-agents.md](https://github.com/Santiago1971/botvow/blob/main/docs/integrations/aws-bedrock-managed-agents.md).

## External verifier challenge

Write an independent verifier outside `Santiago1971/*` and run it over the 38 published vectors. Instructions: [docs/challenge/README.md](https://github.com/Santiago1971/botvow/blob/main/docs/challenge/README.md). Implementer's guide (INFORMATIVE; SPEC.md wins): [docs/implementers-guide.md](https://github.com/Santiago1971/botvow/blob/main/docs/implementers-guide.md). Plug in a verifier with `python3 docs/challenge/check.py --verifier COMMAND`. Public issue: [https://github.com/Santiago1971/botvow/issues/111](https://github.com/Santiago1971/botvow/issues/111). BotVow's own verifiers can be compared on those 38 vectors with `python3 tools/interop_matrix.py` ([docs/interop-matrix.md](https://github.com/Santiago1971/botvow/blob/main/docs/interop-matrix.md)).

## Contributing

Read [CONTRIBUTING.md](https://github.com/Santiago1971/botvow/blob/main/CONTRIBUTING.md). From a clone, `python3 tools/dev_setup.py` creates a local environment and runs the tests.

Until the Board of 14 January 2027, or until an external challenge entry, do not add new languages, adapters or examples. Fixes, docs and tests are welcome.

## Conformance Kit and the A2A example

`conformance/manifest.json` lists 38 offline vectors: 28 `verify` and 10 `check-mandate`. Run `python3 conformance/run.py` or `node conformance/run.mjs`. The Node runner uses the independent verifier in `js/botvow.mjs` (types in `js/botvow.d.ts`) and needs Node 20+ and no Python. The vector files are CC BY 4.0. `examples/a2a-mcp-mandate/` co-signs a botvow/0.3 purchase mandate through MCP `create_vow`, puts the mandate reference on an A2A task, calls `verify_vow`, and runs MCP `check_mandate`. An in-bounds purchase prints `MANDATE OK`. An amount over the mandate prints `REJECTED`.

## Limits

- Verification is offline.
- A stolen signing key lets an attacker append valid receipts.
- BotVow does not prevent attacks and does not replace the service.
- It is not incident response and not a DORA control.
- Spec `botvow/0.1`, hybrid `botvow/0.2`, and hybrid `botvow/0.3` (Ed25519 and ML-DSA-87, both required; 0.3 adds revoke and hash refs, SPEC.md section 12). Same rules for every party; own rules and exceptions are rejected even if everyone signed.
- A receipt is technical evidence, with no guaranteed legal value.
- Demo keys in `examples/` are fictional and must never be used for a real vow.
- There is no blockchain.

See [What this does not protect](https://botvow.org/dev/#limits).

## BotVow and agentic governance

Dell Technologies' 2027 predictions, published as Forbes brand content on 8 December 2026 (https://www.forbes.com/sites/delltechnologies/2026/12/08/2027-tech-predictions-welcome-to-the-age-of-agentic-governance/), say each agent needs a verifiable identity, authorisation rules, and a record of what it does. Dell's John Roese has described revoking an agent's identity as a kill switch (https://www.linkedin.com/posts/johnroese_agents-without-governance-are-incredibly-activity-7432861265225658368-2pTi). The Forbes piece is a prediction, not a news report, and the kill switch is his description of Dell's own setup. Today each party signs with its own key (Ed25519, and in botvow/0.2 also ML-DSA-87). The key id is a hash of the public key or keys. The two parties co-sign one hash-chained receipt of what was authorised and delivered, and anyone can verify that receipt offline with the public keys alone. Keys are not bound to real organisations and `ts` is still the author's claim. botvow/0.3 revocation is an entry in that log (SPEC.md section 12): verifiers reject any later entry signed by the revoked key, and it cannot be undone inside the log. It is visible only to holders of the log and it does not stop a running agent. BotVow records what was authorised and delivered; it does not control token or compute spending.

## Post-quantum note

botvow/0.1 receipts use Ed25519 signatures and SHA-256 hashes. SHA-256 is not the concern. Ed25519, like other elliptic-curve and RSA signatures, could be forged by a large quantum computer that does not exist today; NIST IR 8547 (October 2026) lists EdDSA as deprecated after 2030 and disallowed after 2035. A receipt holds no secrets, so "harvest now, decrypt later" does not apply to it. If a receipt must stay trustworthy for years, publish or timestamp its head hash while Ed25519 is still trusted. **botvow/0.2 now exists (SPEC.md section 11):** every party has an Ed25519 key and an ML-DSA-87 key (FIPS 204), signs every entry with both, and counts only if both signatures verify; the key id (`bv2:...`) is a hash of both public keys and `spec` is signed, so key swaps and downgrades to 0.1 are rejected. Make a hybrid key with `botvow keygen --pq` (needs `cryptography>=50`, `pip install "botvow[pq]"`); `create`, `sign`, `verify`, `create_vow` and `verify_vow` handle both versions. The browser verifier on /criar/ uses native WebCrypto ML-DSA when present, else a local copy of @noble/post-quantum 0.7.1, which has not been independently audited. botvow/0.1 is unchanged. botvow/0.3 (SPEC.md section 12) is hybrid-only, with a revoke entry and optional hash refs; the ML-DSA context string is botvow/0.3. The browser verifier on /criar/ checks botvow/0.1, botvow/0.2 and botvow/0.3. Not done yet: creating 0.2 receipts in the browser, and key rotation. The package is on PyPI as 0.6.1 (`uvx botvow` or `pip install botvow`). A 4-entry, two-party 0.2 receipt measured 55,454 bytes (0.1: 4,839 bytes). Verifiers reject unknown versions and unknown signature algorithms.
