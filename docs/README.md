# Start here

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. This map is CC BY 4.0 (LICENSE-docs).

This folder is also the [botvow.org](https://botvow.org/) site root. The public homepage stays [`index.html`](index.html). GitHub Pages publishes this markdown at [https://botvow.org/README.md](https://botvow.org/README.md) because the site is served from `docs/` with `.nojekyll`. Links below resolve both in the GitHub `docs/` folder and on that published file. Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged. There is no blockchain.

Pick the journey that matches what you need. Each item is one click from this page.

## Try it in 60 seconds

Run the sample receipt, then read the short overview. Python 3.10 or later.

- Root [README.md](https://github.com/Santiago1971/botvow/blob/main/README.md) Quickstart: `uvx botvow demo` and `pip install botvow`.
- [overview.md](overview.md) — what a BotVow receipt is, in one page.
- [projeto-botvow.md](projeto-botvow.md) — the public project note (Portuguese).
- [POLICY.md](POLICY.md) — what is recorded, what is never stored, and legal value. Read this before you record anything.
- [AGENTS.md](AGENTS.md) — instructions for agents using BotVow (identical to the root copy).

## Verify receipts

Check a receipt offline from CI, from Python, from an AI assistant, or from an existing Node, Go or Rust README.

- GitHub Action **BotVow Verify**: [github-action.md](github-action.md).
- Python: [python-api.md](python-api.md). Purchase-mandate profile: [purchase-mandates.md](purchase-mandates.md).
- AI assistant (Claude Desktop, Cursor, VS Code): [mcp-clients.md](mcp-clients.md).
- Node: [js/README.md](https://github.com/Santiago1971/botvow/blob/main/js/README.md). Go: [go/botvow/README.md](https://github.com/Santiago1971/botvow/blob/main/go/botvow/README.md). Rust: [rust/botvow/README.md](https://github.com/Santiago1971/botvow/blob/main/rust/botvow/README.md). Browser WASM build of the Rust verifier: [rust/botvow-wasm/README.md](https://github.com/Santiago1971/botvow/blob/main/rust/botvow-wasm/README.md).
- If verify prints `REJECTED`, look up the `[BV-…]` code in [errors.md](errors.md).
- Cross-implementation matrix of BotVow's own verifiers: [interop-matrix.md](interop-matrix.md) (`python3 tools/interop_matrix.py`). Site snapshot: [interop-matrix.json](interop-matrix.json) and [https://botvow.org/dev/#interop-snapshot](https://botvow.org/dev/#interop-snapshot).
- Fuzz targets, release attestations and cosign signature checks: [SECURITY.md](https://github.com/Santiago1971/botvow/blob/main/SECURITY.md).

## Write an independent verifier

Write a verifier outside `Santiago1971/*` and run it over the 38 published vectors. SPEC.md stays the normative source.

- Challenge instructions: [challenge/README.md](challenge/README.md). Public issue: [https://github.com/Santiago1971/botvow/issues/111](https://github.com/Santiago1971/botvow/issues/111).
- Implementer's guide (INFORMATIVE; SPEC.md wins): [implementers-guide.md](implementers-guide.md).
- Conformance kit: [conformance/README.md](https://github.com/Santiago1971/botvow/blob/main/conformance/README.md).
- Verification error codes: [errors.md](errors.md).

## Integration notes

Guides and design notes for recording BotVow receipts next to other systems. These pages are informative. They do not add adapters.

- [integrations/mcp-a2a-middleware.md](integrations/mcp-a2a-middleware.md) — record a signed receipt per MCP tool call or A2A task, then verify offline.
- [integrations/aws-bedrock-managed-agents.md](integrations/aws-bedrock-managed-agents.md) — managed agents on Amazon Bedrock. Status: no code yet.

## Contribute

Fixes, documentation and tests are welcome. Until the Board of 14 January 2027, or until an external challenge entry, do not add new languages, adapters or examples.

- [CONTRIBUTING.md](https://github.com/Santiago1971/botvow/blob/main/CONTRIBUTING.md) — local setup, tests, freeze, and pull requests.
- One-command setup: `python3 tools/dev_setup.py` ([tools/dev_setup.py](https://github.com/Santiago1971/botvow/blob/main/tools/dev_setup.py)).
- Issue forms: [bug report](https://github.com/Santiago1971/botvow/blob/main/.github/ISSUE_TEMPLATE/bug_report.yml), [question](https://github.com/Santiago1971/botvow/blob/main/.github/ISSUE_TEMPLATE/question.yml), [external verifier challenge entry](https://github.com/Santiago1971/botvow/blob/main/.github/ISSUE_TEMPLATE/challenge_entry.yml).

## Specification and limits

The signed receipt rules, the IETF pre-draft status, and what BotVow does not protect.

- Normative specification: [SPEC.md](https://github.com/Santiago1971/botvow/blob/main/SPEC.md). Site copy of the spec page: [/spec/](https://botvow.org/spec/).
- IETF pre-draft status: **Pre-draft, not submitted**. Files: [ietf/README.md](ietf/README.md).
- What this does not protect: [https://botvow.org/dev/#limits](https://botvow.org/dev/#limits).
- Where BotVow sits next to payment rails (not a payment protocol): [where-it-fits.md](where-it-fits.md).
- Historical design note for botvow/0.3 revoke (SPEC.md section 12 wins): [revocation-0.3-draft.md](revocation-0.3-draft.md).
- Measured create and verify times: [BENCHMARKS.md](BENCHMARKS.md).

## Maintainers

Release checklists. These pages do not publish a package, list an action, or create a tag.

- npm package checklist: [release/npm.md](release/npm.md).
- GitHub Marketplace listing checklist: [release/marketplace.md](release/marketplace.md).
