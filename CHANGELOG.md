# Changelog

## Unreleased

- **MCP and A2A middleware guide:** [`docs/integrations/mcp-a2a-middleware.md`](docs/integrations/mcp-a2a-middleware.md) is a practical guide for recording a signed botvow/0.3 or botvow/0.1 receipt per MCP tool call or A2A task, then verifying it offline. It documents existing hooks only: `BotVowMCP` (`call`, `acall`, `wrap`), `averify` / `asign`, MCP client configs, [`examples/a2a-receipts/`](examples/a2a-receipts/), and Go `VerifyMiddleware`. [`docs/README.md`](docs/README.md), [`docs/mcp-clients.md`](docs/mcp-clients.md), [`docs/integrations/aws-bedrock-managed-agents.md`](docs/integrations/aws-bedrock-managed-agents.md), [`AGENTS.md`](AGENTS.md) and [`llms.txt`](llms.txt) link the guide. The `Docs commands` job runs the marked commands. Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged. This change adds no adapter, example, or language.
- **Home hero buttons:** on [`botvow.org`](https://botvow.org/) the hero button row now sits after the short explanation and the stored-receipt note, before the not-list, so “Try it in 60 seconds” and “View on GitHub” stay above the fold on a 1366×900 desktop. Button order and copy are unchanged. Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged.
- **Site external links and home order:** every external `http(s)` link on the botvow.org pages under `docs/` (PT/EN/FR HTML and `docs/js/strings.js`) opens in a new tab with `target="_blank"` and `rel="noopener noreferrer"`. Hosts `botvow.org` and `*.botvow.org` stay internal. A small safety net in `docs/js/i18n.js` sets those attributes after language swaps and DOM changes. The home page now opens with the hero, then the in-browser receipt demo; the 60-second Quickstart sits just before “Três comandos”. Generated xml2rfc HTML in `docs/ietf/` is unchanged. Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged.
- **Unpublished npm CLI wording:** [`js/README.md`](js/README.md) and [`ROADMAP.md`](ROADMAP.md) name the Node CLI as `node js/cli.mjs` until the npm package is published. The published-package form stays in an HTML comment in `js/README.md`. [`tests/test_dev_page.py`](tests/test_dev_page.py) now covers those two files. The post-publish restore is listed in [`docs/release/npm.md`](docs/release/npm.md). Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged. This change does not publish to npm.
- **Interop matrix on /dev/:** [`docs/interop-matrix.json`](docs/interop-matrix.json) is a committed snapshot of `python3 tools/interop_matrix.py --json` (CI format, with commit sha and date). The non-required **Interop matrix** job regenerates the result and fails if outcomes or `BV-*` codes differ from that snapshot. [`botvow.org/dev/`](https://botvow.org/dev/#interop-snapshot) shows totals per verifier and a collapsible per-vector table (PT/EN/FR). The matrix covers BotVow's own four implementations only; external verifiers are invited through [issue 111](https://github.com/Santiago1971/botvow/issues/111) and the challenge. Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged.
- **Interop matrix:** [`tools/interop_matrix.py`](tools/interop_matrix.py) runs the 38 conformance vectors through BotVow's Python, Node, Go and Rust verifiers, plus the WASM runner already in this repository. Missing toolchains print `SKIPPED (toolchain not found)` unless `--require-all` is set. The non-required CI job **Interop matrix** uploads `interop-matrix.json`. Docs: [`docs/interop-matrix.md`](docs/interop-matrix.md). This matrix makes no claim about third-party implementations. Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged.
- **BV-* codes in the Go and Rust verifiers:** `tools/gen_errors_json.py` also writes `go/botvow/errors.json` and `rust/botvow/errors.json`. The Go module embeds that table (`Classify`, `ErrorCodes`, `FormatError`) and the Rust crate includes it (`classify`, `error_codes`, `format_error`). CLI `REJECTED` lines print the `[BV-…]` code, the original reason, a one-line hint and an absolute `docs/errors.md` link. `--json` adds `code` and `codes`. VALID/REJECTED outcomes and receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged. This change does not create a tag, a release, or a package publish.
- **BV-* codes in the Node verifier, browser UI and BotVow Verify Action:** the Python table in [`tools/botvow/errors.py`](tools/botvow/errors.py) is generated into [`js/errors.json`](js/errors.json). `js/cli.mjs`, the `/verify` and `/criar` pages, and the GitHub Action job summary print the `[BV-…]` code, the original reason, a one-line hint, and a `docs/errors.md` link. `--json` adds `code` and `codes`. VALID/REJECTED outcomes and receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged.
- **Scorecard fuzzing and future signed releases:** Go native fuzz targets `FuzzVerify`, `FuzzParseReceipt`, `FuzzCanonicalJSON` and `FuzzCanonicalize` are seeded from the read-only conformance vectors and assert that valid vectors stay valid. A stdlib Python mutation harness (`tests/test_fuzz_harness.py`, fixed seed) runs as a unittest. The **Fuzz** workflow runs each Go target for about 30 seconds on push to `main` and weekly. The next `v*` GitHub Release keyless-signs each uploaded asset with cosign and attaches `.sigstore.json` bundles; existing `actions/attest-build-provenance` attestations stay. Verify with `gh attestation verify` or `cosign verify-blob`. See [SECURITY.md](SECURITY.md). This change does not create a tag, a release, or a package publish. Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged.
- **Documentation map:** [`docs/README.md`](docs/README.md) is the Start here page, organised by journey (try it, verify, independent verifier, integration notes, contribute, specification and limits, maintainers). Root [`README.md`](README.md) points to that map from a compact Documentation block and keeps the Quickstart first. [`botvow.org/dev/`](https://botvow.org/dev/) adds a matching Where to start block (PT/EN/FR). [`AGENTS.md`](AGENTS.md) and [`llms.txt`](llms.txt) link the map at the top; the `docs/` copies stay byte-identical. `docs/` is the botvow.org site root, so GitHub Pages also publishes this markdown at [`https://botvow.org/README.md`](https://botvow.org/README.md); the homepage remains [`docs/index.html`](docs/index.html). Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged. This change adds no adapter, example, or language.
- **Design note for managed agents on Amazon Bedrock:** [`docs/integrations/aws-bedrock-managed-agents.md`](docs/integrations/aws-bedrock-managed-agents.md) is an informative note on recording command execution and human approval on customer-controlled compute, using existing botvow/0.3 fields only. Status: no code yet; implementation only after the BotVow Board of 14 January 2027; not affiliated with AWS or Anthropic. README, [`AGENTS.md`](AGENTS.md), [`llms.txt`](llms.txt) and [`botvow.org/dev/`](https://botvow.org/dev/) link the note. Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged. This change adds no adapter, example, or language.
- **npm Trusted Publishing plan and BotVow Verify docs:** [`docs/release/npm.md`](docs/release/npm.md) now records the maintainer decision that the first `botvow` 0.6.1 publish is local on the maintainer's Mac (`npm login --auth-type=web`, then `npm publish --access public`). That local publish cannot attach provenance. After the package exists, npm Trusted Publishing (OIDC) is configured for `Santiago1971/botvow` and [`npm-publish.yml`](.github/workflows/npm-publish.yml); later publishes go through that workflow with provenance. The workflow no longer has a token fallback. [`docs/github-action.md`](docs/github-action.md) documents the root **BotVow Verify** action, and [`docs/release/marketplace.md`](docs/release/marketplace.md) is a future listing checklist that is not executed here. Root [`action.yml`](action.yml) keeps the same inputs, outputs and behaviour, with Marketplace branding (`check-circle`, `green`) and a description under 125 characters. Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged. This change does not publish to npm, does not list the action, and does not create a tag or a release.
- **npm package readiness:** the root [`package.json`](package.json) is ready to publish `botvow@0.6.1` with the offline Node verifier, types, and the existing Node CLI. The tarball allowlist is [`js/npm-pack-allowlist.txt`](js/npm-pack-allowlist.txt). CI job `npm pack dry-run` packs the tarball, installs it in a temp directory, and checks three conformance receipts. [`.github/workflows/npm-publish.yml`](.github/workflows/npm-publish.yml) publishes only on `workflow_dispatch` after a version confirm. The Node CLI now follows npm bin symlinks so `botvow verify` prints `VERIFY OK`. Visible `npm install` / `npx botvow` promises stay unpublished. Checklist: [`docs/release/npm.md`](docs/release/npm.md). Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged. This change does not publish to npm.
- **Implementer's guide:** [`docs/implementers-guide.md`](docs/implementers-guide.md) is an INFORMATIVE reading aid for writing an independent BotVow verifier for the [external verifier challenge](docs/challenge/README.md) ([issue 111](https://github.com/Santiago1971/botvow/issues/111)). It records the `check.py --verifier` CLI contract, a language-neutral verification walk for botvow/0.1, botvow/0.2 and botvow/0.3, check-mandate rules, a table that maps each of the 38 conformance vectors to a SPEC.md section and a BV-* code, common pitfalls, and library pointers. SPEC.md stays the normative source. Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged.
- **Home page challenge links:** the 60-second Quickstart on [`botvow.org`](https://botvow.org/) adds a short PT/EN/FR line to the [external verifier challenge instructions](https://github.com/Santiago1971/botvow/blob/main/docs/challenge/README.md) and [issue 111](https://github.com/Santiago1971/botvow/issues/111). [`docs/challenge/issue-body.md`](docs/challenge/issue-body.md) is a self-contained issue body with the `--verifier` command, the `EXPECT OK 38` success line, the per-vector `VALID` / `REJECTED` format, and the [challenge entry form](https://github.com/Santiago1971/botvow/issues/new?template=challenge_entry.yml). Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged.
- **UCP #1312 intent_reference shape kit:** [`interop/ucp-1311/`](interop/ucp-1311/) adds a Checkout-to-Order example, a stdlib checker, and shape vectors for the open Working Draft in [ucp#1312](https://github.com/Universal-Commerce-Protocol/ucp/pull/1312) at head `e0cf169da48294fa799fbdc3f822be916be0a3a2`. The draft is not merged and the shape may change. Run `python3 interop/ucp-1311/validate_intent_reference.py`. Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged.
- **Agent-facing docs:** [`AGENTS.md`](AGENTS.md) and [`llms.txt`](llms.txt) (served at [`https://botvow.org/llms.txt`](https://botvow.org/llms.txt)) describe the current outside-developer path: the 60-second Quickstart (`uvx botvow demo`, `pip install botvow`, Python 3.10+, fallback `python3 -m botvow demo`), the [external verifier challenge](docs/challenge/README.md) and [issue 111](https://github.com/Santiago1971/botvow/issues/111), [CONTRIBUTING.md](CONTRIBUTING.md) with `python3 tools/dev_setup.py` and the freeze until the Board of 14 January 2027 or an external challenge entry, the /dev limits, and links to [`docs/errors.md`](docs/errors.md) and [`docs/python-api.md`](docs/python-api.md). Package 0.6.1; wire formats botvow/0.1, botvow/0.2 and botvow/0.3. Root and `docs/` copies stay byte-identical.
- **Contributing onboarding:** [`CONTRIBUTING.md`](CONTRIBUTING.md) documents a one-command local setup (`python3 tools/dev_setup.py`), the five required CI jobs, the freeze until the Board of 14 January 2027 or an external challenge entry, and that format changes go through a SPEC discussion first. Issue forms cover a bug report, a question, and an external verifier challenge entry. README and [`botvow.org/dev/`](https://botvow.org/dev/) link CONTRIBUTING.md (PT/EN/FR). Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged.
- **Python API docs:** [`docs/python-api.md`](docs/python-api.md) documents the public names exported by `pip install botvow`: `create_vow`, `sign_vow`, `verify`, trust-store helpers, `check_mandate`, `BotVowMCP`, and `botvow.errors` codes. Public wrappers carry docstrings. Companion modules declare `__all__`. The `Docs commands` job runs the marked Python snippets. README and [`botvow.org/dev/`](https://botvow.org/dev/) link the page (PT/EN/FR). Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged.
- **Docs commands and link check:** CI job `Docs commands` extracts `<!-- doc-test -->` shell and Python blocks from the README Quickstart and Troubleshooting, [`docs/challenge/README.md`](docs/challenge/README.md), [`docs/errors.md`](docs/errors.md), [`docs/mcp-clients.md`](docs/mcp-clients.md), [`docs/python-api.md`](docs/python-api.md), [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`interop/ucp-1311/README.md`](interop/ucp-1311/README.md), installs BotVow from the checkout, and runs those commands. Internal links and anchors in `README.md`, `CONTRIBUTING.md`, `docs/**/*.md` and the site HTML under `docs/` must resolve. External links and a PyPI `uvx botvow demo` smoke run are non-blocking.
- **Verification error codes:** `botvow verify`, MCP `verify_vow` and [`docs/challenge/check.py`](docs/challenge/check.py) print a stable `[BV-…]` code, the original reason, and a one-line fix hint when a receipt is `REJECTED`. `--json` adds a `code` field and keeps existing fields. Exit codes are unchanged. Catalogue: [`docs/errors.md`](docs/errors.md). Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 are unchanged.
- **Quickstart and challenge clean-environment fixes:** README and botvow.org Quickstart mention Python 3.10+, the uv install hint, a venv fallback, and `python3 -m botvow demo` when `botvow` is not on `PATH`. The CLI prints a clear error when `cryptography` is missing. [`docs/challenge/check.py`](docs/challenge/check.py) accepts `--verifier COMMAND`, documents the VALID/REJECTED output format, and reports missing commands, bad JSON, and per-vector expected vs got mismatches. README and [`botvow.org/dev/`](https://botvow.org/dev/) link the [external verifier challenge](docs/challenge/README.md) and [issue 111](https://github.com/Santiago1971/botvow/issues/111).
- **IETF pre-draft:** [`docs/ietf/draft-viana-botvow-receipts-00.md`](docs/ietf/draft-viana-botvow-receipts-00.md) notes that a transparency service (for example IETF SCITT) is out of scope. Status on [`docs/ietf/README.md`](docs/ietf/README.md) and [`botvow.org/dev/`](https://botvow.org/dev/): Pre-draft, not submitted · 31 Dec 2026. Compiled XML, text and HTML were rebuilt; idnits 3.4.0 reports 0 errors. This change does not submit the pre-draft.
- **External verifier challenge:** [`docs/challenge/README.md`](docs/challenge/README.md) asks for an independent verifier outside `Santiago1971/*` over the 38 CC BY 4.0 vectors, compared with [`docs/challenge/expect.json`](docs/challenge/expect.json). Reproduce with `python3 docs/challenge/check.py`. Issue text: [`docs/challenge/issue-body.md`](docs/challenge/issue-body.md).
- **Quickstart first screen:** the home hero on [`botvow.org`](https://botvow.org/) now opens with `uvx botvow demo` and `pip install botvow`, plus a link to [`examples/README.md`](examples/README.md). Visible `npm install` / `npx botvow` promises stay in HTML comments until the npm package is published.
- **Limits on /dev/:** [`botvow.org/dev/`](https://botvow.org/dev/) adds “What this does not protect” (PT/EN/FR): verification is offline; a stolen signing key lets an attacker append valid receipts; BotVow does not prevent attacks or replace the service being protected; it is not incident response nor a DORA control.
- **Examples index:** [`examples/README.md`](examples/README.md) lists every example folder with language, a one-line description, and the run command.
- **Go HTTP example:** [`examples/go-http/`](examples/go-http/) wraps `net/http` with `SignMiddleware` and `ReceiptTransport`, prints `VERIFY OK`, then tampers the receipt and prints `REJECTED`.
- **Node TypeScript verify:** [`js/botvow.d.mts`](js/botvow.d.mts) types the Node verifier, and [`examples/node-verify/`](examples/node-verify/) checks a sample receipt (`OK` / `REJECTED`).
- **Developer page:** [`botvow.org/dev/`](https://botvow.org/dev/) adds a compact Examples section (PT/EN/FR) with four GitHub links: `uvx botvow demo`, `examples/two-bots`, `docs/mcp-clients.md` and `examples/mcp-ci`.
- **MCP + CI example:** [`examples/mcp-ci/`](examples/mcp-ci/) starts the local MCP server, saves a receipt, and CI verifies it with the root BotVow Verify action.
- **MCP clients:** copy-paste stdio configs for Claude Desktop, Cursor and VS Code in [`docs/mcp-clients.md`](docs/mcp-clients.md).
- **GitHub Action:** root [`action.yml`](action.yml) writes a job-summary table (`OK` / `REJECTED`) and adds `verified` / `rejected` outputs; pin `uses: Santiago1971/botvow@<full-commit-sha>`.
- **Quickstart:** README section `Quickstart (60 seconds)` (`uvx botvow demo`, `pip install botvow`) and [`examples/two-bots/`](examples/two-bots/) co-sign a Casa/Loja `botvow/0.3` receipt with the `botvow` CLI, then show a payload-hash mismatch and a tampered receipt `REJECTED`.

Sprint 22:

- **IETF Internet-Draft:** [`docs/ietf/draft-viana-botvow-receipts-00.md`](docs/ietf/draft-viana-botvow-receipts-00.md) is dated 1 January 2027 and compiled to RFCXML v3, text and HTML in [`docs/ietf/`](docs/ietf/). Implementation Status records the Python, Go, Rust, Node.js and Rust-to-WASM implementations, release v0.6.1, SLSA provenance on release artifacts, and the OpenSSF Scorecard result of 6.6/10 on 2026-12-30. idnits 3.4.0 reports 0 errors. This change does not submit the draft to the IETF Datatracker. Receipt wire formats remain botvow/0.3 and botvow/0.1.

Sprint 21:

- **Scorecard:** raise the `cryptography` floor to 50, upgrade the Rust `fips204` crate to 0.5.2, hash-pin CI and Docker Python installs, pin Dockerfile base images by digest, attach `.intoto.jsonl` provenance bundles on `v*` releases, and add a workflow_dispatch backfill that copies existing attestations onto an existing release. Receipt wire formats remain botvow/0.3 and botvow/0.1.
- **Token-Permissions:** set `provenance-backfill.yml` top-level permissions to `contents: read`; `contents: write` and `attestations: read` stay on the job that uploads assets.

## [0.6.1] - 2026-12-30

Package release. The botvow/0.1 and botvow/0.3 wire formats are unchanged. There are no format or breaking API changes.

Sprint 20:

- **Trust signals:** OpenSSF Scorecard workflow and README badge, CodeQL for Python, Go, JavaScript/TypeScript and Rust, Dependabot, CODEOWNERS, issue forms, SHA-pinned GitHub Actions, and a Trust signals section on the README and `/dev/` (PT/EN/FR). Receipt wire formats remain botvow/0.3 and botvow/0.1.

Sprint 18:

- **Typed Python SDK:** [`tools/botvow/`](tools/botvow/) ships `py.typed`. Public wrappers, `mcp_middleware` and the independent framework adapters carry type hints. CI runs `mypy --strict` on that public surface. `averify` and `asign` match the sync `verify` and `sign` path. `BotVowMCP` awaits async tool handlers; the sync `call` path is unchanged.
- **Supply chain:** a `v*` GitHub Release attests the five static Go binaries and the Python wheel and sdist with `actions/attest-build-provenance`, and attaches CycloneDX SBOMs. Verify with `gh attestation verify <file> --repo Santiago1971/botvow`. See [SECURITY.md](SECURITY.md).

Sprint 17:

- **WebAssembly verifier:** [`rust/botvow-wasm`](rust/botvow-wasm/) binds the pure-Rust verifier in [`rust/botvow`](rust/botvow/). [https://botvow.org/verify/](https://botvow.org/verify/) loads that module first and falls back to the JavaScript verifier. ML-DSA-87 verification runs in the browser through the WASM engine. CI job **WASM verifier** checks 38/38 conformance vectors, 25+7 JCS vectors and 9/9 Trust Store vectors. One Node pass of the 38 vectors measured 543.6 ms (14.3 ms per vector) in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).
- **Site copy:** footer notes are `v0.6.1 · Código aberto (Apache-2.0)` (PT) and `v0.6.1 · Open source (Apache-2.0)` (EN/FR). The package release is v0.6.1; receipt wire formats remain botvow/0.3 and botvow/0.1.

## [0.6.0] - 2026-12-30

Milestone package release. The botvow/0.1 and botvow/0.3 wire formats are unchanged. There are no format or breaking API changes.

Sprint 14–16:

- **Pure-Rust implementation:** [`rust/botvow`](rust/botvow/) verifies Ed25519 and FIPS 204 ML-DSA-87 receipts, signs botvow/0.1 and botvow/0.3, audits chains with `audit_chain`, applies RFC 8785 JCS, and enforces the Trust Store lifecycle. The 38 official conformance vectors pass 38/38 in 121.257 ms (3.191 ms per vector) in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).
- **Four-language CI interoperability:** Python, Go, Rust and Node/Browser verify the same receipts. Rust-signed and Go-signed receipts are checked across the other runtimes, and a one-character tamper is rejected.
- **Go `net/http` middleware:** [`go/botvow`](go/botvow/) adds stdlib `SignMiddleware` / `ReceiptMiddleware`, `VerifyMiddleware` and `ReceiptTransport`. Receipts travel in `X-BotVow-Receipt` as base64url JSON. Optional Trust Store enforcement rejects `untrusted_key`, `key_expired` and `key_revoked`.
- **IETF Internet-Draft:** [`docs/ietf/draft-viana-botvow-receipts-00.md`](docs/ietf/draft-viana-botvow-receipts-00.md) documents RFC 7942 implementation status, RFC 8785 JCS edge cases, and expanded Security Considerations. The draft is compiled with kramdown-rfc and xml2rfc (0 errors) and is not submitted to the IETF Datatracker.
- **Developer page:** [`botvow.org/dev/`](https://botvow.org/dev/) adds multi-language quickstart tabs (Python, Go, Rust, Node/TypeScript, GitHub Action) and a CI-verified interoperability matrix in PT, EN and FR.
- **Site copy:** footer notes are `v0.6.0 · Código aberto (Apache-2.0)` (PT) and `v0.6.0 · Open source (Apache-2.0)` (EN/FR). The package release is v0.6.0; receipt wire formats remain botvow/0.3 and botvow/0.1.

## [0.5.1] - 2026-12-29

Package release. The botvow/0.1 and botvow/0.3 wire formats are unchanged. There are no format or breaking API changes.

Sprint 15:

- **Pure-Rust native signer and chain auditor:** [`rust/botvow`](rust/botvow/) generates Ed25519 and hybrid ML-DSA-87 keys and signs botvow/0.1 and botvow/0.3 receipts. `audit_chain` and the CLI `chain` subcommand match Python `botvow chain` and Go `AuditChain`, including optional `--trusted-keys` lifecycle errors. `tests/test_rust_signer_interop.py` signs in Rust and verifies in Python, Go, Node and Rust, then checks that a one-character tamper is rejected. Package version stays 0.5.1.
- **IETF Internet-Draft:** [`docs/ietf/draft-viana-botvow-receipts-00.md`](docs/ietf/draft-viana-botvow-receipts-00.md) documents RFC 7942 implementation status for the four CI-verified implementations, RFC 8785 interoperability notes, and expanded security considerations. The draft is compiled with kramdown-rfc and xml2rfc and is not submitted to the IETF Datatracker.

Sprint 14:

- **Rust verifier:** [`rust/botvow`](rust/botvow/) is the fourth independent CI-verified implementation (Python, Node.js, Go, Rust). It is pure Rust, verifies botvow/0.1, botvow/0.2 and botvow/0.3 receipts, checks purchase mandates, and applies the additive `--trusted-keys` lifecycle policy. `cargo test --release` runs the 38 conformance vectors, the RFC 8785 JCS vectors and the 9 trust-store lifecycle vectors. Package version stays 0.5.1.

Sprint 12–13:

- **Additive `--trusted-keys`:** Python, Go, Node and the GitHub Action can pin authorized public keys or `sha256:<hex>` fingerprints. Cryptographic verification still runs first. An unlisted signer fails with `untrusted_key`.
- **Key rotation and revocation:** trust-store entries may carry optional `label`, `not_before`, `not_after`, `revoked_at` and `revoked`. A timestamp before `not_before` fails with `key_not_yet_valid`, a timestamp after `not_after` fails with `key_expired`, and a revoked key fails with `key_revoked`. A receipt strictly earlier than `revoked_at` stays auditable. Unparseable lifecycle timestamps fail on load. Shared cases in [`tests/trust_store_vectors.json`](tests/trust_store_vectors.json) run in CI across Python, Go and Node.
- **`botvow keygen --profile auto|ed25519|pq`:** writes a mode-600 private key and a public `.pub.json` with the canonical fingerprint. Private key material is not printed.
- **Node CLI:** `js/cli.mjs` provides `verify`, `inspect` and `demo` (`npx botvow`).
- **Site copy:** footer notes are `v0.5.1 · Código aberto (Apache-2.0)` (PT) and `v0.5.1 · Open source (Apache-2.0)` (EN/FR). The package release is v0.5.1; receipt wire formats remain botvow/0.3 and botvow/0.1.

## [0.5.0] - 2026-12-29

Milestone package release. The botvow/0.1 and botvow/0.3 wire formats are unchanged. There are no format or breaking API changes.

Sprint 12 (package version remains 0.5.0):

- **Additive `--trusted-keys`:** Python, Go, Node and the GitHub Action can pin authorized public keys or `sha256:<hex>` fingerprints. Cryptographic verification still runs first. An unlisted signer fails with `untrusted_key`.
- **`botvow keygen --profile auto|ed25519|pq`:** writes a mode-600 private key and a public `.pub.json` with the canonical fingerprint. Private key material is not printed.
- **Node CLI:** `js/cli.mjs` provides `verify`, `inspect` and `demo` (`npx botvow`).

This release consolidates the leap from v0.4.x to v0.5.0:

- **Go SDK native signer:** `go/botvow` generates Ed25519 and hybrid ML-DSA-87 keys and signs botvow/0.1 and botvow/0.3 receipts with the local pure-Go ML-DSA implementation. `tests/test_go_signer_interop.py` signs in Go and verifies in Python, Node and Go, then checks that a one-character tamper is rejected.
- **Go chain auditor:** `AuditChain` and `VerifyChainFiles` check every receipt, `prev_hash` / `previous_head` continuity, forks, duplicates and timestamp order. The static CLI `cmd/botvow` exposes `verify`, `chain`, `inspect`, `keygen` and `create`.
- **Static multi-platform CLI binaries:** a published GitHub Release whose tag starts with `v` attaches `botvow-linux-amd64`, `botvow-linux-arm64`, `botvow-darwin-amd64`, `botvow-darwin-arm64`, `botvow-windows-amd64.exe` and `SHA256SUMS.txt`. Builds use `CGO_ENABLED=0` and `-trimpath -ldflags "-s -w -X main.version=${TAG}"`. `--version` and `version` print the injected version. CI cross-compiles the same five targets on every push and pull request and publishes nothing.
- **Minimal Dockerfile:** the root image is a multi-stage `golang:1.23-alpine` → `scratch` build of the static CLI, with `ARG VERSION=0.5.0` and OCI labels (Apache-2.0). The MCP server image is [`Dockerfile.mcp`](Dockerfile.mcp).
- **A2A/HTTP example:** [`examples/a2a-receipts/`](examples/a2a-receipts/) exchanges a signed receipt on a loopback A2A JSON-RPC `tasks/send` call. The receiver verifies offline before accepting the result. A tampered receipt is rejected. Independent example; no affiliation or endorsement by Google or the Linux Foundation is implied.
- **`/verify/` interactive playground:** the page signs a `botvow/0.1` receipt locally with ephemeral Ed25519 keys, shows canonical JSON, the digest, the signed receipt and a live verification result. A 1-character tamper fails immediately. PT, EN and FR. `node tests/test_playground_interop.mjs` checks 4-way interop across Python, Node, Go and the browser verifier.
- **Reusable GitHub Action `@v0.5.0`:** [`action.yml`](action.yml) verifies receipt lists and purchase-mandate pairs. [`.github/actions/verify`](.github/actions/verify) verifies a file, directory or glob and writes a JSON report.
- **Strict TypeScript `.d.ts`:** declarations for the Node verifier, shared helpers, signer and MCP middleware. `npx --yes -p typescript@5.9.3 tsc --noEmit -p tests/ts-consumer/tsconfig.json` type-checks a consumer.
- **CLI `demo`, `inspect`, `chain` and `export`:** sample sign-and-tamper demo, read-only inspect, chain audit, and JSONL/CSV/OpenTelemetry export of verified metadata. Private keys are never exported.
- **Go native fuzz and Python/Node adversarial suites:** `FuzzVerify`, `FuzzCanonicalize`, `tests/test_adversarial.py` and `tests/test_adversarial.mjs`. Hostile input is rejected with a structured error. See [SECURITY.md](SECURITY.md).
- **Site copy:** footer notes are `v0.5.0 · Código aberto (Apache-2.0)` (PT) and `v0.5.0 · Open source (Apache-2.0)` (EN/FR). The package release is v0.5.0; receipt wire formats remain botvow/0.3 and botvow/0.1.

## [0.4.2] - 2026-12-29

Package and documentation release. The botvow/0.1 and botvow/0.3 wire formats are unchanged. There are no format or breaking API changes.

Sprint 7–10:

- **Go signer and static CLI:** `go/botvow` generates Ed25519 and hybrid ML-DSA-87 keys and signs botvow/0.1 and botvow/0.3 receipts with the local pure-Go ML-DSA implementation. `CGO_ENABLED=0 go build ./cmd/botvow` builds a static CLI with `verify`, `chain` and `inspect`. `cmd/botvow-verify` is unchanged. `tests/test_go_signer_interop.py` signs in Go and verifies in Python, Node and Go, then checks that a one-character tamper is rejected.
- **A2A receipts example:** [`examples/a2a-receipts/`](examples/a2a-receipts/) exchanges a signed receipt on a loopback A2A JSON-RPC `tasks/send` call. The receiver verifies offline before accepting the result. A tampered receipt is rejected. Independent example; no affiliation or endorsement by Google or the Linux Foundation is implied.

Sprint 7–9:

- **TypeScript declarations:** strict `.d.ts` files for the Node verifier, shared helpers, signer and MCP middleware (`js/botvow.d.ts`, `js/botvow-shared.d.ts`, `js/botvow-sign.d.ts`, `js/mcp-middleware.d.ts`). `npx --yes -p typescript@5.9.3 tsc --noEmit -p tests/ts-consumer/tsconfig.json` type-checks a consumer.
- **Reusable GitHub Action:** [`.github/actions/verify`](.github/actions/verify) verifies a receipt file, directory or glob with the offline Node.js verifier and writes a JSON report. The root [`action.yml`](action.yml) still verifies receipt lists and purchase-mandate pairs.
- **CLI demo and inspect:** `botvow demo` signs a sample tool call with ephemeral keys, prints `VERIFY OK`, then tampers a copy and prints `REJECTED`. `--profile auto|ed25519|pq` selects botvow/0.3 or botvow/0.1. `botvow inspect FILE` prints a read-only summary; `--json` prints the same fields as JSON.
- **CLI chain audit:** `botvow chain FILES_OR_DIRS [--json]` verifies every receipt, checks `prev_hash` / `previous_head` linkage, sequence continuity, forks, duplicates and timestamp order. Directories are walked recursively. Exit 0 is `CHAIN OK`.
- **CLI export:** `botvow export FILES_OR_DIRS --format jsonl|csv|otel [--output FILE] [--no-verify]` writes verified receipt metadata for SIEM, CSV auditors and OpenTelemetry. Default `--verify` refuses a tampered receipt and writes nothing. Private keys are never exported.
- **Browser playground:** `/verify/` adds a **Generate & sign receipt** tab. It signs a `botvow/0.1` receipt locally with ephemeral Ed25519 keys (`js/botvow-sign-browser.mjs`), shows RFC 8785 canonical JSON, the SHA-256 digest, the signed receipt and a live verification result. A 1-character tamper fails immediately. PT, EN and FR.
- **4-way interop:** `node tests/test_playground_interop.mjs` signs with the playground JS signer and verifies in Python, Node, Go and the browser verifier, then checks that a tampered copy is rejected by all four.
- **Fuzz and adversarial suites:** Go `FuzzVerify` and `FuzzCanonicalize`; Python `tests/test_adversarial.py`; Node `tests/test_adversarial.mjs`. Hostile input is rejected with a structured error. See [SECURITY.md](SECURITY.md).
- **Site copy:** footer notes are `v0.4.2 · Código aberto (Apache-2.0)` (PT) and `v0.4.2 · Open source (Apache-2.0)` (EN/FR). The package release is v0.4.2; receipt wire formats remain botvow/0.3 and botvow/0.1.

## [0.4.1] - 2026-12-29

Package and documentation release. The botvow/0.3 receipt format is unchanged. There are no format or breaking API changes.

Sprint 3–6:

- **Bare install and BotVowMCP profiles:** `pip install botvow` is enough to import `botvow` and `mcp_middleware.BotVowMCP` from a wheel outside the repository. `BotVowMCP` takes `profile="auto"` (default), `"ed25519"` or `"pq"`. Auto writes hybrid botvow/0.3 when ML-DSA-87 is available and falls back to classic Ed25519 botvow/0.1 otherwise. `profile="pq"` without the `[pq]` extra raises a clear error asking for `pip install "botvow[pq]"`. Missing key files are generated. Chained receipts verify offline in both botvow/0.1 and botvow/0.3.
- **Package vs wire format:** README, `/spec/` and `/dev/` state that the package release is v0.4.x while the receipt format is botvow/0.3 or botvow/0.1. The `/spec/` title and H1 name the botvow/0.3 format.
- **Batch verify:** `python3 tools/botvow.py verify` and `go/botvow/cmd/botvow-verify verify` accept a directory of `.json` receipts or several file paths in one process. `--json` prints `total`, `valid`, `rejected`, per-file errors and `elapsed_ms`. Exit 0 only when every receipt is valid. Single-file verify is unchanged.
- **Go botvow/0.3 verify:** the pure-Go ML-DSA-87 verifier now expands each party public key once per receipt, uses word-oriented SHAKE, and runs NTT in place. On the Sprint 4 benchmark VM, in-process botvow/0.3 verify measured 185.1 ops/s after this change (Sprint 3 recorded 77.2 ops/s on its VM, about 2.4×). Wire format is unchanged. [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) records the diagnosis and the new measurements.
- **Benchmarks:** [`benchmarks/run.py`](benchmarks/run.py) separates in-process throughput from CLI startup, prints a botvow/0.1 vs botvow/0.3 comparison, includes Go `testing.B` / `RunParallel` results, and times in-process verification of all 38 official conformance vectors in Python, Node.js and Go. [`go/botvow/bench_test.go`](go/botvow/bench_test.go) is runnable with `go test -bench=. -benchmem`. `python3 benchmarks/run.py --quick` is the CI smoke run.
- **Framework adapters:** independent copy-paste adapters in [`examples/framework-adapters/`](examples/framework-adapters/) wrap a LangChain / LangGraph tool or ToolNode, an OpenAI Agents SDK function tool or hook, and a CrewAI tool or task delegation. Each adapter reuses `mcp_middleware.BotVowMCP` and writes a co-signed botvow/0.3 receipt with the tool name and the SHA-256 of the canonical arguments and response. The tests use duck-typed stubs and do not install those framework packages. No affiliation or endorsement is implied.
- **RFC 8785 JCS:** Python, Node.js and Go now sort object keys by UTF-16 code units and emit integer-like keys in lexicographic order. Shared edge-case vectors live in [`tests/jcs_vectors.json`](tests/jcs_vectors.json) and run in CI across the three runtimes, including a cross-runtime SHA-256 check. Receipts whose object keys are ASCII keep the same canonical bytes. The 38 conformance vectors are unchanged.
- **Node.js signer:** Ed25519 keys are loaded from PKCS#8 so `generateParty` works on Node 24 as well as Node 22. The receipt format is unchanged.
- **Site copy:** footer notes are `v0.4.1 · Código aberto (Apache-2.0)` (PT) and `v0.4.1 · Open source (Apache-2.0)` (EN/FR).

## [0.4.0] - 2026-12-29

Package and documentation release. The botvow/0.3 receipt format is unchanged. There are no format or breaking API changes.

Sprint 1 and Sprint 2:

- **MCP middleware (Python and Node):** `mcp_middleware.BotVowMCP` and `js/mcp-middleware.mjs` wrap a tool call and write a co-signed botvow/0.3 receipt with the tool name, the SHA-256 of the canonical arguments, and the SHA-256 of the canonical response. Raw arguments are not stored.
- **Official MCP SDK examples:** [`examples/mcp-server-receipts/`](examples/mcp-server-receipts/) shows about five lines that wrap FastMCP `.tool()` handlers and Node `registerTool` / `tool` callbacks. The examples and tests run when the optional `mcp` and `@modelcontextprotocol/sdk` packages are not installed.
- **Two-agent purchase demo:** [`examples/two-agent-purchase/demo.py`](examples/two-agent-purchase/demo.py) generates ephemeral keys, co-signs a bounded purchase receipt, verifies it offline, shows a one-character tamper rejection, and revokes the buyer key (SPEC.md section 12).
- **IETF Internet-Draft preparation:** [`docs/ietf/draft-viana-botvow-receipts-00.md`](docs/ietf/draft-viana-botvow-receipts-00.md) is an Informational kramdown-rfc draft of the BotVow receipt format. Citation, frontmatter, and RFCXML checks live in `tools/validate_ietf_draft.py`. The draft is not submitted to the IETF Datatracker.
- **Packaging:** Python package discovery includes `mcp_middleware`. A root `package.json` describes the Node verifier, signer and MCP middleware. The Go module path stays `github.com/Santiago1971/botvow/go/botvow`. PyPI Trusted Publishing still runs from `.github/workflows/publish.yml` on a published GitHub Release. Nothing is published from this changelog entry.

Also in this release:

- **Site copy:** promotional pricing lines on the website, locale strings, and README now say the project is open source (Apache-2.0). Footer notes are `v0.4.0 · Código aberto (Apache-2.0)` (PT) and `v0.4.0 · Open source (Apache-2.0)` (EN/FR).
- **RFC 3161 detached timestamps:** optional sidecar in SPEC.md section 13. CLI `timestamp` hashes the canonical receipt or the log head locally and sends only that SHA-256 digest to a user-chosen TSA (`--query-only` writes a `.tsq` with no network). CLI `verify-timestamp` checks a detached `.tsr` offline against the receipt or log and a TSA CA certificate. The receipt format is unchanged. `ts` remains the author's claim. Needs `openssl` (PR #61).
- **Interop kits:** independent offline mappings, with no affiliation or endorsement implied. `interop/openid-aauth-8` 93/93; `interop/ap2-346` 45/45; `interop/a2a-2585` 37/37 fixture rows and 5/5 offline replay vectors; `interop/aaif-22` 24/24 vectors across 12 delegated-authority cases with explicit residuals, plus optional informative `organizational-accountability.json`; `interop/a2a-2434` 30/30 late-receipt vectors after permission revocation, plus the `receipt-renewal` negative control; `interop/agent-framework-10782` 31/31 tool-approval vectors binding `request_id`, `call_id`, the canonical argument digest, and the approval source. Offline verification is not production conformance.
- **Brand and contributing:** [TRADEMARK.md](TRADEMARK.md) records that Apache-2.0 does not grant trademark rights in the BotVow name, logo, or `botvow.org`. [CONTRIBUTING.md](CONTRIBUTING.md) describes pull requests, tests, inbound=outbound licensing, and DCO 1.1 (PR #58).
- **Homepage:** Interoperability & Public Test Suites section on https://botvow.org/ lists the independent kits above, in PT, EN, and FR.
- **Conformance Kit:** 38th vector `v03-truncated-before-revoke-no-head`. Same truncated-at-seal copy as `v03-truncated-copy-head-mismatch`, verified without `--head`: the copy passes through its last entry, and every offline verifier reports the coverage bound (`valid_through_seq`, `as_of_ts`, `head_hash`) with no revocation in that copy. The paired `--head` vector still fails when the expected head is the later revoke log. The kit is now 28 `verify` + 10 `check-mandate`.
- **Coverage bound:** Python (`botvow verify`, `--json`, MCP `verify_vow`), Node.js / TypeScript, browser Web Crypto, and Go report `valid_through_seq`, `as_of_ts` and `head_hash` on a valid receipt. CLI and the `/verify` page print `valid through seq N (as of <ts>, head <short_hash>)`. Existing keys such as `head` stay.
- **Browser verifier:** https://botvow.org/verify/ loads four one-click botvow/0.3 scenarios (A2A task receipt, MCP tool-call receipt, AP2 mandate approved, AP2 mandate declined out-of-bounds) and a **Flip 1 byte & re-verify** control. Verification stays 100% offline in the browser.
- **Examples:** three short offline scripts under `examples/a2a-receipt/`, `examples/mcp-tool-receipt/`, and `examples/ap2-purchase-mandate/`. The A2A example co-signs a first-contact task and verifies with `--head`. The MCP example records a tool call. The AP2-style mandate example accepts an in-bounds result and rejects a declined out-of-bounds attempt. CI runs all three.
- **Conformance Kit:** 37th vector `mandate-declined-out-of-bounds`. A cryptographically valid botvow/0.3 mandate and a linked `purchase_result` with `status: "declined"` and `amount_minor` 6000 over `max_amount_minor` 5000. `check-mandate` rejects the pair: obedience is judged on the attempt, even when the processor declined and no money moved. The kit is now 27 `verify` + 10 `check-mandate`.
- **Homepage:** compact offline-verifier matrix on https://botvow.org/ for the Python, Node.js / TypeScript, browser Web Crypto, and Go implementations, each at 37/37.
- **JSON Schemas:** official Draft 2020-12 schemas for a botvow/0.3 receipt chain and for standalone `purchase_mandate` / `purchase_result` objects, published in `schemas/` and at https://botvow.org/schemas/. The receipt format is unchanged.
- **GitHub Action:** reusable composite action (`action.yml` + `action/verify.mjs`) verifies receipt chains and purchase-mandate pairs with the offline Node.js verifier. No `npm install`, no Python, no network.
- **Go verifier:** independent offline verifier in `go/botvow` with no third-party modules. `go test ./...` checks all 36 Conformance Kit vectors.

## [0.3.3] - 2026-12-23

Package and MCP server release. The botvow/0.3 receipt format is unchanged. There are no format or breaking API changes.

- **Conformance Kit:** offline 36-vector kit in `conformance/manifest.json` (27 `verify` + 9 `check-mandate`). Vectors are CC BY 4.0. Run `python3 conformance/run.py` (PR #18).
- **A2A + MCP example:** executable end-to-end `examples/a2a-mcp-mandate/` co-signs a botvow/0.3 purchase mandate, puts the mandate reference on an A2A task, calls local MCP `create_vow` and `verify_vow`, and runs `check-mandate`. An in-bounds purchase prints `MANDATE OK`; an amount over the mandate prints `REJECTED` (PR #19).
- **MCP `check_mandate`:** local stdio MCP server adds read-only `check_mandate`. `create_vow` accepts optional backwards-compatible `purchase_mandate` and `purchase_result` fields on botvow/0.3 agreements. Existing calls without those fields behave as before (PR #20).
- **Node.js / TypeScript verifier:** independent offline verifier in `js/botvow.mjs` with types in `js/botvow.d.ts`. `conformance/run.mjs` passes all 36/36 Conformance Kit vectors with zero `npm install`. Wired into GitHub Actions CI (PR #21).
- **MCP Registry:** server description shortened to fit the official 100-character limit (PR #16).

## 0.3.2 — 2026-12-17

Package and MCP server release. The botvow/0.3 receipt format is unchanged. There are no format or breaking API changes. 0.3.1 skipped to avoid confusion with an earlier directory listing.

- **Licence:** the code is Apache License 2.0 (see LICENSE and NOTICE). Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. The specification, docs, schema and examples stay CC BY 4.0 (LICENSE-docs).
- **Purchase mandates (read-only):** `botvow check-mandate` verifies agent purchase results offline against co-signed botvow/0.3 mandates. Fictional example in `examples/agent-purchase-mandate/`. Limits guide in `docs/purchase-mandates.md` (PR #14).
- **MCP docs and /dev:** an official MCP Python SDK example (`examples/frameworks/mcp_sdk/`) and copy-paste client config for Claude Desktop, Cursor and VS Code on `/dev` (PR #12).

## 0.3.0 — 2026-12-08

botvow/0.3 is the stable current spec (SPEC.md section 12). The package version is 0.3.0. The 0.2.0 format change bumped only pyproject; 0.2.1 was the release that moved pyproject, server.json and the agent card together.

- **Format botvow/0.3** (SPEC.md section 12, `schema/record-0.3.schema.json`): hybrid-only, same Ed25519 and ML-DSA-87 keys and the same `bv2:` key id as botvow/0.2. ML-DSA context string `botvow/0.3`. A `revoke` entry, signed by the revoked key with both algorithms, may follow the seal. From that entry on, verifiers reject any later entry signed by that key. Order is chain position, not `ts`. Revocation cannot be undone inside the log. Optional `content.refs` stores a label and a SHA-256 only. botvow/0.1 and botvow/0.2 receipts are unchanged. Mixed versions and downgrades are rejected.
- **CLI:** `create --spec botvow/0.3`, `create` and `sign` take repeatable `--ref type=...,file=PATH` or `--ref type=...,sha256=HEX`, `botvow revoke`, and `botvow check-ref RECEIPT FILE`.
- **MCP:** `create_vow` accepts optional `refs` and `spec`. `verify_vow` reports revocations and refs.
- **Limits:** a revoke is visible only to holders of that log. A published head hash can show that a shorter copy dropped it. BotVow does not stop a running agent and does not control token or compute spending. The browser verifier checks botvow/0.3.
- **Example:** `examples/agent-purchase-ap2/` is a fictional mandate and a receipt that references its hash. Compatible by reference with Google's AP2 (now at FIDO Alliance). AP2 is still changing, which is why only the hash is stored.

## 0.2.1 — 2026-12-07

Package and MCP server release. The botvow/0.2 receipt format is unchanged.

- **Secret refusal:** `create_vow` and `verify_vow` reject extra and secret tool arguments (`privkey`, `pq_privkey`, `token`, `api_key`). A receipt that carries a private key field is refused.
- **Key scan in CI:** `tools/scan_private_keys.py` runs on every push and pull request so a private key is not committed.
- **Official stdio transport:** the local MCP server speaks the official newline-delimited MCP stdio transport (specification 2025-06-18) as well as the existing LSP-style Content-Length framing, and replies in the same style as the first request.
- **Framework examples:** `examples/frameworks/` shows `create_vow` and `verify_vow` through the OpenAI Agents SDK, CrewAI, LangChain and AutoGen. `docs/where-it-fits.md` places BotVow next to agent-payment standards and states that BotVow is not a payment protocol and does not use blockchain.
- **Docs:** the package is on PyPI (`uvx botvow` / `pip install botvow`); the old “prepared, not published” wording is removed.
- **Empty-line fix:** `_read_message` ignores an isolated empty line instead of treating it as an LSP header without Content-Length and shutting the server down.

## 0.2.0 — 2026-12-03

Adds botvow/0.2, a hybrid post-quantum version of the format. botvow/0.1 is unchanged.

- **Format botvow/0.2** (SPEC.md section 11, `schema/record-0.2.schema.json`): every party has an Ed25519 key and an ML-DSA-87 key (NIST FIPS 204) and signs every entry with both, over the same canonical body; ML-DSA uses the context string `botvow/0.2`. A party counts as having signed only if both signatures verify. The key id `bv2:...` is a hash of both public keys. Mixed versions and downgrades to 0.1 are rejected.
- **CLI:** `botvow keygen --pq` writes a hybrid key (`botvow/0.2-key`). `create`, `sign` and `verify` detect the version. Mixing 0.1 and 0.2 keys in one receipt is refused.
- **MCP:** `create_vow` and `verify_vow` handle 0.2 receipts made from hybrid key files.
- **Dependency:** new extra `pq` (`cryptography>=48`). Without it, 0.1 keeps working and 0.2 commands stop with a clear message.
- **Browser verifier** (`docs/js/verify.js`, `/criar/`): verifies 0.2 receipts with native WebCrypto ML-DSA when present, otherwise with an embedded copy of `@noble/post-quantum` 0.7.1 (not independently audited). New example `examples/receipt-demo-v02.json` and the shortcut `/criar/?demo=v02`. New clear refusals: downgrade, mixed versions, missing half of a hybrid signature.
- **Tests:** Python tests for 0.2, cross-language vectors in `tests/vectors/` (Python, Node and Chrome), more Node tests for the browser verifier.
- `tools/check_schema.py` picks the schema from the receipt's `spec`.

## 0.1.1 and earlier

See the git history.
