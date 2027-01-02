<p align="center"><img src="assets/botvow-logo.jpg" alt="BotVow logo: an outlined cube with an orange seal and a check mark" width="520"></p>

# BotVow — the black box for Bots

<!-- mcp-name: io.github.Santiago1971/botvow -->

[![Santiago1971/botvow MCP server](https://glama.ai/mcp/servers/Santiago1971/botvow/badges/score.svg)](https://glama.ai/mcp/servers/Santiago1971/botvow)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Santiago1971/botvow/badge)](https://scorecard.dev/viewer/?uri=github.com/Santiago1971/botvow)

## Quickstart (60 seconds)

Python 3.10 or later. `uvx` needs [uv](https://docs.astral.sh/uv/).

<!-- doc-test -->
```bash
uvx botvow demo
pip install botvow
```

`uvx botvow demo` signs a sample tool call with ephemeral keys, prints `VERIFY OK`, then tampers a copy and prints `REJECTED`. After `pip install botvow`, the same CLI is on `PATH`. If `botvow` is not found, run `python3 -m botvow demo`, or use a virtual environment:

<!-- doc-test -->
```bash
python3 -m venv .venv
. .venv/bin/activate
pip install botvow
botvow demo
```

`botvow demo` writes no receipt file. Inspect a published sample from a clone:

<!-- doc-test -->
```bash
botvow inspect examples/bot2bot-log.json
```

After `pip install botvow` without a clone, download that sample first:

<!-- doc-test -->
```bash
curl -fsSL -o /tmp/botvow-bot2bot-log.json https://raw.githubusercontent.com/Santiago1971/botvow/main/examples/bot2bot-log.json
botvow inspect /tmp/botvow-bot2bot-log.json
```

A two-bot Casa and Loja walkthrough that uses only that CLI is in [`examples/two-bots/`](examples/two-bots/): `sh examples/two-bots/run.sh`. TypeScript/Node: [`examples/node-verify/`](examples/node-verify/). Go `net/http`: [`examples/go-http/`](examples/go-http/) (`cd examples/go-http && go run .`).

## Documentation

Find the right page in one click: [`docs/README.md`](docs/README.md) (Start here). Journeys: try it in 60 seconds; verify receipts in CI, from Python, from an AI assistant, or from Node/Go/Rust; write an independent verifier; integration notes; contribute; specification and limits; maintainer release notes.

Call BotVow from Python: [`docs/python-api.md`](docs/python-api.md). MCP client configs for Claude Desktop, Cursor and VS Code: [`docs/mcp-clients.md`](docs/mcp-clients.md). An agent that signs via MCP and a receipt verified in CI: [`examples/mcp-ci/`](examples/mcp-ci/). All examples: [examples/README.md](examples/README.md). Integration notes: [`docs/integrations/aws-bedrock-managed-agents.md`](docs/integrations/aws-bedrock-managed-agents.md). Contributing: [CONTRIBUTING.md](CONTRIBUTING.md).

## Troubleshooting

If `botvow verify` or MCP `verify_vow` prints `REJECTED`, read the `[BV-…]` code, the original reason, and the hint on that line. Each code is documented in [`docs/errors.md`](docs/errors.md), with a typical cause, a fix, and a command that reproduces the failure from a published conformance vector where one exists. The public Python API (`create_vow`, `verify`, `check_mandate`, `BotVowMCP`) is in [`docs/python-api.md`](docs/python-api.md).

<!-- doc-test reject -->
```bash
python3 tools/botvow.py verify examples/bot2bot-log-tampered.json
```

## External verifier challenge

Write an independent verifier outside `Santiago1971/*` and run it over the 38 published vectors. Instructions: [`docs/challenge/README.md`](docs/challenge/README.md). Implementer's guide (INFORMATIVE; SPEC.md wins): [`docs/implementers-guide.md`](docs/implementers-guide.md). Public issue: [https://github.com/Santiago1971/botvow/issues/111](https://github.com/Santiago1971/botvow/issues/111).

BotVow's own verifiers can be compared on those 38 vectors with one command: [`docs/interop-matrix.md`](docs/interop-matrix.md).

<!--
TODO: enable when botvow is published on npm
npx botvow demo
npm i botvow
-->

**BotVow ("the bot's vow") is an open-source (Apache-2.0) receipt of what two bots agreed in your name: who agreed what, who authorised it, and when — co-signed by both and verifiable by anyone with nothing but public keys.**

The package release is **v0.6.1**. The receipt wire format is **botvow/0.3** (hybrid Ed25519 + ML-DSA-87) and **botvow/0.1** (classic Ed25519). Those two numbers are independent: a 0.6.1 package still writes and verifies botvow/0.3 and botvow/0.1 receipts.

- **Bot 2 Bot at the core.** BotVow is built first for Bots recording the agreements they make with each other.
- **An open door, with the same rules.** Agents from other AI platforms (OpenAI, Google, Anthropic, open source, …) may also record agreements in the black box — but only by following exactly the same rules. No own rules, no extensions that change the rules, no exceptions. The verifier rejects anything else, even if every party signed it.
- **Tiny and open.** One JSON format, and the reference verifier in [`tools/botvow.py`](tools/botvow.py) for botvow/0.1 (Ed25519 + SHA-256) and hybrid botvow/0.2 (Ed25519 and ML-DSA-87). No account and no central server. Apache License 2.0 code, CC BY 4.0 spec, and a [no-patent pledge](NO-PATENT.md).

> **What this is not.** BotVow is evidence, not a notary, a timestamping authority or a contract. It shows that the listed keys signed the listed content in the listed order. It does not prove who controls a key, that every message was recorded, or that a summary is true.

## Trust signals

These items are public facts about this repository.

- **OpenSSF Scorecard:** weekly scan results are published at [scorecard.dev/viewer/?uri=github.com/Santiago1971/botvow](https://scorecard.dev/viewer/?uri=github.com/Santiago1971/botvow).
- **CodeQL code scanning:** GitHub Actions runs CodeQL on Python, Go, JavaScript/TypeScript and Rust.
- **SLSA build provenance attestations:** GitHub Release v0.6.1 and later `v*` releases attest the five static Go binaries and the Python wheel and sdist. Verify a downloaded file with `gh attestation verify <file> --repo Santiago1971/botvow`.
- **CycloneDX SBOM:** the same release attaches `botvow-go.cdx.json` and `botvow-python.cdx.json`.
- **Fuzzing:** Go native fuzz targets `FuzzVerify`, `FuzzParseReceipt`, `FuzzCanonicalJSON` and `FuzzCanonicalize`, plus the Python and Node adversarial suites in [`SECURITY.md`](SECURITY.md).
- **Independent implementations verified in CI:** Python, Go, Rust, Node/Browser, and the WASM build of the Rust verifier.

## Install

```bash
pip install botvow          # classic Ed25519, botvow/0.1; or: pipx install botvow
pip install "botvow[pq]"    # hybrid Ed25519 + ML-DSA-87, botvow/0.3
botvow verify examples/bot2bot-log.json
botvow-mcp                  # local MCP server on stdio (also: uvx botvow)
```

`pip install botvow` is enough for `BotVowMCP` in about five lines. `profile="auto"` writes hybrid `botvow/0.3` when ML-DSA-87 is available and falls back to classic Ed25519 (`botvow/0.1`) when it is not. `pip install "botvow[pq]"` requires `cryptography>=48`, which provides ML-DSA-87 for hybrid receipts. `profile="ed25519"` always writes `botvow/0.1`.

The package exposes two console scripts: `botvow` (CLI) and `botvow-mcp` (MCP server). With no arguments, `botvow` starts the MCP server, so `uvx botvow` and `pipx run botvow` speak MCP on stdio. Subcommands (`keygen`, `pubkey`, `create`, `sign`, `revoke`, `check-ref`, `check-mandate`, `verify`, `inspect`, `chain`, `export`, `timestamp`, `verify-timestamp`, `demo`, `mcp`) still run the CLI.

After install, `botvow demo` signs a sample tool call with ephemeral keys, prints `VERIFY OK`, then tampers a copy and prints `REJECTED`. The demo writes no receipt file. `--profile auto|ed25519|pq` selects the receipt format. Inspect a published sample with `botvow inspect examples/bot2bot-log.json` from a clone, or download `https://raw.githubusercontent.com/Santiago1971/botvow/main/examples/bot2bot-log.json` after `pip install botvow` and inspect that file. `inspect` prints a read-only summary (spec, parties, head, timestamps, verification status). `--json` prints the same fields as JSON. `inspect` exits 0 when the file is readable JSON, even if the receipt is `REJECTED`; `verify` remains the gate. A missing or malformed file exits 1.

`botvow chain receipt.json receipt-2.json` audits a single-file log or a multi-file chain linked by `previous_head` / `prev_hash`. It verifies every receipt, checks sequence and hash linkage, and reports missing links, forks, duplicates and timestamps that go backwards. Directories are walked recursively for `.json` and `.botvow.json` receipts. `--json` prints `ok`, `count`, `roots`, `heads`, `receipts` and `errors`. Exit 0 is `CHAIN OK`.

`botvow export receipts/ --format jsonl|csv|otel` writes verified receipt metadata for SIEM, spreadsheets or OpenTelemetry. `--verify` is the default: a tampered receipt refuses the export and writes nothing. `--no-verify` skips that gate. `--output FILE` writes a file; otherwise the export goes to stdout. Private keys are never exported.

`botvow keygen --profile auto|ed25519|pq --out DIR --name PREFIX` writes a private key file (mode 600) and a public `.pub.json` file that includes the canonical fingerprint `sha256:<hex>`. `auto` uses hybrid Ed25519 + ML-DSA-87 when the pq extra is installed, otherwise Ed25519. The command prints the public path, private path, profile and fingerprint. It does not print private key material. The older form `botvow keygen --name NAME --out FILE.key.json` still works.

The Python package is typed (`py.typed`). `await botvow.averify(receipt)` and `await botvow.asign(entry, key)` match `verify` and `sign`. `BotVowMCP.acall` records an async MCP tool handler. GitHub Release v0.6.1 and later `v*` releases attest the downloaded binaries and wheels. Verify a file with `gh attestation verify <file> --repo Santiago1971/botvow` and read the CycloneDX SBOM attached to that release. See [SECURITY.md](SECURITY.md).

`botvow verify|chain|inspect|export --trusted-keys PATH` is an additive policy. The receipt is verified as usual. Then every genesis signer must match a key or fingerprint in the trust store. `PATH` is a JSON file or a directory of `.json` / `.pub` public-key files. The JSON may be an array of fingerprints, base64/base64url public keys or public-key objects, or an object with a `trusted_keys` or `keys` array. Entries may also carry optional `label`, `not_before`, `not_after`, `revoked_at` and `revoked` fields. If any signer is missing, the command fails with `untrusted_key`. A timestamp before `not_before` fails with `key_not_yet_valid`, a timestamp after `not_after` fails with `key_expired`, and a revoked key fails with `key_revoked`. A receipt strictly earlier than `revoked_at` stays auditable. `--json` includes the exact error code. Wire formats botvow/0.1 and botvow/0.3 are unchanged. See [SECURITY.md](SECURITY.md) for rotation and revocation.

The Node CLI is `node js/cli.mjs verify receipt.json`, `node js/cli.mjs inspect receipt.json` and `node js/cli.mjs demo`. It uses the offline verifier in `js/botvow.mjs`. `--trusted-keys` and `--json` work on `verify` and `inspect`. `--version` prints the package version.

<!--
TODO: enable when botvow is published on npm
The Node CLI is `npx botvow verify receipt.json`, `npx botvow inspect receipt.json` and `npx botvow demo`.
-->

### Static Go CLI binaries

A published GitHub Release whose tag starts with `v` attaches five CGO-free binaries and `SHA256SUMS.txt`:

- `botvow-linux-amd64`
- `botvow-linux-arm64`
- `botvow-darwin-amd64`
- `botvow-darwin-arm64`
- `botvow-windows-amd64.exe`

Download the file for this machine and `SHA256SUMS.txt` from the [v0.6.1 release](https://github.com/Santiago1971/botvow/releases/tag/v0.6.1), then check the digest before running it:

```bash
sha256sum -c SHA256SUMS.txt
chmod +x botvow-linux-amd64
./botvow-linux-amd64 --version
./botvow-linux-amd64 verify examples/bot2bot-log.json
./botvow-linux-amd64 chain examples/bot2bot-log.json --json
./botvow-linux-amd64 inspect examples/bot2bot-log.json --json
```

On Windows, compare the hash of `botvow-windows-amd64.exe` with the matching line in `SHA256SUMS.txt`. From a clone, the same CLI builds with `CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=0.6.1" ./cmd/botvow` in [`go/botvow`](go/botvow/). `--version` prints the injected version (`dev` when the flag is omitted).

### Docker (CI/CD and Kubernetes)

The root [`Dockerfile`](Dockerfile) is a multi-stage build: `golang:1.23-alpine` compiles a static Linux binary, then `scratch` holds only `/botvow`. The image has no shell and no package manager.

```bash
docker build --build-arg VERSION=0.6.1 -t botvow:0.6.1 .
docker run --rm botvow:0.6.1 --version
docker run --rm -v "$PWD:/work" -w /work botvow:0.6.1 verify examples/bot2bot-log.json
```

In CI, mount the workspace and run `verify`, `chain` or `inspect`. In Kubernetes, use the same image as a Job or init container with `args: ["verify", "/receipts/delivery.json"]` and a volume of receipt files. The process needs no network and no private keys for verification.

The local MCP server image stays in [`Dockerfile.mcp`](Dockerfile.mcp): `docker build -f Dockerfile.mcp -t botvow-mcp .`

## 30-second example: create and verify a receipt

Two parties, one file, one receipt. Only the SHA-256 of the file is stored, not the file itself. Keep the private keys on this machine.

```bash
pip install -r requirements.txt

python3 tools/botvow.py keygen --name "Inspector Demo Bot (fictional)" --out /tmp/inspector.key.json
python3 tools/botvow.py keygen --name "Client Demo Bot (fictional)" --out /tmp/client.key.json

python3 tools/botvow.py create   --key /tmp/inspector.key.json --key /tmp/client.key.json   --payload examples/two-agents/inspection-report.txt   --summary "Inspector Demo Bot delivered the inspection report to Client Demo Bot."   --out /tmp/receipt.json

python3 tools/botvow.py verify /tmp/receipt.json
# VERIFY OK
# head <64 hex characters>
```

When the two keys are on different machines, each party keeps only their own key. See [`examples/two-agents/run.sh`](examples/two-agents/run.sh). Agents can call the same steps through the local MCP server: `python3 tools/mcp_server.py` (`create_vow`, `verify_vow`, `check_mandate`). Instructions: [AGENTS.md](AGENTS.md), [llms.txt](llms.txt). Policy: [POLICY.md](POLICY.md).

## MCP middleware (about 5 lines)

Wrap a tool call and write a co-signed receipt. The receipt stores the tool name, the SHA-256 of the canonical arguments, and the SHA-256 of the canonical response. Raw arguments are not stored. If no key files are passed, `BotVowMCP` generates local keys for the chosen profile.

Python (`pip install botvow`; `profile="auto"` writes `botvow/0.1` without `[pq]`, and `botvow/0.3` after `pip install "botvow[pq]"`):

```python
from mcp_middleware import BotVowMCP
vow = BotVowMCP(out_path="receipt.json")
result = vow.call("search_catalog", {"q": "mug"}, lambda args: {"hits": 1})
vow.call("search_catalog", {"q": "bowl"}, lambda args: {"hits": 2})
# receipt.json and receipt-2.json verify with: botvow verify receipt.json
```

`profile="ed25519"` always writes classic `botvow/0.1`. `profile="pq"` requires hybrid `botvow/0.3` and raises a clear error asking for `pip install "botvow[pq]"` when the extra is missing. Pass existing `.key.json` files as `BotVowMCP(["caller.key.json", "server.key.json"], out_path="receipt.json")` when the keys already exist.

Node (from a clone, or the `botvow` npm package when it is published):

```js
import { BotVowMCP } from "./js/mcp-middleware.mjs";
const vow = new BotVowMCP({ keyPaths: ["caller.key.json", "server.key.json"], outPath: "receipt.json" });
const result = await vow.call("search_catalog", { q: "mug" }, async () => ({ hits: 1 }));
```

A two-minute Buyer and Supplier demo is in [`examples/two-agent-purchase/`](examples/two-agent-purchase/): `python3 examples/two-agent-purchase/demo.py`. Copy-paste adapters for the official MCP Python SDK (`FastMCP`) and the official MCP Node SDK (`registerTool` / `tool`) are in [`examples/mcp-server-receipts/`](examples/mcp-server-receipts/). Independent drop-in adapters for LangChain / LangGraph, the OpenAI Agents SDK, and CrewAI are in [`examples/framework-adapters/`](examples/framework-adapters/). Those adapters are examples only; no affiliation or endorsement by those projects is implied.

Measured create and verify timings for Python, Node.js, Go and Rust are in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md). Reproduce them with `python3 benchmarks/run.py`. Rust conformance timing: `cd rust/botvow && cargo run --release --example bench_conformance`. WASM conformance timing: `bash scripts/build_wasm.sh && node tests/bench_wasm_conformance.mjs`.

## Quick start (built-in samples)

```bash
./run_demo.sh                     # build samples, verify, tamper tests, same-rules tests, unit tests, conformance kit, schema
python3 tools/botvow.py verify examples/bot2bot-log.json                   # VERIFY OK, exit 0
python3 tools/botvow.py verify examples/open-door-log.json                 # VERIFY OK (Bot + agent of another AI)
python3 tools/botvow.py verify examples/bot2bot-log-tampered.json          # REJECTED, exit 1
python3 tools/botvow.py verify examples/open-door-own-rules-rejected.json  # REJECTED: own rules not allowed
python3 tools/botvow.py verify LOG.json --head <hex>                       # also compare with a published head hash
python3 tools/botvow.py verify receipts/                                  # batch: every .json file in a directory
python3 tools/botvow.py verify a.json b.json --json                       # batch JSON: total, valid, rejected, elapsed_ms
python3 tools/botvow.py chain examples/bot2bot-log.json                    # CHAIN OK for a single multi-entry receipt
python3 tools/botvow.py chain receipts/ --json                             # recursive chain audit
python3 tools/botvow.py export receipts/ --format jsonl                    # SIEM JSONL of verified metadata
python3 tools/botvow.py export receipt.json --format csv --output audit.csv
python3 tools/botvow.py export receipt.json --format otel
# from go/botvow:
# CGO_ENABLED=0 go build ./cmd/botvow
# ./botvow verify ../../examples/bot2bot-log.json
# ./botvow chain ../../receipts/ --json
# ./botvow inspect ../../examples/bot2bot-log.json
# go run ./cmd/botvow-verify verify ../../receipts/ --json
# from rust/botvow:
# cargo build --release
# ./target/release/botvow keygen --name "Rust Demo Bot A (fictional)" --out /tmp/rust-a.key.json
# ./target/release/botvow create --key /tmp/rust-a.key.json --key /tmp/rust-b.key.json --payload-sha256 HEX --summary TEXT --spec botvow/0.1 --out /tmp/rust-receipt.json
# ./target/release/botvow chain /tmp/rust-receipt.json
# ./target/release/botvow-verify verify ../../examples/bot2bot-log.json
```

Batch verify keeps one process for the whole list. Exit 0 means every receipt verified. A mixed or empty input exits 1.

## How it works

| Element | Rule |
|---|---|
| Chain | Ordered JSON entries, each with exactly the fields in [`schema/record.schema.json`](schema/record.schema.json) |
| `genesis` | Entry 0. Lists the parties (key id, name, Ed25519 public key, `kind`: `bot` or `agent`, optional platform and A2A Agent Card). Signed by all parties |
| Other entries | `proposal`, `counter`, `agreement`, `amendment`, `termination`, `seal`. botvow/0.3 also allows `revoke` (SPEC.md section 12) |
| Co-signing | `genesis`, `agreement` and `seal` must be signed by **all** parties |
| Hash chain | `prev_hash` links every entry to the previous one; `entry_hash` covers content and signatures |
| Same rules | `own_rules`, `exceptions`, `rules_override`… are rejected, unknown types and extra fields too |
| Privacy | Raw messages are never stored, only their SHA-256; summaries only with both parties' consent |

Full rules: [SPEC.md](SPEC.md). Policy: [POLICY.md](POLICY.md). Plans: [ROADMAP.md](ROADMAP.md). Overview: [docs/overview.md](docs/overview.md). Offline vectors for another verifier: [conformance/](conformance/). Official JSON Schemas (Draft 2020-12): [botvow/0.3 receipt chain](https://botvow.org/schemas/botvow-0.3.schema.json) and [purchase mandate / purchase result](https://botvow.org/schemas/purchase-mandate.schema.json). The same files are in [`schemas/`](schemas/).

### Offline Conformance Kit
[`conformance/manifest.json`](conformance/manifest.json) lists 38 vectors: 28 `verify` and 10 `check-mandate`. They cover botvow/0.1, botvow/0.2, botvow/0.3, revoke-after-seal, backdated entries, and the purchase-mandate profile. The vector files are CC BY 4.0. From a clone, with `cryptography>=48`:

```bash
python3 conformance/run.py
node conformance/run.mjs
cd go/botvow && go test ./...
# library import: github.com/Santiago1971/botvow/go/botvow
cd rust/botvow && cargo test --release
bash scripts/build_wasm.sh && node tests/test_wasm_verifier.mjs
```

`python3 conformance/run.py` checks the Python reference verifier (and the browser verifier where it applies). `node conformance/run.mjs` checks the independent Node.js / TypeScript verifier in [`js/botvow.mjs`](js/botvow.mjs) against all 38 vectors, with no Python and no extra Node packages (Node 20+). `go test ./...` in [`go/botvow`](go/botvow/) checks the independent Go verifier against the same 38 vectors, with no third-party modules. `cargo test --release` in [`rust/botvow`](rust/botvow/) checks the fourth independent CI-verified implementation (Python, Node.js, Go, Rust) against the same 38 vectors, the RFC 8785 JCS vectors and the trust-store lifecycle vectors. The same crate signs botvow/0.1 and botvow/0.3 receipts and audits chains. `python3 -m pytest tests/test_rust_signer_interop.py` signs in Rust and verifies in Python, Go, Node and Rust. [`go/botvow`](go/botvow/) also provides stdlib `net/http` middleware (`SignMiddleware`, `VerifyMiddleware`) that attaches and checks `X-BotVow-Receipt`, with optional Trust Store enforcement. A third-party verifier can load the same receipts and compare each outcome with `expect`. No vector needs a private key or a network call. See [conformance/README.md](conformance/README.md), [js/README.md](js/README.md), [go/botvow/README.md](go/botvow/README.md) and [rust/botvow/README.md](rust/botvow/README.md). The IETF pre-draft is [`docs/ietf/draft-viana-botvow-receipts-00.md`](docs/ietf/draft-viana-botvow-receipts-00.md); status: Pre-draft, not submitted · 31 Dec 2026. See [`docs/ietf/README.md`](docs/ietf/README.md). An independent verifier challenge is in [`docs/challenge/README.md`](docs/challenge/README.md).

Anyone can also check a receipt or a purchase mandate in the browser at [https://botvow.org/verify](https://botvow.org/verify). The page is offline and client-side. It loads the local WebAssembly build of the pure-Rust verifier from [`docs/verify/wasm/`](docs/verify/wasm/) (`bash scripts/build_wasm.sh`) and falls back to the Web Crypto verifier in [`js/botvow-browser.mjs`](js/botvow-browser.mjs) if WebAssembly is unavailable. The `.wasm` and its JS glue are served from botvow.org; there is no CDN. The same page has a **Generate & sign receipt** playground that builds a `botvow/0.1` receipt locally with ephemeral keys ([`js/botvow-sign-browser.mjs`](js/botvow-sign-browser.mjs)). Nothing is uploaded.

Fuzz and adversarial checks: [`SECURITY.md`](SECURITY.md). Go: `go test -fuzz=FuzzVerify`, `go test -fuzz=FuzzParseReceipt` and `go test -fuzz=FuzzCanonicalJSON` in [`go/botvow`](go/botvow/). Python and Node: `python3 -m pytest tests/test_adversarial.py`, `python3 -m unittest tests.test_fuzz_harness` and `node --test tests/test_adversarial.mjs`.

### Verify receipts in GitHub Actions
Any repository can verify BotVow receipt chains and a `purchase_mandate` + `purchase_result` pair in one workflow step. The root composite action [`action.yml`](action.yml) runs the offline Node.js verifier in [`js/botvow.mjs`](js/botvow.mjs) and needs Node 20+ on the runner. No extra Node packages, no Python install, no network call, no central server. Pin the action to a full commit SHA. Inputs, outputs, and a copy-paste workflow: [`docs/github-action.md`](docs/github-action.md).

```yaml
- uses: Santiago1971/botvow@<full-commit-sha>  # v0.6.x
  with:
    files: |
      receipts/delivery.json
      receipts/*.json
```

```yaml
- uses: Santiago1971/botvow@<full-commit-sha>  # v0.6.x
  with:
    mandate: receipts/purchase-mandate.json
    result: receipts/purchase-result.json
```

Inputs: `files` (newline- or comma-separated paths or simple globs), optional `mandate` and `result`, optional `strict` (default `true`: fail if no files matched), optional `trusted-keys` (JSON trust store or directory of public keys). Outputs: `valid` (`true` or `false`), `checked` (count of receipt chains), `summary` (one line), `verified` and `rejected` counts. The step writes a markdown table of file and `OK` / `REJECTED` (plus the mandate check when used) to the job summary and fails if a receipt is invalid or a mandate is violated. With `trusted-keys`, a cryptographically valid receipt whose signer is not in the store fails with `untrusted_key`. Sample receipts are in [`examples/action/`](examples/action/).

A second composite action verifies a file, directory, or glob with three lines of YAML. It writes a JSON report (`total`, `valid`, `rejected`, per-file results, `elapsed_ms`) and fails if any receipt is rejected or if no files match.

```yaml
- uses: Santiago1971/botvow/.github/actions/verify@<full-commit-sha>  # v0.6.x
  with:
    path: "receipts/*.botvow.json"
    trusted-keys: "trust/allowed.json"
```


### Tests in `run_demo.sh`
Bot 2 Bot log verifies · privacy (no raw messages) · selective disclosure · edit · edit + rehash · delete · reorder · outsider key · drop seal · single signature · edit genesis · **open door: Bot + agent of another AI verifies** · **agent adds its own rules/exceptions (even co-signed): rejected** · **agent invents its own entry type/field: rejected** — plus unit tests in `tests/`, the offline [Conformance Kit](conformance/) (38 vectors: 28 `verify` and 10 `check-mandate`; `python3 conformance/run.py` and `node conformance/run.mjs`), the two-agent delivery example in [`examples/two-agents/`](examples/two-agents/), the agent-purchase example in [`examples/agent-purchase/`](examples/agent-purchase/), the purchase-mandate example in [`examples/agent-purchase-mandate/`](examples/agent-purchase-mandate/), the A2A + MCP + `check_mandate` example in [`examples/a2a-mcp-mandate/`](examples/a2a-mcp-mandate/), the first-contact A2A receipt in [`examples/a2a-receipt/`](examples/a2a-receipt/), the loopback A2A JSON-RPC receipts example in [`examples/a2a-receipts/`](examples/a2a-receipts/), the MCP tool-call receipt in [`examples/mcp-tool-receipt/`](examples/mcp-tool-receipt/), the AP2-style purchase mandate in [`examples/ap2-purchase-mandate/`](examples/ap2-purchase-mandate/), framework wiring for `create_vow` and `verify_vow` in [`examples/frameworks/`](examples/frameworks/), and independent tool-call adapters in [`examples/framework-adapters/`](examples/framework-adapters/).

## Samples
All parties and keys are **fictional**. Demo keys come from fixed public seeds so the output is reproducible — **never use them for anything real**.

### Purchase mandates
A human owner and a buyer agent can co-sign a spending limit, and later a purchase result, as botvow/0.3 receipts. `botvow check-mandate` and the MCP tool `check_mandate` verify the receipt and then check the result against that limit. It does not move money. The limits and the offline commands are in [docs/purchase-mandates.md](docs/purchase-mandates.md). The fictional mug purchase is in [`examples/agent-purchase-mandate/`](examples/agent-purchase-mandate/). [`examples/ap2-purchase-mandate/`](examples/ap2-purchase-mandate/) seals an owner mandate and two linked results: an in-bounds capture prints `MANDATE OK`, and a declined out-of-bounds attempt prints `REJECTED`. [`examples/a2a-mcp-mandate/`](examples/a2a-mcp-mandate/) creates the mandate and the purchase result with MCP `create_vow`, then runs MCP `check_mandate` after an A2A task.

## Works with A2A, MCP and HTTPS
A BotVow chain is just JSON, so it can travel as A2A task metadata, be produced and checked by an MCP tool, or be posted over plain HTTPS. Parties can link their key to an A2A Agent Card. Short offline examples: [`examples/a2a-receipt/`](examples/a2a-receipt/) co-signs a first-contact A2A task and verifies with `--head`; [`examples/a2a-receipts/`](examples/a2a-receipts/) exchanges a signed receipt on a loopback A2A JSON-RPC `tasks/send` call and rejects a tampered copy (`python3 examples/a2a-receipts/demo.py`); [`examples/mcp-tool-receipt/`](examples/mcp-tool-receipt/) records an MCP tool call; [`examples/ap2-purchase-mandate/`](examples/ap2-purchase-mandate/) checks an owner mandate against an in-bounds result and a declined out-of-bounds attempt; [`examples/a2a-mcp-mandate/`](examples/a2a-mcp-mandate/) puts a purchase-mandate reference on an A2A task, calls the local MCP server, and runs `check_mandate`. The A2A examples are independent implementations of the public JSON-RPC pattern; no affiliation or endorsement by Google or the Linux Foundation is implied.

### AP2 january-2027 corpus adapter
[`tools/ap2_adapter.py`](tools/ap2_adapter.py) maps the frozen Paymnts (nmatt1) `january-2027-lifecycle` / `1.3.0` corpus onto `crosswalk-rows/1.4`. Coverage rows reuse BotVow's hash-link and head-bound rules, including independent-head freshness. Lifecycle rows evaluate AP2 status freshness, approval epoch, and terminal revocation from the fixture inputs. Execution-boundary rows grade the observed effect against the signed receipt. The adapter never reads a row's `expected` field. Vendored bytes, pin hashes, and the split between the core verifier and this adapter: [`interop/january-2027-corpus/README-botvow.md`](interop/january-2027-corpus/README-botvow.md). Run `python3 scripts/run_ap2_corpus.py --table`.

A local MCP server (`botvow-mcp`, or `python3 tools/mcp_server.py`) exposes `create_vow`, `verify_vow` and `check_mandate` over stdio. It does not keep receipts for you: you keep the JSON, and you can verify it later without the server. The Agent Card is at [agent-card.json](agent-card.json) and at https://botvow.org/.well-known/agent-card.json. Short examples that attach that server to the OpenAI Agents SDK, CrewAI, LangChain, AutoGen and the official MCP Python SDK are in [`examples/frameworks/`](examples/frameworks/). Independent drop-in adapters that wrap a LangChain / LangGraph tool, an OpenAI Agents SDK function tool, or a CrewAI tool and write a botvow/0.3 receipt are in [`examples/framework-adapters/`](examples/framework-adapters/). No affiliation or endorsement by those projects is implied. Client configs that start it with `uvx botvow mcp` are on the [developer page](https://botvow.org/dev/).

### Optional RFC 3161 detached timestamps
SPEC.md section 13. The sidecar is optional and detached. The receipt format is unchanged, and `ts` inside a receipt remains the author's claim. BotVow hashes the canonical receipt or the log head locally and sends only that SHA-256 digest to a TSA URL you choose. Verification of the sidecar is offline with the receipt or log, the DER `.tsr`, and the TSA CA certificate.

```bash
python3 tools/botvow.py timestamp receipt.json --query-only --out receipt.tsq
python3 tools/botvow.py timestamp receipt.json --tsa-url URL --out receipt.tsr --meta-out receipt.tsr.json
python3 tools/botvow.py verify-timestamp receipt.json --tsr receipt.tsr --ca-file CA.pem
```

Needs the `openssl` command. No TSA URL is built in. A valid sidecar is evidence that the digest existed before the TSA time. It is not a qualified electronic timestamp, and it does not change `VERIFY OK` / `REJECTED`.

### Independent interop kits
These offline kits are independent public adapters and test suites. No affiliation or endorsement is implied. Offline verification is not production conformance. They do not change the 38 receipt conformance vectors.

- [`interop/openid-aauth-8`](interop/openid-aauth-8/) — 93/93 passing vectors ([openid/aauth#8](https://github.com/openid/aauth/issues/8)).
- [`interop/ap2-346`](interop/ap2-346/) — 45/45 passing vectors ([google-agentic-commerce/AP2#346](https://github.com/google-agentic-commerce/AP2/issues/346)).
- [`interop/a2a-2585`](interop/a2a-2585/) — 37/37 passing fixture rows and 5/5 passing offline replay vectors ([a2aproject/A2A#2585](https://github.com/a2aproject/A2A/issues/2585)).
- [`interop/aaif-22`](interop/aaif-22/) — 24/24 passing vectors across 12 delegated-authority cases, each with an explicit residual ([aaif/wg-identity-and-trust#22](https://github.com/aaif/wg-identity-and-trust/issues/22)). Optional informative companion: [`organizational-accountability.json`](interop/aaif-22/organizational-accountability.json).
- [`interop/a2a-2434`](interop/a2a-2434/) — 30/30 passing offline vectors for late receipts after permission revocation, plus the `receipt-renewal` negative control ([a2aproject/A2A Discussion #2434](https://github.com/a2aproject/A2A/discussions/2434)).
- [`interop/agent-framework-10782`](interop/agent-framework-10782/) — 31/31 passing offline vectors for tool-approval receipts binding `request_id`, `call_id`, the canonical argument digest, and the approval source ([microsoft/agent-framework#10782](https://github.com/microsoft/agent-framework/issues/10782)).

## Modules

Two optional modules live under [`modules/`](modules/). They are not part of the verifier; they are small, standard-library tools that work with the same agent formats BotVow already mentions (A2A, MCP, email).

- **[Protocol translator](modules/translator/)** — rewrite a request, response, error or task between MCP, A2A 1.0, A2A 0.3 and plain email, without ever executing it. 18 tests in `modules/translator/tests/`.
- **[Local Agent Card](modules/agent-card/)** — a small profile (`local-agent-card/0.1`) so a shop, café or lodging can publish hours, dated offers and booking rules, and export them to an A2A Agent Card, schema.org JSON-LD and llms.txt. The two example cards are **FICTIONAL** and labelled as such. 10 tests in `modules/agent-card/tests/`.

## Post-quantum security

What botvow/0.1 uses today: Ed25519 signatures and SHA-256 hashes. SHA-256 chains the entries and hashes the messages.

- **Not affected in practice:** the SHA-256 chain. NIST says it does not expect to move away from its approved hash functions. A receipt stores no secrets and no encrypted data, so "harvest now, decrypt later" does not apply to it.
- **Affected:** Ed25519. Like RSA and other elliptic-curve signatures, it could be forged by a large, fault-tolerant quantum computer. No such computer exists today, and no source we read gives a date for one. NIST IR 8547 (final, October 2026) lists EdDSA as "deprecated after 2030" and "disallowed after 2035" for NIST standards.
- **What that means for a receipt:** a receipt signed only with Ed25519 could, much later, be imitated by someone who recovers a party's key, including a fake one with an earlier date. The `ts` field is only the author's claim. If a receipt must stay trustworthy for years, publish or timestamp its head hash while Ed25519 is still trusted. Optional CLI: `timestamp` and `verify-timestamp` (SPEC.md section 13). The hash chain then makes it hard to swap that head for another chain. Timestamp tokens (RFC 3161) use RSA or ECDSA themselves, so they would also need renewing.
- **Built now: botvow/0.2 (hybrid).** Each party has two keys, Ed25519 and ML-DSA-87 (NIST FIPS 204, the highest level), and signs every entry with both. A party counts as having signed only if **both** signatures verify. The key id is a hash of both public keys, and `spec` is inside what is signed, so swapping a key, the key id, or lowering the version to 0.1 breaks the receipt. Format: SPEC.md section 11 and `schema/record-0.2.schema.json`.
- **Python:** `botvow keygen --pq` makes a hybrid key; `create`, `sign`, `verify` and the MCP tools handle 0.2 receipts. botvow/0.2 needs `cryptography>=48` (`pip install "botvow[pq]"`); without it, 0.2 commands stop with a clear message and 0.1 keeps working.
- **Browser:** the verifier on `/criar/` checks 0.2 receipts (try "Load and verify the post-quantum example", or `/criar/?demo=v02`) and 0.3 receipts (`/criar/?demo=v03`). It uses the browser's own WebCrypto ML-DSA when there is one; otherwise a local copy of `@noble/post-quantum` 0.7.1 in `docs/js/vendor/` (version pinned, file hashes in `VENDOR.json`, no CDN). **That library has not been independently audited.** The page says which of the two it used. 0.3 uses the same code with the ML-DSA context string `botvow/0.3`.
- **Cross-checked:** receipts made in Python verify in Node and Chrome, and receipts made in Node and Chrome verify in Python (`tests/vectors/`).
- **0.1 is unchanged:** botvow/0.1 receipts verify exactly as before, and verifiers still refuse unknown versions and unknown algorithms.
- **Not done yet:** `/criar/` still *creates* 0.1 receipts only; it verifies botvow/0.1, botvow/0.2 and botvow/0.3; a receipt signed today with 0.1 stays Ed25519-only (it cannot be upgraded); no key rotation; keys are not bound to real organisations; `ts` is still the author's claim; a botvow/0.3 revocation is visible only to holders of that log; the noble code is unaudited and Node's WebCrypto ML-DSA is marked experimental.
- **Package:** on PyPI (`uvx botvow` or `pip install botvow`).
- **Size and speed:** Measured on our test machine (8 vCPU, one 4-entry receipt with two parties): a botvow/0.1 receipt is 4,839 bytes and a botvow/0.2 one is 55,454 bytes (each ML-DSA-87 signature is 4,627 bytes and each ML-DSA-87 public key 2,592 bytes). Median verify time: Python 0.7 ms (0.1) and 1.8 ms (0.2); Chrome 156 0.6 ms (0.1), 3.9 ms (0.2, native ML-DSA) and 20 ms (0.2, embedded noble); Node 24 2.0 ms (0.1), 7.3 ms (0.2, native) and 23 ms (0.2, noble). The embedded ML-DSA code is 202,597 bytes and is loaded only for hybrid receipts (botvow/0.2 and botvow/0.3) when the browser has no native ML-DSA.

Sources: NIST IR 8547 (https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf), NIST FIPS 204 (https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf).

## Related work

BotVow builds on, and is narrower than, existing work: Google AP2 mandates (payments), the Agentic Commerce Protocol (OpenAI/Stripe), Visa's Trusted Agent Protocol, Mastercard Agent Pay / Verifiable Intent, A2A signed Agent Cards, IETF drafts on co-signed agent agreements and bilateral attestation, the Open Agent Protocol, and agent-receipt projects. BotVow is not a payment protocol and does not use blockchain. See [docs/where-it-fits.md](docs/where-it-fits.md) for a factual comparison with official sources, [docs/purchase-mandates.md](docs/purchase-mandates.md) for the purchase-mandate profile (audit only, beside those rails), and [docs/overview.md](docs/overview.md) for a broader list of links.

## BotVow and agentic governance

Dell Technologies' 2027 predictions were published as Forbes brand content on 8 December 2026, by Jeff Clarke and John Roese: [2027 Tech Predictions: Welcome To The Age Of Agentic Governance](https://www.forbes.com/sites/delltechnologies/2026/12/08/2027-tech-predictions-welcome-to-the-age-of-agentic-governance/). The article is a prediction, not a news report. It says organisations will need a clear identity for each agent, and a record of which agent did what, on whose behalf, and with what authority. It also says authentication, authorisation and accountability have to be reinvented for agents. Dell's John Roese has described revoking that identity as a kill switch: without it, the agent can no longer open sessions, reach data, or talk to other agents ([his account](https://www.linkedin.com/posts/johnroese_agents-without-governance-are-incredibly-activity-7432861265225658368-2pTi)). BotVow does not provide that switch.

| Need | What BotVow does today | Not done yet |
|---|---|---|
| Verifiable identity | Each agent signs with its own key (Ed25519; in botvow/0.2 also ML-DSA-87). Key id is a hash of the public key(s). | Keys are not bound to real organisations. |
| Authorisation and a record of what was done | Buyer and seller agents co-sign one hash-chained receipt of what was authorised and what was delivered; anyone can verify it offline with public keys alone. An optional detached RFC 3161 timestamp can date the SHA-256 of the receipt or of the log head; only that digest leaves the machine. | `ts` inside the receipt is still the author's claim. An optional detached RFC 3161 sidecar can prove offline that the SHA-256 digest existed before the TSA time ([SPEC.md section 13](SPEC.md)). |
| Revocation as an off switch | botvow/0.3: the key signs a `revoke` entry in the log. From that entry on, verifiers reject any later entry signed by that key. Revocation cannot be undone inside the log ([SPEC.md section 12](SPEC.md)). | Visible only to holders of that log. A published head hash can show that a shorter copy dropped it. It does not stop a running agent. Keys are still not bound to organisations. |

BotVow records what was authorised and delivered; it does not control token or compute spending.

The limits in that table are the same ones in [SPEC.md](SPEC.md) sections 9–12 and in "Not done yet" under Post-quantum security above. botvow/0.3 can also store hash references on an agreement, compatible by reference with Google's AP2 (now at FIDO Alliance). AP2 is still changing, which is why only the hash and a label are stored. BotVow does not parse those objects. botvow/0.1 and botvow/0.2 verifiers reject a 0.3 receipt.

## Licence
Copyright (c) 2026 Helder Manuel Viana and BotVow contributors.

Code (tools/, tests/, modules/, js/, go/, action/, action.yml, scripts/, benchmarks/, conformance/run.py, conformance/run.mjs, conformance/run-browser.mjs, conformance/generate.py, run_demo.sh, Dockerfile, Dockerfile.mcp): [Apache License 2.0](LICENSE). Specification, docs, schema, examples and conformance vectors (README.md, SPEC.md, POLICY.md, AGENTS.md, llms.txt, NO-PATENT.md, docs/, schema/, schemas/, examples/, conformance/README.md, conformance/manifest.json, conformance/vectors/, assets/, agent-card.json, server.json, glama.json): [CC BY 4.0](LICENSE-docs). Attribution: "BotVow (https://github.com/Santiago1971/botvow)". See also [NOTICE](NOTICE), [NO-PATENT.md](NO-PATENT.md), [TRADEMARK.md](TRADEMARK.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

Vendored AP2 interop corpus in [`interop/january-2027-corpus/`](interop/january-2027-corpus/): content (`README.md`, `fixtures.json`, `pin.json`) and [`interop/crosswalk-rows-1.md`](interop/crosswalk-rows-1.md) are CC-BY-4.0, attribution Paymnts (nmatt1). `verify_corpus.py` in that folder and [`ref/jcs.py`](ref/jcs.py) are Apache-2.0, same attribution. BotVow adapter notes in `README-botvow.md` and `interop/README.md` are CC BY 4.0.

---

## Em português

O **BotVow** («a promessa do bot») é um recibo de código aberto (Apache-2.0) do que dois bots combinaram em teu nome: um registo Bot 2 Bot, inalterável e verificável, do que dois Bots combinam (quem combinou o quê, quem autorizou e quando), assinado pelos dois. Os Bots são o núcleo. Agentes de outras IA também podem registar acordos, mas **têm de seguir as mesmas regras**, sem regras próprias nem exceções; o verificador recusa tudo o resto. Documento do projeto: [docs/projeto-botvow.md](docs/projeto-botvow.md).

**Segurança pós-quântica.** O botvow/0.1 usa assinaturas Ed25519 e hashes SHA-256. O SHA-256 não está em causa na prática. O Ed25519, como o RSA e as outras assinaturas de curva elíptica, poderá ser forjado por um computador quântico grande e tolerante a falhas. Esse computador não existe hoje e nenhuma fonte que li dá uma data. O NIST (IR 8547, versão final de outubro de 2026) marca o EdDSA como «deprecated after 2030» e «disallowed after 2035» nas suas normas. O recibo não guarda segredos nem dados cifrados, por isso o «colher agora, decifrar depois» não se aplica. O risco é, muito mais tarde, alguém imitar um recibo só com Ed25519 (a data `ts` é só uma afirmação do autor). Se um recibo tiver de valer durante anos, publica ou carimba o hash final (head) enquanto o Ed25519 ainda é de confiança. **Já existe a botvow/0.2:** cada parte assina com Ed25519 e com ML-DSA-87 (NIST FIPS 204) e só conta se as duas assinaturas estiverem certas; o identificador da chave liga as duas chaves e a versão está dentro do que é assinado, por isso trocar uma chave ou baixar a versão para 0.1 invalida o recibo. Em Python: `botvow keygen --pq` (precisa de `cryptography>=48`). No browser, em `/criar/`, a verificação usa a ML-DSA nativa do browser quando existe; senão, uma cópia local de `@noble/post-quantum` 0.7.1, que **não tem auditoria independente**. Os recibos 0.1 continuam verificáveis, sem mudanças. Falta: criar recibos 0.2 no browser, e rotação de chaves. O browser já verifica a botvow/0.3. A revogação está na botvow/0.3 (SPEC.md, secção 12) e só é visível para quem tem esse registo. O pacote está no PyPI (`uvx botvow` ou `pip install botvow`). Um recibo 0.2 de 4 entradas tem 55 454 bytes (o 0.1 tem 4 839).

This project continues the earlier prototype [Santiago1971/agent-agreement-black-box](https://github.com/Santiago1971/agent-agreement-black-box).

<p align="center"><sub>a HMV project</sub> <img src="assets/hmv-logo.png" alt="HMV" height="22"></p>
