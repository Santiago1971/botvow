# Contributing to BotVow

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors.

Thank you for helping. BotVow is a small, open project. Pull requests, bug reports, and documentation fixes are welcome.

Please read [POLICY.md](POLICY.md) before recording receipts. Do not commit private keys (`.key.json` files), passwords, or tokens.

## Getting started

Python 3.10 or later. Clone the repository, then run one command from the repository root:

<!-- doc-test -->
```python
import sys
assert sys.version_info >= (3, 10)
print("PYTHON OK", sys.version.split()[0])
```

```bash
git clone https://github.com/Santiago1971/botvow
cd botvow
python3 tools/dev_setup.py
```

`python3 tools/dev_setup.py` creates `.venv/`, installs `setuptools>=77` and this checkout with `pip install -e ".[pq,schema]"`, and runs the Python tests. If Node.js, Go or Cargo is on `PATH`, it also runs the matching local suite. Use `python3 tools/dev_setup.py --python-only` to skip Node, Go and Rust.

The same Python setup as a short sequence:

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install "setuptools>=77"
pip install -e ".[pq,schema]"
python3 -m unittest discover -s tests
python3 tools/scan_private_keys.py
python3 tools/check_docs.py links
```

Node Conformance Kit (Node 20 or later):

```bash
node conformance/run.mjs
```

Optional, when those toolchains are installed. The Rust crate needs Rust 1.85 or later:

```bash
( cd go/botvow && go test ./... )
( cd rust/botvow && cargo test )
```

The marked Python blocks in this file are run by the `Docs commands` CI job. The private-key scan and the internal link check:

<!-- doc-test -->
```bash
python3 tools/scan_private_keys.py
python3 tools/check_docs.py links
python3 -m unittest tests.test_contributing
```

## How to contribute

1. Open a pull request against `main` on [Santiago1971/botvow](https://github.com/Santiago1971/botvow).
2. Keep the change focused, and describe what you changed and why.
3. Run the local tests above before you submit.
4. Keep `conformance/` and `anchors/` unchanged. Keep `tools/botvow.py` clean unless you are intentionally changing core behavior. If you do change that behavior, update the matching tests and explain the change in the pull request.
5. Record user-visible changes in [CHANGELOG.md](CHANGELOG.md).

Report a bug, ask a question, or submit an external verifier challenge entry with the issue forms:

- [Bug report](.github/ISSUE_TEMPLATE/bug_report.yml)
- [Question](.github/ISSUE_TEMPLATE/question.yml)
- [External verifier challenge entry](.github/ISSUE_TEMPLATE/challenge_entry.yml)

A suspected vulnerability goes privately through [SECURITY.md](SECURITY.md). Do not open a public issue for an unfixed security problem.

Verification error codes are in [docs/errors.md](docs/errors.md). The public Python API is in [docs/python-api.md](docs/python-api.md).

## Freeze

Until the Board of 14 January 2027, or until an external verifier challenge entry is accepted, do not add new languages, adapters, or examples. Fixes, documentation, and tests are welcome.

The external verifier challenge is [issue 111](https://github.com/Santiago1971/botvow/issues/111). Instructions: [docs/challenge/README.md](docs/challenge/README.md). Submit an entry with the [challenge entry form](.github/ISSUE_TEMPLATE/challenge_entry.yml).

## Format changes

Receipt wire formats botvow/0.1, botvow/0.2 and botvow/0.3 change only after a discussion on [SPEC.md](SPEC.md). Open that discussion before a pull request that would change a signed field, a verifier rule, or a schema.

## Continuous integration

Five required jobs in [`.github/workflows/test.yml`](.github/workflows/test.yml) must stay green. Their names stay as they are:

| Job | What it checks |
|---|---|
| Python (pq) and Node | Installs the checkout with the `pq` extra, runs the Python suite, Node verifier, examples, and related checks. |
| Bare wheel install (no pq extra) | Builds a wheel and installs it without `[pq]`, then checks the public CLI and the botvow/0.1 fallback. |
| Go verifier | Vets and tests [`go/botvow`](go/botvow/), including the static CLI. |
| Rust verifier | Runs `cargo test --release` in [`rust/botvow`](rust/botvow/) and builds the WASM crate. |
| WASM verifier | Builds the local WASM verifier and checks conformance, JCS and Trust Store parity. |

[`Docs commands`](.github/workflows/docs.yml) runs marked documentation commands and checks internal links. [CodeQL](.github/workflows/codeql.yml) scans Python, Go, JavaScript/TypeScript and Rust. Those jobs also need to stay green.

## Licensing and DCO

BotVow uses inbound=outbound licensing. There is no Contributor License Agreement.

By submitting a pull request or other contribution to `Santiago1971/botvow`, you certify that you have the right to submit it under the Developer Certificate of Origin 1.1, and you agree that the contribution is licensed under the repository's Apache License 2.0 (`LICENSE`).

The Developer Certificate of Origin 1.1 is a statement that:

- the contribution is your original work, or you have the right to submit it under the license indicated in the file;
- you understand that the contribution and a record of it, including any sign-off, are public.

The full DCO 1.1 text is at https://developercertificate.org/.

This repository does not require a `Signed-off-by` trailer on commits. Certification is the DCO statement above, given by submitting the contribution.
