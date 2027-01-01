#!/usr/bin/env sh
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

# One command: build the samples, verify them, run tamper and same-rules tests, unit tests, schema check.
set -e
cd "$(dirname "$0")"
# PYTHON=/path/to/venv/bin/python sh run_demo.sh  -> use a Python whose cryptography has ML-DSA (>=48) to test botvow/0.2 too.
PY="${PYTHON:-python3}"
"$PY" tools/botvow.py demo --rebuild-samples
echo "--- zero-config demo ---"
"$PY" tools/botvow.py demo
echo "--- inspect sample receipt ---"
"$PY" tools/botvow.py inspect examples/bot2bot-log.json --json >/dev/null
echo
echo "--- CLI verify: Bot 2 Bot original ---"
"$PY" tools/botvow.py verify examples/bot2bot-log.json
echo "--- CLI verify: open door (Bot + agent of another AI) ---"
"$PY" tools/botvow.py verify examples/open-door-log.json
for f in examples/bot2bot-log-tampered.json examples/open-door-own-rules-rejected.json; do
  echo "--- CLI verify: $f (expected to be rejected) ---"
  if "$PY" tools/botvow.py verify "$f"; then echo "ERROR: not rejected"; exit 1; else echo "(exit 1 as expected)"; fi
done
echo "--- unit tests ---"
if "$PY" -c "import sys; sys.path.insert(0, 'tools'); import botvow; sys.exit(0 if botvow.has_mldsa() else 1)"; then
  echo "(botvow/0.2 hybrid tests: ML-DSA available)"
else
  echo "(botvow/0.2 hybrid tests SKIPPED: this Python has no ML-DSA; run with PYTHON=<python with cryptography>=48>)"
fi
"$PY" -m unittest discover -s tests
echo "--- conformance kit ---"
"$PY" conformance/run.py
if command -v node >/dev/null 2>&1; then
  echo "--- Node verifier conformance kit ---"
  node conformance/run.mjs
  echo "--- Node verifier unit tests ---"
  node --test tests/test_node_verifier.mjs
  echo "--- Node MCP middleware tests ---"
  node --test tests/test_mcp_middleware.mjs
  echo "--- Node RFC 8785 JCS tests ---"
  node --test tests/test_jcs_rfc8785.mjs
  echo "--- Node MCP SDK receipt example tests ---"
  node --test tests/test_mcp_server_receipts.mjs
  echo "--- Web Crypto browser verifier conformance kit ---"
  node conformance/run-browser.mjs
  echo "--- /verify page static check ---"
  node tests/check_verify_page.mjs
  echo "--- adversarial Node suite ---"
  node --test tests/test_adversarial.mjs
  echo "--- playground 4-way interop ---"
  node tests/test_playground_interop.mjs
  echo "--- GitHub Action CLI tests ---"
  node tests/test_github_action.mjs
  echo "--- generated error table check ---"
  python3 tools/gen_errors_json.py --check
  echo "--- reusable verify Action tests ---"
  node tests/test_verify_action.mjs
  echo "--- TypeScript consumer check ---"
  if [ ! -x node_modules/.bin/tsc ]; then
    npm ci
  fi
  node_modules/.bin/tsc --noEmit -p tests/ts-consumer/tsconfig.json
  echo "--- browser verifier tests (Node) ---"
  # Node's WebCrypto ML-DSA is experimental: hide only that warning when this Node supports the flag.
  if node --disable-warning=ExperimentalWarning -e 0 2>/dev/null; then
    node --disable-warning=ExperimentalWarning tests/verify_browser_unit.mjs
  else
    node tests/verify_browser_unit.mjs
  fi
fi
echo "--- two-agent delivery example ---"
sh examples/two-agents/run.sh
echo "--- agent-purchase example ---"
sh examples/agent-purchase/run.sh
echo "--- agent-purchase-ap2 example ---"
sh examples/agent-purchase-ap2/run.sh
echo "--- agent-purchase-mandate example ---"
sh examples/agent-purchase-mandate/run.sh
echo "--- A2A + MCP + check-mandate example ---"
sh examples/a2a-mcp-mandate/run.sh
echo "--- A2A first-contact receipt example ---"
sh examples/a2a-receipt/run.sh
echo "--- MCP tool-call receipt example ---"
sh examples/mcp-tool-receipt/run.sh
echo "--- two-agent purchase demo ---"
"$PY" examples/two-agent-purchase/demo.py
echo "--- MCP server receipts examples ---"
"$PY" examples/mcp-server-receipts/run_python.py
if command -v node >/dev/null 2>&1; then
  node examples/mcp-server-receipts/run_node.mjs
fi
echo "--- IETF Internet-Draft validation ---"
"$PY" tools/validate_ietf_draft.py
echo "--- AP2 purchase-mandate example ---"
sh examples/ap2-purchase-mandate/run.sh
echo "--- framework examples (no API key) ---"
sh examples/frameworks/run.sh
echo "--- framework adapters (independent stubs) ---"
"$PY" examples/framework-adapters/run.py
echo "--- benchmark smoke ---"
"$PY" benchmarks/run.py --quick
echo "--- module tests: translator ---"
"$PY" modules/translator/tests/test_translate.py
echo "--- module tests: agent-card ---"
"$PY" modules/agent-card/tests/test_cards.py
if "$PY" -c "import sys; sys.path.insert(0, 'tools'); import botvow; sys.exit(0 if botvow.has_mldsa() else 1)"; then
  echo "--- botvow/0.2 example (hybrid Ed25519 + ML-DSA-87) ---"
  "$PY" tools/botvow.py verify examples/receipt-demo-v02.json
  for f in tests/vectors/py-v02-spec-downgraded.json tests/vectors/py-v02-pq-removed.json; do
    echo "--- CLI verify: $f (expected to be rejected) ---"
    if "$PY" tools/botvow.py verify "$f"; then echo "ERROR: not rejected"; exit 1; else echo "(exit 1 as expected)"; fi
  done
fi
if "$PY" -c "import jsonschema" 2>/dev/null; then
  echo "--- schema ---"
  "$PY" tools/check_schema.py examples/bot2bot-log.json
  "$PY" tools/check_schema.py examples/open-door-log.json
  "$PY" tools/check_schema.py examples/agent-purchase/receipt.json
  "$PY" tools/check_schema.py examples/receipt-demo-v02.json
  "$PY" tools/check_schema.py examples/agent-purchase-ap2/receipt.json
  "$PY" tools/check_schema.py examples/agent-purchase-mandate/mandate.json
  "$PY" tools/check_schema.py examples/agent-purchase-mandate/result.json
  "$PY" tools/check_schema.py examples/agent-purchase-mandate/result-over-limit.json
  "$PY" tools/check_schema.py examples/agent-purchase-mandate/cancelled.json
  "$PY" tools/check_schema.py tests/vectors/js-v02-valid.json
  "$PY" tools/check_schema.py tests/vectors/chrome-v02-valid.json
fi
