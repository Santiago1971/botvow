#!/usr/bin/env sh
# Official MCP Python SDK client: list tools, create a receipt, verify it.
set -e
cd "$(dirname "$0")/../../.."
PY="${PYTHON:-python3}"
"$PY" examples/frameworks/mcp_sdk/run.py
