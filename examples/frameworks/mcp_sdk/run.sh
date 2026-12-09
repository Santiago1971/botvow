#!/usr/bin/env sh
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

# Official MCP Python SDK client: list tools, create a receipt, verify it.
set -e
cd "$(dirname "$0")/../../.."
PY="${PYTHON:-python3}"
"$PY" examples/frameworks/mcp_sdk/run.py
