#!/usr/bin/env sh
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

# Offline MCP tool-call receipt. Keys stay in a temporary directory.
set -e
cd "$(dirname "$0")/../.."
PY="${PYTHON:-python3}"
"$PY" examples/mcp-tool-receipt/run.py
