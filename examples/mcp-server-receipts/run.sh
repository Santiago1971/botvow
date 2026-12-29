#!/usr/bin/env sh
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0
set -e
cd "$(dirname "$0")/../.."
python3 examples/mcp-server-receipts/run_python.py
node examples/mcp-server-receipts/run_node.mjs
