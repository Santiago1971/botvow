#!/usr/bin/env sh
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

# Run the no-key path of every framework example.
set -e
cd "$(dirname "$0")/../.."
PY="${PYTHON:-python3}"
"$PY" examples/frameworks/openai_agents/run.py
"$PY" examples/frameworks/crewai/run.py
"$PY" examples/frameworks/langchain/run.py
"$PY" examples/frameworks/autogen/run.py
"$PY" examples/frameworks/mcp_sdk/run.py
echo "Framework examples: library path OK (MCP adapters run only if that framework is installed)."
