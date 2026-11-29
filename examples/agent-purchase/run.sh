#!/usr/bin/env sh
# Fictional buyer bot purchases from a fictional shop bot, within an owner-authorised budget.
set -e
cd "$(dirname "$0")/../.."
python3 examples/agent-purchase/run.py
