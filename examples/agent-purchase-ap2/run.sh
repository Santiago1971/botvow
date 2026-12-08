#!/usr/bin/env sh
# Fictional botvow/0.3 receipt that references a fictional mandate by hash.
set -e
cd "$(dirname "$0")/../.."
python3 examples/agent-purchase-ap2/run.py
