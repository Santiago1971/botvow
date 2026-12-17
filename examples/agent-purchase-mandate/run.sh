#!/usr/bin/env sh
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

# Check the fictional purchase-mandate receipts. Does not rewrite them.
set -e
cd "$(dirname "$0")/../.."
python3 examples/agent-purchase-mandate/run.py
