#!/usr/bin/env sh
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

# Fictional botvow/0.3 receipt that references a fictional mandate by hash.
set -e
cd "$(dirname "$0")/../.."
python3 examples/agent-purchase-ap2/run.py
