#!/usr/bin/env sh
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

# Fictional buyer bot purchases from a fictional shop bot, within an owner-authorised budget.
set -e
cd "$(dirname "$0")/../.."
python3 examples/agent-purchase/run.py
