#!/usr/bin/env sh
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

# First-contact A2A receipt. Keys stay in a temporary directory.
set -e
cd "$(dirname "$0")/../.."
PY="${PYTHON:-python3}"
"$PY" examples/a2a-receipt/run.py
