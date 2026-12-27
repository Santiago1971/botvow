#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""CLI entrypoint: evaluate agent-framework-10782/0.1 offline fixture vectors."""
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from agent_framework_10782_adapter import main

if __name__ == "__main__":
    sys.exit(main())
