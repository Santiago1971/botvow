#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""CLI entrypoint: evaluate langchain-hitl-42463/0.1 offline approval-binding vectors."""
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from langchain_hitl_adapter import main

if __name__ == "__main__":
    sys.exit(main())
