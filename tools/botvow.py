#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""CLI shim so `python3 tools/botvow.py …` keeps working after the package layout.

The importable package lives in tools/botvow/. This file is not installed as a
top-level module; the wheel ships the botvow package, including py.typed.
"""
from __future__ import annotations

import os
import sys

_TOOLS = os.path.dirname(os.path.abspath(__file__))
if _TOOLS not in sys.path:
    sys.path.insert(0, _TOOLS)

try:
    from botvow import main  # noqa: E402
except ImportError as exc:
    if "cryptography" in str(exc):
        print(
            "error: BotVow needs the Python package 'cryptography'. "
            "Install it with: pip install cryptography    or: pip install botvow",
            file=sys.stderr,
        )
        raise SystemExit(1) from None
    raise

if __name__ == "__main__":
    raise SystemExit(main())
