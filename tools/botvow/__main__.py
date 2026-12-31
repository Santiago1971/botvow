# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""python3 -m botvow"""
import sys

try:
    from botvow import main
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
