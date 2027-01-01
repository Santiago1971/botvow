#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Generate the error-code table from tools/botvow/errors.py.

Writes js/errors.json, the identical GitHub Pages copy docs/js/errors.json,
and module-local copies go/botvow/errors.json and rust/botvow/errors.json.
The Node verifier, CLI, browser UI, GitHub Action, Go module and Rust crate
load that table. Receipt wire formats and VALID/REJECTED outcomes are unchanged.

  python3 tools/gen_errors_json.py
  python3 tools/gen_errors_json.py --check
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, HERE)

from botvow.errors import CODES, DOC_PATH, _RULES  # noqa: E402

OUT_JS = os.path.join(ROOT, "js", "errors.json")
OUT_DOCS = os.path.join(ROOT, "docs", "js", "errors.json")
OUT_GO = os.path.join(ROOT, "go", "botvow", "errors.json")
OUT_RUST = os.path.join(ROOT, "rust", "botvow", "errors.json")
OUT_PATHS = (OUT_JS, OUT_DOCS, OUT_GO, OUT_RUST)
DOC_URL = "https://github.com/Santiago1971/botvow/blob/main/docs/errors.md"
SITE_DOC_PATH = "/errors.md"


def _flags(pattern: re.Pattern[str]) -> str:
    flags = ""
    if pattern.flags & re.IGNORECASE:
        flags += "i"
    leftover = pattern.flags & ~(re.IGNORECASE | re.UNICODE)
    if leftover:
        raise SystemExit(f"unsupported regex flags {pattern.flags} for {pattern.pattern!r}")
    return flags


def build_table() -> dict:
    codes = {}
    for code, info in CODES.items():
        codes[code] = {
            "meaning": info["meaning"],
            "hint": info["hint"],
            "anchor": code.lower(),
        }
    rules = []
    for code, pattern in _RULES:
        if code not in CODES:
            raise SystemExit(f"rule {code} is missing from CODES")
        rules.append({
            "code": code,
            "pattern": pattern.pattern,
            "flags": _flags(pattern),
        })
    return {
        "generated_from": "tools/botvow/errors.py",
        "doc_path": DOC_PATH,
        "doc_url": DOC_URL,
        "site_doc_path": SITE_DOC_PATH,
        "fallback": "BV-REJECTED",
        "codes": codes,
        "rules": rules,
    }


def render(table: dict) -> str:
    return json.dumps(table, ensure_ascii=False, indent=2) + "\n"


def write_outputs(text: str) -> None:
    for path in OUT_PATHS:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)


def check_outputs(text: str) -> int:
    stale = []
    for path in OUT_PATHS:
        if not os.path.isfile(path):
            stale.append(path + " (missing)")
            continue
        with open(path, encoding="utf-8") as fh:
            current = fh.read()
        if current != text:
            stale.append(path)
    if stale:
        sys.stderr.write(
            "generated error table is out of date; run python3 tools/gen_errors_json.py\n"
            + "\n".join("  " + item for item in stale)
            + "\n"
        )
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if a generated errors.json copy is stale")
    args = parser.parse_args(argv)
    text = render(build_table())
    if args.check:
        return check_outputs(text)
    write_outputs(text)
    print("wrote js/errors.json, docs/js/errors.json, go/botvow/errors.json and rust/botvow/errors.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
