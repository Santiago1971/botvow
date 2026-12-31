#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Verify matched BotVow receipts with the installed `botvow verify` CLI.

Reads INPUT_RECEIPTS and optional INPUT_PUBKEYS from the environment.
Writes a markdown table to GITHUB_STEP_SUMMARY when that path is set,
and writes verified/rejected counts to GITHUB_OUTPUT.
"""
from __future__ import annotations

import glob
import os
import subprocess
import sys


def expand_receipts(pattern: str) -> list[str]:
    pattern = pattern.strip()
    if not pattern:
        return []
    if os.path.isfile(pattern):
        return [pattern]
    if os.path.isdir(pattern):
        found: list[str] = []
        for root, dirs, files in os.walk(pattern):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "node_modules")]
            for name in files:
                if name.endswith(".json"):
                    found.append(os.path.join(root, name))
        return sorted(found)
    recursive = "**" in pattern
    matches = glob.glob(pattern, recursive=recursive)
    return sorted(path for path in matches if os.path.isfile(path))


def verify_one(path: str, pubkeys: str) -> tuple[bool, str]:
    cmd = ["botvow", "verify", path]
    if pubkeys:
        cmd.extend(["--trusted-keys", pubkeys])
    proc = subprocess.run(cmd, capture_output=True, text=True)
    output = (proc.stdout or "") + (proc.stderr or "")
    sys.stdout.write(output)
    if output and not output.endswith("\n"):
        sys.stdout.write("\n")
    # botvow verify: exit 0 = VERIFY OK, exit 1 = REJECTED
    return proc.returncode == 0, output


def write_summary(rows: list[tuple[str, str]]) -> None:
    lines = [
        "## BotVow verify",
        "",
        "| File | Result |",
        "| --- | --- |",
    ]
    for path, result in rows:
        safe = path.replace("|", "\\|")
        lines.append(f"| `{safe}` | {result} |")
    text = "\n".join(lines) + "\n"
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(text)
    sys.stdout.write(text)


def write_outputs(verified: int, rejected: int) -> None:
    output_path = os.environ.get("GITHUB_OUTPUT")
    payload = f"verified={verified}\nrejected={rejected}\n"
    if output_path:
        with open(output_path, "a", encoding="utf-8") as fh:
            fh.write(payload)
    sys.stdout.write(payload)


def main() -> int:
    pattern = os.environ.get("INPUT_RECEIPTS", "")
    pubkeys = os.environ.get("INPUT_PUBKEYS", "").strip()
    files = expand_receipts(pattern)
    if not files:
        sys.stderr.write(f"no receipt files matched: {pattern}\n")
        write_summary([])
        write_outputs(0, 0)
        return 1
    if pubkeys and not os.path.exists(pubkeys):
        sys.stderr.write(f"pubkeys path not found: {pubkeys}\n")
        write_outputs(0, 0)
        return 1

    rows: list[tuple[str, str]] = []
    verified = 0
    rejected = 0
    for path in files:
        ok, _output = verify_one(path, pubkeys)
        if ok:
            verified += 1
            rows.append((path, "OK"))
        else:
            rejected += 1
            rows.append((path, "REJECTED"))

    write_summary(rows)
    write_outputs(verified, rejected)
    if rejected:
        sys.stderr.write(f"{rejected} receipt(s) REJECTED\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
