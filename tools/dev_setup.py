#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Create a local virtualenv, install BotVow, and run the local test commands.

From a clone of this repository:

  python3 tools/dev_setup.py

The script uses Python 3.10 or later. It writes a virtualenv in .venv/,
installs setuptools and the checkout with the pq and schema extras, then runs:

  python3 -m unittest discover -s tests
  python3 tools/scan_private_keys.py
  python3 tools/check_docs.py links

If Node.js is on PATH it also runs `node conformance/run.mjs`.
If Go is on PATH it also runs `go test ./...` in go/botvow.
If Cargo is on PATH it also runs `cargo test` in rust/botvow.

  python3 tools/dev_setup.py --python-only

runs the Python steps and skips Node, Go and Rust.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
VENV = os.path.join(ROOT, ".venv")


class SetupError(Exception):
    """A local setup or test step failed."""


def venv_python(venv=VENV):
    if os.name == "nt":
        return os.path.join(venv, "Scripts", "python.exe")
    return os.path.join(venv, "bin", "python")


def venv_bin(venv=VENV):
    if os.name == "nt":
        return os.path.join(venv, "Scripts")
    return os.path.join(venv, "bin")


def run(argv, cwd=ROOT, env=None):
    print("+", " ".join(argv), flush=True)
    proc = subprocess.run(argv, cwd=cwd, env=env)
    if proc.returncode != 0:
        raise SetupError(f"{' '.join(argv)} exited {proc.returncode}")


def ensure_venv():
    python = venv_python()
    if os.path.isfile(python):
        return python
    print("+", sys.executable, "-m", "venv", VENV, flush=True)
    proc = subprocess.run([sys.executable, "-m", "venv", VENV], cwd=ROOT)
    if proc.returncode != 0:
        raise SetupError(
            "python3 -m venv .venv failed. Install the Python venv module and retry."
        )
    if not os.path.isfile(python):
        raise SetupError(f"virtualenv python is missing: {python}")
    return python


def local_env():
    env = os.environ.copy()
    env["PATH"] = venv_bin() + os.pathsep + env.get("PATH", "")
    env["VIRTUAL_ENV"] = VENV
    return env


def rustc_at_least(major, minor):
    rustc = shutil.which("rustc")
    if rustc is None:
        return False
    proc = subprocess.run(
        [rustc, "--version"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return False
    parts = proc.stdout.split()
    if len(parts) < 2:
        return False
    nums = parts[1].split(".")
    try:
        got = (int(nums[0]), int(nums[1]))
    except (IndexError, ValueError):
        return False
    return got >= (major, minor)


def run_optional(label, argv, cwd, env):
    tool = argv[0]
    if shutil.which(tool) is None:
        print(f"SKIP {label} ({tool} not found)", flush=True)
        return
    if tool == "cargo" and not rustc_at_least(1, 85):
        print("SKIP cargo test (Rust 1.85 or later is required)", flush=True)
        return
    run(argv, cwd=cwd, env=env)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Install BotVow from this clone and run the local tests."
    )
    parser.add_argument(
        "--python-only",
        action="store_true",
        help="skip Node, Go and Rust even when those tools are installed",
    )
    args = parser.parse_args(argv)

    if sys.version_info < (3, 10):
        print("Python 3.10 or later is required.", file=sys.stderr)
        return 1

    try:
        python = ensure_venv()
        env = local_env()
        run([python, "-m", "pip", "install", "-U", "pip"], env=env)
        run([python, "-m", "pip", "install", "setuptools>=77"], env=env)
        run(
            [python, "-m", "pip", "install", "-e", ".[pq,schema]"],
            env=env,
        )
        run([python, "-m", "unittest", "discover", "-s", "tests"], env=env)
        run([python, "tools/scan_private_keys.py"], env=env)
        run([python, "tools/check_docs.py", "links"], env=env)
        if not args.python_only:
            run_optional(
                "node conformance/run.mjs",
                ["node", "conformance/run.mjs"],
                ROOT,
                env,
            )
            run_optional(
                "go test ./...",
                ["go", "test", "./..."],
                os.path.join(ROOT, "go", "botvow"),
                env,
            )
            run_optional(
                "cargo test",
                ["cargo", "test"],
                os.path.join(ROOT, "rust", "botvow"),
                env,
            )
    except SetupError as exc:
        print(f"DEV SETUP FAILED: {exc}", file=sys.stderr)
        return 1

    print("DEV SETUP OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
