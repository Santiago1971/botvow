#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Run Python, Node.js and Go BotVow benchmarks and print measured results.

Reproduce:
    python3 benchmarks/run.py
    python3 benchmarks/run.py --quick
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))


def run_json(cmd, cwd=None):
    proc = subprocess.run(cmd, cwd=cwd or ROOT, capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}"
        )
    text = proc.stdout.strip()
    start = text.find("{")
    if start < 0:
        raise SystemExit(f"no JSON in output of {' '.join(cmd)}:\n{proc.stdout}\n{proc.stderr}")
    return json.loads(text[start:])


def env_report():
    crypto = "unavailable"
    try:
        import cryptography

        crypto = cryptography.__version__
    except Exception:
        pass
    node = shutil.which("node")
    go = shutil.which("go")
    node_ver = ""
    go_ver = ""
    if node:
        node_ver = subprocess.check_output([node, "--version"], text=True).strip()
    if go:
        go_ver = subprocess.check_output([go, "version"], text=True).strip()
    cpu = platform.processor() or ""
    model = cpu
    cores = os.cpu_count()
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as fh:
            for line in fh:
                if line.lower().startswith("model name"):
                    model = line.split(":", 1)[1].strip()
                    break
    except OSError:
        pass
    return {
        "date_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "os": platform.platform(),
        "python": sys.version.split()[0],
        "cryptography": crypto,
        "node": node_ver,
        "go": go_ver,
        "cpu_model": model,
        "cpu_cores": cores,
        "machine": platform.machine(),
    }


def fmt_metric(row):
    if not row:
        return "—"
    return (
        f"{row['ops_per_sec']:.1f} ops/s, "
        f"p50 {row['p50_us']:.0f} µs, "
        f"p95 {row['p95_us']:.0f} µs"
    )


def print_table(bundle):
    print("BotVow benchmarks (measured on this machine)")
    env = bundle["environment"]
    print(
        f"{env['date_utc']}  {env['cpu_model']}  {env['cpu_cores']} cores  "
        f"Python {env['python']}  cryptography {env['cryptography']}  "
        f"Node {env['node']}  {env['go']}"
    )
    print()
    names = [
        "ed25519_sign",
        "ed25519_verify",
        "mldsa87_sign",
        "mldsa87_verify",
        "receipt_v01_create",
        "receipt_v01_verify",
        "receipt_v03_create",
        "receipt_v03_verify",
        "receipt_v03_chain_verify",
    ]
    for lang in ("python", "node", "go"):
        block = bundle["results"].get(lang) or {}
        print(f"## {lang}")
        supports = block.get("supports") or {}
        metrics = block.get("metrics") or {}
        for name in names:
            if name in metrics:
                print(f"  {name}: {fmt_metric(metrics[name])}")
            elif name in supports and not supports[name]:
                print(f"  {name}: not supported by this implementation")
        sizes = block.get("sizes_bytes") or {}
        if sizes:
            print(f"  sizes_bytes: {json.dumps(sizes, sort_keys=True)}")
        print()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run BotVow benchmarks")
    parser.add_argument("--quick", action="store_true", help="short smoke run for CI")
    parser.add_argument("--json", action="store_true", help="print the full JSON bundle")
    parser.add_argument("--out", help="write the JSON bundle to this path")
    args = parser.parse_args(argv)

    node = shutil.which("node")
    go = shutil.which("go")
    if not node:
        raise SystemExit("node is required")
    if not go:
        raise SystemExit("go is required")

    tmp = tempfile.mkdtemp(prefix="botvow-bench-")
    try:
        py_cmd = [sys.executable, os.path.join(HERE, "python_bench.py"), "--receipt-dir", tmp]
        node_cmd = [node, os.path.join(HERE, "node_bench.mjs"), "--receipt-dir", tmp]
        if args.quick:
            py_cmd.append("--quick")
            node_cmd.append("--quick")
        python = run_json(py_cmd)
        node_res = run_json(node_cmd)
        go_cmd = [
            go,
            "run",
            ".",
            "--v01",
            os.path.join(tmp, "python-v01.json"),
            "--v03",
            os.path.join(tmp, "python-v03.json"),
            "--chain",
            os.path.join(tmp, "python-v03-chain-last.json"),
        ]
        if args.quick:
            go_cmd.append("--quick")
        go_res = run_json(go_cmd, cwd=os.path.join(HERE, "goverify"))
        bundle = {
            "environment": env_report(),
            "reproduce": "python3 benchmarks/run.py",
            "results": {"python": python, "node": node_res, "go": go_res},
        }
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                json.dump(bundle, fh, indent=2)
                fh.write("\n")
        if args.json:
            json.dump(bundle, sys.stdout, indent=2)
            sys.stdout.write("\n")
        else:
            print_table(bundle)
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
