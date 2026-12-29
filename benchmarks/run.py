#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Run Python, Node.js and Go BotVow benchmarks and print measured results.

In-process throughput is reported separately from CLI process startup.

Reproduce:
    python3 benchmarks/run.py
    python3 benchmarks/run.py --quick
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))

GO_BENCH_RE = re.compile(
    r"^(Benchmark\S+)\s+\d+\s+([\d.]+)\s+ns/op"
    r"(?:\s+[\d.]+\s+MB/s)?"
    r"(?:\s+([\d.]+)\s+B/op)?"
    r"(?:\s+([\d.]+)\s+allocs/op)?",
    re.M,
)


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
    libc = ""
    try:
        libc = " ".join(platform.libc_ver())
    except Exception:
        pass
    return {
        "date_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "os": platform.platform(),
        "libc": libc,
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


def time_cli(cmd, iterations):
    # Warm the filesystem cache; the timed loop still includes process startup.
    subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    samples = []
    started = time.perf_counter()
    for _ in range(iterations):
        t0 = time.perf_counter()
        proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
        samples.append((time.perf_counter() - t0) * 1_000_000.0)
        if proc.returncode != 0:
            raise SystemExit(f"CLI verify failed: {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}")
    elapsed = time.perf_counter() - started
    samples.sort()
    p50 = samples[len(samples) // 2]
    p95 = samples[min(len(samples) - 1, int(round(0.95 * (len(samples) - 1))))]
    return {
        "iterations": iterations,
        "ops_per_sec": (iterations / elapsed) if elapsed else 0.0,
        "p50_us": p50,
        "p95_us": p95,
        "mean_us": sum(samples) / len(samples),
        "includes_process_startup": True,
    }


def parse_go_bench(text):
    out = {}
    for match in GO_BENCH_RE.finditer(text):
        name, ns, b_op, allocs = match.groups()
        ns = float(ns)
        row = {
            "ns_per_op": ns,
            "ops_per_sec": (1e9 / ns) if ns else 0.0,
            "us_per_op": ns / 1000.0,
        }
        if b_op:
            row["bytes_per_op"] = float(b_op)
        if allocs:
            row["allocs_per_op"] = float(allocs)
        out[name] = row
    return out


def run_go_stdlib_bench(quick):
    cmd = ["go", "test", "-bench=BenchmarkVerify", "-benchmem", "-count=1"]
    if quick:
        cmd.extend(["-benchtime=1x"])
    else:
        cmd.extend(["-benchtime=200ms"])
    proc = subprocess.run(cmd, cwd=os.path.join(ROOT, "go", "botvow"), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"go test -bench failed:\n{proc.stdout}\n{proc.stderr}")
    parsed = parse_go_bench(proc.stdout)
    if not parsed:
        raise SystemExit(f"no Go benchmark lines:\n{proc.stdout}\n{proc.stderr}")
    return {"command": " ".join(cmd), "metrics": parsed, "raw": proc.stdout}


def comparison_rows(bundle):
    rows = []
    mapping = [
        ("python", "receipt_v01_create", "receipt_v01_verify", "sealed_v01_mean"),
        ("node", "receipt_v01_create", "receipt_v01_verify", "sealed_v01_mean"),
        ("go", None, "receipt_v01_verify", "sealed_v01"),
    ]
    for lang, create_key, verify_key, size_key in mapping:
        block = bundle["results"][lang]
        sizes = block.get("sizes_bytes") or {}
        rows.append({
            "spec": "botvow/0.1",
            "language": lang,
            "create": (block.get("metrics") or {}).get(create_key) if create_key else None,
            "verify": (block.get("metrics") or {}).get(verify_key),
            "size_bytes": sizes.get(size_key) or sizes.get("sealed_v01_mean"),
        })
    mapping03 = [
        ("python", "receipt_v03_create", "receipt_v03_verify", "sealed_v03_mean"),
        ("node", "receipt_v03_create", "receipt_v03_verify", "sealed_v03_mean"),
        ("go", None, "receipt_v03_verify", "sealed_v03"),
    ]
    for lang, create_key, verify_key, size_key in mapping03:
        block = bundle["results"][lang]
        sizes = block.get("sizes_bytes") or {}
        rows.append({
            "spec": "botvow/0.3",
            "language": lang,
            "create": (block.get("metrics") or {}).get(create_key) if create_key else None,
            "verify": (block.get("metrics") or {}).get(verify_key),
            "size_bytes": sizes.get(size_key) or sizes.get("sealed_v03_mean"),
        })
    return rows


def print_table(bundle):
    print("BotVow benchmarks (measured on this machine)")
    env = bundle["environment"]
    print(
        f"{env['date_utc']}  {env['cpu_model']}  {env['cpu_cores']} cores  "
        f"Python {env['python']}  cryptography {env['cryptography']}  "
        f"Node {env['node']}  {env['go']}"
    )
    print()
    print("## side-by-side botvow/0.1 vs botvow/0.3 (in-process)")
    print(f"{'spec':<12} {'lang':<8} {'create ops/s':>12} {'verify ops/s':>12} {'p50 µs':>8} {'p95 µs':>8} {'bytes':>8}")
    for row in bundle["comparison"]:
        create = row["create"]["ops_per_sec"] if row["create"] else None
        verify = row["verify"] or {}
        create_s = f"{create:.1f}" if create is not None else "—"
        print(
            f"{row['spec']:<12} {row['language']:<8} {create_s:>12} "
            f"{verify.get('ops_per_sec', 0):>12.1f} {verify.get('p50_us', 0):>8.0f} "
            f"{verify.get('p95_us', 0):>8.0f} {row.get('size_bytes') or 0:>8}"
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
        print(f"## {lang} in-process")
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
    print("## official conformance kit (38 vectors, in-process)")
    print(f"{'lang':<8} {'passed':>8} {'elapsed ms':>12} {'mean ms/vector':>16}")
    for lang in ("python", "node", "go"):
        row = ((bundle["results"].get(lang) or {}).get("conformance") or {})
        if not row:
            print(f"{lang:<8} {'—':>8}")
            continue
        print(
            f"{lang:<8} {row.get('passed', 0):>3}/{row.get('vectors', 0):<4} "
            f"{row.get('elapsed_ms', 0):>12.3f} {row.get('mean_ms_per_vector', 0):>16.3f}"
        )
    print()
    print("## CLI / process startup (includes interpreter or binary launch)")
    for lang, block in (bundle.get("cli") or {}).items():
        for spec, row in block.items():
            print(f"  {lang} {spec}: {fmt_metric(row)}")
    print()
    go_bench = bundle.get("go_stdlib_bench") or {}
    if go_bench:
        print("## Go testing.B (single-thread and RunParallel)")
        for name, row in sorted((go_bench.get("metrics") or {}).items()):
            extra = ""
            if "bytes_per_op" in row:
                extra = f", {row['bytes_per_op']:.0f} B/op, {row.get('allocs_per_op', 0):.0f} allocs/op"
            print(f"  {name}: {row['ops_per_sec']:.1f} ops/s, {row['us_per_op']:.1f} µs/op{extra}")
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
    go_bin = os.path.join(tmp, "botvow-verify")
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
            "--conformance",
            os.path.join(ROOT, "conformance"),
        ]
        if args.quick:
            go_cmd.append("--quick")
        go_res = run_json(go_cmd, cwd=os.path.join(HERE, "goverify"))
        build = subprocess.run(
            [go, "build", "-o", go_bin, "./cmd/botvow-verify"],
            cwd=os.path.join(ROOT, "go", "botvow"),
            capture_output=True,
            text=True,
        )
        if build.returncode != 0:
            raise SystemExit(f"go build botvow-verify failed:\n{build.stdout}\n{build.stderr}")
        cli_n = 1 if args.quick else 8
        v01 = os.path.join(tmp, "python-v01.json")
        v03 = os.path.join(tmp, "python-v03.json")
        cli = {
            "python": {
                "receipt_v01_verify": time_cli([sys.executable, os.path.join(ROOT, "tools", "botvow.py"), "verify", v01], cli_n),
                "receipt_v03_verify": time_cli([sys.executable, os.path.join(ROOT, "tools", "botvow.py"), "verify", v03], cli_n),
            },
            "node": {
                "receipt_v01_verify": time_cli([node, os.path.join(ROOT, "js", "cli-verify.mjs"), v01], cli_n),
                "receipt_v03_verify": time_cli([node, os.path.join(ROOT, "js", "cli-verify.mjs"), v03], cli_n),
            },
            "go": {
                "receipt_v01_verify": time_cli([go_bin, "verify", v01], cli_n),
                "receipt_v03_verify": time_cli([go_bin, "verify", v03], cli_n),
            },
        }
        go_bench = run_go_stdlib_bench(args.quick)
        bundle = {
            "environment": env_report(),
            "reproduce": "python3 benchmarks/run.py",
            "results": {"python": python, "node": node_res, "go": go_res},
            "cli": cli,
            "go_stdlib_bench": go_bench,
        }
        bundle["comparison"] = comparison_rows(bundle)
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
