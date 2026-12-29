#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Measure Python BotVow create and verify. Prints one JSON object.

Keys are generated at runtime and never written into the repository.
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import botvow as bv  # noqa: E402
from mcp_middleware import BotVowMCP  # noqa: E402


def percentile(sorted_us, pct):
    if not sorted_us:
        return 0.0
    if len(sorted_us) == 1:
        return float(sorted_us[0])
    rank = (len(sorted_us) - 1) * (pct / 100.0)
    low = int(rank)
    high = min(low + 1, len(sorted_us) - 1)
    frac = rank - low
    return float(sorted_us[low] + (sorted_us[high] - sorted_us[low]) * frac)


def measure(fn, warmup, iterations):
    for _ in range(warmup):
        fn()
    samples = []
    started = time.perf_counter()
    for _ in range(iterations):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1_000_000.0)
    elapsed = time.perf_counter() - started
    samples.sort()
    return {
        "iterations": iterations,
        "ops_per_sec": (iterations / elapsed) if elapsed else 0.0,
        "p50_us": percentile(samples, 50),
        "p95_us": percentile(samples, 95),
        "mean_us": float(statistics.fmean(samples)) if samples else 0.0,
    }


def receipt_bytes(receipt):
    return len((json.dumps(receipt, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))


def load_keys(tmp, pq):
    a = os.path.join(tmp, "a.key.json")
    b = os.path.join(tmp, "b.key.json")
    bv.keygen("Bench Party A (fictional)", a, pq=pq)
    bv.keygen("Bench Party B (fictional)", b, pq=pq)
    return [bv.load_party_file(a, need_private=True), bv.load_party_file(b, need_private=True)], a, b


def create_receipt(keys, spec_name, purpose):
    receipt, status = bv.create_vow(
        keys,
        payload_sha256=bv.sha256_hex(b"benchmark-payload"),
        summary_text="Benchmark parties recorded a fictional delivery.",
        purpose=purpose,
        spec_name=spec_name,
    )
    if not status.get("complete"):
        raise RuntimeError("benchmark receipt was not sealed")
    errs = bv.verify(receipt)
    if errs:
        raise RuntimeError("benchmark receipt did not verify: " + "; ".join(errs))
    return receipt


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def run_conformance(quick=False):
    """In-process verification of the 38 official conformance vectors."""
    kit = os.path.join(ROOT, "conformance")
    manifest = load_json(os.path.join(kit, "manifest.json"))
    vectors = manifest["vectors"]
    if len(vectors) != 38:
        raise RuntimeError(f"expected 38 conformance vectors, got {len(vectors)}")

    def verify_all():
        passed = 0
        for vector in vectors:
            files = vector.get("files") or [vector["file"]]
            logs = [load_json(os.path.join(kit, name)) for name in files]
            if vector["category"] == "check-mandate":
                errs = bv.check_mandate(logs if len(logs) > 1 else logs[0])
                ok = not errs
            else:
                errs = bv.verify_log(logs[0], vector.get("head"))
                ok = not errs
            expect_pass = vector["expect"] == "pass"
            if ok == expect_pass:
                passed += 1
        return passed

    if not quick:
        verify_all()
    started = time.perf_counter()
    passed = verify_all()
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    if passed != 38:
        raise RuntimeError(f"Python conformance {passed}/38")
    return {
        "vectors": 38,
        "passed": passed,
        "elapsed_ms": elapsed_ms,
        "mean_ms_per_vector": elapsed_ms / 38.0,
        "mode": "in_process",
    }


def run(quick=False, receipt_dir=None):
    if not bv.has_mldsa():
        raise SystemExit("cryptography with ML-DSA is required for these benchmarks")
    warmup = 1 if quick else 3
    n_crypto = 8 if quick else 80
    n_receipt = 3 if quick else 25
    n_hybrid = 2 if quick else 12
    out = {
        "language": "python",
        "mode": "in_process",
        "supports": {
            "ed25519_sign": True,
            "ed25519_verify": True,
            "mldsa87_sign": True,
            "mldsa87_verify": True,
            "receipt_v01_create": True,
            "receipt_v01_verify": True,
            "receipt_v03_create": True,
            "receipt_v03_verify": True,
            "receipt_v03_chain_verify": True,
        },
        "metrics": {},
        "sizes_bytes": {},
    }
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    ed = Ed25519PrivateKey.generate()
    ed_pub = ed.public_key()
    msg = b"botvow-benchmark-message"
    ed_sig = ed.sign(msg)
    out["metrics"]["ed25519_sign"] = measure(lambda: ed.sign(msg), warmup, n_crypto)
    out["metrics"]["ed25519_verify"] = measure(lambda: ed_pub.verify(ed_sig, msg), warmup, n_crypto)

    mldsa = bv._mldsa()
    pq = mldsa.MLDSA87PrivateKey.generate()
    pq_pub = pq.public_key()
    pq_sig = pq.sign(msg)
    out["metrics"]["mldsa87_sign"] = measure(lambda: pq.sign(msg), warmup, n_crypto)
    out["metrics"]["mldsa87_verify"] = measure(lambda: pq_pub.verify(pq_sig, msg), warmup, n_crypto)

    tmp = tempfile.mkdtemp(prefix="botvow-bench-py-")
    try:
        keys01, _, _ = load_keys(tmp, pq=False)
        keys03, path_a, path_b = load_keys(tmp, pq=True)
        rec01 = create_receipt(keys01, "botvow/0.1", "bench-v01")
        rec03 = create_receipt(keys03, "botvow/0.3", "bench-v03")
        out["metrics"]["receipt_v01_create"] = measure(
            lambda: create_receipt(keys01, "botvow/0.1", "bench-v01"), warmup, n_receipt
        )
        out["metrics"]["receipt_v01_verify"] = measure(lambda: bv.verify(rec01), warmup, n_receipt)
        out["metrics"]["receipt_v03_create"] = measure(
            lambda: create_receipt(keys03, "botvow/0.3", "bench-v03"), warmup, n_hybrid
        )
        out["metrics"]["receipt_v03_verify"] = measure(lambda: bv.verify(rec03), warmup, n_hybrid)

        sizes01 = [receipt_bytes(create_receipt(keys01, "botvow/0.1", "bench-v01")) for _ in range(3)]
        sizes03 = [receipt_bytes(create_receipt(keys03, "botvow/0.3", "bench-v03")) for _ in range(3)]
        vow = BotVowMCP([path_a, path_b], out_path=os.path.join(tmp, "chain.json"))
        chain_sizes = []
        for i in range(4):
            vow.call("search_catalog", {"q": "item", "n": i}, lambda args: {"hits": 1, "n": args["n"]})
            chain_sizes.append(receipt_bytes(vow.last_receipt))
        chain_receipt = vow.last_receipt
        out["metrics"]["receipt_v03_chain_verify"] = measure(lambda: bv.verify(chain_receipt), warmup, n_hybrid)
        out["sizes_bytes"] = {
            "sealed_v01_mean": int(statistics.fmean(sizes01)),
            "sealed_v03_mean": int(statistics.fmean(sizes03)),
            "chained_v03_receipt_mean": int(statistics.fmean(chain_sizes)),
            "chained_v03_log_total": int(sum(chain_sizes)),
            "chained_v03_log_receipts": 4,
        }
        if receipt_dir:
            os.makedirs(receipt_dir, exist_ok=True)
            bv.write_json(os.path.join(receipt_dir, "python-v01.json"), rec01)
            bv.write_json(os.path.join(receipt_dir, "python-v03.json"), rec03)
            bv.write_json(os.path.join(receipt_dir, "python-v03-chain-last.json"), vow.last_receipt)
        out["conformance"] = run_conformance(quick=quick)
    finally:
        import shutil

        shutil.rmtree(tmp, ignore_errors=True)
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description="Python BotVow benchmarks")
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--receipt-dir")
    args = parser.parse_args(argv)
    json.dump(run(quick=args.quick, receipt_dir=args.receipt_dir), sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
