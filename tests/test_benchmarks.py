# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Smoke-test the benchmark runner so the scripts cannot rot."""
import json
import os
import shutil
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow as bv

HAS = bv.has_mldsa()
NODE = shutil.which("node")
GO = shutil.which("go")


@unittest.skipUnless(HAS, "cryptography without ML-DSA: benchmarks not testable here")
@unittest.skipUnless(NODE, "node is not installed")
@unittest.skipUnless(GO, "go is not installed")
class BenchmarkSmokeTests(unittest.TestCase):
    def test_quick_runner_emits_measured_metrics(self):
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "benchmarks", "run.py"), "--quick", "--json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        bundle = json.loads(proc.stdout)
        self.assertIn("environment", bundle)
        results = bundle["results"]
        for lang in ("python", "node"):
            metrics = results[lang]["metrics"]
            for name in (
                "ed25519_sign",
                "ed25519_verify",
                "mldsa87_sign",
                "mldsa87_verify",
                "receipt_v01_create",
                "receipt_v01_verify",
                "receipt_v03_create",
                "receipt_v03_verify",
            ):
                row = metrics[name]
                self.assertGreater(row["ops_per_sec"], 0, f"{lang} {name}")
                self.assertGreater(row["p50_us"], 0, f"{lang} {name}")
                self.assertGreaterEqual(row["p95_us"], row["p50_us"], f"{lang} {name}")
            sizes = results[lang]["sizes_bytes"]
            self.assertGreater(sizes["sealed_v01_mean"], 0)
            self.assertGreater(sizes["sealed_v03_mean"], sizes["sealed_v01_mean"])
            self.assertGreater(sizes["chained_v03_log_total"], sizes["sealed_v03_mean"])
        go = results["go"]
        self.assertFalse(go["supports"]["receipt_v03_create"])
        self.assertTrue(go["supports"]["receipt_v03_verify"])
        self.assertGreater(go["metrics"]["receipt_v03_verify"]["ops_per_sec"], 0)
        self.assertGreater(go["sizes_bytes"]["sealed_v03"], go["sizes_bytes"]["sealed_v01"])
        self.assertIn("comparison", bundle)
        specs = {(row["spec"], row["language"]) for row in bundle["comparison"]}
        self.assertEqual(
            specs,
            {
                ("botvow/0.1", "python"),
                ("botvow/0.1", "node"),
                ("botvow/0.1", "go"),
                ("botvow/0.3", "python"),
                ("botvow/0.3", "node"),
                ("botvow/0.3", "go"),
            },
        )
        self.assertIn("cli", bundle)
        for lang in ("python", "node", "go"):
            self.assertGreater(bundle["cli"][lang]["receipt_v01_verify"]["ops_per_sec"], 0)
            self.assertTrue(bundle["cli"][lang]["receipt_v01_verify"]["includes_process_startup"])
        bench = bundle["go_stdlib_bench"]["metrics"]
        self.assertTrue(any(name.startswith("BenchmarkVerifyV01") for name in bench))
        self.assertTrue(any("Parallel" in name for name in bench))
        for lang in ("python", "node", "go"):
            row = results[lang]["conformance"]
            self.assertEqual(row["vectors"], 38)
            self.assertEqual(row["passed"], 38)
            self.assertGreater(row["elapsed_ms"], 0)
            self.assertGreater(row["mean_ms_per_vector"], 0)
            self.assertEqual(row["mode"], "in_process")
        dumped = json.dumps(bundle)
        self.assertNotIn("privkey", dumped)
        self.assertNotIn("pq_privkey", dumped)


if __name__ == "__main__":
    unittest.main()
