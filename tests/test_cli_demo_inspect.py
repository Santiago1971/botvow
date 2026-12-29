# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""CLI ergonomics: botvow demo and botvow inspect."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
CLI = [sys.executable, os.path.join(ROOT, "tools", "botvow.py")]
V01 = os.path.join(ROOT, "examples", "bot2bot-log.json")
V01_BAD = os.path.join(ROOT, "examples", "bot2bot-log-tampered.json")
V03 = os.path.join(ROOT, "conformance", "vectors", "v03-valid-sealed-refs.json")

sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow  # noqa: E402


def run(*args, cwd=None):
    return subprocess.run(CLI + list(args), cwd=cwd or ROOT, capture_output=True, text=True)


class DemoCliTests(unittest.TestCase):
    def test_demo_zero_config_exits_zero_and_detects_tamper(self):
        with tempfile.TemporaryDirectory(prefix="botvow-demo-cwd-") as cwd:
            proc = run("demo", "--profile", "ed25519", cwd=cwd)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("VERIFY OK", proc.stdout)
            self.assertIn("REJECTED", proc.stdout)
            self.assertIn("tamper detection", proc.stdout)
            self.assertIn("botvow/0.1", proc.stdout)
            leftovers = [name for name in os.listdir(cwd) if name.endswith((".json", ".key.json"))]
            self.assertEqual(leftovers, [])

    def test_demo_auto_matches_available_profile(self):
        proc = run("demo", "--profile", "auto")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        if botvow.has_mldsa():
            self.assertIn("botvow/0.3", proc.stdout)
            self.assertIn("mldsa87=", proc.stdout)
        else:
            self.assertIn("botvow/0.1", proc.stdout)
        self.assertIn("VERIFY OK", proc.stdout)
        self.assertIn("REJECTED", proc.stdout)

    def test_demo_pq_requires_hybrid_when_available(self):
        proc = run("demo", "--profile", "pq")
        if botvow.has_mldsa():
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("botvow/0.3", proc.stdout)
            self.assertIn("VERIFY OK", proc.stdout)
        else:
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("botvow[pq]", proc.stderr + proc.stdout)


class InspectCliTests(unittest.TestCase):
    def test_inspect_valid_v01_human_and_json(self):
        human = run("inspect", V01)
        self.assertEqual(human.returncode, 0, human.stdout + human.stderr)
        self.assertIn("spec botvow/0.1", human.stdout)
        self.assertIn("VERIFY OK", human.stdout)
        self.assertIn("valid true", human.stdout)
        self.assertIn("ed25519=", human.stdout)

        proc = run("inspect", V01, "--json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["spec"], "botvow/0.1")
        self.assertTrue(report["valid"])
        self.assertEqual(report["status"], "VERIFY OK")
        self.assertEqual(report["entries"], 5)
        self.assertEqual(len(report["head"]), 64)
        self.assertEqual(len(report["parties"]), 2)
        self.assertTrue(report["parties"][0]["ed25519"])
        self.assertIsNone(report["parties"][0]["mldsa87"])
        self.assertEqual(report["errors"], [])
        self.assertIn("genesis", report["timestamps"])
        self.assertFalse(report["anchors"]["tsr"]["present"])

    def test_inspect_valid_v03_when_hybrid_available(self):
        proc = run("inspect", V03, "--json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["spec"], "botvow/0.3")
        self.assertEqual(report["entries"], 4)
        self.assertTrue(report["parties"][0]["mldsa87"])
        if botvow.has_mldsa():
            self.assertTrue(report["valid"])
            self.assertEqual(report["status"], "VERIFY OK")
        else:
            self.assertFalse(report["valid"])
            self.assertEqual(report["status"], "REJECTED")
            self.assertTrue(report["errors"])

    def test_inspect_tampered_receipt_reports_rejected_and_exits_zero(self):
        proc = run("inspect", V01_BAD, "--json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertFalse(report["valid"])
        self.assertEqual(report["status"], "REJECTED")
        self.assertTrue(report["errors"])

    def test_inspect_missing_file_exits_one(self):
        proc = run("inspect", os.path.join(ROOT, "no-such-receipt.json"))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("not found", proc.stderr)

    def test_inspect_malformed_json_exits_one(self):
        with tempfile.TemporaryDirectory(prefix="botvow-inspect-") as tmp:
            path = os.path.join(tmp, "bad.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("{not json")
            proc = run("inspect", path)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("malformed JSON", proc.stderr)

    def test_inspect_reports_detached_timestamp_sidecar_when_present(self):
        with tempfile.TemporaryDirectory(prefix="botvow-inspect-tsr-") as tmp:
            receipt = os.path.join(tmp, "receipt.json")
            with open(V01, encoding="utf-8") as src, open(receipt, "w", encoding="utf-8") as dst:
                dst.write(src.read())
            with open(receipt + ".tsr", "wb") as fh:
                fh.write(b"not-a-real-tsr")
            proc = run("inspect", receipt, "--json")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(report["anchors"]["tsr"]["present"])
            self.assertTrue(report["anchors"]["tsr"]["path"].endswith(".tsr"))


if __name__ == "__main__":
    unittest.main()
