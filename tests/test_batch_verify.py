# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Batch verification: a directory or a list of receipt files in one process."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
CLI = [sys.executable, os.path.join(ROOT, "tools", "botvow.py")]
V01 = os.path.join(ROOT, "conformance", "vectors", "v01-valid-sealed.json")
V01_BAD = os.path.join(ROOT, "conformance", "vectors", "v01-tampered-content.json")
V03 = os.path.join(ROOT, "conformance", "vectors", "v03-valid-sealed-refs.json")


def run(*args):
    return subprocess.run(CLI + list(args), cwd=ROOT, capture_output=True, text=True)


class BatchVerifyTests(unittest.TestCase):
    def test_single_file_still_verifies(self):
        proc = run("verify", V01)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("VERIFY OK", proc.stdout)
        self.assertIn("head ", proc.stdout)

    def test_directory_mixed_human_and_exit_code(self):
        tmp = tempfile.mkdtemp(prefix="botvow-batch-")
        try:
            shutil.copy(V01, os.path.join(tmp, "b-valid.json"))
            shutil.copy(V01_BAD, os.path.join(tmp, "a-tampered.json"))
            with open(os.path.join(tmp, "skip.txt"), "w", encoding="utf-8") as fh:
                fh.write("ignore")
            proc = run("verify", tmp)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("BATCH 2 files: 1 valid, 1 rejected", proc.stdout)
            self.assertLess(proc.stdout.index("a-tampered.json"), proc.stdout.index("b-valid.json"))
            self.assertIn("REJECTED", proc.stdout)
            self.assertIn("VERIFY OK", proc.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_directory_json_structure(self):
        tmp = tempfile.mkdtemp(prefix="botvow-batch-json-")
        try:
            shutil.copy(V01, os.path.join(tmp, "ok.json"))
            shutil.copy(V03, os.path.join(tmp, "ok-v03.json"))
            proc = run("verify", "--json", tmp)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertEqual(report["total"], 2)
            self.assertEqual(report["valid"], 2)
            self.assertEqual(report["rejected"], 0)
            self.assertGreaterEqual(report["elapsed_ms"], 0)
            self.assertEqual(len(report["results"]), 2)
            files = [row["file"] for row in report["results"]]
            self.assertEqual(files, sorted(files))
            for row in report["results"]:
                self.assertTrue(row["ok"])
                self.assertEqual(row["errors"], [])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_multi_file_mixed_json_errors(self):
        proc = run("verify", "--json", V01_BAD, V01)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["total"], 2)
        self.assertEqual(report["valid"], 1)
        self.assertEqual(report["rejected"], 1)
        by_ok = {row["ok"]: row for row in report["results"]}
        self.assertTrue(by_ok[True]["ok"])
        self.assertFalse(by_ok[False]["ok"])
        self.assertTrue(by_ok[False]["errors"])

    def test_empty_directory_and_missing_path(self):
        tmp = tempfile.mkdtemp(prefix="botvow-batch-empty-")
        try:
            proc = run("verify", "--json", tmp)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertGreaterEqual(report["rejected"], 1)
            missing = os.path.join(tmp, "no-such.json")
            proc = run("verify", missing)
            self.assertEqual(proc.returncode, 1)
            proc = run("verify", "--json", missing, V01)
            self.assertEqual(proc.returncode, 1)
            report = json.loads(proc.stdout)
            self.assertEqual(report["rejected"], 1)
            self.assertEqual(report["valid"], 1)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_head_rejected_in_batch(self):
        proc = run("verify", V01, V03, "--head", "00" * 32)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("--head", proc.stderr)


if __name__ == "__main__":
    unittest.main()
