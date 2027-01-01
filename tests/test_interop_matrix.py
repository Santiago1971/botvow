# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""The interop matrix matches the 38 expected outcomes with the Python verifier."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
SCRIPT = os.path.join(ROOT, "tools", "interop_matrix.py")
MANIFEST = os.path.join(ROOT, "conformance", "manifest.json")
EXPECT = os.path.join(ROOT, "docs", "challenge", "expect.json")
sys.path.insert(0, os.path.join(ROOT, "tools"))

import botvow as bv  # noqa: E402


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


class InteropMatrixPythonTests(unittest.TestCase):
    def test_python_only_matches_38_expected_outcomes_and_json_shape(self):
        if not bv.has_mldsa():
            self.skipTest("ML-DSA-87 required for the 38 hybrid vectors")
        manifest = load_json(MANIFEST)
        expect = load_json(EXPECT)
        self.assertEqual(len(manifest["vectors"]), 38)
        self.assertEqual(len(expect), 38)

        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "interop-matrix.json")
            proc = subprocess.run(
                [sys.executable, SCRIPT, "--only", "python", "--json", out_path],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("| totals | 38 vectors | 38/38 |", proc.stdout)
            payload = load_json(out_path)

        self.assertIs(payload["ok"], True)
        self.assertEqual(payload["manifest"], "conformance/manifest.json")
        self.assertEqual(payload["vector_count"], 38)
        self.assertRegex(payload["commit"], r"^[0-9a-f]{40}$")
        self.assertRegex(payload["date"], r"^\d{4}-\d{2}-\d{2}$")
        self.assertEqual(payload["available"], ["python"])
        self.assertEqual(payload["skipped"], [])
        self.assertIs(payload["code_agreement"], True)
        self.assertEqual(payload["mismatches"], 0)
        self.assertEqual(payload["disagreements"], 0)
        self.assertEqual(payload["totals"], {"python": "38/38"})
        self.assertEqual(payload["verifiers"]["python"]["status"], "ran")
        self.assertEqual(payload["verifiers"]["python"]["matched"], 38)
        self.assertEqual(payload["verifiers"]["python"]["total"], 38)
        self.assertEqual(len(payload["rows"]), 38)

        seen = []
        for row in payload["rows"]:
            vid = row["id"]
            seen.append(vid)
            self.assertIn(vid, expect)
            self.assertEqual(row["expect"], expect[vid], vid)
            self.assertIn(row["category"], ("verify", "check-mandate"))
            self.assertIs(row["agree"], True)
            result = row["results"]["python"]
            self.assertEqual(result["outcome"], expect[vid], vid)
            self.assertIs(result["match"], True)
            self.assertEqual(result["expect"], expect[vid], vid)
            if expect[vid] == "VALID":
                self.assertIsNone(result["code"], vid)
            else:
                self.assertIsInstance(result["code"], str, vid)
                self.assertTrue(result["code"].startswith("BV-"), vid)
                self.assertNotEqual(result["code"], "BV-REJECTED", vid)
        self.assertEqual(seen, [vector["id"] for vector in manifest["vectors"]])


class InteropMatrixSnapshotTests(unittest.TestCase):
    SNAPSHOT = os.path.join(ROOT, "docs", "interop-matrix.json")
    VERIFIERS = ("python", "node", "go", "rust", "wasm")

    def test_committed_snapshot_has_38_vectors_and_matching_outcomes(self):
        self.assertTrue(os.path.isfile(self.SNAPSHOT), self.SNAPSHOT)
        snapshot = load_json(self.SNAPSHOT)
        manifest = load_json(MANIFEST)
        expect = load_json(EXPECT)
        self.assertEqual(len(manifest["vectors"]), 38)
        self.assertEqual(len(expect), 38)
        self.assertEqual(snapshot["vector_count"], 38)
        self.assertEqual(len(snapshot["rows"]), 38)
        self.assertIs(snapshot["ok"], True)
        self.assertEqual(snapshot["available"], list(self.VERIFIERS))
        self.assertEqual(snapshot["skipped"], [])
        self.assertRegex(snapshot["commit"], r"^[0-9a-f]{40}$")
        self.assertRegex(snapshot["date"], r"^\d{4}-\d{2}-\d{2}$")
        for name in self.VERIFIERS:
            self.assertEqual(snapshot["totals"][name], "38/38", name)
            self.assertEqual(snapshot["verifiers"][name]["matched"], 38, name)
            self.assertEqual(snapshot["verifiers"][name]["total"], 38, name)

        seen = []
        for row in snapshot["rows"]:
            vid = row["id"]
            seen.append(vid)
            self.assertIn(vid, expect)
            self.assertEqual(row["expect"], expect[vid], vid)
            for name in self.VERIFIERS:
                self.assertIn(name, row["results"], vid)
                result = row["results"][name]
                self.assertEqual(result["outcome"], expect[vid], f"{vid} {name}")
                self.assertIs(result["match"], True, f"{vid} {name}")
                if expect[vid] == "VALID":
                    self.assertIsNone(result["code"], f"{vid} {name}")
                else:
                    self.assertIsInstance(result["code"], str, f"{vid} {name}")
                    self.assertTrue(result["code"].startswith("BV-"), f"{vid} {name}")
        self.assertEqual(seen, [vector["id"] for vector in manifest["vectors"]])

    def test_snapshot_compare_ignores_commit_and_date(self):
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        import interop_matrix

        snapshot = load_json(self.SNAPSHOT)
        fresh = json.loads(json.dumps(snapshot))
        fresh["commit"] = "0" * 40
        fresh["date"] = "1999-01-01"
        self.assertEqual(interop_matrix.compare_snapshots(snapshot, fresh), [])
        fresh["rows"][0]["results"]["python"]["outcome"] = "REJECTED"
        diffs = interop_matrix.compare_snapshots(snapshot, fresh)
        self.assertTrue(diffs)
        self.assertTrue(any(snapshot["rows"][0]["id"] in line for line in diffs))


if __name__ == "__main__":
    unittest.main()
