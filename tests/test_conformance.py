# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Conformance Kit: manifest shape, listed files, and conformance/run.py."""
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
KIT = os.path.join(ROOT, "conformance")
MANIFEST = os.path.join(KIT, "manifest.json")
RUNNER = os.path.join(KIT, "run.py")

REQUIRED = ("id", "file", "spec", "category", "expect", "reason", "description")
SPECS = {"botvow/0.1", "botvow/0.2", "botvow/0.3"}
CATEGORIES = {"verify", "check-mandate"}
EXPECTS = {"pass", "fail"}


class ConformanceManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(MANIFEST, encoding="utf-8") as fh:
            cls.manifest = json.load(fh)
        cls.vectors = cls.manifest["vectors"]

    def test_manifest_lists_required_fields(self):
        self.assertGreaterEqual(len(self.vectors), 30)
        ids = [v["id"] for v in self.vectors]
        self.assertEqual(len(ids), len(set(ids)))
        for vector in self.vectors:
            for key in REQUIRED:
                self.assertIn(key, vector, vector.get("id"))
            self.assertIn(vector["spec"], SPECS, vector["id"])
            self.assertIn(vector["category"], CATEGORIES, vector["id"])
            self.assertIn(vector["expect"], EXPECTS, vector["id"])
            self.assertTrue(vector["description"].strip(), vector["id"])
            self.assertNotIn("\n", vector["description"], vector["id"])

    def test_listed_files_exist_and_hold_no_private_key(self):
        for vector in self.vectors:
            names = vector.get("files") or [vector["file"]]
            self.assertTrue(names, vector["id"])
            for name in names:
                path = os.path.join(KIT, name)
                self.assertTrue(os.path.isfile(path), path)
                with open(path, encoding="utf-8") as fh:
                    blob = fh.read()
                self.assertNotIn("privkey", blob, path)
                self.assertNotIn("pq_privkey", blob, path)
                log = json.loads(blob)
                self.assertIsInstance(log, list, path)
                # Downgrade and mixed-spec vectors deliberately relabel entries.
                if vector["reason"] not in ("downgrade", "mixed_spec"):
                    self.assertEqual(log[0]["spec"], vector["spec"], path)

    def test_highlighted_sections_are_present(self):
        by_id = {v["id"]: v for v in self.vectors}
        for vid in (
            "v03-revoke-after-seal",
            "v03-revoked-key-later-entry",
            "v03-revoke-signed-by-other-party",
            "v03-non-revoke-after-seal",
            "v03-backdated-entry-after-revoke",
            "v01-backdated-ts-chain-order",
            "v03-later-ts-before-revoke",
            "v03-truncated-copy-head-mismatch",
            "v03-truncated-before-revoke-no-head",
        ):
            self.assertIn(vid, by_id, vid)
        self.assertEqual(by_id["v03-revoke-after-seal"]["expect"], "pass")
        self.assertTrue(by_id["v03-revoke-after-seal"]["expect_revocation"])
        self.assertEqual(by_id["v03-revoked-key-later-entry"]["expect"], "fail")
        self.assertEqual(by_id["mandate-valid"]["expect"], "pass")
        self.assertEqual(by_id["mandate-cancelled"]["expect"], "fail")
        specs = {v["spec"] for v in self.vectors if v["category"] == "verify" and v["expect"] == "pass"}
        self.assertEqual(specs, SPECS)

    def test_runner_matches_every_expected_outcome(self):
        proc = subprocess.run(
            [sys.executable, RUNNER],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("vectors matched", proc.stdout)
        self.assertNotIn("MISMATCH", proc.stdout)


if __name__ == "__main__":
    unittest.main()
