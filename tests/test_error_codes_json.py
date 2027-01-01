# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""The generated error table stays in sync with tools/botvow/errors.py."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))

from botvow.errors import CODES, classify  # noqa: E402

GEN = os.path.join(ROOT, "tools", "gen_errors_json.py")
TABLE = os.path.join(ROOT, "js", "errors.json")
DOCS_TABLE = os.path.join(ROOT, "docs", "js", "errors.json")
GO_TABLE = os.path.join(ROOT, "go", "botvow", "errors.json")
RUST_TABLE = os.path.join(ROOT, "rust", "botvow", "errors.json")
COPIES = (TABLE, DOCS_TABLE, GO_TABLE, RUST_TABLE)


class ErrorTableTests(unittest.TestCase):
    def test_generated_table_is_current(self):
        proc = subprocess.run(
            [sys.executable, GEN, "--check"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_table_matches_python_codes_and_docs_copy(self):
        tables = []
        for path in COPIES:
            with open(path, encoding="utf-8") as fh:
                tables.append(json.load(fh))
        table = tables[0]
        for copy in tables[1:]:
            self.assertEqual(table, copy)
        self.assertEqual(sorted(table["codes"]), sorted(CODES))
        for code, info in CODES.items():
            self.assertEqual(table["codes"][code]["hint"], info["hint"])
            self.assertEqual(table["codes"][code]["meaning"], info["meaning"])
            self.assertEqual(table["codes"][code]["anchor"], code.lower())
        self.assertGreaterEqual(len(table["rules"]), 40)

    def test_js_classifier_matches_python_on_sample_reasons(self):
        samples = [
            "entry 2 (agreement): prev_hash does not match hash of entry 1 (broken chain)",
            "entry 2 (agreement): entry_hash does not match content (entry was modified)",
            "amount_minor 6000 is greater than max_amount_minor 5000",
            "malformed JSON",
        ]
        script = (
            "import { classify } from './js/errors.mjs';"
            "const samples = JSON.parse(process.argv[1]);"
            "console.log(JSON.stringify(samples.map((item) => classify(item))));"
        )
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", script, json.dumps(samples)],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        got = json.loads(proc.stdout)
        self.assertEqual(got, [classify(item) for item in samples])


if __name__ == "__main__":
    unittest.main()
