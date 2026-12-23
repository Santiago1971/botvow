# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""End-to-end run of examples/a2a-mcp-mandate/run.py. Needs cryptography>=48."""
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow as bv

HAS = bv.has_mldsa()
SCRIPT = os.path.join(ROOT, "examples", "a2a-mcp-mandate", "run.py")
EXAMPLE = os.path.join(ROOT, "examples", "a2a-mcp-mandate")


@unittest.skipUnless(HAS, "cryptography without ML-DSA: botvow/0.3 not testable here")
class A2aMcpMandateExampleTests(unittest.TestCase):
    def test_run_py_accepts_in_bounds_and_rejects_over_limit(self):
        proc = subprocess.run(
            [sys.executable, SCRIPT],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out)
        self.assertIn("mandate VERIFY OK", proc.stdout)
        self.assertIn("MCP tools: create_vow, verify_vow, check_mandate", proc.stdout)
        self.assertIn("VERIFY OK", proc.stdout)
        self.assertIn("A2A SendMessage metadata carries the BotVow mandate reference.", proc.stdout)
        self.assertIn("A2A task metadata carries the co-signed delivery receipt", proc.stdout)
        self.assertIn("MANDATE OK", proc.stdout)
        self.assertIn("MCP check_mandate mandate.json result.json: MANDATE OK", proc.stdout)
        self.assertIn("REJECTED", proc.stdout)
        self.assertIn("amount_minor 6000 is greater than max_amount_minor 5000", proc.stdout)
        self.assertIn(
            "MCP check_mandate mandate.json result-over-limit.json: REJECTED",
            proc.stdout,
        )
        self.assertNotIn("privkey", out)
        self.assertNotIn("pq_privkey", out)

    def test_example_directory_holds_no_key_file(self):
        for dirpath, dirnames, filenames in os.walk(EXAMPLE):
            dirnames[:] = [d for d in dirnames if d != "__pycache__"]
            for name in filenames:
                self.assertFalse(name.endswith(".key.json"), os.path.join(dirpath, name))
                if not name.endswith(".json"):
                    continue
                path = os.path.join(dirpath, name)
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
                self.assertNotIn('"privkey"', text, path)
                self.assertNotIn('"pq_privkey"', text, path)


if __name__ == "__main__":
    unittest.main()
