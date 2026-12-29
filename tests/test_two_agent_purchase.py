# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""End-to-end run of examples/two-agent-purchase/demo.py."""
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow as bv

HAS = bv.has_mldsa()
SCRIPT = os.path.join(ROOT, "examples", "two-agent-purchase", "demo.py")


@unittest.skipUnless(HAS, "cryptography without ML-DSA: botvow/0.3 demo not testable here")
class TwoAgentPurchaseDemoTests(unittest.TestCase):
    def test_demo_runs_end_to_end(self):
        proc = subprocess.run(
            [sys.executable, SCRIPT],
            cwd=ROOT, capture_output=True, text=True,
        )
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out)
        for needle in (
            "VERIFY OK",
            "REJECTED",
            "revoke seq",
            "Two-agent purchase demo: VERIFY OK, tamper REJECTED, revoke VERIFY OK",
        ):
            self.assertIn(needle, proc.stdout, out)
        self.assertNotIn("privkey", out)
        self.assertNotIn("pq_privkey", out)

    def test_demo_directory_holds_no_key_file(self):
        example = os.path.join(ROOT, "examples", "two-agent-purchase")
        for dirpath, dirnames, filenames in os.walk(example):
            dirnames[:] = [d for d in dirnames if d != "__pycache__"]
            for filename in filenames:
                self.assertFalse(filename.endswith(".key.json"), os.path.join(dirpath, filename))


if __name__ == "__main__":
    unittest.main()
