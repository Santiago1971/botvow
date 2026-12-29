# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""End-to-end run of examples/a2a-receipts/demo.py."""
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
SCRIPT = os.path.join(ROOT, "examples", "a2a-receipts", "demo.py")
EXAMPLE = os.path.join(ROOT, "examples", "a2a-receipts")


class A2AReceiptsExampleTests(unittest.TestCase):
    def test_demo_verifies_and_rejects_tamper(self):
        proc = subprocess.run(
            [sys.executable, SCRIPT],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out)
        self.assertIn("VERIFY OK", proc.stdout)
        self.assertIn("tampered receipt REJECTED over the wire", proc.stdout)
        self.assertIn("Not affiliated with or endorsed by Google or the Linux Foundation.", proc.stdout)
        self.assertNotIn("privkey", out)
        self.assertNotIn("pq_privkey", out)

    def test_example_directory_holds_no_key_file(self):
        for dirpath, dirnames, filenames in os.walk(EXAMPLE):
            dirnames[:] = [d for d in dirnames if d != "__pycache__"]
            for filename in filenames:
                self.assertFalse(filename.endswith(".key.json"), os.path.join(dirpath, filename))


if __name__ == "__main__":
    unittest.main()
