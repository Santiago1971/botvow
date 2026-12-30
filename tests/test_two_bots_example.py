# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""End-to-end run of examples/two-bots/run.sh. Needs the botvow CLI and ML-DSA."""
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
SCRIPT = os.path.join(ROOT, "examples", "two-bots", "run.sh")


def _cli_env():
    env = os.environ.copy()
    bindir = os.path.dirname(os.path.abspath(sys.executable))
    env["PATH"] = bindir + os.pathsep + env.get("PATH", "")
    return env


@unittest.skipUnless(HAS, "cryptography without ML-DSA: botvow/0.3 example not testable here")
class TwoBotsExampleTests(unittest.TestCase):
    def test_two_bots_script_exits_zero_and_prints_ok_and_rejected(self):
        env = _cli_env()
        self.assertTrue(shutil.which("botvow", path=env["PATH"]), "botvow CLI is not on PATH")
        proc = subprocess.run(
            ["sh", SCRIPT],
            cwd=ROOT,
            capture_output=True,
            text=True,
            env=env,
        )
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out)
        for needle in (
            "VERIFY OK",
            "encomenda.txt SHA-256 no longer matches payload_sha256",
            "REJECTED",
            "Two-bots example: VERIFY OK, payload mismatch, receipt REJECTED",
        ):
            self.assertIn(needle, proc.stdout, out)
        self.assertNotIn("privkey", out)
        self.assertNotIn("pq_privkey", out)

    def test_example_directory_holds_no_key_file(self):
        example = os.path.join(ROOT, "examples", "two-bots")
        for dirpath, dirnames, filenames in os.walk(example):
            dirnames[:] = [d for d in dirnames if d != "__pycache__"]
            for filename in filenames:
                self.assertFalse(filename.endswith(".key.json"), os.path.join(dirpath, filename))


if __name__ == "__main__":
    unittest.main()
