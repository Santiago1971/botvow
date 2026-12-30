# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Rust signs botvow/0.1 and botvow/0.3 receipts; Python, Go, Node and Rust verify them."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
PY = [sys.executable, os.path.join(ROOT, "tools", "botvow.py")]
RUST_DIR = os.path.join(ROOT, "rust", "botvow")
GO_DIR = os.path.join(ROOT, "go", "botvow")
NODE = shutil.which("node")
GO = shutil.which("go")
CARGO = shutil.which("cargo")

NODE_VERIFY = (
    "import { readFileSync } from 'node:fs';"
    "import { verifyReceipt } from './js/botvow.mjs';"
    "const r = verifyReceipt(JSON.parse(readFileSync(process.argv[1], 'utf8')));"
    "if (!r.ok) { console.error(r.errors.join('\\n')); process.exit(1); }"
    "console.log('NODE VERIFY OK');"
)


def _run(cmd, cwd=None, env=None):
    return subprocess.run(cmd, cwd=cwd or ROOT, capture_output=True, text=True, env=env)


@unittest.skipUnless(CARGO, "Cargo is required for the Rust signer interop test")
class RustSignerInteropTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="botvow-rust-signer-")
        built = _run(
            [CARGO, "build", "--release", "--bin", "botvow"],
            cwd=RUST_DIR,
        )
        if built.returncode != 0:
            raise unittest.SkipTest(
                "cargo build --release --bin botvow failed:\n" + built.stdout + built.stderr
            )
        cls.cli = os.path.join(RUST_DIR, "target", "release", "botvow")
        cls.go_cli = None
        if GO:
            go_cli = os.path.join(cls.tmp, "botvow-go")
            env = os.environ.copy()
            env["CGO_ENABLED"] = "0"
            built_go = _run([GO, "build", "-o", go_cli, "./cmd/botvow"], cwd=GO_DIR, env=env)
            if built_go.returncode == 0:
                cls.go_cli = go_cli

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _keys(self, prefix, pq):
        a = os.path.join(self.tmp, f"{prefix}-a.key.json")
        b = os.path.join(self.tmp, f"{prefix}-b.key.json")
        for name, path in (("Rust Signer A (fictional)", a), ("Rust Signer B (fictional)", b)):
            cmd = [self.cli, "keygen", "--name", name, "--out", path]
            if pq:
                cmd.append("--pq")
            proc = _run(cmd)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        return a, b

    def _sign(self, spec, pq, prefix):
        a, b = self._keys(prefix, pq)
        out = os.path.join(self.tmp, f"{prefix}.json")
        proc = _run([
            self.cli, "create",
            "--key", a, "--key", b,
            "--payload-sha256", "ab" * 32,
            "--summary", f"{prefix} fictional delivery co-signed in Rust.",
            "--spec", spec,
            "--out", out,
        ])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(os.path.isfile(out))
        with open(out, encoding="utf-8") as fh:
            receipt = json.load(fh)
        self.assertEqual(receipt[0]["spec"], spec)
        blob = json.dumps(receipt)
        self.assertNotIn("privkey", blob)
        self.assertNotIn("pq_privkey", blob)
        return out, receipt

    def _assert_all_verify(self, path):
        py = _run(PY + ["verify", path])
        self.assertEqual(py.returncode, 0, py.stdout + py.stderr)
        self.assertIn("VERIFY OK", py.stdout)
        rust = _run([self.cli, "verify", path])
        self.assertEqual(rust.returncode, 0, rust.stdout + rust.stderr)
        self.assertIn("VERIFY OK", rust.stdout)
        chain = _run([self.cli, "chain", path])
        self.assertEqual(chain.returncode, 0, chain.stdout + chain.stderr)
        self.assertIn("CHAIN OK", chain.stdout)
        if self.go_cli:
            go = _run([self.go_cli, "verify", path])
            self.assertEqual(go.returncode, 0, go.stdout + go.stderr)
            self.assertIn("VERIFY OK", go.stdout)
        if NODE:
            node = _run([NODE, "--input-type=module", "-e", NODE_VERIFY, path])
            self.assertEqual(node.returncode, 0, node.stdout + node.stderr)
            self.assertIn("NODE VERIFY OK", node.stdout)

    def _tamper(self, path, receipt):
        tampered = json.loads(json.dumps(receipt))
        summary = tampered[2]["content"]["summary"]
        tampered[2]["content"]["summary"] = summary[:-1] + ("X" if summary[-1] != "X" else "Y")
        out = path + ".tampered.json"
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(tampered, fh)
        return out

    def _assert_all_reject(self, path):
        py = _run(PY + ["verify", path])
        self.assertNotEqual(py.returncode, 0, py.stdout + py.stderr)
        self.assertIn("REJECTED", py.stdout)
        rust = _run([self.cli, "verify", path])
        self.assertNotEqual(rust.returncode, 0, rust.stdout + rust.stderr)
        self.assertIn("REJECTED", rust.stdout)
        chain = _run([self.cli, "chain", path])
        self.assertNotEqual(chain.returncode, 0, chain.stdout + chain.stderr)
        if self.go_cli:
            go = _run([self.go_cli, "verify", path])
            self.assertNotEqual(go.returncode, 0, go.stdout + go.stderr)
            self.assertIn("REJECTED", go.stdout)
        if NODE:
            node = _run([NODE, "--input-type=module", "-e", NODE_VERIFY, path])
            self.assertNotEqual(node.returncode, 0, node.stdout + node.stderr)

    def test_rust_signed_v01_and_v03_verify_and_tamper_fails(self):
        path01, receipt01 = self._sign("botvow/0.1", False, "v01")
        self._assert_all_verify(path01)
        self._assert_all_reject(self._tamper(path01, receipt01))

        path03, receipt03 = self._sign("botvow/0.3", True, "v03")
        self._assert_all_verify(path03)
        self._assert_all_reject(self._tamper(path03, receipt03))


if __name__ == "__main__":
    unittest.main()
