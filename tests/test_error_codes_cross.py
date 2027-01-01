# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Python, Node, Go and Rust assign the same primary BV-* code to every REJECTED vector."""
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
sys.path.insert(0, os.path.join(ROOT, "tools"))

import botvow as bv  # noqa: E402
from botvow.errors import primary_code  # noqa: E402

MANIFEST = os.path.join(ROOT, "conformance", "manifest.json")
GO = shutil.which("go")
CARGO = shutil.which("cargo")
GO_DIR = os.path.join(ROOT, "go", "botvow")
RUST_DIR = os.path.join(ROOT, "rust", "botvow")


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def python_errors(vector):
    files = vector.get("files") or [vector["file"]]
    logs = [load_json(os.path.join(ROOT, "conformance", name)) for name in files]
    if vector["category"] == "check-mandate":
        return bv.check_mandate(logs if len(logs) > 1 else logs[0])
    return bv.verify(logs[0], vector.get("head"))


class CrossLanguageErrorCodeTests(unittest.TestCase):
    def test_rejected_vectors_share_primary_code(self):
        if not bv.has_mldsa():
            self.skipTest("ML-DSA-87 required for the 38 hybrid vectors")
        manifest = load_json(MANIFEST)
        self.assertEqual(len(manifest["vectors"]), 38)
        rejected = []
        for vector in manifest["vectors"]:
            errors = python_errors(vector)
            if not errors:
                continue
            rejected.append({
                "id": vector["id"],
                "category": vector["category"],
                "file": vector.get("file"),
                "files": vector.get("files"),
                "head": vector.get("head"),
                "python": primary_code(errors),
            })
        self.assertGreaterEqual(len(rejected), 20)
        script = r"""
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { checkMandate, verifyReceipt } from "./js/botvow.mjs";
import { primaryCode } from "./js/errors.mjs";
const root = process.cwd();
const rows = JSON.parse(process.argv[1]);
const out = [];
for (const row of rows) {
  const files = row.files || [row.file];
  const logs = files.map((name) => JSON.parse(readFileSync(join(root, "conformance", name), "utf8")));
  let result;
  if (row.category === "check-mandate") {
    result = logs.length === 1 ? checkMandate(logs[0]) : checkMandate(logs[0], logs[1]);
  } else {
    result = verifyReceipt(logs[0], row.head ? { expectedHead: row.head } : {});
  }
  if (result.ok) {
    out.push({ id: row.id, node: null, ok: true });
    continue;
  }
  out.push({ id: row.id, node: result.code || primaryCode(result.errors), ok: false, errors: result.errors });
}
console.log(JSON.stringify(out));
"""
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", script, json.dumps(rejected)],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        node_rows = {item["id"]: item for item in json.loads(proc.stdout)}
        for row in rejected:
            got = node_rows[row["id"]]
            self.assertFalse(got["ok"], row["id"])
            self.assertEqual(got["node"], row["python"], f"{row['id']}: python={row['python']} node={got['node']} errors={got.get('errors')}")
            self.assertNotEqual(row["python"], "BV-REJECTED", row["id"])

    def _vector_paths(self, row):
        files = row.get("files") or [row["file"]]
        return [os.path.join(ROOT, "conformance", name) for name in files]

    def _cli_code(self, cmd, cwd):
        proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
        self.assertIn(proc.returncode, (0, 1), proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertFalse(payload.get("ok"), cmd)
        code = payload.get("code")
        self.assertTrue(code, f"{cmd}: missing code in {proc.stdout}")
        return code

    @unittest.skipUnless(GO, "Go is required for the Go error-code cross check")
    def test_rejected_vectors_match_go(self):
        if not bv.has_mldsa():
            self.skipTest("ML-DSA-87 required for the 38 hybrid vectors")
        manifest = load_json(MANIFEST)
        tmp = tempfile.mkdtemp(prefix="botvow-go-codes-")
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        cli = os.path.join(tmp, "botvow-verify")
        build = subprocess.run(
            ["go", "build", "-o", cli, "./cmd/botvow-verify"],
            cwd=GO_DIR,
            capture_output=True,
            text=True,
        )
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        for vector in manifest["vectors"]:
            errors = python_errors(vector)
            if not errors:
                continue
            python = primary_code(errors)
            paths = self._vector_paths(vector)
            if vector["category"] == "check-mandate":
                cmd = [cli, "check-mandate", "--json", *paths]
            else:
                cmd = [cli, "verify", "--json", paths[0]]
                if vector.get("head"):
                    cmd.extend(["--head", vector["head"]])
            got = self._cli_code(cmd, ROOT)
            self.assertEqual(got, python, f"{vector['id']}: python={python} go={got}")
            self.assertNotEqual(python, "BV-REJECTED", vector["id"])

    @unittest.skipUnless(CARGO, "Cargo is required for the Rust error-code cross check")
    def test_rejected_vectors_match_rust(self):
        if not bv.has_mldsa():
            self.skipTest("ML-DSA-87 required for the 38 hybrid vectors")
        manifest = load_json(MANIFEST)
        build = subprocess.run(
            ["cargo", "build", "--release", "--quiet"],
            cwd=RUST_DIR,
            capture_output=True,
            text=True,
        )
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        cli = os.path.join(RUST_DIR, "target", "release", "botvow-verify")
        for vector in manifest["vectors"]:
            errors = python_errors(vector)
            if not errors:
                continue
            python = primary_code(errors)
            paths = self._vector_paths(vector)
            if vector["category"] == "check-mandate":
                cmd = [cli, "check-mandate", "--json", *paths]
            else:
                cmd = [cli, "verify", "--json", paths[0]]
                if vector.get("head"):
                    cmd.extend(["--head", vector["head"]])
            got = self._cli_code(cmd, ROOT)
            self.assertEqual(got, python, f"{vector['id']}: python={python} rust={got}")
            self.assertNotEqual(python, "BV-REJECTED", vector["id"])


if __name__ == "__main__":
    unittest.main()
