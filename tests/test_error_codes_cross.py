# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Python and Node assign the same primary BV-* code to every REJECTED vector."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))

import botvow as bv  # noqa: E402
from botvow.errors import primary_code  # noqa: E402

MANIFEST = os.path.join(ROOT, "conformance", "manifest.json")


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


if __name__ == "__main__":
    unittest.main()
