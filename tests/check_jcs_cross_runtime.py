#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Confirm Python, Node and Go emit the same SHA-256 for every valid JCS vector."""
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow

VECTORS = os.path.join(HERE, "jcs_vectors.json")


def load_kit():
    with open(VECTORS, encoding="utf-8") as fh:
        return json.load(fh)


def python_hashes(kit):
    out = {}
    for vec in kit["valid"]:
        raw = botvow.canon(json.loads(vec["json"]))
        digest = hashlib.sha256(raw).hexdigest()
        if raw.decode("utf-8") != vec["canonical"] or digest != vec["sha256"]:
            raise SystemExit(f"Python mismatch for {vec['id']}")
        out[vec["id"]] = digest
    return out


def node_hashes():
    script = r"""
import fs from "node:fs";
import { createHash } from "node:crypto";
import { canon } from "./js/botvow-shared.mjs";
const kit = JSON.parse(fs.readFileSync("tests/jcs_vectors.json", "utf8"));
for (const vec of kit.valid) {
  const bytes = Buffer.from(canon(JSON.parse(vec.json)));
  const digest = createHash("sha256").update(bytes).digest("hex");
  if (bytes.toString("utf8") !== vec.canonical || digest !== vec.sha256) {
    console.error("Node mismatch for " + vec.id);
    process.exit(1);
  }
  console.log("JCS " + vec.id + " " + digest);
}
"""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise SystemExit(proc.stderr or proc.stdout or "Node JCS hash dump failed")
    return parse_dump(proc.stdout)


def go_hashes():
    env = os.environ.copy()
    env["BOTVOW_JCS_DUMP"] = "1"
    proc = subprocess.run(
        ["go", "test", "-count=1", "-run", "TestJCSPrintHashes", "-v"],
        cwd=os.path.join(ROOT, "go", "botvow"),
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    if proc.returncode != 0:
        raise SystemExit(proc.stderr or proc.stdout or "Go JCS hash dump failed")
    return parse_dump(proc.stdout)


def parse_dump(text):
    out = {}
    for line in text.splitlines():
        if line.startswith("JCS "):
            _, vid, digest = line.split()
            out[vid] = digest
    return out


def main():
    kit = load_kit()
    py = python_hashes(kit)
    node = node_hashes()
    go = go_hashes()
    ids = [vec["id"] for vec in kit["valid"]]
    if set(py) != set(ids) or set(node) != set(ids) or set(go) != set(ids):
        raise SystemExit(
            f"vector id mismatch: python={len(py)} node={len(node)} go={len(go)} expected={len(ids)}"
        )
    mismatches = [vid for vid in ids if not (py[vid] == node[vid] == go[vid] == next(v["sha256"] for v in kit["valid"] if v["id"] == vid))]
    if mismatches:
        raise SystemExit("SHA-256 mismatch: " + ", ".join(mismatches))
    print(f"JCS cross-runtime OK: {len(ids)} valid vectors, identical SHA-256 in Python, Node and Go")
    return 0


if __name__ == "__main__":
    sys.exit(main())
