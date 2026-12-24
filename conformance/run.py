#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Run every vector in conformance/manifest.json against the reference verifiers.

Uses the Python standard library plus this repository's tools/botvow.py and,
where applicable, docs/js/verify.js. No network. Exit 0 only when every expected
pass or fail matches.

  python3 conformance/run.py
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
MANIFEST = os.path.join(HERE, "manifest.json")
TOOL = os.path.join(ROOT, "tools", "botvow.py")
JS = os.path.join(ROOT, "docs", "js", "verify.js")

NODE_SCRIPT = r"""
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
const { verifyReceipt } = await import(pathToFileURL(process.argv[1]).href);
const log = JSON.parse(readFileSync(process.argv[2], "utf8"));
const result = await verifyReceipt(log);
process.stdout.write(JSON.stringify(result));
"""


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def has_mldsa():
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    import botvow as bv  # noqa: E402  (repo verifier, after sys.path)
    return bv.has_mldsa()


def run_python(vector):
    files = vector.get("files") or [vector["file"]]
    paths = [os.path.join(HERE, name) for name in files]
    if vector["category"] == "check-mandate":
        cmd = [sys.executable, TOOL, "check-mandate", *paths]
    else:
        cmd = [sys.executable, TOOL, "verify", paths[0]]
        if vector.get("head"):
            cmd.extend(["--head", vector["head"]])
    proc = subprocess.run(cmd, capture_output=True, text=True)
    out = (proc.stdout or "") + (proc.stderr or "")
    passed = proc.returncode == 0
    return passed, out


def run_node(vector):
    if vector.get("node") == "skip" or vector["category"] != "verify":
        return None, "skip"
    node = shutil.which("node")
    if not node:
        return None, "no node"
    path = os.path.join(HERE, vector["file"])
    proc = subprocess.run(
        [node, "--input-type=module", "-e", NODE_SCRIPT, JS, path],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    if proc.returncode != 0:
        return False, (proc.stderr or proc.stdout or "node failed").strip()
    try:
        result = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return False, proc.stdout.strip() or "node produced no JSON"
    return bool(result.get("ok")), result


def needs_mldsa(vector):
    spec = vector.get("spec") or ""
    return spec in ("botvow/0.2", "botvow/0.3") or vector["category"] == "check-mandate"


def check_python(vector, passed, out):
    expect_pass = vector["expect"] == "pass"
    if passed != expect_pass:
        return False, "python outcome"
    if expect_pass:
        token = "MANDATE OK" if vector["category"] == "check-mandate" else "VERIFY OK"
        if token not in out:
            return False, "python missing " + token
        if vector.get("expect_revocation") and "revocation seq" not in out:
            return False, "python missing revocation report"
        if vector.get("expect_coverage"):
            seq = vector.get("valid_through_seq")
            ts = vector.get("as_of_ts")
            head = vector.get("head_hash") or ""
            needle = f"valid through seq {seq} (as of {ts}, head {head[:8]})"
            if needle not in out:
                return False, "python missing coverage bound"
            if vector.get("expect_no_revocation") and "revocations: none" not in out:
                return False, "python missing empty revocation report"
        return True, "PASS"
    needle = vector.get("python_contains")
    if needle and needle not in out:
        return False, "python missing reason"
    if "REJECTED" not in out:
        return False, "python missing REJECTED"
    return True, "FAIL"


def check_node(vector, node_ok, node_detail):
    if node_ok is None:
        return True, "SKIP"
    expect_pass = vector["expect"] == "pass"
    if node_ok != expect_pass:
        return False, "node outcome"
    if expect_pass and vector.get("expect_revocation"):
        revs = node_detail.get("revocations") if isinstance(node_detail, dict) else None
        if not revs:
            return False, "node missing revocation"
    if expect_pass and vector.get("expect_coverage"):
        if not isinstance(node_detail, dict):
            return False, "node missing coverage bound"
        if node_detail.get("valid_through_seq") != vector.get("valid_through_seq"):
            return False, "node coverage seq"
        if node_detail.get("as_of_ts") != vector.get("as_of_ts"):
            return False, "node coverage ts"
        if node_detail.get("head_hash") != vector.get("head_hash"):
            return False, "node coverage head"
        if vector.get("expect_no_revocation"):
            revs = node_detail.get("revocations")
            if revs:
                return False, "node unexpected revocation"
    return True, "PASS" if expect_pass else "FAIL"


def main():
    manifest = load_json(MANIFEST)
    vectors = manifest["vectors"]
    mldsa = has_mldsa()
    rows = []
    failed = 0
    skipped = 0

    print("BotVow Conformance Kit")
    print(f"manifest {os.path.relpath(MANIFEST, ROOT)}  vectors {len(vectors)}")
    if not mldsa:
        print("note: ML-DSA-87 is unavailable (need cryptography>=48); botvow/0.2, botvow/0.3 and check-mandate vectors are skipped")
    print()
    header = f"{'id':<38} {'category':<14} {'spec':<12} {'expect':<6} {'python':<6} {'node':<6} result"
    print(header)
    print("-" * len(header))

    for vector in vectors:
        vid = vector["id"]
        if needs_mldsa(vector) and not mldsa:
            skipped += 1
            rows.append((vid, "SKIP"))
            print(f"{vid:<38} {vector['category']:<14} {vector['spec']:<12} {vector['expect']:<6} {'SKIP':<6} {'SKIP':<6} SKIP")
            continue

        py_passed, py_out = run_python(vector)
        py_ok, py_label = check_python(vector, py_passed, py_out)
        node_ok, node_detail = run_node(vector)
        nd_ok, nd_label = check_node(vector, node_ok, node_detail)
        ok = py_ok and nd_ok
        if not ok:
            failed += 1
        result = "OK" if ok else "MISMATCH"
        print(
            f"{vid:<38} {vector['category']:<14} {vector['spec']:<12} {vector['expect']:<6} "
            f"{py_label:<6} {nd_label:<6} {result}"
        )
        if not ok:
            if not py_ok:
                print("  python:", py_out.strip().replace("\n", " | "))
            if not nd_ok:
                print("  node:", node_detail)

    print()
    ran = len(vectors) - skipped
    print(f"{ran - failed}/{ran} vectors matched" + (f" ({skipped} skipped)" if skipped else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
