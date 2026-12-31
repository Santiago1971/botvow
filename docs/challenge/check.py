#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Compare the reference verifier with docs/challenge/expect.json.

Reads the 38 published vectors in conformance/manifest.json. Does not write
conformance/. Exit 0 only when every vector id maps to the committed
VALID or REJECTED result.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MANIFEST = os.path.join(ROOT, "conformance", "manifest.json")
EXPECT = os.path.join(HERE, "expect.json")
TOOL = os.path.join(ROOT, "tools", "botvow.py")
KIT = os.path.join(ROOT, "conformance")


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def reference_result(vector):
    files = vector.get("files") or [vector["file"]]
    paths = [os.path.join(KIT, name) for name in files]
    if vector["category"] == "check-mandate":
        cmd = [sys.executable, TOOL, "check-mandate", *paths]
    else:
        cmd = [sys.executable, TOOL, "verify", paths[0]]
        if vector.get("head"):
            cmd.extend(["--head", vector["head"]])
    proc = subprocess.run(cmd, capture_output=True, text=True)
    return "VALID" if proc.returncode == 0 else "REJECTED"


def require_mldsa():
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    import botvow as bv  # noqa: E402

    if not bv.has_mldsa():
        raise SystemExit(
            "ML-DSA-87 is required to generate or check the 38 hybrid vectors. "
            "Install cryptography>=48 (pip install 'botvow[pq]')."
        )


def generated_expect():
    require_mldsa()
    manifest = load_json(MANIFEST)
    vectors = manifest["vectors"]
    if len(vectors) != 38:
        raise SystemExit(f"expected 38 vectors, got {len(vectors)}")
    out = {}
    for vector in vectors:
        out[vector["id"]] = reference_result(vector)
    return out


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    generated = generated_expect()
    if argv == ["--write"]:
        with open(EXPECT, "w", encoding="utf-8") as fh:
            json.dump(generated, fh, indent=2, sort_keys=True)
            fh.write("\n")
        print("WROTE", EXPECT, len(generated))
        return 0
    committed = load_json(EXPECT)
    if committed != generated:
        print("EXPECT MISMATCH")
        ids = sorted(set(committed) | set(generated))
        for vid in ids:
            if committed.get(vid) != generated.get(vid):
                print(f"- {vid}: committed {committed.get(vid)!r} reference {generated.get(vid)!r}")
        return 1
    if len(committed) != 38:
        print(f"expected 38 ids, got {len(committed)}")
        return 1
    allowed = {"VALID", "REJECTED"}
    bad = [vid for vid, value in committed.items() if value not in allowed]
    if bad:
        print("invalid expect values:", ", ".join(bad))
        return 1
    print("EXPECT OK", len(committed))
    return 0


if __name__ == "__main__":
    sys.exit(main())
