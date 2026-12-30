#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Run shared trust-store vectors with the installed or local BotVow CLI."""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
VECTORS = os.path.join(HERE, "trust_store_vectors.json")


def cli():
    local = os.path.join(ROOT, "tools", "botvow.py")
    if os.path.isfile(local) and os.environ.get("BOTVOW_VECTORS_CLI") != "installed":
        return [sys.executable, local]
    found = shutil.which("botvow")
    if found:
        return [found]
    return [sys.executable, local]


def main():
    with open(VECTORS, encoding="utf-8") as fh:
        vectors = json.load(fh)
    dumped = json.dumps(vectors)
    if "privkey" in dumped or "pq_privkey" in dumped:
        print("trust_store_vectors.json contains a private key field", file=sys.stderr)
        return 1
    command = cli()
    failed = 0
    with tempfile.TemporaryDirectory(prefix="botvow-tsv-run-") as tmp:
        for case in vectors["cases"]:
            receipt_path = os.path.join(tmp, case["id"] + ".json")
            store_path = os.path.join(tmp, case["id"] + ".trust.json")
            with open(receipt_path, "w", encoding="utf-8") as fh:
                json.dump(vectors["receipts"][case["receipt"]], fh)
            with open(store_path, "w", encoding="utf-8") as fh:
                json.dump(case["trust_store"], fh)
            proc = subprocess.run(
                command + ["verify", receipt_path, "--trusted-keys", store_path, "--json"],
                capture_output=True,
                text=True,
            )
            try:
                payload = json.loads(proc.stdout)
            except json.JSONDecodeError:
                print("FAIL", case["id"], "invalid JSON", proc.stdout, proc.stderr)
                failed += 1
                continue
            if case["expect"] == "pass":
                ok = proc.returncode == 0 and payload.get("ok") is True
            else:
                ok = (
                    proc.returncode != 0
                    and payload.get("ok") is False
                    and payload.get("error") == case["error"]
                )
            if ok:
                print("PASS", case["id"])
            else:
                print("FAIL", case["id"], proc.returncode, payload)
                failed += 1
    if failed:
        print(f"{failed} trust-store vector(s) failed", file=sys.stderr)
        return 1
    print(f"TRUST STORE VECTORS OK {len(vectors['cases'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
