#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""First-contact A2A task: two fictional agents co-sign, seal, and verify offline."""
from __future__ import annotations

import os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow as bv  # noqa: E402

TOOL = os.path.join(ROOT, "tools", "botvow.py")
NODE = (
    "import { readFileSync } from 'node:fs';"
    "import { verifyReceipt } from './js/botvow.mjs';"
    "const r = verifyReceipt(JSON.parse(readFileSync(process.argv[1], 'utf8')), { expectedHead: process.argv[2] });"
    "if (!r.ok) { console.error(r.errors.join('\\n')); process.exit(1); }"
    "console.log('NODE VERIFY OK'); console.log('head ' + r.head);"
)


def main():
    if not bv.has_mldsa():
        print("SKIP: botvow/0.3 needs cryptography>=48 (pip install 'botvow[pq]')", file=sys.stderr)
        return 0
    tmp = tempfile.mkdtemp(prefix="botvow-a2a-receipt-")
    try:
        a, b = os.path.join(tmp, "a.key.json"), os.path.join(tmp, "b.key.json")
        bv.keygen("Agent A Demo (fictional)", a, kind="agent", pq=True)
        bv.keygen("Agent B Demo (fictional)", b, kind="agent", pq=True)
        task_path = os.path.join(tmp, "a2a-task.json")
        bv.write_json(task_path, {
            "id": "task-first-contact-1",
            "status": {"state": "TASK_STATE_COMPLETED"},
            "artifacts": [{"parts": [{"text": "Agent B Demo (fictional) completed the first-contact A2A task."}]}],
        })
        digest = bv.sha256_hex(open(task_path, "rb").read())
        receipt, status = bv.create_vow(
            [bv.load_party_file(a, True), bv.load_party_file(b, True)],
            payload_sha256=digest,
            summary_text="Agent A Demo (fictional) and Agent B Demo (fictional) co-sign the first-contact A2A task and its result.",
            purpose="a2a-task", spec_name="botvow/0.3",
        )
        if not status.get("complete"):
            raise SystemExit("receipt was not sealed")
        out = os.path.join(tmp, "receipt.json")
        bv.write_json(out, receipt)
        head = receipt[-1]["entry_hash"]
        subprocess.check_call([sys.executable, TOOL, "verify", out, "--head", head])
        truncated = os.path.join(tmp, "truncated.json")
        bv.write_json(truncated, receipt[:-1])
        cut = subprocess.run([sys.executable, TOOL, "verify", truncated, "--head", head], capture_output=True, text=True)
        if cut.returncode == 0 or "head hash differs from the published head" not in (cut.stdout + cut.stderr):
            raise SystemExit("truncated copy was not rejected against the published head")
        print("truncated copy REJECTED against published head", flush=True)
        subprocess.check_call(["node", "--input-type=module", "-e", NODE, out, head], cwd=ROOT)
        print("A2A first-contact receipt: VERIFY OK", flush=True)
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
