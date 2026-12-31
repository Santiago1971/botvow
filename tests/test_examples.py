# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Run the short A2A, MCP, and AP2 examples. Needs cryptography>=48."""
import os
import re
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow as bv

HAS = bv.has_mldsa()
EXAMPLES = (
    ("a2a-receipt", (
        "VERIFY OK",
        "truncated copy REJECTED against published head",
        "NODE VERIFY OK",
        "A2A first-contact receipt: VERIFY OK",
    )),
    ("mcp-tool-receipt", (
        "VERIFY OK",
        "NODE VERIFY OK",
        "MCP tool-call receipt: VERIFY OK",
    )),
    ("ap2-purchase-mandate", (
        "MANDATE OK",
        "REJECTED",
        "amount_minor 6000 is greater than max_amount_minor 5000",
        "NODE MANDATE OK",
        "NODE REJECTED",
        "AP2 purchase-mandate example: in-bounds MANDATE OK, declined out-of-bounds REJECTED",
    )),
)


def _run(script):
    return subprocess.run(
        [sys.executable, script],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )


@unittest.skipUnless(HAS, "cryptography without ML-DSA: botvow/0.3 not testable here")
class ShortExampleTests(unittest.TestCase):
    def test_a2a_receipt_example(self):
        self._assert_example("a2a-receipt")

    def test_mcp_tool_receipt_example(self):
        self._assert_example("mcp-tool-receipt")

    def test_ap2_purchase_mandate_example(self):
        self._assert_example("ap2-purchase-mandate")

    def _assert_example(self, name):
        expected = dict(EXAMPLES)[name]
        script = os.path.join(ROOT, "examples", name, "run.py")
        proc = _run(script)
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out)
        for needle in expected:
            self.assertIn(needle, proc.stdout, out)
        self.assertNotIn("privkey", out)
        self.assertNotIn("pq_privkey", out)

    def test_example_directories_hold_no_key_file(self):
        for name, _ in EXAMPLES:
            example = os.path.join(ROOT, "examples", name)
            for dirpath, dirnames, filenames in os.walk(example):
                dirnames[:] = [d for d in dirnames if d != "__pycache__"]
                for filename in filenames:
                    self.assertFalse(filename.endswith(".key.json"), os.path.join(dirpath, filename))


LINK = re.compile(r"\[[^\]]*\]\(([^)]+)\)")


def _example_subfolders():
    examples = os.path.join(ROOT, "examples")
    return sorted(
        name
        for name in os.listdir(examples)
        if os.path.isdir(os.path.join(examples, name))
    )


def _local_markdown_targets(text):
    targets = []
    for raw in LINK.findall(text):
        target = raw.strip()
        if not target or target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        targets.append(target.split("#", 1)[0])
    return targets


class ExamplesIndexTests(unittest.TestCase):
    def test_every_example_folder_is_listed_and_linked_paths_exist(self):
        index_path = os.path.join(ROOT, "examples", "README.md")
        self.assertTrue(os.path.isfile(index_path), "examples/README.md is missing")
        with open(index_path, encoding="utf-8") as fh:
            text = fh.read()
        for name in _example_subfolders():
            listed = (
                f"]({name}/)" in text
                or f"]({name})" in text
                or f"]({name}/README.md)" in text
            )
            self.assertTrue(listed, f"examples/{name} is not listed in examples/README.md")
        examples_root = os.path.join(ROOT, "examples")
        for target in _local_markdown_targets(text):
            path = os.path.normpath(os.path.join(examples_root, target))
            self.assertTrue(
                os.path.exists(path),
                f"linked path does not exist: {target}",
            )


if __name__ == "__main__":
    unittest.main()
