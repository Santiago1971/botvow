# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Every JSON code block in docs/mcp-clients.md must parse as JSON."""
import json
import os
import re
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
DOC = os.path.join(ROOT, "docs", "mcp-clients.md")
JSON_FENCE = re.compile(r"```json\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)


def json_blocks(text):
    return [block.strip() for block in JSON_FENCE.findall(text)]


class McpClientsDocsTests(unittest.TestCase):
    def test_every_json_code_block_parses(self):
        with open(DOC, encoding="utf-8") as fh:
            text = fh.read()
        blocks = json_blocks(text)
        self.assertGreaterEqual(len(blocks), 4, "docs/mcp-clients.md needs the client JSON snippets")
        for i, block in enumerate(blocks, start=1):
            try:
                parsed = json.loads(block)
            except json.JSONDecodeError as exc:
                self.fail(f"JSON code block {i} in docs/mcp-clients.md is not valid JSON: {exc}")
            self.assertIsInstance(parsed, dict, f"JSON code block {i} must be an object")


if __name__ == "__main__":
    unittest.main()
