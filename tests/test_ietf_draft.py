# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Internet-Draft markdown stays submission-ready. This test does not submit it."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import validate_ietf_draft as draft

DRAFT = os.path.join(ROOT, "docs", "ietf", "draft-viana-botvow-receipts-00.md")


class IetfDraftTests(unittest.TestCase):
    def test_markdown_frontmatter_citations_and_sections(self):
        errors = draft.validate_markdown(DRAFT)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_compiler_when_available(self):
        errors, status = draft.compile_draft(DRAFT)
        self.assertEqual(errors, [], status + "\n" + "\n".join(errors))

    def test_cli_exits_zero(self):
        self.assertEqual(draft.main([DRAFT]), 0)

    def test_committed_artifacts(self):
        errors = draft.validate_artifacts()
        self.assertEqual(errors, [], "\n".join(errors))


if __name__ == "__main__":
    unittest.main()
