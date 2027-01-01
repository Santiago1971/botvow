# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""The Amazon Bedrock design note stays informative, linked, and free of banned claims."""
from __future__ import annotations

import os
import sys
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import check_docs  # noqa: E402

NOTE = "docs/integrations/aws-bedrock-managed-agents.md"
NOTE_URL = "https://github.com/Santiago1971/botvow/blob/main/docs/integrations/aws-bedrock-managed-agents.md"
BANNED = (
    "partner",
    "partnership",
    "endorsed",
    "certified",
    "interop",
    "npm install",
    "npx",
    "sem cripto",
)
AWS_URLS = (
    "https://docs.aws.amazon.com/bedrock/latest/userguide/action-handle.html",
    "https://docs.aws.amazon.com/bedrock/latest/userguide/agents-returncontrol.html",
    "https://docs.aws.amazon.com/bedrock/latest/userguide/agents-userconfirmation.html",
    "https://docs.aws.amazon.com/bedrock/latest/userguide/agents-action-add.html",
    "https://docs.aws.amazon.com/wellarchitected/latest/agentic-ai-lens/agentsec04-bp02.html",
    "https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/agents-tools-runtime.html",
    "https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-instances-how-it-works.html",
    "https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock.html",
    "https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-self-hosted.html",
    "https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-sessions.html",
    "https://docs.aws.amazon.com/bedrock/latest/userguide/claude-managed-agents-bedrock-tools.html",
)


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        return fh.read()


class AwsBedrockDesignNoteTests(unittest.TestCase):
    def test_note_exists_with_status_banner_and_mermaid(self):
        self.assertTrue(os.path.isfile(os.path.join(ROOT, NOTE)))
        text = read(NOTE)
        self.assertIn("design note, informative, no code yet", text)
        self.assertIn("14 January 2027", text)
        self.assertIn("not affiliated with Amazon Web Services (AWS) or Anthropic", text)
        self.assertIn("```mermaid", text)
        self.assertIn("sequenceDiagram", text)
        self.assertIn("botvow verify FILE", text)
        self.assertIn("--trusted-keys", text)
        self.assertIn("botvow/0.3", text)
        self.assertIn("payload_sha256", text)
        self.assertIn("content.refs", text)
        for url in AWS_URLS:
            self.assertIn(url, text, url)

    def test_note_has_no_banned_claims_or_install_phrases(self):
        lowered = read(NOTE).lower()
        for phrase in BANNED:
            self.assertNotIn(phrase, lowered, phrase)

    def test_note_is_linked_from_readme_agents_llms_and_dev(self):
        self.assertIn("Integration notes:", read("README.md"))
        self.assertIn(NOTE, read("README.md"))
        for path in ("AGENTS.md", "docs/AGENTS.md", "llms.txt", "docs/llms.txt"):
            self.assertIn(NOTE_URL, read(path), path)
        html = read("docs/dev/index.html")
        strings = read("docs/js/strings.js")
        self.assertIn(NOTE_URL, html)
        self.assertEqual(strings.count("'dev.bedrock.link'"), 3)
        self.assertIn("docs/integrations/aws-bedrock-managed-agents.md", strings)

    def test_internal_links_still_resolve(self):
        checked = check_docs.check_internal_links(ROOT)
        self.assertGreater(checked, 0)


if __name__ == "__main__":
    unittest.main()
