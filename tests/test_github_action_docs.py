# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Documented BotVow Verify snippet matches action.yml inputs and outputs."""
from __future__ import annotations

import os
import re
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")

INPUT_DEFAULTS = {
    "files": '""',
    "mandate": '""',
    "result": '""',
    "strict": '"true"',
    "trusted-keys": '""',
}
OUTPUTS = ("valid", "checked", "summary", "verified", "rejected")
FEATHER_BRANDING = {
    "icon": "check-circle",
    "color": "green",
}


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        return fh.read()


def top_level_keys(block):
    return re.findall(r"(?m)^  ([A-Za-z0-9_-]+):\s*$", block)


def section(text, start, end):
    i = text.index(start)
    j = text.index(end, i + len(start))
    return text[i:j]


def documented_snippet(markdown):
    marker = "<!-- documented-snippet -->"
    i = markdown.index(marker)
    match = re.search(r"```yaml\n(.*?)```", markdown[i:], re.S)
    if not match:
        raise AssertionError("docs/github-action.md is missing the documented yaml snippet")
    return match.group(1)


def with_keys(snippet):
    match = re.search(
        r"uses: Santiago1971/botvow@v0\.6\.1\n        with:\n((?:          .*\n)+)",
        snippet,
    )
    if not match:
        raise AssertionError("documented snippet is missing the BotVow Verify with: block")
    return re.findall(r"(?m)^          ([A-Za-z0-9_-]+):", match.group(1))


def output_reads(snippet):
    return re.findall(r"steps\.botvow\.outputs\.([A-Za-z0-9_-]+)", snippet)


class GitHubActionDocsTests(unittest.TestCase):
    def test_action_yml_marketplace_metadata(self):
        text = read("action.yml")
        name = re.search(r"(?m)^name:\s*(.+)$", text).group(1).strip()
        description = re.search(r"(?m)^description:\s*(.+)$", text).group(1).strip()
        self.assertEqual(name, "BotVow Verify")
        self.assertLess(len(description), 125)
        self.assertNotIn("GitHub", name)
        self.assertNotIn("Node.js", description)
        self.assertIn("icon: check-circle", text)
        self.assertIn("color: green", text)
        self.assertEqual(FEATHER_BRANDING["icon"], "check-circle")
        inputs = top_level_keys(section(text, "\ninputs:\n", "\noutputs:\n"))
        outputs = top_level_keys(section(text, "\noutputs:\n", "\nruns:\n"))
        self.assertEqual(inputs, list(INPUT_DEFAULTS))
        self.assertEqual(outputs, list(OUTPUTS))
        for default in INPUT_DEFAULTS.values():
            self.assertIn(f"default: {default}", text)

    def test_documented_snippet_matches_action_inputs_and_outputs(self):
        docs = read("docs/github-action.md")
        snippet = documented_snippet(docs)
        action = read("action.yml")
        action_inputs = top_level_keys(section(action, "\ninputs:\n", "\noutputs:\n"))
        action_outputs = top_level_keys(section(action, "\noutputs:\n", "\nruns:\n"))
        self.assertIn("uses: Santiago1971/botvow@v0.6.1", snippet)
        self.assertIn("full commit SHA", docs)
        self.assertEqual(with_keys(snippet), ["files", "strict"])
        for key in with_keys(snippet):
            self.assertIn(key, action_inputs)
        self.assertEqual(output_reads(snippet), list(action_outputs))
        for name in action_inputs:
            self.assertIn(f"`{name}`", docs)
        for name in action_outputs:
            self.assertIn(f"`{name}`", docs)
        for name, default in INPUT_DEFAULTS.items():
            shown = default.strip('"')
            self.assertRegex(docs, rf"\| `{re.escape(name)}` \| `\"?{re.escape(shown)}\"?` \|")
        self.assertIn("trusted-keys", docs)
        self.assertIn("mandate:", docs)
        self.assertIn("result:", docs)
        self.assertIn("https://botvow.org/dev/#limits", docs)
        self.assertIn("no blockchain", docs)
        self.assertIn("offline", docs.lower())

    def test_selftest_exercises_the_documented_snippet(self):
        workflow = read(".github/workflows/action-selftest.yml")
        snippet = documented_snippet(read("docs/github-action.md"))
        self.assertIn("files: examples/action/valid.json", snippet)
        self.assertIn("files: examples/action/valid.json", workflow)
        self.assertIn('strict: "true"', workflow)
        for name in OUTPUTS:
            self.assertIn(f"steps.documented.outputs.{name}", workflow)
        self.assertIn("python3 -m unittest tests.test_github_action_docs", workflow)

    def test_marketplace_checklist_is_not_executed(self):
        text = read("docs/release/marketplace.md")
        self.assertIn("does **not** list the action", text)
        self.assertIn("Publish this Action to the GitHub Marketplace", text)
        self.assertIn("Do not list the action from this pull request", text)
        self.assertNotIn("gh release create", text)


if __name__ == "__main__":
    unittest.main()
