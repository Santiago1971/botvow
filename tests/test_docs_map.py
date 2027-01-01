# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""The Start here map links every public docs page, and those links resolve."""
from __future__ import annotations

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))

import check_docs  # noqa: E402

MAP = "docs/README.md"
MAP_URL = "https://github.com/Santiago1971/botvow/blob/main/docs/README.md"
JOURNEYS = (
    "## Try it in 60 seconds",
    "## Verify receipts",
    "## Write an independent verifier",
    "## Integration notes",
    "## Contribute",
    "## Specification and limits",
    "## Maintainers",
)
BANNED = (
    "npm install",
    "npx",
    "no crypto",
    "sem cripto",
    "partner",
    "endorsed",
    "certified",
)


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        return fh.read()


def required_docs():
    docs = os.path.join(ROOT, "docs")
    found = []
    for name in sorted(os.listdir(docs)):
        path = os.path.join(docs, name)
        if os.path.isfile(path) and name.endswith(".md") and name != "README.md":
            found.append(os.path.join("docs", name))
    for folder in ("integrations", "release"):
        directory = os.path.join(docs, folder)
        for name in sorted(os.listdir(directory)):
            if name.endswith(".md"):
                found.append(os.path.join("docs", folder, name))
    found.append("docs/challenge/README.md")
    return found


def resolved_targets(map_path):
    targets = set()
    for url in check_docs.extract_markdown_links(read(MAP)):
        url = url.strip()
        if not url or check_docs.is_skipped_url(url) or url.startswith("#"):
            continue
        if check_docs.is_external(url):
            continue
        resolved = check_docs.resolve_internal(url, map_path, ROOT)
        targets.add(os.path.realpath(resolved))
    return targets


class DocsMapTests(unittest.TestCase):
    def test_map_exists_and_is_organised_by_journey(self):
        self.assertTrue(os.path.isfile(os.path.join(ROOT, MAP)))
        text = read(MAP)
        self.assertTrue(text.startswith("# Start here"))
        for heading in JOURNEYS:
            self.assertIn(heading, text)
        self.assertIn("Pre-draft, not submitted", text)
        self.assertIn("https://botvow.org/dev/#limits", text)
        self.assertIn("no blockchain", text.lower())
        self.assertIn("index.html", text)
        lowered = text.lower()
        for phrase in BANNED:
            self.assertNotIn(phrase, lowered, phrase)
        for word in ("Free", "Grátis", "Gratuit"):
            self.assertNotIn(word, text)

    def test_every_required_doc_is_linked_from_the_map(self):
        map_path = os.path.join(ROOT, MAP)
        targets = resolved_targets(map_path)
        missing = []
        for rel in required_docs():
            real = os.path.realpath(os.path.join(ROOT, rel))
            self.assertTrue(os.path.isfile(real), rel)
            if real not in targets:
                missing.append(rel)
        self.assertEqual(missing, [], missing)

    def test_map_links_resolve(self):
        map_path = os.path.join(ROOT, MAP)
        checked = 0
        for url in check_docs.extract_markdown_links(read(MAP)):
            url = url.strip()
            if not url or check_docs.is_skipped_url(url):
                continue
            if url.startswith("#"):
                check_docs.check_fragment(map_path, url[1:], url, map_path, ROOT)
                checked += 1
                continue
            if check_docs.is_external(url):
                continue
            check_docs.resolve_internal(url, map_path, ROOT)
            checked += 1
        self.assertGreater(checked, 20)
        repo_checked = check_docs.check_internal_links(ROOT)
        self.assertGreater(repo_checked, 20)

    def test_readme_agents_llms_and_dev_point_to_the_map(self):
        readme = read("README.md")
        heading = readme.index("## Quickstart (60 seconds)")
        documentation = readme.index("## Documentation")
        trouble = readme.index("## Troubleshooting")
        challenge = readme.index("## External verifier challenge")
        self.assertLess(heading, documentation)
        self.assertLess(documentation, trouble)
        self.assertLess(trouble, challenge)
        self.assertIn("docs/README.md", readme[documentation:trouble])
        self.assertIn("docs/python-api.md", readme[heading:trouble])
        self.assertIn("[CONTRIBUTING.md](CONTRIBUTING.md)", readme[heading:trouble])
        for path in ("AGENTS.md", "docs/AGENTS.md", "llms.txt", "docs/llms.txt"):
            self.assertIn("docs/README.md", read(path), path)
        self.assertIn(MAP_URL, read("AGENTS.md"))
        self.assertIn(MAP_URL, read("llms.txt"))
        html = read("docs/dev/index.html")
        strings = read("docs/js/strings.js")
        self.assertIn('id="start"', html)
        self.assertIn('id="challenge"', html)
        self.assertIn('id="limits"', html)
        self.assertIn(MAP_URL, html)
        self.assertIn("Where to start", strings)
        self.assertIn("Por onde começar", html)
        self.assertIn("Par où commencer", strings)
        self.assertLess(html.index('id="start"'), html.index('id="challenge"'))
        self.assertLess(html.index('id="challenge"'), html.index('id="limits"'))


if __name__ == "__main__":
    unittest.main()
