# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""The implementer's guide stays informative, complete, and linked."""
from __future__ import annotations

import json
import os
import re
import sys
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))

from botvow.errors import CODES  # noqa: E402

GUIDE = "docs/implementers-guide.md"
GUIDE_URL = "https://github.com/Santiago1971/botvow/blob/main/docs/implementers-guide.md"
SPEC_HEADING_RE = re.compile(r"^#{2,4} (\d+(?:\.\d+)*)\b", re.MULTILINE)
SPEC_CITE_RE = re.compile(r"SPEC\.md section (\d+(?:\.\d+)*)")
BV_RE = re.compile(r"\bBV-[A-Z0-9-]+\b")


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        return fh.read()


def load_json(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        return json.load(fh)


class ImplementersGuideTests(unittest.TestCase):
    def test_guide_is_informative_and_defers_to_spec(self):
        guide = read(GUIDE)
        self.assertTrue(os.path.isfile(os.path.join(ROOT, GUIDE)))
        self.assertIn("INFORMATIVE", guide)
        self.assertIn("SPEC.md", guide)
        self.assertIn("Where this guide and SPEC.md differ, SPEC.md wins", guide)
        self.assertIn("no blockchain", guide.lower())
        lowered = guide.lower()
        for phrase in ("no crypto", "sem cripto", "npm install", "npx ", "partner", "endorsed", "certified"):
            self.assertNotIn(phrase, lowered, phrase)
        for word in ("Free", "Grátis", "Gratuit"):
            self.assertNotIn(word, guide)

    def test_every_manifest_vector_id_appears_in_the_table(self):
        guide = read(GUIDE)
        manifest = load_json("conformance/manifest.json")
        ids = [vector["id"] for vector in manifest["vectors"]]
        self.assertEqual(len(ids), 38)
        missing = [vid for vid in ids if vid not in guide]
        self.assertEqual(missing, [], missing)
        table = guide[guide.index("## 8. Rule") : guide.index("## 9. Library")]
        missing_in_table = [vid for vid in ids if vid not in table]
        self.assertEqual(missing_in_table, [], missing_in_table)

    def test_every_cited_bv_code_exists(self):
        guide = read(GUIDE)
        cited = sorted(set(BV_RE.findall(guide)))
        self.assertTrue(cited)
        unknown = [code for code in cited if code not in CODES]
        self.assertEqual(unknown, [], unknown)

    def test_every_cited_spec_section_exists(self):
        spec = read("SPEC.md")
        guide = read(GUIDE)
        headings = set(SPEC_HEADING_RE.findall(spec))
        cited = SPEC_CITE_RE.findall(guide)
        self.assertTrue(cited)
        missing = sorted({section for section in cited if section not in headings})
        self.assertEqual(missing, [], missing)

    def test_guide_is_linked_from_challenge_docs_and_agent_files(self):
        challenge = read("docs/challenge/README.md")
        issue = read("docs/challenge/issue-body.md")
        readme = read("README.md")
        agents = read("AGENTS.md")
        llms = read("llms.txt")
        self.assertIn("docs/implementers-guide.md", challenge)
        self.assertIn("../implementers-guide.md", challenge)
        self.assertIn(GUIDE_URL, issue)
        challenge_heading = readme.index("## External verifier challenge")
        trust = readme.index("## Trust signals")
        self.assertIn("docs/implementers-guide.md", readme[challenge_heading:trust])
        self.assertIn("docs/implementers-guide.md", agents)
        self.assertIn(GUIDE_URL, agents)
        self.assertIn(GUIDE_URL, llms)
        self.assertEqual(read("AGENTS.md"), read("docs/AGENTS.md"))
        self.assertEqual(read("llms.txt"), read("docs/llms.txt"))

    def test_dev_page_links_the_guide_in_three_languages(self):
        html = read("docs/dev/index.html")
        strings = read("docs/js/strings.js")
        self.assertIn(GUIDE_URL, html)
        self.assertIn('data-i18n="dev.challenge.guide"', html)
        self.assertEqual(strings.count("dev.challenge.guide"), 6)
        self.assertEqual(strings.count("dev.challenge.guide.link"), 3)
        self.assertIn("Guia para implementadores (informativo; SPEC.md prevalece)", html)
        self.assertIn("Guia para implementadores (informativo; SPEC.md prevalece)", strings)
        self.assertIn("Implementer's guide (informative; SPEC.md wins)", strings)
        self.assertIn("Guide pour les implémenteurs (informatif ; SPEC.md prévaut)", strings)

    def test_existing_issue_body_contract_still_holds(self):
        issue = read("docs/challenge/issue-body.md")
        self.assertIn("python3 docs/challenge/check.py --verifier 'COMMAND'", issue)
        self.assertIn("EXPECT OK 38", issue)
        self.assertIn(
            "https://github.com/Santiago1971/botvow/issues/new?template=challenge_entry.yml",
            issue,
        )
        self.assertIn("https://github.com/Santiago1971/botvow/blob/main/docs/challenge/README.md", issue)


if __name__ == "__main__":
    unittest.main()
