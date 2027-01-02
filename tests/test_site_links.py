# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Site anchors: external http(s) links open in a new tab; internal links do not."""
from __future__ import annotations

import os
import re
import unittest
from html.parser import HTMLParser
from urllib.parse import urlparse

ROOT = os.path.join(os.path.dirname(__file__), "..")
DOCS = os.path.join(ROOT, "docs")
IETF_DIR = os.path.join(DOCS, "ietf")
STRINGS = os.path.join(DOCS, "js", "strings.js")
A_TAG_RE = re.compile(r"<a\b([^>]*)>", re.I)
ATTR_RE = re.compile(r"""([^\s=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?""")


def is_internal_host(host):
    name = (host or "").lower().rstrip(".")
    return name == "botvow.org" or name.endswith(".botvow.org")


def classify_href(href):
    raw = (href or "").strip()
    if not raw:
        return "other"
    lowered = raw.lower()
    if raw.startswith("#") or lowered.startswith(("mailto:", "javascript:", "blob:", "data:")):
        return "internal"
    candidate = raw
    if candidate.startswith("//"):
        candidate = "https:" + candidate
    if re.match(r"https?://", candidate, re.I):
        host = urlparse(candidate).hostname
        return "internal" if is_internal_host(host) else "external"
    return "internal"


def parse_attrs(attr_text):
    attrs = {}
    for match in ATTR_RE.finditer(attr_text or ""):
        key = match.group(1).lower()
        value = match.group(2)
        if value is None:
            value = match.group(3)
        if value is None:
            value = match.group(4)
        attrs[key] = "" if value is None else value
    return attrs


class AnchorCollector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.anchors = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "a":
            return
        mapped = {key.lower(): (value or "") for key, value in attrs}
        if "href" in mapped:
            self.anchors.append(mapped)


def html_anchors(text):
    parser = AnchorCollector()
    parser.feed(text)
    parser.close()
    return parser.anchors


def snippet_anchors(text):
    anchors = []
    for match in A_TAG_RE.finditer(text):
        attrs = parse_attrs(match.group(1))
        if "href" in attrs:
            anchors.append(attrs)
    return anchors


def site_html_files():
    files = []
    for dirpath, dirnames, names in os.walk(DOCS):
        dirnames[:] = [name for name in dirnames if os.path.join(dirpath, name) != IETF_DIR]
        if os.path.abspath(dirpath) == os.path.abspath(IETF_DIR):
            continue
        for name in names:
            if name.endswith(".html"):
                files.append(os.path.join(dirpath, name))
    return sorted(files)


def check_anchors(path, anchors):
    problems = []
    for attrs in anchors:
        href = attrs.get("href", "")
        kind = classify_href(href)
        target = attrs.get("target", "")
        rel_tokens = set((attrs.get("rel") or "").split())
        if kind == "external":
            if target != "_blank" or "noopener" not in rel_tokens or "noreferrer" not in rel_tokens:
                problems.append(f"{path}: external link {href!r} needs target=_blank and rel noopener noreferrer")
        elif kind == "internal" and target == "_blank":
            problems.append(f"{path}: internal link {href!r} must not use target=_blank")
    return problems


class SiteLinkTests(unittest.TestCase):
    def test_html_pages_mark_external_links(self):
        files = site_html_files()
        self.assertTrue(files)
        self.assertTrue(any(path.endswith(os.path.join("docs", "index.html")) or path.endswith("docs/index.html") for path in files))
        problems = []
        for path in files:
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            rel = os.path.relpath(path, ROOT)
            problems.extend(check_anchors(rel, html_anchors(text)))
        self.assertEqual(problems, [], "\n".join(problems))

    def test_strings_js_marks_external_links(self):
        with open(STRINGS, encoding="utf-8") as fh:
            text = fh.read()
        problems = check_anchors("docs/js/strings.js", snippet_anchors(text))
        self.assertEqual(problems, [], "\n".join(problems))
        self.assertIn('target="_blank"', text)
        self.assertIn("noopener", text)
        self.assertIn("noreferrer", text)

    def test_ietf_html_is_generated_xml2rfc_output(self):
        draft = os.path.join(IETF_DIR, "draft-viana-botvow-receipts-00.html")
        self.assertTrue(os.path.isfile(draft))
        with open(draft, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("xml2rfc", text.lower())
        self.assertNotIn(draft, site_html_files())

    def test_safety_net_lives_in_shared_i18n(self):
        path = os.path.join(DOCS, "js", "i18n.js")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("hardenExternalLinks", text)
        self.assertIn("MutationObserver", text)
        self.assertIn("noopener", text)
        self.assertIn("noreferrer", text)
        self.assertIn("botvow.org", text)
        self.assertIn("Relative paths stay on this site", text)

    def test_spec_matrix_links_mark_external_github_action(self):
        with open(STRINGS, encoding="utf-8") as fh:
            text = fh.read()
        problems = []
        for match in re.finditer(r"'spec\.matrix\.links':\s*'([^']*)'", text):
            problems.extend(check_anchors("docs/js/strings.js spec.matrix.links", snippet_anchors(match.group(1))))
            self.assertIn('target="_blank"', match.group(1))
            self.assertIn("noopener", match.group(1))
            self.assertIn("noreferrer", match.group(1))
        self.assertEqual(problems, [], "\n".join(problems))
        self.assertEqual(len(re.findall(r"'spec\.matrix\.links':", text)), 3)


if __name__ == "__main__":
    unittest.main()
