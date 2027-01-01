# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Issue forms, contributing docs, and onboarding links stay complete."""
from __future__ import annotations

import os
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
TEMPLATE_DIR = os.path.join(ROOT, ".github", "ISSUE_TEMPLATE")

BANNED = (
    "Free",
    "Grátis",
    "Gratuit",
    "sem cripto",
    "partner",
    "endorsed",
    "certified",
    "blockchain",
    "npm install",
    "npx botvow",
)


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        return fh.read()


def parse_scalar(raw):
    text = raw.strip()
    if text in {"", "~", "null", "Null", "NULL"}:
        return None
    if text in {"true", "True", "TRUE"}:
        return True
    if text in {"false", "False", "FALSE"}:
        return False
    if len(text) >= 2 and text[0] == text[-1] and text[0] in {'"', "'"}:
        return text[1:-1]
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [parse_scalar(part) for part in inner.split(",")]
    return text


class _YamlParser:
    """Subset YAML loader for GitHub issue forms. Stdlib only."""

    def __init__(self, text, source):
        self.source = source
        self.lines = text.splitlines()
        self.i = 0

    def error(self, message):
        raise ValueError(f"{self.source}:{self.i + 1}: {message}")

    def peek(self):
        while self.i < len(self.lines):
            raw = self.lines[self.i]
            if "\t" in raw:
                self.error("tabs are not valid indentation")
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                self.i += 1
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            return indent, stripped, raw
        return None

    def parse(self):
        peeked = self.peek()
        if peeked is None:
            self.error("empty YAML document")
        value = self.parse_value(peeked[0])
        if self.peek() is not None:
            self.error("trailing YAML content")
        return value

    def parse_value(self, indent):
        peeked = self.peek()
        if peeked is None:
            return None
        cur_indent, stripped, _raw = peeked
        if cur_indent < indent:
            return None
        if stripped.startswith("- "):
            return self.parse_list(cur_indent)
        return self.parse_map(cur_indent)

    def parse_map(self, indent):
        mapping = {}
        while True:
            peeked = self.peek()
            if peeked is None:
                break
            cur_indent, stripped, raw = peeked
            if cur_indent < indent:
                break
            if cur_indent > indent:
                self.error("unexpected indent in mapping")
            if stripped.startswith("- "):
                self.error("list item in mapping")
            if ":" not in stripped:
                self.error("expected key: value")
            key, rest = stripped.split(":", 1)
            key = key.strip()
            rest = rest.strip()
            self.i += 1
            if rest in {"|", ">"}:
                mapping[key] = self.parse_block(indent, folded=(rest == ">"))
            elif rest == "":
                nxt = self.peek()
                if nxt is None or nxt[0] <= indent:
                    mapping[key] = None
                else:
                    mapping[key] = self.parse_value(nxt[0])
            else:
                mapping[key] = parse_scalar(rest)
        return mapping

    def parse_list(self, indent):
        items = []
        while True:
            peeked = self.peek()
            if peeked is None:
                break
            cur_indent, stripped, raw = peeked
            if cur_indent < indent:
                break
            if cur_indent > indent:
                self.error("unexpected indent in list")
            if not stripped.startswith("- "):
                break
            rest = stripped[2:]
            self.i += 1
            if rest.strip() == "":
                nxt = self.peek()
                items.append(None if nxt is None or nxt[0] <= indent else self.parse_value(nxt[0]))
                continue
            if ":" in rest and not rest.strip().startswith(("'", '"')):
                key, value = rest.split(":", 1)
                item = {}
                key = key.strip()
                value = value.strip()
                if value in {"|", ">"}:
                    item[key] = self.parse_block(indent, folded=(value == ">"))
                elif value == "":
                    nxt = self.peek()
                    item[key] = None if nxt is None or nxt[0] <= indent else self.parse_value(nxt[0])
                else:
                    item[key] = parse_scalar(value)
                nxt = self.peek()
                if nxt is not None and nxt[0] > indent:
                    extra = self.parse_map(nxt[0])
                    item.update(extra)
                items.append(item)
            else:
                items.append(parse_scalar(rest))
        return items

    def parse_block(self, parent_indent, folded):
        lines = []
        block_indent = None
        while self.i < len(self.lines):
            raw = self.lines[self.i]
            if raw.strip() == "":
                lines.append("")
                self.i += 1
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            if indent <= parent_indent:
                break
            if block_indent is None:
                block_indent = indent
            lines.append(raw[block_indent:])
            self.i += 1
        text = "\n".join(lines).rstrip() + ("\n" if lines else "")
        if folded:
            return " ".join(part.strip() for part in text.splitlines() if part.strip())
        return text


def load_yaml(path):
    text = read(path)
    data = _YamlParser(text, path).parse()
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a mapping")
    return data


def field_ids(form):
    ids = []
    for item in form.get("body") or []:
        if isinstance(item, dict) and item.get("id"):
            ids.append(item["id"])
    return ids


def required_ids(form):
    ids = []
    for item in form.get("body") or []:
        if not isinstance(item, dict) or not item.get("id"):
            continue
        validations = item.get("validations") or {}
        if validations.get("required") is True:
            ids.append(item["id"])
    return ids


class ContributingDocsTests(unittest.TestCase):
    def test_issue_forms_are_yaml_with_required_keys(self):
        bug = load_yaml(".github/ISSUE_TEMPLATE/bug_report.yml")
        question = load_yaml(".github/ISSUE_TEMPLATE/question.yml")
        challenge = load_yaml(".github/ISSUE_TEMPLATE/challenge_entry.yml")
        config = load_yaml(".github/ISSUE_TEMPLATE/config.yml")

        for form, name in (
            (bug, "Bug report"),
            (question, "Question"),
            (challenge, "External verifier challenge entry"),
        ):
            self.assertEqual(form.get("name"), name)
            self.assertTrue(form.get("description"))
            self.assertIsInstance(form.get("body"), list)
            self.assertGreater(len(form["body"]), 0)

        self.assertEqual(set(required_ids(bug)), {"version", "command", "output", "os", "summary", "expected"})
        self.assertIn("BV-", read(".github/ISSUE_TEMPLATE/bug_report.yml"))
        self.assertEqual(required_ids(question), ["question"])
        self.assertEqual(
            set(required_ids(challenge)),
            {"repo", "language", "check_output", "licence"},
        )
        challenge_text = read(".github/ISSUE_TEMPLATE/challenge_entry.yml")
        self.assertIn("Santiago1971/*", challenge_text)
        self.assertIn("python3 docs/challenge/check.py --verifier", challenge_text)

        self.assertIs(config.get("blank_issues_enabled"), False)
        links = config.get("contact_links") or []
        urls = [item.get("url", "") for item in links]
        about = " ".join(item.get("about", "") for item in links)
        self.assertTrue(any(url.endswith("docs/errors.md") for url in urls), urls)
        self.assertTrue(any(url.endswith("docs/python-api.md") for url in urls), urls)
        self.assertTrue(any(url.endswith("SECURITY.md") for url in urls), urls)
        self.assertIn("Do not open a public issue", about)

        interop = load_yaml(".github/ISSUE_TEMPLATE/interop_vector_request.yml")
        self.assertEqual(interop.get("name"), "Interop vector request")

    def test_contributing_getting_started_and_policy(self):
        text = read("CONTRIBUTING.md")
        self.assertIn("python3 tools/dev_setup.py", text)
        self.assertIn('pip install -e ".[pq,schema]"', text)
        self.assertIn("setuptools>=77", text)
        self.assertIn("python3 -m unittest discover -s tests", text)
        self.assertIn("node conformance/run.mjs", text)
        self.assertIn("go test ./...", text)
        self.assertIn("cargo test", text)
        self.assertIn("<!-- doc-test -->", text)
        self.assertIn("Python (pq) and Node", text)
        self.assertIn("Bare wheel install (no pq extra)", text)
        self.assertIn("Go verifier", text)
        self.assertIn("Rust verifier", text)
        self.assertIn("WASM verifier", text)
        self.assertIn("Board of 14 January 2027", text)
        self.assertIn("SPEC.md", text)
        self.assertIn("POLICY.md", text)
        self.assertIn("Developer Certificate of Origin 1.1", text)
        self.assertIn("inbound=outbound", text)
        self.assertIn(".github/ISSUE_TEMPLATE/bug_report.yml", text)
        self.assertIn(".github/ISSUE_TEMPLATE/question.yml", text)
        self.assertIn(".github/ISSUE_TEMPLATE/challenge_entry.yml", text)
        self.assertTrue(os.path.isfile(os.path.join(ROOT, "tools", "dev_setup.py")))

    def test_challenge_docs_link_the_entry_form(self):
        readme = read("docs/challenge/README.md")
        issue = read("docs/challenge/issue-body.md")
        needle = "challenge_entry.yml"
        self.assertIn(needle, readme)
        self.assertIn(needle, issue)
        self.assertIn("python3 docs/challenge/check.py --verifier", readme)
        self.assertIn("python3 docs/challenge/check.py --verifier", issue)

    def test_readme_and_dev_page_link_contributing(self):
        readme = read("README.md")
        html = read("docs/dev/index.html")
        strings = read("docs/js/strings.js")
        self.assertIn("CONTRIBUTING.md", readme)
        heading = readme.index("## Quickstart (60 seconds)")
        trouble = readme.index("## Troubleshooting")
        self.assertIn("[CONTRIBUTING.md](CONTRIBUTING.md)", readme[heading:trouble])
        self.assertIn("https://github.com/Santiago1971/botvow/blob/main/CONTRIBUTING.md", html)
        self.assertIn('data-i18n="dev.contrib.link"', html)
        self.assertEqual(strings.count("'dev.contrib.link'"), 3)
        self.assertEqual(strings.count("'dev.contrib.p'"), 3)
        self.assertIn("Contributing: CONTRIBUTING.md", strings)
        self.assertIn("Contribuir: CONTRIBUTING.md", html)
        self.assertIn("Contribuer : CONTRIBUTING.md", strings)

    def test_pr_template_checklist(self):
        text = read(".github/pull_request_template.md")
        self.assertIn("conformance/", text)
        self.assertIn("anchors/", text)
        self.assertIn("private keys", text)
        self.assertIn("CHANGELOG", text)
        self.assertIn("tests", text.lower())

    def test_onboarding_copy_avoids_banned_phrases(self):
        blobs = [
            read("CONTRIBUTING.md"),
            read("docs/challenge/README.md"),
            read("docs/challenge/issue-body.md"),
            read(".github/ISSUE_TEMPLATE/bug_report.yml"),
            read(".github/ISSUE_TEMPLATE/question.yml"),
            read(".github/ISSUE_TEMPLATE/challenge_entry.yml"),
            read(".github/ISSUE_TEMPLATE/config.yml"),
            read(".github/pull_request_template.md"),
        ]
        for blob in blobs:
            lowered = blob.lower()
            for word in BANNED:
                if word.lower() == "free":
                    self.assertIsNone(
                        __import__("re").search(r"\bfree\b", lowered),
                        blob[:80],
                    )
                else:
                    self.assertNotIn(word.lower(), lowered)


if __name__ == "__main__":
    unittest.main()
