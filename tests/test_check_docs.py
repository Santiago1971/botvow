# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Extractor and link checker for marked documentation commands."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))

import check_docs  # noqa: E402


class ExtractorTests(unittest.TestCase):
    def test_unmarked_fence_is_ignored(self):
        text = "```bash\necho unmarked\n```\n"
        self.assertEqual(check_docs.extract_marked_blocks(text), [])

    def test_marker_extracts_following_fence(self):
        text = "intro\n<!-- doc-test -->\n```bash\nuvx botvow demo\n```\n"
        blocks = check_docs.extract_marked_blocks(text, "README.md")
        self.assertEqual(len(blocks), 1)
        self.assertEqual(blocks[0]["mode"], "ok")
        self.assertEqual(blocks[0]["lang"], "bash")
        self.assertIn("uvx botvow demo", blocks[0]["body"])
        self.assertEqual(blocks[0]["source"], "README.md")

    def test_python_marker_extracts_following_fence(self):
        text = "<!-- doc-test -->\n```python\nimport botvow\nprint(botvow.verify)\n```\n"
        blocks = check_docs.extract_marked_blocks(text, "docs/python-api.md")
        self.assertEqual(len(blocks), 1)
        self.assertEqual(blocks[0]["lang"], "python")
        self.assertIn("import botvow", blocks[0]["body"])

    def test_reject_and_mcp_markers(self):
        text = (
            "<!-- doc-test reject -->\n```bash\nbotvow verify missing.json\n```\n"
            "<!-- doc-test mcp -->\n```bash\nuvx botvow mcp\n```\n"
        )
        blocks = check_docs.extract_marked_blocks(text)
        self.assertEqual([block["mode"] for block in blocks], ["reject", "mcp"])

    def test_marker_without_fence_fails(self):
        with self.assertRaises(check_docs.CheckError):
            check_docs.extract_marked_blocks("<!-- doc-test -->\nnot a fence\n")

    def test_rewrite_maps_pypi_and_uvx_to_checkout(self):
        self.assertEqual(check_docs.rewrite_command_line("uvx botvow demo"), "botvow demo")
        self.assertEqual(check_docs.rewrite_command_line("uvx botvow mcp"), "botvow mcp")
        rewritten = check_docs.rewrite_command_line("pip install botvow")
        self.assertIn("pip install --no-deps --no-build-isolation", rewritten)
        self.assertIn(check_docs.ROOT, rewritten)
        self.assertNotIn("pip install botvow", rewritten)

    def test_repo_sources_have_marked_commands(self):
        blocks = check_docs.extract_repo_commands(ROOT)
        sources = {block["source"] for block in blocks}
        self.assertIn("README.md", sources)
        self.assertIn("docs/challenge/README.md", sources)
        self.assertIn("docs/errors.md", sources)
        self.assertIn("docs/mcp-clients.md", sources)
        self.assertIn("docs/python-api.md", sources)
        self.assertIn("CONTRIBUTING.md", sources)
        self.assertIn("interop/ucp-1311/README.md", sources)
        modes = {block["mode"] for block in blocks}
        self.assertIn("ok", modes)
        self.assertIn("reject", modes)
        self.assertIn("mcp", modes)
        bodies = "\n".join(block["body"] for block in blocks)
        self.assertIn("uvx botvow demo", bodies)
        self.assertIn("botvow inspect examples/bot2bot-log.json", bodies)
        self.assertIn(
            "https://raw.githubusercontent.com/Santiago1971/botvow/main/examples/bot2bot-log.json",
            bodies,
        )
        self.assertIn("python3 docs/challenge/check.py", bodies)
        self.assertNotIn("--verifier 'COMMAND'", bodies)
        langs = {block["lang"] for block in blocks}
        self.assertIn("python", langs)
        bodies_py = "\n".join(block["body"] for block in blocks if block["lang"] == "python")
        self.assertIn("botvow.create_vow", bodies_py)
        self.assertIn("botvow.verify", bodies_py)


class LinkCheckerTests(unittest.TestCase):
    def test_github_slug(self):
        self.assertEqual(check_docs.github_slug("Quickstart (60 seconds)"), "quickstart-60-seconds")
        self.assertEqual(check_docs.github_slug("BV-CHAIN-HASH"), "bv-chain-hash")

    def test_duplicate_heading_slugs(self):
        self.assertEqual(
            check_docs.unique_slugs(["See also", "See also"]),
            ["see-also", "see-also-1"],
        )

    def test_internal_relative_link_and_anchor(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "docs"))
            readme = os.path.join(tmp, "README.md")
            target = os.path.join(tmp, "docs", "errors.md")
            with open(readme, "w", encoding="utf-8") as fh:
                fh.write("See [errors](docs/errors.md#bv-json).\n")
            with open(target, "w", encoding="utf-8") as fh:
                fh.write("# Errors\n\n## BV-JSON\n")
            # Point the checker at this tiny tree by resolving from the file.
            check_docs.resolve_internal("docs/errors.md#bv-json", readme, tmp)

    def test_missing_file_and_anchor_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "docs"))
            readme = os.path.join(tmp, "README.md")
            with open(readme, "w", encoding="utf-8") as fh:
                fh.write("[gone](docs/missing.md)\n[bad](#no-such)\n")
            with self.assertRaises(check_docs.CheckError):
                check_docs.resolve_internal("docs/missing.md", readme, tmp)
            with self.assertRaises(check_docs.CheckError):
                check_docs.check_fragment(readme, "no-such", "#no-such", readme, tmp)

    def test_site_root_relative_html_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            docs = os.path.join(tmp, "docs")
            criar = os.path.join(docs, "criar")
            os.makedirs(criar)
            page = os.path.join(docs, "index.html")
            with open(page, "w", encoding="utf-8") as fh:
                fh.write('<a href="/criar/">Criar</a><h1 id="conteudo">Hi</h1>')
            with open(os.path.join(criar, "index.html"), "w", encoding="utf-8") as fh:
                fh.write("<p>create</p>")
            # resolve_internal uses SITE_ROOT from the real repo for / paths.
            # Check the helper against the real site files instead.
            real_index = os.path.join(ROOT, "docs", "index.html")
            resolved = check_docs.resolve_internal("/criar/", real_index, ROOT)
            self.assertTrue(resolved.endswith(os.path.join("docs", "criar", "index.html")))

    def test_markdown_link_extraction_skips_fences(self):
        text = "See [README](README.md).\n```\n[nope](missing.md)\n```\n"
        links = check_docs.extract_markdown_links(text)
        self.assertEqual(links, ["README.md"])

    def test_repo_internal_links_resolve(self):
        checked = check_docs.check_internal_links(ROOT)
        self.assertGreater(checked, 20)
        sources = {check_docs.relpath(path) for path in check_docs.docs_files(ROOT)}
        self.assertIn("AGENTS.md", sources)
        self.assertIn("llms.txt", sources)
        self.assertIn("docs/AGENTS.md", sources)
        self.assertIn("docs/llms.txt", sources)

    def test_external_allowlist(self):
        self.assertTrue(check_docs.host_allowed("https://www.mastercard.com/us/en/news-and-trends/stories/2026/verifiable-intent.html"))
        self.assertTrue(check_docs.host_allowed("https://www.linkedin.com/posts/example"))
        self.assertFalse(check_docs.host_allowed("https://docs.astral.sh/uv/"))
        self.assertTrue(check_docs.is_external("https://docs.astral.sh/uv/"))
        self.assertFalse(check_docs.is_external("https://botvow.org/verify/"))
        self.assertFalse(
            check_docs.is_external("https://github.com/Santiago1971/botvow/blob/main/SPEC.md")
        )


if __name__ == "__main__":
    unittest.main()
