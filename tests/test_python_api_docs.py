# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Public Python API names are documented, typed, and linked from the README and /dev/."""
import os
import sys
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))

import botvow  # noqa: E402
import botvow.errors as botvow_errors  # noqa: E402
import botvow_trust  # noqa: E402
import mcp_middleware  # noqa: E402


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        return fh.read()


class PythonApiDocsTests(unittest.TestCase):
    def test_every_all_name_is_documented(self):
        docs = read("docs/python-api.md")
        missing = [name for name in botvow.__all__ if name not in docs]
        self.assertEqual(missing, [], missing)

    def test_companion_public_names_are_documented(self):
        docs = read("docs/python-api.md")
        for module in (botvow_errors, botvow_trust, mcp_middleware):
            missing = [name for name in module.__all__ if name not in docs]
            self.assertEqual(missing, [], f"{module.__name__}: {missing}")
        self.assertIn("BotVowMCP", docs)
        self.assertIn("create_vow", docs)
        self.assertIn("check_mandate", docs)
        self.assertIn("docs/errors.md", docs)

    def test_public_wrappers_have_docstrings(self):
        missing = []
        for name in botvow.__all__:
            obj = getattr(botvow, name)
            if callable(obj) and not (getattr(obj, "__doc__", None) or "").strip():
                missing.append(name)
        self.assertEqual(missing, [], missing)
        self.assertTrue((botvow.HybridKey.__doc__ or "").strip())

    def test_readme_and_dev_page_link_python_api(self):
        readme = read("README.md")
        html = read("docs/dev/index.html")
        strings = read("docs/js/strings.js")
        self.assertIn("docs/python-api.md", readme)
        heading = readme.index("## Quickstart (60 seconds)")
        trouble = readme.index("## Troubleshooting")
        challenge = readme.index("## External verifier challenge")
        self.assertIn("docs/python-api.md", readme[heading:trouble])
        self.assertIn("docs/python-api.md", readme[trouble:challenge])
        self.assertIn("https://github.com/Santiago1971/botvow/blob/main/docs/python-api.md", html)
        self.assertEqual(strings.count("'dev.python.link'"), 3)
        self.assertEqual(strings.count("'dev.python.p'"), 3)

    def test_sign_then_verify_snippet_is_marked(self):
        docs = read("docs/python-api.md")
        self.assertIn("## Sign then verify", docs)
        self.assertIn("<!-- doc-test -->", docs)
        self.assertIn("```python", docs)
        self.assertIn("pip install botvow", docs)


if __name__ == "__main__":
    unittest.main()
