# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Fuzz workflow, future release signing, and SECURITY.md stay pinned and documented."""
from __future__ import annotations

import os
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        return fh.read()


class ScorecardFuzzSignTests(unittest.TestCase):
    def test_fuzz_workflow_is_pinned_and_read_only(self):
        text = read(".github/workflows/fuzz.yml")
        self.assertRegex(text, r"(?m)^permissions:\n  contents: read\n")
        self.assertIn("branches: [\"main\"]", text)
        self.assertIn("schedule:", text)
        self.assertIn("FuzzVerify", text)
        self.assertIn("FuzzParseReceipt", text)
        self.assertIn("FuzzCanonicalJSON", text)
        self.assertIn("-fuzztime=30s", text)
        self.assertIn("actions/checkout@11d5960a326750d5838078e36cf38b85af677262", text)
        self.assertIn("actions/setup-go@40f1582b2485089dde7abd97c1529aa768e1baff", text)
        self.assertNotIn("id-token: write", text)
        self.assertNotIn("contents: write", text)
        self.assertNotRegex(text, r"(?m)^  pull_request:")

    def test_release_workflows_sign_with_keyless_cosign(self):
        for path in (".github/workflows/release-go.yml", ".github/workflows/publish.yml"):
            text = read(path)
            self.assertIn("sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab", text)
            self.assertIn("cosign sign-blob --yes --bundle", text)
            self.assertIn(".sigstore.json", text)
            self.assertIn("id-token: write", text)
            self.assertRegex(text, r"(?m)^permissions:\n  contents: read\n")
            self.assertNotIn("cosign.key", text)

    def test_security_docs_explain_fuzz_and_cosign(self):
        text = read("SECURITY.md")
        self.assertIn("FuzzParseReceipt", text)
        self.assertIn("FuzzCanonicalJSON", text)
        self.assertIn("cosign verify-blob", text)
        self.assertIn("gh attestation verify", text)
        self.assertIn("tests.test_fuzz_harness", text)
        mapping = read("docs/README.md")
        self.assertIn("SECURITY.md", mapping)


if __name__ == "__main__":
    unittest.main()
