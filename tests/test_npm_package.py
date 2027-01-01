# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""npm package metadata stays aligned with the Python package and pack allowlist."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        return fh.read()


def pyproject_version():
    text = read("pyproject.toml")
    match = re.search(r'(?m)^version = "([^"]+)"', text)
    if not match:
        raise AssertionError("pyproject.toml is missing a project version")
    return match.group(1)


class NpmPackageTests(unittest.TestCase):
    def test_npm_version_matches_pyproject(self):
        pkg = json.loads(read("package.json"))
        self.assertEqual(pkg["name"], "botvow")
        self.assertEqual(pkg["version"], pyproject_version())
        self.assertEqual(pkg["version"], "0.6.1")
        lock = json.loads(read("package-lock.json"))
        self.assertEqual(lock["version"], pkg["version"])
        self.assertEqual(lock["packages"][""]["version"], pkg["version"])

    def test_package_json_is_publishable_and_has_no_runtime_dependencies(self):
        pkg = json.loads(read("package.json"))
        self.assertEqual(pkg["license"], "Apache-2.0")
        self.assertEqual(pkg["type"], "module")
        self.assertEqual(pkg["engines"]["node"], ">=20")
        self.assertEqual(pkg["homepage"], "https://botvow.org")
        self.assertEqual(pkg["repository"]["url"], "git+https://github.com/Santiago1971/botvow.git")
        self.assertEqual(pkg["bugs"]["url"], "https://github.com/Santiago1971/botvow/issues")
        self.assertEqual(pkg["main"], "./js/botvow.mjs")
        self.assertEqual(pkg["types"], "./js/botvow.d.mts")
        self.assertEqual(pkg["exports"]["."]["import"], "./js/botvow.mjs")
        self.assertEqual(pkg["exports"]["."]["types"], "./js/botvow.d.mts")
        self.assertEqual(pkg["bin"]["botvow"], "./js/cli.mjs")
        self.assertNotIn("dependencies", pkg)
        self.assertEqual(pkg["publishConfig"]["access"], "public")
        self.assertTrue(pkg["publishConfig"]["provenance"])
        files = set(pkg["files"])
        self.assertIn("js/botvow.mjs", files)
        self.assertIn("js/cli.mjs", files)
        self.assertIn("docs/js/vendor/noble-post-quantum-0.7.1/post-quantum/LICENSE", files)
        self.assertNotIn("js/botvow-browser.mjs", files)
        self.assertNotIn("js/botvow-sign-browser.mjs", files)

    def test_allowlist_matches_package_files_plus_npm_defaults(self):
        pkg = json.loads(read("package.json"))
        allow = [
            line.strip()
            for line in read("js/npm-pack-allowlist.txt").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        expected = set(pkg["files"]) | {"package.json", "README.md", "LICENSE", "NOTICE"}
        self.assertEqual(set(allow), expected)
        self.assertEqual(allow, sorted(allow))

    def test_notice_attributes_the_vendored_noble_copy(self):
        notice = read("NOTICE")
        self.assertIn("@noble/post-quantum 0.7.1", notice)
        self.assertIn("@noble/hashes 2.4.0", notice)
        self.assertIn("@noble/curves 2.4.0", notice)
        self.assertIn("MIT License", notice)
        self.assertIn("Paul Miller", notice)
        vendor = "docs/js/vendor/noble-post-quantum-0.7.1"
        for rel in (
            "curves/LICENSE",
            "hashes/LICENSE",
            "post-quantum/LICENSE",
        ):
            text = read(os.path.join(vendor, rel))
            self.assertIn("MIT License", text)
            self.assertIn("Paul Miller", text)

    def test_cli_resolves_npm_bin_symlinks(self):
        text = read("js/cli.mjs")
        self.assertIn("realpathSync", text)
        self.assertIn("invokedDirectly", text)

    def test_publish_workflow_is_dispatch_only(self):
        text = read(".github/workflows/npm-publish.yml")
        self.assertIn("workflow_dispatch:", text)
        self.assertIn("confirm:", text)
        self.assertRegex(text, r"(?m)^permissions:\n  contents: read\n")
        self.assertIn("id-token: write", text)
        self.assertIn("npm publish --provenance --access public", text)
        self.assertIn("Trusted Publishing (OIDC)", text)
        self.assertNotIn("NPM_TOKEN", text)
        self.assertNotIn("secrets.", text)
        self.assertNotIn("_authToken", text)
        self.assertNotRegex(text, r"(?m)^  push:")
        self.assertNotRegex(text, r"(?m)^  pull_request:")
        self.assertIn("# release:", text)
        self.assertIn("actions/checkout@11d5960a326750d5838078e36cf38b85af677262", text)
        self.assertIn("actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020", text)
        self.assertIn("Refuse if this version is already on npm", text)

    def test_pack_workflow_is_pinned_and_read_only(self):
        text = read(".github/workflows/npm-pack.yml")
        self.assertRegex(text, r"(?m)^permissions:\n  contents: read\n")
        self.assertIn("npm pack dry-run", text)
        self.assertIn("node tools/check_npm_pack.mjs", text)
        self.assertIn("actions/checkout@11d5960a326750d5838078e36cf38b85af677262", text)
        self.assertNotIn("npm publish", text)
        self.assertNotIn("id-token: write", text)

    def test_release_checklist_exists_and_public_docs_stay_unpublished(self):
        guide = read("docs/release/npm.md")
        self.assertIn("02/01/2027 19:30", guide)
        self.assertIn("Lisbon", guide)
        self.assertIn("Trusted Publishing", guide)
        self.assertIn("npm-publish.yml", guide)
        self.assertIn("~/BotVow-npm", guide)
        self.assertIn("npm login --auth-type=web", guide)
        self.assertIn("npm publish --access public", guide)
        self.assertIn("npm whoami", guide)
        self.assertIn("npm pack --dry-run", guide)
        self.assertIn("node tools/check_npm_pack.mjs", guide)
        self.assertIn("cannot attach npm provenance", guide)
        self.assertIn("TODO: enable when botvow is published on npm", guide)
        self.assertIn("tests/test_dev_page.py", guide)
        self.assertIn("tests/test_docs_sync.py", guide)
        self.assertNotIn("secrets.NPM_TOKEN", guide)
        self.assertNotIn("add secret `NPM_TOKEN`", guide)
        self.assertNotIn("create a granular npm token", guide)
        workflow = read(".github/workflows/npm-publish.yml")
        self.assertNotIn("NPM_TOKEN", workflow)
        self.assertNotIn("secrets.", workflow)
        readme = read("README.md")
        home = read("docs/index.html")
        self.assertIn("<!--", readme)
        self.assertIn("TODO: enable when botvow is published on npm", readme)
        self.assertIn("TODO: enable when botvow is published on npm", home)

    @unittest.skipUnless(shutil.which("npm") and shutil.which("node"), "node and npm are required")
    def test_packed_tarball_matches_allowlist_and_verifies_vectors(self):
        proc = subprocess.run(
            ["node", "tools/check_npm_pack.mjs"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("NPM PACK CHECK OK", proc.stdout)
        self.assertIn("VERIFY OK", proc.stdout)
        self.assertIn("REJECTED", proc.stdout)


if __name__ == "__main__":
    unittest.main()
