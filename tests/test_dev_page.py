# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""The /dev/ quickstart tabs and CI interoperability matrix stay in sync with BENCHMARKS.md."""
import os
import re
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
BANNED = (
    "Grátis",
    "Free",
    "Gratuit",
    "Versão de teste",
    "Test version",
    "Version de test",
    "Programa feito em casa",
    "Home-made software",
    "fait maison",
)


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        return fh.read()


def bench_rows():
    text = read("docs/BENCHMARKS.md")
    rows = {}
    for name in ("Python", "Node.js", "Go", "Rust", "WASM (Node)"):
        match = re.search(
            rf"\| {re.escape(name)} \| 38/38 \| ([0-9.]+) \| ([0-9.]+) \|",
            text,
        )
        if not match:
            raise AssertionError(f"missing {name} conformance timing in docs/BENCHMARKS.md")
        rows[name] = (match.group(1), match.group(2))
    return rows


class DevPageTests(unittest.TestCase):
    def test_quickstart_tabs_and_copy_buttons(self):
        html = read("docs/dev/index.html")
        for tab_id in ("tab-python", "tab-go", "tab-rust", "tab-node", "tab-action"):
            self.assertIn(f'id="{tab_id}"', html)
        self.assertEqual(html.count('class="qs-copy"'), 5)
        self.assertIn("pip install \"botvow[pq]\"", html)
        self.assertIn("go get github.com/Santiago1971/botvow/go/botvow@v0.6.1", html)
        self.assertIn("botvow/releases/download/v0.6.1/botvow-linux-amd64", html)
        self.assertIn("cargo test --release", html)
        self.assertIn("npx botvow verify", html)
        self.assertIn("Santiago1971/botvow@v0.6.1", html)
        self.assertIn("trusted-keys: trust/allowed.json", html)
        self.assertIn("SignMiddleware", html)
        self.assertIn("/js/dev.js", html)
        self.assertIn("gh attestation verify botvow-linux-amd64 --repo Santiago1971/botvow", html)
        self.assertIn('id="trust-signals"', html)
        self.assertIn("https://scorecard.dev/viewer/?uri=github.com/Santiago1971/botvow", html)
        self.assertIn("gh attestation verify", html)
        self.assertIn("WASM", html)

    def test_examples_section_links(self):
        html = read("docs/dev/index.html")
        self.assertIn('id="examples"', html)
        self.assertIn('data-i18n="dev.ex.h2"', html)
        self.assertIn("Exemplos", html)
        links = (
            (
                "https://github.com/Santiago1971/botvow/blob/main/README.md",
                "README.md",
            ),
            (
                "https://github.com/Santiago1971/botvow/tree/main/examples/two-bots",
                "examples/two-bots",
            ),
            (
                "https://github.com/Santiago1971/botvow/blob/main/docs/mcp-clients.md",
                "docs/mcp-clients.md",
            ),
            (
                "https://github.com/Santiago1971/botvow/tree/main/examples/mcp-ci",
                "examples/mcp-ci",
            ),
        )
        for href, local in links:
            self.assertIn(f'href="{href}"', html)
            path = os.path.join(ROOT, local)
            self.assertTrue(os.path.exists(path), local)
        self.assertEqual(html.count('class="card"'), 4)
        self.assertIn("uvx botvow demo", html)
        footer = html[html.index('<footer class="site">') : html.index("</footer>")]
        self.assertIn("© Helder Viana (HMV)", footer)
        self.assertIn("v0.6.1 · Código aberto (Apache-2.0)", footer)
        self.assertIn("hmv@mail.grokbot.com", footer)
        self.assertIn("a HMV project", footer)

    def test_interop_matrix_uses_benchmark_numbers(self):
        html = read("docs/dev/index.html")
        rows = bench_rows()
        self.assertIn("25+7/32", html)
        self.assertIn("38/38", html)
        self.assertIn("9/9", html)
        self.assertIn("Python", html)
        self.assertIn("Go", html)
        self.assertIn("Rust", html)
        self.assertIn("Node / Browser", html)
        self.assertIn("WASM (Rust)", html)
        self.assertIn("bash scripts/build_wasm.sh", html)
        self.assertIn(f"{rows['Python'][0]} / {rows['Python'][1]}", html)
        self.assertIn(f"{rows['Go'][0]} / {rows['Go'][1]}", html)
        self.assertIn(f"{rows['Rust'][0]} / {rows['Rust'][1]}", html)
        self.assertIn(f"{rows['Node.js'][0]} / {rows['Node.js'][1]}", html)
        self.assertIn(f"{rows['WASM (Node)'][0]} / {rows['WASM (Node)'][1]}", html)

    def test_strings_cover_pt_en_fr(self):
        strings = read("docs/js/strings.js")
        for key in (
            "dev.qs.h2",
            "dev.qs.copy",
            "dev.ex.h2",
            "dev.ex.1",
            "dev.ex.2",
            "dev.ex.3",
            "dev.ex.4",
            "dev.matrix.h2",
            "dev.matrix.yes",
            "dev.prov.h3",
            "dev.prov.p",
            "dev.signals.h2",
            "dev.signals.p",
            "dev.signals.scorecard",
            "dev.signals.codeql",
            "dev.signals.slsa",
            "dev.signals.sbom",
            "dev.signals.fuzz",
            "dev.signals.impl",
        ):
            self.assertEqual(strings.count(f"'{key}'"), 3, key)
        self.assertEqual(strings.count("v0.6.1 · Código aberto (Apache-2.0)"), 1)
        self.assertEqual(strings.count("v0.6.1 · Open source (Apache-2.0)"), 2)

    def test_copy_rules(self):
        blobs = [
            read("docs/dev/index.html"),
            read("docs/js/strings.js"),
            read("README.md"),
            read("CHANGELOG.md"),
            read("go/botvow/README.md"),
        ]
        for blob in blobs:
            for word in BANNED:
                self.assertNotIn(word, blob)


if __name__ == "__main__":
    unittest.main()
