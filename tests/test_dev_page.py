# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""The /dev/ quickstart tabs and CI interoperability matrix stay in sync with BENCHMARKS.md."""
import os
import re
import sys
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
        self.assertIn("node js/cli.mjs verify", html)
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

    def test_interop_snapshot_section(self):
        html = read("docs/dev/index.html")
        strings = read("docs/js/strings.js")
        js = read("docs/js/dev.js")
        self.assertIn('id="interop-snapshot"', html)
        self.assertIn("Matriz de interoperabilidade", html)
        self.assertIn("Interoperability matrix", strings)
        self.assertIn("Matrice d’interopérabilité", strings)
        self.assertIn("python3 tools/interop_matrix.py", html)
        self.assertIn('href="/interop-matrix.json"', html)
        self.assertIn("docs/interop-matrix.md", html)
        self.assertIn("https://github.com/Santiago1971/botvow/issues/111", html)
        self.assertIn('href="#limits"', html)
        self.assertIn("docs/challenge/README.md", html)
        self.assertIn("/interop-matrix.json", js)
        self.assertIn("interop-snapshot-totals", js)
        self.assertNotIn("cdn.", js.lower())
        snapshot = os.path.join(ROOT, "docs", "interop-matrix.json")
        self.assertTrue(os.path.isfile(snapshot))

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
            "dev.snap.h2",
            "dev.snap.p",
            "dev.snap.detail",
            "dev.snap.fallback",
            "dev.snap.limit",
            "dev.start.matrix",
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
            "dev.ietf.status",
            "dev.limits.h2",
            "dev.limits.1",
            "dev.limits.2",
            "dev.limits.3",
            "dev.limits.4",
            "hero.qs.h2",
            "hero.qs.note",
            "hero.qs.examples",
            "hero.qs.challenge",
            "dev.challenge.h2",
            "dev.challenge.p",
            "dev.errors.p",
            "dev.errors.link",
            "dev.python.p",
            "dev.python.link",
            "dev.contrib.p",
            "dev.contrib.link",
            "dev.start.h2",
            "dev.start.p",
            "dev.start.map",
            "dev.start.try",
            "dev.start.verify",
            "dev.start.verifier",
            "dev.start.integrations",
            "dev.start.contrib",
            "dev.start.spec",
            "dev.start.maintain",
            "dev.action.link",
            "dev.bedrock.link",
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

    def test_predraft_status_and_limits_section(self):
        html = read("docs/dev/index.html")
        strings = read("docs/js/strings.js")
        self.assertIn("Pré-draft, não submetido · 31/12/2026", html)
        self.assertIn("Pré-draft, não submetido · 31/12/2026", strings)
        self.assertIn("Pre-draft, not submitted · 31 Dec 2026", strings)
        self.assertIn("Pré-brouillon, non soumis · 31/12/2026", strings)
        self.assertIn(
            "https://github.com/Santiago1971/botvow/blob/main/docs/ietf/draft-viana-botvow-receipts-00.txt",
            html,
        )
        self.assertIn(
            "https://github.com/Santiago1971/botvow/blob/main/docs/ietf/draft-viana-botvow-receipts-00.html",
            html,
        )
        self.assertIn('id="limits"', html)
        self.assertIn("O que isto não protege", html)
        self.assertIn("What this does not protect", strings)
        self.assertIn("Ce que cela ne protège pas", strings)
        self.assertIn("Verification is offline.", strings)
        self.assertIn("A stolen signing key lets an attacker append valid receipts.", strings)
        self.assertIn("It does not prevent attacks nor replace the service being protected.", strings)
        self.assertIn("It is not incident response nor a DORA control.", strings)
        limits = html[html.index('id="limits"') : html.index('class="qs"')]
        lowered = limits.lower()
        self.assertNotIn("internet-draft submission", (html + strings).lower())
        self.assertNotIn("owasp", lowered)
        self.assertNotIn("nist", lowered)

    def test_demo_profile_and_inspect_copy(self):
        html = read("docs/dev/index.html")
        strings = read("docs/js/strings.js")
        readme = read("README.md")
        old_phrases = (
            "Sem o extra pq usa botvow/0.1; com pq usa botvow/0.3",
            "Without the pq extra it writes botvow/0.1; with pq it writes botvow/0.3",
            "Sans l’extra pq, il écrit botvow/0.1 ; avec pq, botvow/0.3",
            "`botvow inspect receipt.json`",
            "botvow inspect FILE",
        )
        visible_readme = re.sub(r"<!--.*?-->", "", readme, flags=re.S)
        for blob in (html, strings, visible_readme):
            for phrase in old_phrases:
                self.assertNotIn(phrase, blob)
        self.assertIn("cryptography instalado fornece ML-DSA-87", html)
        self.assertIn("cryptography instalado fornece ML-DSA-87", strings)
        self.assertIn("installed cryptography provides ML-DSA-87", strings)
        self.assertIn("cryptography installé fournit ML-DSA-87", strings)
        self.assertIn("--profile ed25519 força botvow/0.1", strings)
        self.assertIn("--profile ed25519 forces botvow/0.1", strings)
        self.assertIn("--profile ed25519 force botvow/0.1", strings)
        sample = "examples/bot2bot-log.json"
        raw = "https://raw.githubusercontent.com/Santiago1971/botvow/main/examples/bot2bot-log.json"
        self.assertTrue(os.path.isfile(os.path.join(ROOT, sample)))
        self.assertIn("botvow inspect " + sample, html)
        self.assertEqual(strings.count("botvow inspect " + sample), 3)
        self.assertIn("botvow inspect " + sample, readme)
        self.assertIn(raw, readme)
        self.assertIn("botvow inspect /tmp/botvow-bot2bot-log.json", readme)
        self.assertNotIn("demo --out", readme)
        self.assertIn("strings.js?v=20270102a", read("docs/js/dev.js"))
        self.assertIn("/js/dev.js?v=20270102a", html)


class SiteReadmeBoardTests(unittest.TestCase):
    COMMENT_RE = re.compile(r"<!--.*?-->", re.S)
    CRYPTO_PHRASES = ("sem cripto", "no crypto", "sans crypto")
    NPM_PHRASES = ("npm install", "npx botvow")

    def visible(self, text):
        return self.COMMENT_RE.sub("", text)

    def site_blobs(self):
        paths = [
            "README.md",
            "docs/index.html",
            "docs/dev/index.html",
            "docs/js/strings.js",
            "docs/criar/index.html",
            "docs/verify/index.html",
            "docs/spec/index.html",
            "docs/schemas/index.html",
            "js/README.md",
            "ROADMAP.md",
            "SECURITY.md",
            "docs/ietf/draft-viana-botvow-receipts-00.md",
            "docs/ietf/draft-viana-botvow-receipts-00.txt",
            "docs/ietf/draft-viana-botvow-receipts-00.html",
            "docs/ietf/draft-viana-botvow-receipts-00.xml",
        ]
        return {path: read(path) for path in paths}

    def test_quickstart_is_first_readme_section_and_home_hero(self):
        readme = read("README.md")
        heading = readme.index("## Quickstart (60 seconds)")
        after_badges = readme.index("[![OpenSSF Scorecard]")
        next_heading = readme.index("## Trust signals")
        self.assertLess(after_badges, heading)
        self.assertLess(heading, next_heading)
        self.assertIn("uvx botvow demo", readme[heading:next_heading])
        self.assertIn("pip install botvow", readme[heading:next_heading])
        home = read("docs/index.html")
        hero = home[home.index('<header id="conteudo" class="hero">') : home.index("</header>")]
        self.assertIn('data-i18n="hero.h1"', hero)
        self.assertIn("Um recibo que prova o que dois bots combinaram em teu nome", hero)
        self.assertIn('data-i18n="hero.p"', hero)
        self.assertIn('data-i18n="hero.stored"', hero)
        self.assertIn('href="#quickstart"', hero)
        self.assertIn("Experimentar em 60 segundos", hero)
        self.assertIn('data-i18n="hero.cta.try"', hero)
        self.assertLess(hero.index('data-i18n="hero.p"'), hero.index('data-i18n="hero.stored"'))
        self.assertLess(hero.index('data-i18n="hero.stored"'), hero.index('class="actions"'))
        self.assertLess(hero.index('class="actions"'), hero.index('class="not-list"'))
        self.assertLess(hero.index('data-i18n="hero.cta.try"'), hero.index('data-i18n="hero.cta.github"'))
        self.assertLess(hero.index('data-i18n="hero.cta.github"'), hero.index('data-i18n="cta"'))
        github_btn = hero[hero.index('data-i18n="hero.cta.github"') - 180 : hero.index("Ver no GitHub")]
        self.assertIn('href="https://github.com/Santiago1971/botvow"', github_btn)
        self.assertIn('target="_blank"', github_btn)
        self.assertIn("noopener", github_btn)
        self.assertIn("noreferrer", github_btn)
        self.assertNotIn('class="hero-qs"', hero)
        self.assertNotIn("uvx botvow demo", hero)
        after_hero = home[home.index("</header>") :]
        receipt_at = after_hero.index('data-i18n="demo.h2"')
        steps_at = after_hero.index('data-i18n="steps.h2"')
        self.assertLess(receipt_at, steps_at)
        next_block = home[home.index("</header>") : home.index('<section aria-labelledby="como">')]
        self.assertIn("Um recibo real, verificado neste browser", next_block)
        self.assertIn('<section aria-labelledby="exemplo">', next_block)
        qs = home[home.index('<section id="quickstart"') : home.index('<section aria-labelledby="comandos">')]
        self.assertIn('id="quickstart"', qs)
        self.assertIn("uvx botvow demo", qs)
        self.assertIn("pip install botvow", qs)
        self.assertIn("examples/README.md", qs)
        self.assertIn("Python 3.10", qs)
        self.assertIn("python3 -m botvow demo", qs)
        self.assertIn("issue #111", qs)
        self.assertIn('data-i18n="hero.qs.note"', qs)
        self.assertLess(home.index('id="quickstart"'), home.index("Três comandos"))
        strings = read("docs/js/strings.js")
        self.assertEqual(strings.count("'hero.cta.try'"), 3)
        self.assertEqual(strings.count("'hero.cta.github'"), 3)
        self.assertIn("Try it in 60 seconds", strings)
        self.assertIn("View on GitHub", strings)
        self.assertIn("Essayer en 60 secondes", strings)
        self.assertIn("Voir sur GitHub", strings)

    def test_no_crypto_phrases_on_site_readme_docs(self):
        roots = [
            os.path.join(ROOT, "README.md"),
            os.path.join(ROOT, "docs"),
        ]
        files = [roots[0]]
        for dirpath, _, names in os.walk(roots[1]):
            for name in names:
                if name.endswith((".md", ".html", ".js", ".txt")):
                    files.append(os.path.join(dirpath, name))
        for path in files:
            with open(path, encoding="utf-8") as fh:
                text = fh.read().lower()
            for phrase in self.CRYPTO_PHRASES:
                self.assertNotIn(phrase, text, path)

    def test_no_visible_npm_install_or_npx_botvow(self):
        # Visible npm install / npx botvow stay banned until the npm package
        # is published. Relax this test in the follow-up PR described in
        # docs/release/npm.md after `npm view botvow` succeeds.
        for path, blob in self.site_blobs().items():
            visible = self.visible(blob).lower()
            for phrase in self.NPM_PHRASES:
                self.assertNotIn(phrase, visible, path)

    def test_predraft_status_present_in_three_languages(self):
        strings = read("docs/js/strings.js")
        html = read("docs/dev/index.html")
        self.assertIn("Pré-draft, não submetido · 31/12/2026", html)
        self.assertEqual(strings.count("Pré-draft, não submetido · 31/12/2026"), 1)
        self.assertEqual(strings.count("Pre-draft, not submitted · 31 Dec 2026"), 1)
        self.assertEqual(strings.count("Pré-brouillon, non soumis · 31/12/2026"), 1)

    def test_dev_limits_section_present(self):
        html = read("docs/dev/index.html")
        strings = read("docs/js/strings.js")
        self.assertIn('data-i18n="dev.limits.h2"', html)
        self.assertIn("O que isto não protege", html)
        for key in ("dev.limits.h2", "dev.limits.1", "dev.limits.2", "dev.limits.3", "dev.limits.4"):
            self.assertEqual(strings.count(f"'{key}'"), 3, key)

    def test_challenge_expect_matches_reference_verifier(self):
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        import botvow

        proc = subprocess_check()
        if botvow.has_mldsa():
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("EXPECT OK 38", proc.stdout)
        else:
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            text = proc.stdout + proc.stderr
            self.assertIn("ML-DSA-87", text)
            self.assertIn("--verifier", text)
        expect = json_load("docs/challenge/expect.json")
        self.assertEqual(len(expect), 38)
        self.assertTrue(set(expect.values()) <= {"VALID", "REJECTED"})
        readme = read("docs/challenge/README.md")
        self.assertIn("python3 docs/challenge/check.py", readme)
        self.assertIn("docs/challenge/expect.json", readme)
        self.assertIn("conformance/vectors/", readme)
        self.assertIn("CC BY 4.0", readme)
        self.assertIn("not** `Santiago1971/*`", readme)
        issue = read("docs/challenge/issue-body.md")
        self.assertIn("python3 docs/challenge/check.py", issue)
        self.assertIn("--verifier", issue)
        self.assertIn("challenge_entry.yml", issue)
        self.assertIn(
            "https://github.com/Santiago1971/botvow/issues/new?template=challenge_entry.yml",
            issue,
        )
        self.assertIn("EXPECT OK 38", issue)
        self.assertTrue(os.path.isfile(os.path.join(ROOT, "docs/challenge/issue-body.md")))

    def test_challenge_issue_body_keeps_verifier_form_and_success_line(self):
        issue = read("docs/challenge/issue-body.md")
        self.assertIn("--verifier", issue)
        self.assertIn("python3 docs/challenge/check.py --verifier 'COMMAND'", issue)
        self.assertIn(
            "https://github.com/Santiago1971/botvow/issues/new?template=challenge_entry.yml",
            issue,
        )
        self.assertIn("challenge_entry.yml", issue)
        self.assertIn("EXPECT OK 38", issue)
        self.assertIn("expected 'REJECTED' got 'VALID'", issue)
        self.assertIn("VALID", issue)
        self.assertIn("REJECTED", issue)
        self.assertIn("https://github.com/Santiago1971/botvow/blob/main/docs/challenge/README.md", issue)
        self.assertIn("https://github.com/Santiago1971/botvow/blob/main/conformance/manifest.json", issue)
        self.assertIn("https://github.com/Santiago1971/botvow/tree/main/conformance/vectors", issue)
        self.assertIn("https://github.com/Santiago1971/botvow/blob/main/docs/challenge/expect.json", issue)

    def test_home_page_challenge_links_in_three_languages(self):
        html = read("docs/index.html")
        strings = read("docs/js/strings.js")
        readme = "https://github.com/Santiago1971/botvow/blob/main/docs/challenge/README.md"
        issue = "https://github.com/Santiago1971/botvow/issues/111"
        qs = html[html.index('<section id="quickstart"') : html.index('<section aria-labelledby="comandos">')]
        self.assertIn('data-i18n-html="hero.qs.challenge"', qs)
        self.assertIn(readme, qs)
        self.assertIn(issue, qs)
        self.assertEqual(strings.count("'hero.qs.challenge'"), 3)
        self.assertEqual(strings.count(readme), 3)
        self.assertEqual(strings.count(issue), 3)
        ext = ' target="_blank" rel="noopener noreferrer"'
        self.assertIn(
            "Desafio do verificador externo: <a href=\"" + readme + "\"" + ext + ">instruções</a> · <a href=\"" + issue + "\"" + ext + ">issue #111</a>",
            html,
        )
        self.assertIn(
            "Desafio do verificador externo: <a href=\"" + readme + "\"" + ext + ">instruções</a> · <a href=\"" + issue + "\"" + ext + ">issue #111</a>",
            strings,
        )
        self.assertIn(
            "External verifier challenge: <a href=\"" + readme + "\"" + ext + ">instructions</a> · <a href=\"" + issue + "\"" + ext + ">issue #111</a>",
            strings,
        )
        self.assertIn(
            "Défi du vérificateur externe : <a href=\"" + readme + "\"" + ext + ">instructions</a> · <a href=\"" + issue + "\"" + ext + ">issue #111</a>",
            strings,
        )

    def test_challenge_links_on_readme_and_dev_page(self):
        readme = read("README.md")
        heading = readme.index("## Quickstart (60 seconds)")
        challenge = readme.index("## External verifier challenge")
        trust = readme.index("## Trust signals")
        self.assertLess(heading, challenge)
        self.assertLess(challenge, trust)
        self.assertIn("docs/challenge/README.md", readme[challenge:trust])
        self.assertIn("https://github.com/Santiago1971/botvow/issues/111", readme[challenge:trust])
        self.assertIn("Python 3.10", readme[heading:challenge])
        self.assertIn("https://docs.astral.sh/uv/", readme[heading:challenge])
        html = read("docs/dev/index.html")
        strings = read("docs/js/strings.js")
        self.assertIn('id="challenge"', html)
        self.assertIn("https://github.com/Santiago1971/botvow/blob/main/docs/challenge/README.md", html)
        self.assertIn("https://github.com/Santiago1971/botvow/issues/111", html)
        self.assertIn("External verifier challenge", strings)
        self.assertIn("Desafio do verificador externo", html)
        self.assertIn("Défi du vérificateur externe", strings)
        self.assertIn("docs/errors.md", readme)
        self.assertIn("docs/errors.md", html)
        self.assertIn("https://github.com/Santiago1971/botvow/blob/main/docs/errors.md", html)
        self.assertIn("Verification error codes: docs/errors.md", strings)
        self.assertIn("Códigos de erro da verificação: docs/errors.md", html)
        self.assertIn("Codes d’erreur de vérification : docs/errors.md", strings)
        self.assertIn("docs/python-api.md", readme)
        self.assertIn("docs/python-api.md", html)
        self.assertIn("https://github.com/Santiago1971/botvow/blob/main/docs/python-api.md", html)
        self.assertIn("Python API: docs/python-api.md", strings)
        self.assertIn("API Python: docs/python-api.md", html)
        self.assertIn("API Python : docs/python-api.md", strings)

    def test_challenge_check_error_output(self):
        missing = subprocess_check("--verifier")
        self.assertNotEqual(missing.returncode, 0)
        missing_text = missing.stdout + missing.stderr
        self.assertIn("missing verifier command", missing_text)
        self.assertIn("VALID", missing_text)
        self.assertIn("REJECTED", missing_text)

        absent = subprocess_check("--verifier", "botvow-no-such-independent-verifier")
        self.assertNotEqual(absent.returncode, 0)
        absent_text = absent.stdout + absent.stderr
        self.assertIn("verifier command not found", absent_text)
        self.assertIn("botvow-no-such-independent-verifier", absent_text)

        always_valid = subprocess_check(
            "--verifier",
            sys_executable() + " -c \"import sys; print('VALID')\"",
        )
        self.assertNotEqual(always_valid.returncode, 0)
        self.assertIn("EXPECT MISMATCH", always_valid.stdout)
        self.assertIn("expected", always_valid.stdout)
        self.assertIn("got", always_valid.stdout)
        self.assertRegex(always_valid.stdout, r"- [a-z0-9-]+: expected 'REJECTED' got 'VALID'")

        bad_json = subprocess_check(
            "--verifier",
            sys_executable() + " -c \"print('{not json')\"",
        )
        self.assertNotEqual(bad_json.returncode, 0)
        bad_text = bad_json.stdout + bad_json.stderr
        self.assertIn("bad JSON", bad_text)

        sys.path.insert(0, os.path.join(ROOT, "tools"))
        import botvow

        if botvow.has_mldsa():
            plugged = subprocess_check("--verifier", sys_executable() + " tools/botvow.py")
            self.assertEqual(plugged.returncode, 0, plugged.stdout + plugged.stderr)
            self.assertIn("EXPECT OK 38", plugged.stdout)

    def test_cli_missing_cryptography_message(self):
        import tempfile

        with tempfile.TemporaryDirectory(prefix="botvow-nocrypto-") as stub:
            with open(os.path.join(stub, "cryptography.py"), "w", encoding="utf-8") as fh:
                fh.write("raise ImportError('No module named cryptography')\n")
            env = os.environ.copy()
            env["PYTHONPATH"] = stub + os.pathsep + env.get("PYTHONPATH", "")
            proc = __import__("subprocess").run(
                [sys_executable(), os.path.join(ROOT, "tools", "botvow.py"), "verify", "examples/bot2bot-log.json"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                env=env,
            )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        text = proc.stdout + proc.stderr
        self.assertIn("cryptography", text)
        self.assertIn("pip install", text)
        self.assertNotIn("Traceback", text)


def json_load(path):
    import json

    with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        return json.load(fh)


def sys_executable():
    import sys

    return sys.executable


def subprocess_check(*args):
    import subprocess

    return subprocess.run(
        [sys_executable(), os.path.join(ROOT, "docs", "challenge", "check.py"), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )


if __name__ == "__main__":
    unittest.main()
