# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Tests for the framework examples and docs/where-it-fits.md.

The no-key path must run without paid LLM keys and without the optional
framework packages. --agent without a key must fail cleanly.
"""
import os
import subprocess
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EXAMPLES = os.path.join(ROOT, "examples", "frameworks")
SCRIPTS = (
    os.path.join(EXAMPLES, "openai_agents", "run.py"),
    os.path.join(EXAMPLES, "crewai", "run.py"),
    os.path.join(EXAMPLES, "langchain", "run.py"),
    os.path.join(EXAMPLES, "autogen", "run.py"),
    os.path.join(EXAMPLES, "mcp_sdk", "run.py"),
)
# Keys that would start a paid agent loop. Tests must not inherit them.
CLEARED_ENV = ("OPENAI_API_KEY", "ANTHROPIC_API_KEY")


def _env_without_llm_keys():
    env = os.environ.copy()
    for name in CLEARED_ENV:
        env.pop(name, None)
    return env


def _run(script, extra=(), check=False):
    return subprocess.run(
        [sys.executable, script, *extra],
        cwd=ROOT,
        env=_env_without_llm_keys(),
        capture_output=True,
        text=True,
    )


class FrameworkExampleTests(unittest.TestCase):
    def test_each_script_creates_and_verifies_without_a_key(self):
        for script in SCRIPTS:
            with self.subTest(script=os.path.relpath(script, ROOT)):
                result = _run(script)
                self.assertEqual(
                    result.returncode,
                    0,
                    f"{script} failed:\n{result.stdout}\n{result.stderr}",
                )
                self.assertIn("VERIFY OK", result.stdout)
                self.assertIn("Python library: create_vow + verify_vow", result.stdout)
                self.assertNotIn("privkey", result.stdout)
                self.assertNotIn("privkey", result.stderr)

    def test_agent_flag_without_a_key_fails_cleanly(self):
        for script in SCRIPTS:
            with self.subTest(script=os.path.relpath(script, ROOT)):
                result = _run(script, extra=("--agent",))
                self.assertEqual(
                    result.returncode,
                    2,
                    f"{script} --agent should exit 2 without a key:\n{result.stdout}\n{result.stderr}",
                )
                combined = (result.stdout + result.stderr).lower()
                self.assertIn("api key", combined)
                self.assertIn("VERIFY OK", result.stdout)
                self.assertNotIn("privkey", combined)

    def test_no_key_file_left_in_the_repository(self):
        for dirpath, dirnames, filenames in os.walk(EXAMPLES):
            dirnames[:] = [d for d in dirnames if d != "__pycache__"]
            for name in filenames:
                self.assertFalse(
                    name.endswith(".key.json"),
                    os.path.join(dirpath, name),
                )


class WhereItFitsTests(unittest.TestCase):
    def test_note_states_limits_and_cites_sources(self):
        path = os.path.join(ROOT, "docs", "where-it-fits.md")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        lowered = text.lower()
        self.assertIn("not a payment protocol", lowered)
        self.assertIn("does not use blockchain", lowered)
        for url in (
            "https://ap2-protocol.org/",
            "https://agenticcommerce.dev/",
            "https://developer.visa.com/docs/trusted-agent-protocol",
            "https://www.mastercard.com/us/en/news-and-trends/stories/2026/verifiable-intent.html",
            "https://github.com/google-agentic-commerce/AP2",
            "https://github.com/agentic-commerce-protocol/agentic-commerce-protocol",
            "https://github.com/visa/trusted-agent-protocol",
            "https://github.com/agent-intent/verifiable-intent",
        ):
            self.assertIn(url, text)
        for name in ("AP2", "ACP", "Trusted Agent Protocol", "Agent Pay", "Verifiable Intent"):
            self.assertIn(name, text)
        # Do not claim an official combined product.
        self.assertIn("does not claim an official integration", lowered)


if __name__ == "__main__":
    unittest.main()
