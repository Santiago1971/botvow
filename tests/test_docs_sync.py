# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Root copies and docs/ copies stay identical, and documented tool arguments match the MCP schema."""
import json, os, re, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import mcp_server

ROOT = os.path.join(os.path.dirname(__file__), "..")

# Copies that are meant to be byte-for-byte identical.
IDENTICAL_COPIES = (
    ("AGENTS.md", "docs/AGENTS.md"),
    ("POLICY.md", "docs/POLICY.md"),
    ("llms.txt", "docs/llms.txt"),
    ("agent-card.json", "docs/agent-card.json"),
    ("agent-card.json", "docs/.well-known/agent-card.json"),
    ("js/botvow-shared.mjs", "docs/js/botvow-shared.mjs"),
    ("js/botvow-browser.mjs", "docs/js/botvow-browser.mjs"),
    ("js/botvow-sign-browser.mjs", "docs/js/botvow-sign-browser.mjs"),
    ("js/errors.mjs", "docs/js/errors.mjs"),
    ("js/errors.json", "docs/js/errors.json"),
    ("conformance/vectors/v01-valid-sealed.json", "docs/verify/examples/valid-chain.json"),
    ("conformance/vectors/v01-tampered-content.json", "docs/verify/examples/tampered-chain.json"),
    ("conformance/vectors/mandate-valid.json", "docs/verify/examples/mandate-valid.json"),
    ("conformance/vectors/mandate-result-valid.json", "docs/verify/examples/mandate-result-valid.json"),
    ("conformance/vectors/mandate-over-limit.json", "docs/verify/examples/mandate-over-limit.json"),
    ("conformance/vectors/mandate-result-over-limit.json", "docs/verify/examples/mandate-result-over-limit.json"),
    ("conformance/vectors/mandate-declined-out-of-bounds.json", "docs/verify/examples/mandate-declined-out-of-bounds.json"),
    ("conformance/vectors/mandate-result-declined-out-of-bounds.json", "docs/verify/examples/mandate-result-declined-out-of-bounds.json"),
    ("schemas/botvow-0.3.schema.json", "docs/schemas/botvow-0.3.schema.json"),
    ("schemas/purchase-mandate.schema.json", "docs/schemas/purchase-mandate.schema.json"),
)

AGENT_DOCS = ("AGENTS.md", "docs/AGENTS.md", "llms.txt", "docs/llms.txt")
REQUIRED_AGENT_SNIPPETS = (
    "uvx botvow demo",
    "pip install botvow",
    "python3 -m botvow demo",
    "Python 3.10",
    "docs/challenge/README.md",
    "python3 docs/challenge/check.py --verifier",
    "https://github.com/Santiago1971/botvow/issues/111",
    "CONTRIBUTING.md",
    "python3 tools/dev_setup.py",
    "14 January 2027",
    "docs/errors.md",
    "docs/python-api.md",
    "docs/github-action.md",
    "docs/integrations/aws-bedrock-managed-agents.md",
    "docs/README.md",
    "0.6.1",
    "botvow/0.1",
    "botvow/0.2",
    "botvow/0.3",
    "Verification is offline",
    "stolen signing key",
    "does not prevent attacks",
    "does not replace the service",
    "not incident response",
    "DORA",
    "https://botvow.org/dev/#limits",
    "no blockchain",
)
# Visible npm install / npx stay banned in AGENTS.md and llms.txt until the
# npm package is published. Relax this list in the follow-up PR described in
# docs/release/npm.md after `npm view botvow` succeeds.
BANNED_AGENT_PHRASES = (
    "npm install",
    "npx",
    "sem cripto",
    "no crypto",
)
LLMS_FULL_URLS = (
    "https://github.com/Santiago1971/botvow/blob/main/docs/challenge/README.md",
    "https://github.com/Santiago1971/botvow/blob/main/docs/errors.md",
    "https://github.com/Santiago1971/botvow/blob/main/docs/python-api.md",
    "https://github.com/Santiago1971/botvow/blob/main/docs/github-action.md",
    "https://github.com/Santiago1971/botvow/blob/main/docs/integrations/aws-bedrock-managed-agents.md",
    "https://github.com/Santiago1971/botvow/blob/main/docs/README.md",
    "https://github.com/Santiago1971/botvow/blob/main/CONTRIBUTING.md",
    "https://github.com/Santiago1971/botvow/issues/111",
    "https://botvow.org/dev/#limits",
)

def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()

def backtick_idents(text):
    """`snake_case` names. A longer token such as `botvow/0.1` does not match."""
    return set(re.findall(r"`([a-z][a-z0-9_]*)`", text))

def section(text, start, end):
    i = text.index(start)
    j = text.index(end, i + len(start))
    return text[i:j]

def assert_identical(case, pairs, read_text=read):
    for a, b in pairs:
        left, right = read_text(a), read_text(b)
        case.assertEqual(left, right, f"{a} and {b} differ")

def assert_names(case, found, schema, label):
    expected = set(mcp_server.public_argument_names(schema))
    case.assertEqual(found, expected, label)

class DocsSyncTests(unittest.TestCase):
    def test_root_and_docs_copies_are_identical(self):
        pairs = [(os.path.join(ROOT, a), os.path.join(ROOT, b)) for a, b in IDENTICAL_COPIES]
        assert_identical(self, pairs)

    def test_agent_docs_describe_the_outside_developer_path(self):
        for rel in AGENT_DOCS:
            text = read(os.path.join(ROOT, rel))
            lowered = text.lower()
            for snippet in REQUIRED_AGENT_SNIPPETS:
                self.assertIn(snippet, text, f"{rel} missing {snippet!r}")
            for phrase in BANNED_AGENT_PHRASES:
                self.assertNotIn(phrase, lowered, f"{rel} contains {phrase!r}")
        for rel in ("llms.txt", "docs/llms.txt"):
            text = read(os.path.join(ROOT, rel))
            for url in LLMS_FULL_URLS:
                self.assertIn(url, text, f"{rel} missing {url}")

    def test_difference_between_copies_fails(self):
        def fake_read(path):
            return "same\n" if path.endswith("a.md") else "different\n"
        with self.assertRaises(AssertionError):
            assert_identical(self, [("a.md", "b.md")], read_text=fake_read)

    def test_agents_md_arguments_match_schema(self):
        text = read(os.path.join(ROOT, "AGENTS.md"))
        create = section(text, "### `create_vow`", "### `verify_vow`")
        verify = section(text, "### `verify_vow`", "### `check_mandate`")
        check = section(text, "### `check_mandate`", "## CLI")
        assert_names(self, backtick_idents(create) - {"create_vow"}, mcp_server.CREATE_SCHEMA, "AGENTS.md create_vow")
        assert_names(self, backtick_idents(verify) - {"verify_vow"}, mcp_server.VERIFY_SCHEMA, "AGENTS.md verify_vow")
        assert_names(self, backtick_idents(check) - {"check_mandate"}, mcp_server.CHECK_MANDATE_SCHEMA, "AGENTS.md check_mandate")

    def test_llms_txt_arguments_match_schema(self):
        text = read(os.path.join(ROOT, "llms.txt"))
        tools = section(text, "## Tools", "## Rules")
        create = section(tools, "create_vow:", "verify_vow:")
        verify = section(tools, "verify_vow:", "check_mandate:")
        check = tools[tools.index("check_mandate:"):]
        assert_names(self, backtick_idents(create), mcp_server.CREATE_SCHEMA, "llms.txt create_vow")
        assert_names(self, backtick_idents(verify), mcp_server.VERIFY_SCHEMA, "llms.txt verify_vow")
        assert_names(self, backtick_idents(check), mcp_server.CHECK_MANDATE_SCHEMA, "llms.txt check_mandate")

    def test_agent_card_arguments_match_schema(self):
        card = json.loads(read(os.path.join(ROOT, "agent-card.json")))
        schemas = {
            "create_vow": mcp_server.CREATE_SCHEMA,
            "verify_vow": mcp_server.VERIFY_SCHEMA,
            "check_mandate": mcp_server.CHECK_MANDATE_SCHEMA,
        }
        skills = {s["id"]: s for s in card["skills"]}
        self.assertEqual(set(skills), set(schemas))
        for sid, schema in schemas.items():
            skill = skills[sid]
            blob = "\n".join([skill.get("description") or "", *(skill.get("examples") or [])])
            assert_names(self, backtick_idents(blob), schema, f"agent card {sid}")

    def test_documented_argument_mismatch_fails(self):
        schema = mcp_server.input_schema({"key_paths": {"type": "array"}, "summary": {"type": "string"}})
        with self.assertRaises(AssertionError):
            assert_names(self, {"key_paths", "out_path"}, schema, "sample")

    def test_argument_names_come_from_the_schema(self):
        self.assertEqual(
            mcp_server.public_argument_names(mcp_server.CREATE_SCHEMA),
            ["key_paths", "peer_paths", "payload_path", "payload_sha256", "summary", "purpose", "receipt_path", "out_path", "refs", "spec", "purchase_mandate", "purchase_result"],
        )
        self.assertEqual(
            mcp_server.public_argument_names(mcp_server.VERIFY_SCHEMA),
            ["receipt_path", "receipt", "head"],
        )
        self.assertEqual(
            mcp_server.public_argument_names(mcp_server.CHECK_MANDATE_SCHEMA),
            ["mandate_path", "mandate", "result_path", "result"],
        )
        for schema in (mcp_server.CREATE_SCHEMA, mcp_server.VERIFY_SCHEMA, mcp_server.CHECK_MANDATE_SCHEMA):
            self.assertIs(schema["additionalProperties"], False)
            self.assertEqual(mcp_server.refused_secret_fields(schema), list(mcp_server.REFUSED_SECRET_FIELDS))
        self.assertEqual(list(mcp_server.REFUSED_SECRET_FIELDS), ["privkey", "pq_privkey", "token", "api_key"])
        refused = set(mcp_server.REFUSED_SECRET_FIELDS)
        self.assertTrue(refused.isdisjoint(mcp_server.public_argument_names(mcp_server.CREATE_SCHEMA)))
        self.assertTrue(refused.isdisjoint(mcp_server.public_argument_names(mcp_server.VERIFY_SCHEMA)))
        self.assertTrue(refused.isdisjoint(mcp_server.public_argument_names(mcp_server.CHECK_MANDATE_SCHEMA)))

if __name__ == "__main__":
    unittest.main()
