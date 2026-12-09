# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Stdio MCP server: tools/list, create_vow, verify_vow."""
import io, json, os, shutil, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import botvow as bv
import mcp_server

def rpc(method, params=None, mid=1):
    msg = {"jsonrpc": "2.0", "id": mid, "method": method}
    if params is not None:
        msg["params"] = params
    return mcp_server.handle(msg)

class McpServerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="botvow-mcp-")
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.payload = os.path.join(self.tmp, "report.txt")
        with open(self.payload, "w", encoding="utf-8") as f:
            f.write("Fictional inspection report.\n")
        self.a = os.path.join(self.tmp, "a.key.json")
        self.b = os.path.join(self.tmp, "b.key.json")
        bv.keygen("Inspector Demo Bot (fictional)", self.a)
        bv.keygen("Client Demo Bot (fictional)", self.b)

    def test_initialize_and_list_tools(self):
        init = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "botvow")
        names = {t["name"] for t in rpc("tools/list")["result"]["tools"]}
        self.assertEqual(names, {"create_vow", "verify_vow"})

    def test_create_and_verify_tools(self):
        out = os.path.join(self.tmp, "receipt.json")
        created = rpc("tools/call", {"name": "create_vow", "arguments": {
            "key_paths": [self.a, self.b],
            "payload_path": self.payload,
            "summary": "Inspector Demo Bot delivered the inspection report to Client Demo Bot.",
            "out_path": out,
        }})["result"]
        self.assertFalse(created.get("isError"))
        self.assertIn("VERIFY OK", created["content"][0]["text"])
        self.assertNotIn("privkey", json.dumps(created))
        verified = rpc("tools/call", {"name": "verify_vow", "arguments": {"receipt_path": out}})["result"]
        self.assertFalse(verified.get("isError"))
        self.assertIn("VERIFY OK", verified["content"][0]["text"])

    def test_refuses_private_key_argument(self):
        rec = bv.load_json(self.a)
        result = rpc("tools/call", {"name": "create_vow", "arguments": {
            "key_paths": [self.a],
            "privkey": rec["privkey"],
        }})["result"]
        self.assertTrue(result.get("isError"))
        self.assertIn("private keys", result["content"][0]["text"].lower())

    def test_schema_rejects_extra_properties_and_secret_fields(self):
        for schema in (mcp_server.CREATE_SCHEMA, mcp_server.VERIFY_SCHEMA):
            self.assertIs(schema["additionalProperties"], False)
            self.assertEqual(mcp_server.refused_secret_fields(schema), list(mcp_server.REFUSED_SECRET_FIELDS))
        extra = rpc("tools/call", {"name": "create_vow", "arguments": {
            "key_paths": [self.a],
            "not_a_field": 1,
        }})["result"]
        self.assertTrue(extra.get("isError"))
        self.assertIn("unexpected", extra["content"][0]["text"].lower())
        for field in ("privkey", "pq_privkey", "token", "api_key"):
            result = rpc("tools/call", {"name": "verify_vow", "arguments": {
                "receipt_path": os.path.join(self.tmp, "missing.json"),
                field: "not-a-real-secret",
            }})["result"]
            self.assertTrue(result.get("isError"), field)
            self.assertIn("private keys", result["content"][0]["text"].lower())
        # Nested secret field: the key is refused, a different key that only contains the letters is not.
        nested = rpc("tools/call", {"name": "verify_vow", "arguments": {
            "receipt": [{"content": {"token": "not-a-real-secret"}}],
        }})["result"]
        self.assertTrue(nested.get("isError"))
        self.assertIn("private keys", nested["content"][0]["text"].lower())
        lookalike = mcp_server._enforce_tool_arguments(
            {"receipt": [{"content": {"my_api_key_note": "the word api_key is only text"}}]},
            mcp_server.VERIFY_SCHEMA,
        )
        self.assertIsNone(lookalike)
        # Values may contain the words. _refuse_secrets and the schema look at keys.
        mcp_server._enforce_tool_arguments(
            {"key_paths": [self.a], "summary": "do not send a token or an api_key or the letters privkey"},
            mcp_server.CREATE_SCHEMA,
        )

    def test_jsonschema_rejects_the_same_violations(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema not installed")
        for schema in (mcp_server.CREATE_SCHEMA, mcp_server.VERIFY_SCHEMA):
            jsonschema.validate({"key_paths": ["x"]} if "key_paths" in schema["properties"] else {"head": "ab"}, schema)
            for field in ("privkey", "pq_privkey", "token", "api_key", "extra_field"):
                with self.assertRaises(jsonschema.ValidationError, msg=field):
                    jsonschema.validate({field: "not-a-real-secret"}, schema)

    def test_framing_roundtrip(self):
        req = {"jsonrpc": "2.0", "id": 7, "method": "tools/list"}
        body = json.dumps(req).encode("utf-8")
        framed = f"Content-Length: {len(body)}\r\n\r\n".encode("utf-8") + body
        stdin = io.BytesIO(framed)
        stdout = io.BytesIO()
        mcp_server.serve(stdin, stdout)
        raw = stdout.getvalue()
        self.assertTrue(raw.startswith(b"Content-Length:"))
        length = int(raw.split(b"\r\n")[0].split(b":")[1])
        payload = json.loads(raw.split(b"\r\n\r\n", 1)[1][:length])
        names = {t["name"] for t in payload["result"]["tools"]}
        self.assertEqual(names, {"create_vow", "verify_vow"})

    def test_newline_delimited_framing_roundtrip(self):
        # Official MCP stdio transport (2025-06-18): one JSON-RPC message per line.
        req = {"jsonrpc": "2.0", "id": 7, "method": "tools/list"}
        stdin = io.BytesIO(json.dumps(req).encode("utf-8") + b"\n")
        stdout = io.BytesIO()
        mcp_server.serve(stdin, stdout)
        raw = stdout.getvalue()
        self.assertFalse(raw.startswith(b"Content-Length:"))
        self.assertTrue(raw.endswith(b"\n"))
        self.assertNotIn(b"\n", raw[:-1])
        payload = json.loads(raw.decode("utf-8"))
        names = {tool["name"] for tool in payload["result"]["tools"]}
        self.assertEqual(names, {"create_vow", "verify_vow"})

    def test_isolated_empty_line_is_ignored_ndjson(self):
        # A lone blank line must not be read as an LSP header and must not stop the server.
        listed = {"jsonrpc": "2.0", "id": 7, "method": "tools/list"}
        later = {"jsonrpc": "2.0", "id": 8, "method": "tools/list"}
        stdin = io.BytesIO(
            b"\n\r\n"
            + json.dumps(listed).encode("utf-8") + b"\n"
            + b"\n"
            + json.dumps(later).encode("utf-8") + b"\n"
        )
        stdout = io.BytesIO()
        mcp_server.serve(stdin, stdout)
        lines = [ln for ln in stdout.getvalue().decode("utf-8").split("\n") if ln]
        self.assertEqual(len(lines), 2)
        ids = [json.loads(ln)["id"] for ln in lines]
        self.assertEqual(ids, [7, 8])
        for ln in lines:
            names = {tool["name"] for tool in json.loads(ln)["result"]["tools"]}
            self.assertEqual(names, {"create_vow", "verify_vow"})

    def test_isolated_empty_line_is_ignored_lsp(self):
        req = {"jsonrpc": "2.0", "id": 7, "method": "tools/list"}
        body = json.dumps(req).encode("utf-8")
        framed = b"\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode("utf-8") + body
        stdin = io.BytesIO(framed)
        stdout = io.BytesIO()
        mcp_server.serve(stdin, stdout)
        raw = stdout.getvalue()
        self.assertTrue(raw.startswith(b"Content-Length:"))
        length = int(raw.split(b"\r\n")[0].split(b":")[1])
        payload = json.loads(raw.split(b"\r\n\r\n", 1)[1][:length])
        names = {t["name"] for t in payload["result"]["tools"]}
        self.assertEqual(names, {"create_vow", "verify_vow"})

if __name__ == "__main__":
    unittest.main()
