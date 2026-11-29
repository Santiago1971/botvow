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

if __name__ == "__main__":
    unittest.main()
