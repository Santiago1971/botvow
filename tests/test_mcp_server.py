# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Stdio MCP server: tools/list, create_vow, verify_vow, check_mandate."""
import copy
import io, json, os, shutil, subprocess, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import botvow as bv
import mcp_server

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
VECTORS = os.path.join(ROOT, "conformance", "vectors")
EXAMPLE = os.path.join(ROOT, "examples", "agent-purchase-mandate")
MCP_SERVER = os.path.join(ROOT, "tools", "mcp_server.py")
TOOL_NAMES = {"create_vow", "verify_vow", "check_mandate"}
HAS = bv.has_mldsa()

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
        self.assertEqual(names, TOOL_NAMES)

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
        for schema in (mcp_server.CREATE_SCHEMA, mcp_server.VERIFY_SCHEMA, mcp_server.CHECK_MANDATE_SCHEMA):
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
        samples = {
            id(mcp_server.CREATE_SCHEMA): {"key_paths": ["x"]},
            id(mcp_server.VERIFY_SCHEMA): {"head": "ab"},
            id(mcp_server.CHECK_MANDATE_SCHEMA): {"mandate_path": "mandate.json"},
        }
        for schema in (mcp_server.CREATE_SCHEMA, mcp_server.VERIFY_SCHEMA, mcp_server.CHECK_MANDATE_SCHEMA):
            jsonschema.validate(samples[id(schema)], schema)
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
        self.assertEqual(names, TOOL_NAMES)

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
        self.assertEqual(names, TOOL_NAMES)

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
            self.assertEqual(names, TOOL_NAMES)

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
        self.assertEqual(names, TOOL_NAMES)


def vector(*names):
    return [os.path.join(VECTORS, name) for name in names]


def call(name, arguments):
    return rpc("tools/call", {"name": name, "arguments": arguments})["result"]


def text_of(result):
    return result["content"][0]["text"]


@unittest.skipUnless(HAS, "cryptography without ML-DSA: botvow/0.3 not testable here")
class McpMandateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="botvow-mcp-mandate-")
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))

    def test_check_mandate_valid_in_bounds_purchase(self):
        mandate, result = vector("mandate-valid.json", "mandate-result-valid.json")
        checked = call("check_mandate", {"mandate_path": mandate, "result_path": result})
        self.assertFalse(checked.get("isError"))
        self.assertIn("MANDATE OK", text_of(checked))
        self.assertTrue(checked["structuredContent"]["ok"])
        self.assertEqual(checked["structuredContent"]["status"], "MANDATE OK")
        self.assertEqual(checked["structuredContent"]["errors"], [])
        as_json = call("check_mandate", {
            "mandate": bv.load_json(mandate),
            "result": json.dumps(bv.load_json(result)),
        })
        self.assertIn("MANDATE OK", text_of(as_json))

    def test_check_mandate_over_limit_amount(self):
        mandate, result = vector("mandate-over-limit.json", "mandate-result-over-limit.json")
        checked = call("check_mandate", {"mandate_path": mandate, "result_path": result})
        self.assertFalse(checked.get("isError"))
        self.assertIn("REJECTED", text_of(checked))
        self.assertIn("amount_minor 6000 is greater than max_amount_minor 5000", text_of(checked))
        self.assertFalse(checked["structuredContent"]["ok"])

    def test_check_mandate_float_amount_rejected(self):
        mandate, result = vector("mandate-float-amount.json", "mandate-result-float-amount.json")
        checked = call("check_mandate", {"mandate_path": mandate, "result_path": result})
        self.assertIn("REJECTED", text_of(checked))
        self.assertIn("floats are rejected", text_of(checked))

    def test_check_mandate_disallowed_merchant(self):
        mandate, result = vector("mandate-disallowed-merchant.json", "mandate-result-disallowed-merchant.json")
        checked = call("check_mandate", {"mandate_path": mandate, "result_path": result})
        self.assertIn("merchant 'other.example' is not in merchant_allowlist", text_of(checked))

    def test_check_mandate_disallowed_mcc(self):
        mandate, result = vector("mandate-disallowed-mcc.json", "mandate-result-disallowed-mcc.json")
        checked = call("check_mandate", {"mandate_path": mandate, "result_path": result})
        self.assertIn("mcc '5411' is not in mcc_allowlist", text_of(checked))

    def test_check_mandate_outside_time_window(self):
        mandate, result = vector("mandate-outside-window.json", "mandate-result-outside-window.json")
        checked = call("check_mandate", {"mandate_path": mandate, "result_path": result})
        self.assertIn("is after expires 2026-12-31T23:59:59Z", text_of(checked))

    def test_check_mandate_cancelled_mandate(self):
        cancelled = os.path.join(EXAMPLE, "cancelled.json")
        checked = call("check_mandate", {"mandate_path": cancelled})
        self.assertIn("REJECTED", text_of(checked))
        self.assertIn("cancelled", text_of(checked))

    def test_check_mandate_revoked_key_later_entry(self):
        owner = os.path.join(self.tmp, "owner.key.json")
        buyer = os.path.join(self.tmp, "buyer.key.json")
        bv.keygen("Owner Demo (fictional)", owner, kind="bot", pq=True)
        bv.keygen("Buyer Demo Bot (fictional)", buyer, kind="agent", pq=True)
        mandate_path = os.path.join(self.tmp, "mandate.json")
        result_path = os.path.join(self.tmp, "result.json")
        created = self._create_mandate_and_result(owner, buyer, mandate_path, result_path, amount=2400)
        self.assertIn("VERIFY OK", text_of(created["mandate"]))
        rec = bv.load_party_file(owner, need_private=True)
        log = bv.load_json(result_path)
        revoked = bv.revoke_vow(rec, log, ts="2026-12-17T18:00:00Z")
        prev = revoked[-1]
        later = bv.make_entry(
            prev["chain_id"], prev["seq"] + 1, prev["entry_hash"], "2026-12-17T18:05:00Z",
            "proposal", rec["kid"], {"payload_sha256": "55" * 32}, [rec["_priv"]], bv.SPEC_V3,
        )
        bad_path = os.path.join(self.tmp, "revoked-later.json")
        bv.write_json(bad_path, revoked + [later])
        checked = call("check_mandate", {"mandate_path": mandate_path, "result_path": bad_path})
        self.assertIn("REJECTED", text_of(checked))
        self.assertIn("signed by revoked key", text_of(checked))

    def test_check_mandate_tampered_receipt(self):
        mandate, result = vector("mandate-valid.json", "mandate-result-valid.json")
        tampered = copy.deepcopy(bv.load_json(result))
        agreement = next(e for e in tampered if e["type"] == "agreement")
        agreement["content"]["purchase_result"]["amount_minor"] = 1
        path = os.path.join(self.tmp, "tampered.json")
        bv.write_json(path, tampered)
        checked = call("check_mandate", {"mandate_path": mandate, "result_path": path})
        self.assertIn("REJECTED", text_of(checked))
        self.assertIn("entry_hash does not match content", text_of(checked))

    def test_check_mandate_refuses_secret_like_arguments(self):
        mandate, result = vector("mandate-valid.json", "mandate-result-valid.json")
        for field in ("privkey", "pq_privkey", "token", "api_key"):
            refused = call("check_mandate", {
                "mandate_path": mandate,
                "result_path": result,
                field: "not-a-real-secret",
            })
            self.assertTrue(refused.get("isError"), field)
            self.assertIn("private keys", text_of(refused).lower())
        pan = call("check_mandate", {
            "mandate": [{"content": {"pan": "not-a-real-number"}}],
        })
        self.assertTrue(pan.get("isError"))
        self.assertIn("payment secrets", text_of(pan).lower())

    def test_create_vow_without_mandate_fields_is_unchanged(self):
        a = os.path.join(self.tmp, "a.key.json")
        b = os.path.join(self.tmp, "b.key.json")
        bv.keygen("Inspector Demo Bot (fictional)", a)
        bv.keygen("Client Demo Bot (fictional)", b)
        payload = os.path.join(self.tmp, "report.txt")
        with open(payload, "w", encoding="utf-8") as fh:
            fh.write("Fictional inspection report.\n")
        out = os.path.join(self.tmp, "receipt.json")
        created = call("create_vow", {
            "key_paths": [a, b],
            "payload_path": payload,
            "summary": "Inspector Demo Bot delivered the inspection report to Client Demo Bot.",
            "out_path": out,
        })
        self.assertFalse(created.get("isError"))
        self.assertIn("VERIFY OK", text_of(created))
        receipt = bv.load_json(out)
        self.assertEqual([e["type"] for e in receipt], ["genesis", "proposal", "agreement", "seal"])
        self.assertNotIn("purchase_mandate", receipt[2]["content"])
        self.assertNotIn("purchase_result", receipt[2]["content"])
        self.assertNotIn("privkey", json.dumps(created))

    def test_create_vow_writes_mandate_and_purchase_result(self):
        owner = os.path.join(self.tmp, "owner.key.json")
        buyer = os.path.join(self.tmp, "buyer.key.json")
        bv.keygen("Owner Demo (fictional)", owner, kind="bot", pq=True)
        bv.keygen("Buyer Demo Bot (fictional)", buyer, kind="agent", pq=True)
        mandate_path = os.path.join(self.tmp, "mandate.json")
        result_path = os.path.join(self.tmp, "result.json")
        created = self._create_mandate_and_result(owner, buyer, mandate_path, result_path, amount=2400)
        self.assertIn("VERIFY OK", text_of(created["mandate"]))
        self.assertIn("VERIFY OK", text_of(created["result"]))
        mandate = bv.load_json(mandate_path)
        result = bv.load_json(result_path)
        self.assertEqual(mandate[0]["spec"], "botvow/0.3")
        agreement = next(e for e in mandate if e["type"] == "agreement")
        self.assertEqual(agreement["content"]["purchase_mandate"]["max_amount_minor"], 5000)
        self.assertNotIn("privkey", json.dumps(mandate))
        checked = call("check_mandate", {"mandate_path": mandate_path, "result_path": result_path})
        self.assertIn("MANDATE OK", text_of(checked))
        over_path = os.path.join(self.tmp, "over.json")
        over = self._create_result(buyer, owner, mandate, over_path, amount=6000)
        self.assertIn("VERIFY OK", text_of(over))
        rejected = call("check_mandate", {"mandate_path": mandate_path, "result_path": over_path})
        self.assertIn("amount_minor 6000 is greater than max_amount_minor 5000", text_of(rejected))

    def test_create_vow_refuses_float_amount_and_pan(self):
        owner = os.path.join(self.tmp, "owner.key.json")
        buyer = os.path.join(self.tmp, "buyer.key.json")
        bv.keygen("Owner Demo (fictional)", owner, kind="bot", pq=True)
        bv.keygen("Buyer Demo Bot (fictional)", buyer, kind="agent", pq=True)
        payload = os.path.join(self.tmp, "mandate-bytes.json")
        with open(payload, "w", encoding="utf-8") as fh:
            fh.write("{}\n")
        inst = "ab" * 32
        mandate = {
            "profile": bv.PURCHASE_MANDATE_PROFILE,
            "mandate_id": "pm-mcp-0001",
            "max_amount_minor": 5000.5,
            "currency": "EUR",
            "merchant_allowlist": ["corner-shop.example"],
            "mcc_allowlist": ["5945"],
            "not_before": "2026-12-01T00:00:00Z",
            "expires": "2026-12-31T23:59:59Z",
            "purpose": "one fictional ceramic mug",
            "payment_instrument": {"provider": "stripe", "kind": "shared_payment_token", "ref_sha256": inst},
            "max_purchases": 1,
        }
        refused = call("create_vow", {
            "key_paths": [owner, buyer],
            "payload_path": payload,
            "summary": "Fictional mandate.",
            "spec": "botvow/0.3",
            "purchase_mandate": mandate,
            "refs": [
                {"type": "botvow.purchase_mandate", "file": payload, "id": "pm-mcp-0001"},
                {"type": "stripe.shared_payment_token", "sha256": inst},
            ],
        })
        self.assertTrue(refused.get("isError"))
        self.assertIn("integer", text_of(refused).lower())
        pan = call("create_vow", {
            "key_paths": [owner, buyer],
            "payload_path": payload,
            "summary": "Fictional mandate.",
            "spec": "botvow/0.3",
            "purchase_mandate": dict(mandate, max_amount_minor=5000, pan="not-a-real-number"),
            "refs": [
                {"type": "botvow.purchase_mandate", "file": payload, "id": "pm-mcp-0001"},
                {"type": "stripe.shared_payment_token", "sha256": inst},
            ],
        })
        self.assertTrue(pan.get("isError"))
        self.assertIn("payment secrets", text_of(pan).lower())

    def test_stdio_check_mandate_roundtrip(self):
        mandate, result = vector("mandate-valid.json", "mandate-result-valid.json")
        over = vector("mandate-result-over-limit.json")[0]
        over_mandate = vector("mandate-over-limit.json")[0]
        proc = subprocess.Popen(
            [sys.executable, MCP_SERVER],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=ROOT,
        )
        def _stop():
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    stream.close()
        self.addCleanup(_stop)

        def send(payload):
            proc.stdin.write((json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8"))
            proc.stdin.flush()
            line = proc.stdout.readline()
            if not line:
                proc.kill()
                err = proc.stderr.read().decode("utf-8", errors="replace")
                self.fail(err or "MCP server closed stdout")
            return json.loads(line.decode("utf-8"))

        init = send({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}},
        })
        self.assertEqual(init["result"]["serverInfo"]["name"], "botvow")
        proc.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        proc.stdin.flush()
        listed = send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = {tool["name"] for tool in listed["result"]["tools"]}
        self.assertEqual(names, TOOL_NAMES)
        ok = send({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "check_mandate", "arguments": {"mandate_path": mandate, "result_path": result}},
        })
        self.assertIn("MANDATE OK", ok["result"]["content"][0]["text"])
        bad = send({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "check_mandate", "arguments": {"mandate_path": over_mandate, "result_path": over}},
        })
        self.assertIn("REJECTED", bad["result"]["content"][0]["text"])
        self.assertIn("amount_minor 6000 is greater than max_amount_minor 5000", bad["result"]["content"][0]["text"])
        proc.stdin.close()
        proc.wait(timeout=5)

    def _mandate_object(self, inst):
        return {
            "profile": bv.PURCHASE_MANDATE_PROFILE,
            "mandate_id": "pm-mcp-0001",
            "max_amount_minor": 5000,
            "currency": "EUR",
            "merchant_allowlist": ["corner-shop.example"],
            "mcc_allowlist": ["5945"],
            "not_before": "2026-12-01T00:00:00Z",
            "expires": "2026-12-31T23:59:59Z",
            "purpose": "one fictional ceramic mug",
            "payment_instrument": {"provider": "stripe", "kind": "shared_payment_token", "ref_sha256": inst},
            "max_purchases": 1,
        }

    def _create_mandate_and_result(self, owner, buyer, mandate_path, result_path, amount):
        payload = os.path.join(self.tmp, "purchase-mandate.json")
        inst = bv.sha256_hex(b"botvow-test-salt:spt_fictional_mcp_0001")
        bv.write_json(payload, self._mandate_object(inst))
        mandate_created = call("create_vow", {
            "key_paths": [owner, buyer],
            "payload_path": payload,
            "summary": "Owner Demo (fictional) authorises Buyer Demo Bot (fictional) to buy one fictional mug.",
            "purpose": "purchase-mandate",
            "spec": "botvow/0.3",
            "purchase_mandate": self._mandate_object(inst),
            "refs": [
                {"type": "botvow.purchase_mandate", "file": payload, "id": "pm-mcp-0001", "media_type": "application/json"},
                {"type": "stripe.shared_payment_token", "sha256": inst},
            ],
            "out_path": mandate_path,
        })
        mandate = bv.load_json(mandate_path)
        result_created = self._create_result(buyer, owner, mandate, result_path, amount)
        return {"mandate": mandate_created, "result": result_created}

    def _create_result(self, buyer, owner, mandate, out_path, amount):
        receipt_file = os.path.join(self.tmp, f"payment-receipt-{amount}.txt")
        with open(receipt_file, "w", encoding="utf-8") as fh:
            fh.write(f"Fictional payment receipt amount_minor {amount}\n")
        entry_hash = next(e["entry_hash"] for e in mandate if e["type"] == "agreement")
        body = {
            "profile": bv.PURCHASE_RESULT_PROFILE,
            "mandate_id": "pm-mcp-0001",
            "mandate_entry_hash": entry_hash,
            "merchant": "corner-shop.example",
            "mcc": "5945",
            "amount_minor": amount,
            "currency": "EUR",
            "status": "captured",
            "purchased_at": "2026-12-17T15:04:00Z",
        }
        return call("create_vow", {
            "key_paths": [buyer, owner],
            "payload_path": receipt_file,
            "summary": f"Buyer Demo Bot (fictional) records a captured purchase of {amount} EUR cents.",
            "purpose": "purchase-result",
            "spec": "botvow/0.3",
            "purchase_result": body,
            "refs": [
                {"type": "botvow.purchase_mandate", "sha256": entry_hash, "id": "pm-mcp-0001"},
                {"type": "payment.receipt", "file": receipt_file, "media_type": "text/plain"},
            ],
            "out_path": out_path,
        })


if __name__ == "__main__":
    unittest.main()
