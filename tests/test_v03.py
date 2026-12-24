# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""botvow/0.3: revoke, hash refs, and the check-ref command. Needs cryptography>=48."""
import copy, json, os, shutil, subprocess, sys, tempfile, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
import botvow as bv

HAS = bv.has_mldsa()

def chain(refs=None, bad_sha=False):
    a = bv.demo_hybrid("botvow-demo-v03-buyer")
    b = bv.demo_hybrid("botvow-demo-v03-shop")
    digest = bv.sha256_hex(b"fictional delivery bytes")
    content = bv.summary("Fictional mug handed over.")
    content["payload_sha256"] = digest
    if bad_sha:
        content["refs"] = [{"type": "ap2.intent_mandate", "sha256": "ABCD"}]
    elif refs is not None:
        content["refs"] = refs
    log = bv.build_chain(
        [(a, "Buyer Demo Bot (fictional)", "bot", "bot"), (b, "Shop Demo Bot (fictional)", "bot", "bot")],
        [("2026-12-08T10:00:00Z", "genesis", 0, None, None),
         ("2026-12-08T10:01:00Z", "proposal", 0, {"payload_sha256": digest}, [0]),
         ("2026-12-08T10:02:00Z", "agreement", 0, content, [0, 1]),
         ("2026-12-08T10:03:00Z", "seal", 1, {"entries": 3}, [0, 1])],
        "botvow/0.3 test chain (fictional)",
        spec=bv.SPEC_V3,
    )
    return log, a, b

def has(errs, text):
    return any(text in e for e in errs)

@unittest.skipUnless(HAS, "cryptography without ML-DSA: botvow/0.3 not testable here")
class V03Tests(unittest.TestCase):
    def test_revoke_as_last_entry_ok(self):
        log, a, _b = chain()
        self.assertEqual(bv.verify(log), [])
        self.assertTrue(all(e["spec"] == "botvow/0.3" for e in log))
        out = bv.revoke_vow({"kid": a.kid, "_priv": a}, log, ts="2026-12-08T11:00:00Z")
        self.assertEqual(bv.verify(out), [])
        self.assertEqual(out[-1]["type"], "revoke")
        self.assertEqual(out[-1]["content"]["revoked_kid"], a.kid)
        self.assertEqual(out[-1]["content"]["effect"], bv.REVOKE_EFFECT)
        algs = sorted(s["alg"] for s in out[-1]["signatures"])
        self.assertEqual(algs, ["Ed25519", "ML-DSA-87"])

    def test_later_entry_by_revoked_key_rejected(self):
        log, a, _b = chain()
        revoked = bv.revoke_vow({"kid": a.kid, "_priv": a}, log, ts="2026-12-08T11:00:00Z")
        prev = revoked[-1]
        later = bv.make_entry(
            prev["chain_id"], prev["seq"] + 1, prev["entry_hash"], "2026-12-08T09:00:00Z",
            "proposal", a.kid, {"payload_sha256": bv.sha256_hex(b"backdated")}, [a], bv.SPEC_V3,
        )
        errs = bv.verify(revoked + [later])
        self.assertTrue(has(errs, "signed by revoked key"), errs)
        self.assertTrue(has(errs, "only a revoke entry may follow a seal"), errs)

    def test_revoke_with_one_hybrid_signature_rejected(self):
        log, a, _b = chain()
        out = bv.revoke_vow({"kid": a.kid, "_priv": a}, log, ts="2026-12-08T11:00:00Z")
        out[-1]["signatures"] = [s for s in out[-1]["signatures"] if s["alg"] != "ML-DSA-87"]
        out[-1]["entry_hash"] = bv.entry_hash(out[-1])
        errs = bv.verify(out)
        self.assertTrue(has(errs, "only half of the hybrid signature (missing: ML-DSA-87)"), errs)

    def test_malformed_ref_sha256_rejected(self):
        log, _a, _b = chain(bad_sha=True)
        errs = bv.verify(log)
        self.assertTrue(has(errs, "sha256 must be 64 lowercase hex characters"), errs)

    def test_schema_accepts_a_valid_v03_log(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema not installed")
        log, _a, _b = chain(refs=[{"type": "otel.trace", "sha256": "ab" * 32}])
        self.assertEqual(bv.verify(log), [])
        schema = bv.load_json(os.path.join(HERE, "..", "schema", "record-0.3.schema.json"))
        for entry in log:
            jsonschema.validate(entry, schema)
        bad = copy.deepcopy(log[2])
        bad["content"]["refs"][0]["sha256"] = "ABCD"
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.validate(bad, schema)

    def test_ref_match_and_mismatch(self):
        payload = b"fictional mandate bytes, not an AP2 object\n"
        digest = bv.sha256_hex(payload)
        log, a, _b = chain(refs=[{"type": "ap2.intent_mandate", "sha256": digest, "id": "demo-1"}])
        self.assertEqual(bv.verify(log), [])
        self.assertEqual(bv.matching_refs(log, digest)[0]["type"], "ap2.intent_mandate")
        self.assertEqual(bv.matching_refs(log, bv.sha256_hex(b"other bytes")), [])

    def test_other_party_may_revoke_only_its_own_key(self):
        log, a, b = chain()
        out = bv.revoke_vow({"kid": a.kid, "_priv": a}, log, ts="2026-12-08T11:00:00Z")
        out = bv.revoke_vow({"kid": b.kid, "_priv": b}, out, ts="2026-12-08T11:05:00Z")
        self.assertEqual(bv.verify(out), [])
        self.assertEqual([e["content"]["revoked_kid"] for e in out if e["type"] == "revoke"], [a.kid, b.kid])

    def test_downgrade_to_v02_rejected(self):
        log, _a, _b = chain()
        for e in log:
            e["spec"] = "botvow/0.2"
        for i, e in enumerate(log):
            if i:
                e["prev_hash"] = log[i - 1]["entry_hash"]
            e["entry_hash"] = bv.entry_hash(e)
        errs = bv.verify(log)
        self.assertTrue(errs)
        self.assertTrue(has(errs, "INVALID"), errs)

    def test_v02_create_stays_v02(self):
        a = bv.demo_hybrid("botvow-demo-v03-stay-a")
        b = bv.demo_hybrid("botvow-demo-v03-stay-b")
        log = bv.build_chain(
            [(a, "A (fictional)", "bot", "bot"), (b, "B (fictional)", "bot", "bot")],
            [("2026-12-08T10:00:00Z", "genesis", 0, None, None),
             ("2026-12-08T10:01:00Z", "seal", 0, {"entries": 1}, [0, 1])],
            "stay 0.2",
        )
        self.assertEqual(log[0]["spec"], "botvow/0.2")
        self.assertEqual(bv.verify(log), [])

    def test_ed25519_only_cannot_be_v03(self):
        tmp = tempfile.mkdtemp(prefix="botvow-v03-")
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        bv.keygen("A (fictional)", os.path.join(tmp, "a.key.json"))
        bv.keygen("B (fictional)", os.path.join(tmp, "b.key.json"))
        ka = bv.load_party_file(os.path.join(tmp, "a.key.json"), need_private=True)
        kb = bv.load_party_file(os.path.join(tmp, "b.key.json"), need_private=True)
        with self.assertRaisesRegex(ValueError, "botvow/0.3 needs hybrid keys"):
            bv.create_vow([ka, kb], [], bv.sha256_hex(b"x"), "Fictional.", spec_name="botvow/0.3")

    def test_cli_revoke_and_check_ref(self):
        tmp = tempfile.mkdtemp(prefix="botvow-v03-cli-")
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        mandate = os.path.join(tmp, "mandate.json")
        with open(mandate, "w", encoding="utf-8") as fh:
            fh.write('{"fictional": true, "item": "Demo mug"}\n')
        other = os.path.join(tmp, "other.txt")
        with open(other, "w", encoding="utf-8") as fh:
            fh.write("not the mandate\n")
        py, tool = sys.executable, os.path.join(HERE, "..", "tools", "botvow.py")
        run = lambda *a: subprocess.run([py, tool, *a], capture_output=True, text=True)
        self.assertEqual(run("keygen", "--pq", "--name", "Buyer (fictional)", "--out", os.path.join(tmp, "a.key.json")).returncode, 0)
        self.assertEqual(run("keygen", "--pq", "--name", "Shop (fictional)", "--out", os.path.join(tmp, "b.key.json")).returncode, 0)
        created = run(
            "create", "--spec", "botvow/0.3",
            "--key", os.path.join(tmp, "a.key.json"), "--key", os.path.join(tmp, "b.key.json"),
            "--payload", mandate, "--summary", "Fictional mug delivered.",
            "--ref", "type=ap2.intent_mandate,file=" + mandate + ",id=demo-1",
            "--out", os.path.join(tmp, "r.json"),
        )
        self.assertEqual(created.returncode, 0, created.stdout + created.stderr)
        log = bv.load_json(os.path.join(tmp, "r.json"))
        self.assertEqual(log[0]["spec"], "botvow/0.3")
        self.assertNotIn("privkey", json.dumps(log))
        agreement = next(e for e in log if e["type"] == "agreement")
        self.assertEqual(agreement["content"]["refs"][0]["sha256"], bv.payload_sha256_from(path=mandate))
        matched = run("check-ref", os.path.join(tmp, "r.json"), mandate)
        self.assertEqual(matched.returncode, 0, matched.stdout + matched.stderr)
        self.assertIn("match entry", matched.stdout)
        self.assertIn("ap2.intent_mandate", matched.stdout)
        missed = run("check-ref", os.path.join(tmp, "r.json"), other)
        self.assertEqual(missed.returncode, 1)
        self.assertIn("no ref matches", missed.stdout)
        revoked = run("revoke", "--key", os.path.join(tmp, "a.key.json"), "--in", os.path.join(tmp, "r.json"), "--out", os.path.join(tmp, "r.json"))
        self.assertEqual(revoked.returncode, 0, revoked.stdout + revoked.stderr)
        self.assertIn("VERIFY OK", revoked.stdout)
        verified = run("verify", os.path.join(tmp, "r.json"))
        self.assertEqual(verified.returncode, 0, verified.stdout)
        self.assertIn("revocation seq", verified.stdout)
        self.assertIn("ref seq", verified.stdout)

    def test_mcp_refs_and_revocation_report(self):
        import mcp_server as m
        tmp = tempfile.mkdtemp(prefix="botvow-v03-mcp-")
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        payload = os.path.join(tmp, "note.txt")
        with open(payload, "w", encoding="utf-8") as fh:
            fh.write("fictional note\n")
        bv.keygen("A (fictional)", os.path.join(tmp, "a.key.json"), pq=True)
        bv.keygen("B (fictional)", os.path.join(tmp, "b.key.json"), pq=True)
        digest = bv.sha256_hex(b"referenced mandate bytes")
        created = m.call_create_vow({
            "key_paths": [os.path.join(tmp, "a.key.json"), os.path.join(tmp, "b.key.json")],
            "payload_path": payload,
            "summary": "Fictional delivery.",
            "spec": "botvow/0.3",
            "refs": [{"type": "verifiable_intent.credential", "sha256": digest, "vct": "demo"}],
            "out_path": os.path.join(tmp, "r.json"),
        })
        self.assertIn("VERIFY OK", created["content"][0]["text"])
        self.assertEqual(created["structuredContent"]["refs"][0]["type"], "verifiable_intent.credential")
        self.assertEqual(created["structuredContent"]["revocations"], [])
        log = bv.load_json(os.path.join(tmp, "r.json"))
        key = bv.load_party_file(os.path.join(tmp, "a.key.json"), need_private=True)
        bv.write_json(os.path.join(tmp, "r.json"), bv.revoke_vow(key, log, ts="2026-12-08T12:00:00Z"))
        verified = m.call_verify_vow({"receipt_path": os.path.join(tmp, "r.json")})
        text = verified["content"][0]["text"]
        self.assertIn("VERIFY OK", text)
        self.assertIn("revocation seq", text)
        self.assertEqual(len(verified["structuredContent"]["revocations"]), 1)
        self.assertEqual(verified["structuredContent"]["refs"][0]["sha256"], digest)
        self.assertNotIn("privkey", json.dumps(verified))

    def test_truncated_before_revoke_reports_coverage_without_head(self):
        path = os.path.join(HERE, "..", "conformance", "vectors", "v03-truncated-before-revoke-no-head.json")
        log = bv.load_json(path)
        self.assertEqual(bv.verify(log), [])
        result = bv.verify_result(log)
        self.assertTrue(result["ok"])
        self.assertEqual(result["valid_through_seq"], 3)
        self.assertEqual(result["as_of_ts"], "2026-12-20T10:03:00Z")
        self.assertEqual(result["head_hash"], "a8ea4671710531a350ab2a9c8d15af8c00d4f29407fbb0a18992b3d81d8b1e06")
        self.assertEqual(result["head"], result["head_hash"])
        self.assertEqual(result["revocations"], [])
        tool = os.path.join(HERE, "..", "tools", "botvow.py")
        cli = subprocess.run([sys.executable, tool, "verify", path], capture_output=True, text=True)
        self.assertEqual(cli.returncode, 0, cli.stdout + cli.stderr)
        self.assertIn("VERIFY OK", cli.stdout)
        self.assertIn("valid through seq 3 (as of 2026-12-20T10:03:00Z, head a8ea4671)", cli.stdout)
        self.assertIn("revocations: none", cli.stdout)
        as_json = subprocess.run([sys.executable, tool, "verify", path, "--json"], capture_output=True, text=True)
        self.assertEqual(as_json.returncode, 0, as_json.stdout + as_json.stderr)
        payload = json.loads(as_json.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["valid_through_seq"], 3)
        self.assertEqual(payload["as_of_ts"], "2026-12-20T10:03:00Z")
        self.assertEqual(payload["head_hash"], result["head_hash"])
        self.assertEqual(payload["revocations"], [])
        import mcp_server as m
        verified = m.call_verify_vow({"receipt_path": path})
        text = verified["content"][0]["text"]
        structured = verified["structuredContent"]
        self.assertIn("VERIFY OK", text)
        self.assertIn("valid through seq 3 (as of 2026-12-20T10:03:00Z, head a8ea4671)", text)
        self.assertEqual(structured["valid_through_seq"], 3)
        self.assertEqual(structured["as_of_ts"], "2026-12-20T10:03:00Z")
        self.assertEqual(structured["head_hash"], result["head_hash"])
        self.assertEqual(structured["head"], result["head"])
        self.assertEqual(structured["revocations"], [])


if __name__ == "__main__":
    unittest.main()
