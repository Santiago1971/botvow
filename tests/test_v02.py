# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""botvow/0.2 (hybrid Ed25519 + ML-DSA-87) tests. Needs cryptography>=48 with ML-DSA; skipped otherwise."""
import base64, copy, json, os, shutil, subprocess, sys, tempfile, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
import botvow as bv

HAS = bv.has_mldsa()
if not HAS:
    print("\n[test_v02] SKIPPED: this Python's 'cryptography' has no ML-DSA (needs >=48). "
          "botvow/0.2 was NOT tested in this run.", file=sys.stderr)

def v2_log():
    a, b = bv.demo_hybrid("botvow-demo-v02-restaurant-bot"), bv.demo_hybrid("botvow-demo-v02-supplier-bot")
    log = bv.build_chain(
        [(a, "Restaurant Demo Bot (fictional)", "bot", "bot"), (b, "Supplier Demo Bot (fictional)", "bot", "bot")],
        [("2026-12-03T10:00:00Z", "genesis", 0, None, None),
         ("2026-12-03T10:01:00Z", "proposal", 0, {"payload_sha256": bv.sha256_hex(b"fictional order")}, [0]),
         ("2026-12-03T10:02:00Z", "agreement", 1, bv.summary("Fictional delivery on Friday."), [0, 1]),
         ("2026-12-03T10:03:00Z", "seal", 0, {"entries": 3}, [0, 1])],
        "botvow/0.2 test chain (fictional)")
    return log, a, b

def relink(log, start=0):
    """Attacker helper: recompute entry_hash and prev_hash from `start` on (does NOT re-sign)."""
    for i in range(start, len(log)):
        if i > 0: log[i]["prev_hash"] = log[i - 1]["entry_hash"]
        log[i]["entry_hash"] = bv.entry_hash(log[i])
    return log

def flip(sig_b64):
    raw = bytearray(bv.ub64u(sig_b64)); raw[0] ^= 1
    return bv.b64u(bytes(raw))

def has(errs, text):
    return any(text in e for e in errs)

@unittest.skipUnless(HAS, "cryptography without ML-DSA: botvow/0.2 not testable here")
class V02Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.log, cls.a, cls.b = v2_log()

    def t(self): return copy.deepcopy(self.log)

    def test_private_key_field_rejected_on_hybrid_receipt(self):
        t = self.t()
        t[2]["content"]["meta"] = {"note": {"pq_privkey": "not-a-real-key"}}
        errs = bv.verify(t)
        self.assertTrue(has(errs, "private key field") and has(errs, "pq_privkey"), errs)
        self.assertFalse(any("not-a-real-key" in e for e in errs))
        direct = bv.verify_v2(t)
        self.assertTrue(has(direct, "private key field"), direct)

    def test_valid_hybrid_receipt(self):
        self.assertEqual(bv.verify(self.log), [])
        self.assertEqual(bv.verify(self.log, self.log[-1]["entry_hash"]), [])
        g = self.log[0]
        self.assertEqual(g["spec"], "botvow/0.2")
        for p in g["content"]["parties"]:
            self.assertRegex(p["kid"], r"^bv2:[0-9a-f]{32}$")
            self.assertEqual(p["pq_alg"], "ML-DSA-87")
            self.assertEqual(len(bv.ub64u(p["pq_pubkey"])), 2592)
        algs = [(s["kid"], s["alg"]) for s in self.log[2]["signatures"]]
        self.assertEqual(sorted(algs), sorted([(self.a.kid, "Ed25519"), (self.a.kid, "ML-DSA-87"), (self.b.kid, "Ed25519"), (self.b.kid, "ML-DSA-87")]))
        self.assertEqual(len(bv.ub64u(self.log[2]["signatures"][1]["sig"])), 4627)

    def test_pq_signature_removed(self):
        t = self.t(); t[2]["signatures"] = [s for s in t[2]["signatures"] if not (s["kid"] == self.b.kid and s["alg"] == "ML-DSA-87")]
        relink(t, 2); errs = bv.verify(t)
        self.assertTrue(has(errs, "only half of the hybrid signature (missing: ML-DSA-87)"), errs)
        self.assertTrue(has(errs, "needs signatures of ALL parties"), errs)

    def test_all_pq_signatures_removed(self):
        t = self.t()
        for e in t: e["signatures"] = [s for s in e["signatures"] if s["alg"] == "Ed25519"]
        relink(t); errs = bv.verify(t)
        self.assertTrue(errs)
        self.assertTrue(has(errs, "missing: ML-DSA-87"), errs)

    def test_ed25519_signature_removed(self):
        t = self.t(); t[1]["signatures"] = [s for s in t[1]["signatures"] if s["alg"] != "Ed25519"]
        relink(t, 1); errs = bv.verify(t)
        self.assertTrue(has(errs, "missing: Ed25519"), errs)

    def test_spec_downgraded_to_v01(self):
        t = self.t()
        for e in t: e["spec"] = "botvow/0.1"
        relink(t); errs = bv.verify(t)
        self.assertTrue(errs)
        self.assertTrue(has(errs, "INVALID signature"), errs)          # spec is inside the signed body
        self.assertTrue(has(errs, "unknown key or algorithm"), errs)   # ML-DSA objects are not 0.1

    def test_spec_downgraded_and_pq_stripped(self):
        t = self.t()
        for e in t:
            e["spec"] = "botvow/0.1"
            e["signatures"] = [s for s in e["signatures"] if s["alg"] == "Ed25519"]
        relink(t); errs = bv.verify(t)
        self.assertTrue(has(errs, "INVALID signature"), errs)
        self.assertTrue(has(errs, "fields outside the BotVow rules"), errs)

    def test_mixed_spec_in_chain(self):
        t = self.t(); t[3]["spec"] = "botvow/0.1"; relink(t, 3); errs = bv.verify(t)
        self.assertTrue(has(errs, "mixed or downgraded"), errs)

    def test_kid_swapped(self):
        t = self.t(); other = bv.demo_hybrid("botvow-demo-v02-mallory")
        t[0]["content"]["parties"][1]["kid"] = other.kid; relink(t); errs = bv.verify(t)
        self.assertTrue(has(errs, "does not match its two public keys"), errs)

    def test_kid_swapped_in_signature(self):
        t = self.t(); t[2]["signatures"][3]["kid"] = self.a.kid; relink(t, 2); errs = bv.verify(t)
        self.assertTrue(errs)

    def test_pq_key_swapped_kid_kept(self):
        t = self.t(); other = bv.demo_hybrid("botvow-demo-v02-mallory")
        t[0]["content"]["parties"][1]["pq_pubkey"] = bv.b64u(other.pq_raw); relink(t); errs = bv.verify(t)
        self.assertTrue(has(errs, "does not match its two public keys"), errs)

    def test_pq_key_swapped_kid_recomputed(self):
        # Attacker swaps the PQ key AND recomputes a consistent kid: every old signature no longer matches.
        t = self.t(); other = bv.demo_hybrid("botvow-demo-v02-mallory")
        p = t[0]["content"]["parties"][1]
        p["pq_pubkey"] = bv.b64u(other.pq_raw); p["kid"] = bv.kid_v2(bv.ub64u(p["pubkey"]), other.pq_raw)
        relink(t); errs = bv.verify(t)
        self.assertTrue(has(errs, "signature by unknown key"), errs)
        self.assertTrue(has(errs, "needs signatures of ALL parties"), errs)

    def test_ed_key_swapped(self):
        t = self.t(); other = bv.demo_hybrid("botvow-demo-v02-mallory")
        t[0]["content"]["parties"][0]["pubkey"] = bv.b64u(other.ed_raw); relink(t); errs = bv.verify(t)
        self.assertTrue(has(errs, "does not match its two public keys"), errs)

    def test_ed25519_signature_tampered(self):
        t = self.t(); s = next(s for s in t[2]["signatures"] if s["alg"] == "Ed25519"); s["sig"] = flip(s["sig"])
        relink(t, 2); errs = bv.verify(t)
        self.assertTrue(has(errs, "INVALID Ed25519 signature"), errs)

    def test_pq_signature_tampered(self):
        t = self.t(); s = next(s for s in t[2]["signatures"] if s["alg"] == "ML-DSA-87"); s["sig"] = flip(s["sig"])
        relink(t, 2); errs = bv.verify(t)
        self.assertTrue(has(errs, "INVALID ML-DSA-87 signature"), errs)

    def test_pq_signature_without_context_rejected(self):
        t = self.t(); e = t[1]; msg = bv.canon(bv.body_of(e))
        s = next(s for s in e["signatures"] if s["alg"] == "ML-DSA-87"); s["sig"] = bv.b64u(self.a.pq.sign(msg))
        relink(t, 1); errs = bv.verify(t)
        self.assertTrue(has(errs, "INVALID ML-DSA-87 signature"), errs)

    def test_content_edit_rejected(self):
        t = self.t(); t[2]["content"]["summary"] = "Fictional delivery on Saturday."; errs = bv.verify(t)
        self.assertTrue(has(errs, "entry_hash does not match"), errs)

    def test_unknown_algorithm(self):
        for alg in ("ML-DSA-65", "SLH-DSA-SHAKE-256f", "ed25519", "none"):
            t = self.t(); next(s for s in t[1]["signatures"] if s["alg"] == "ML-DSA-87")["alg"] = alg
            relink(t, 1); errs = bv.verify(t)
            self.assertTrue(has(errs, "unknown algorithm"), (alg, errs))

    def test_algorithm_labels_swapped(self):
        t = self.t(); sigs = t[1]["signatures"]
        sigs[0]["alg"], sigs[1]["alg"] = sigs[1]["alg"], sigs[0]["alg"]
        relink(t, 1); errs = bv.verify(t)
        self.assertTrue(has(errs, "INVALID Ed25519 signature") and has(errs, "INVALID ML-DSA-87 signature"), errs)

    def test_unknown_pq_alg_in_party(self):
        t = self.t(); t[0]["content"]["parties"][0]["pq_alg"] = "ML-DSA-44"; relink(t); errs = bv.verify(t)
        self.assertTrue(has(errs, "pq_alg must be 'ML-DSA-87'"), errs)

    def test_duplicate_signature(self):
        t = self.t(); t[1]["signatures"].append(copy.deepcopy(t[1]["signatures"][1])); relink(t, 1); errs = bv.verify(t)
        self.assertTrue(has(errs, "duplicate ML-DSA-87"), errs)

    def test_outsider_resigns(self):
        t = self.t(); mallory = bv.demo_hybrid("botvow-demo-v02-mallory")
        t[2]["content"]["summary"] = "x"; t[2]["content"]["summary_sha256"] = bv.sha256_hex(b"x")
        bv.rehash_resign(t[2], [mallory]); relink(t, 3); errs = bv.verify(t)
        self.assertTrue(has(errs, "signature by unknown key"), errs)

    def test_truncation_and_head(self):
        self.assertTrue(has(bv.verify(self.t()[:3]), "last entry is not a seal"))
        self.assertTrue(has(bv.verify(self.t(), "0" * 64), "head hash differs"))

    def test_v01_examples_still_valid(self):
        for name in ("bot2bot-log.json", "open-door-log.json"):
            log = bv.load_json(os.path.join(HERE, "..", "examples", name))
            self.assertEqual(log[0]["spec"], "botvow/0.1")
            self.assertEqual(bv.verify(log), [], name)

    def test_schema(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema not installed")
        schema = bv.load_json(os.path.join(HERE, "..", "schema", "record-0.2.schema.json"))
        for e in self.log: jsonschema.validate(e, schema)
        bad = copy.deepcopy(self.log[1]); bad["signatures"][1]["alg"] = "ML-DSA-65"
        with self.assertRaises(jsonschema.ValidationError): jsonschema.validate(bad, schema)

@unittest.skipUnless(HAS, "cryptography without ML-DSA: botvow/0.2 not testable here")
class V02CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="botvow-v02-")
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.payload = os.path.join(self.tmp, "report.txt")
        with open(self.payload, "w", encoding="utf-8") as f: f.write("Fictional report.\n")

    def p(self, n): return os.path.join(self.tmp, n)

    def test_keygen_create_sign_verify(self):
        a, pa = bv.keygen("Inspector Demo Bot (fictional)", self.p("a.key.json"), pq=True)
        b, pb = bv.keygen("Owner Demo Bot (fictional)", self.p("b.key.json"), pq=True)
        self.assertEqual(oct(os.stat(self.p("a.key.json")).st_mode & 0o777), "0o600")
        pub = bv.load_json(pa); self.assertEqual(pub["spec"], "botvow/0.2-pub"); self.assertNotIn("privkey", json.dumps(pub))
        ka = bv.load_party_file(self.p("a.key.json"), need_private=True)
        pbrec = bv.load_party_file(pb, need_private=False)
        digest = bv.payload_sha256_from(path=self.payload)
        receipt, st = bv.create_vow([ka], [pbrec], digest, "Fictional report delivered.")
        self.assertFalse(st["complete"])
        kb = bv.load_party_file(self.p("b.key.json"), need_private=True)
        for _ in range(6):
            if st.get("complete"): break
            receipt, st = bv.sign_vow(kb, receipt)
            if st.get("complete"): break
            receipt, st = bv.create_vow([ka], [pbrec], digest, "Fictional report delivered.", receipt=receipt)
        self.assertTrue(st["complete"], st)
        self.assertEqual(bv.verify(receipt), [])
        self.assertTrue(all(e["spec"] == "botvow/0.2" for e in receipt))
        self.assertNotIn("privkey", json.dumps(receipt))

    def test_cli_end_to_end(self):
        py, tool = sys.executable, os.path.join(HERE, "..", "tools", "botvow.py")
        run = lambda *a: subprocess.run([py, tool, *a], capture_output=True, text=True)
        self.assertEqual(run("keygen", "--pq", "--name", "A (fictional)", "--out", self.p("a.key.json")).returncode, 0)
        self.assertEqual(run("keygen", "--pq", "--name", "B (fictional)", "--out", self.p("b.key.json")).returncode, 0)
        r = run("create", "--key", self.p("a.key.json"), "--key", self.p("b.key.json"), "--payload", self.payload,
                "--summary", "Fictional report delivered.", "--out", self.p("r.json"))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r = run("verify", self.p("r.json")); self.assertEqual(r.returncode, 0, r.stdout); self.assertIn("VERIFY OK", r.stdout)
        log = bv.load_json(self.p("r.json")); log[0]["spec"] = "botvow/0.1"; bv.write_json(self.p("bad.json"), log)
        r = run("verify", self.p("bad.json")); self.assertEqual(r.returncode, 1); self.assertIn("REJECTED", r.stdout)

    def test_mixing_v01_and_v02_keys_refused(self):
        bv.keygen("A (fictional)", self.p("a.key.json"), pq=True); bv.keygen("B (fictional)", self.p("b.key.json"))
        ka = bv.load_party_file(self.p("a.key.json"), need_private=True)
        kb = bv.load_party_file(self.p("b.key.json"), need_private=True)
        with self.assertRaisesRegex(ValueError, "cannot mix"):
            bv.create_vow([ka, kb], [], bv.payload_sha256_from(path=self.payload), "x")

    def test_key_file_mismatch_refused(self):
        bv.keygen("A (fictional)", self.p("a.key.json"), pq=True); other = bv.demo_hybrid("x")
        rec = bv.load_json(self.p("a.key.json")); rec["pq_privkey"] = bv.b64u(other.pq_seed); bv.write_json(self.p("bad.key.json"), rec)
        with self.assertRaisesRegex(ValueError, "do not match"):
            bv.load_party_file(self.p("bad.key.json"), need_private=True)

    def test_mcp_create_and_verify(self):
        import mcp_server as m
        bv.keygen("A (fictional)", self.p("a.key.json"), pq=True); bv.keygen("B (fictional)", self.p("b.key.json"), pq=True)
        r = m.call_create_vow({"key_paths": [self.p("a.key.json"), self.p("b.key.json")], "payload_path": self.payload,
                               "summary": "Fictional report delivered.", "out_path": self.p("r.json")})
        self.assertTrue(r["structuredContent"]["complete"], r)
        self.assertEqual(bv.load_json(self.p("r.json"))[0]["spec"], "botvow/0.2")
        v = m.call_verify_vow({"receipt_path": self.p("r.json")})
        self.assertTrue(v["structuredContent"]["complete"], v)

class MissingMldsaTests(unittest.TestCase):
    """Without ML-DSA, 0.2 gives a clear error and 0.1 keeps working."""
    def setUp(self):
        self.orig = bv._mldsa
        def missing(): raise RuntimeError(bv.MLDSA_MISSING)
        bv._mldsa = missing
        self.addCleanup(lambda: setattr(bv, "_mldsa", self.orig))

    def test_v02_verify_clear_error(self):
        fake = [{"spec": "botvow/0.2"}]
        errs = bv.verify(fake)
        self.assertTrue(has(errs, "needs ML-DSA-87") and has(errs, "cryptography>=48"), errs)

    def test_private_key_field_reported_before_missing_mldsa(self):
        errs = bv.verify_v2([{"content": {"pq_privkey": "not-a-real-key"}}])
        self.assertTrue(has(errs, "private key field") and has(errs, "pq_privkey"), errs)
        self.assertFalse(has(errs, "ML-DSA"), errs)

    def test_v02_keygen_clear_error(self):
        tmp = tempfile.mkdtemp(); self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        with self.assertRaisesRegex(ValueError, "cryptography>=48"):
            bv.keygen("A", os.path.join(tmp, "a.key.json"), pq=True)

    def test_v01_unaffected(self):
        log = bv.load_json(os.path.join(HERE, "..", "examples", "bot2bot-log.json"))
        self.assertEqual(bv.verify(log), [])
        self.assertFalse(bv.has_mldsa())

if __name__ == "__main__":
    unittest.main()
