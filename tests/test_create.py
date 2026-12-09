# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Tests for keygen, create, sign and verify of real (local) vows."""
import json, os, shutil, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import botvow as bv

class CreateVowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="botvow-test-")
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.payload = os.path.join(self.tmp, "report.txt")
        with open(self.payload, "w", encoding="utf-8") as f:
            f.write("Fictional inspection report, 12 November 2026. No personal data.\n")

    def _key(self, name, filename):
        path = os.path.join(self.tmp, filename)
        rec, pub = bv.keygen(name, path)
        return path, rec, pub

    def test_one_shot_create_and_verify(self):
        a, _, _ = self._key("Inspector Demo Bot (fictional)", "inspector.key.json")
        b, _, _ = self._key("Client Demo Bot (fictional)", "client.key.json")
        out = os.path.join(self.tmp, "receipt.json")
        rc = bv.main(["create", "--key", a, "--key", b, "--payload", self.payload,
                      "--summary", "Inspector Demo Bot delivered the inspection report to Client Demo Bot.",
                      "--out", out])
        self.assertEqual(rc, 0)
        receipt = bv.load_json(out)
        self.assertEqual(bv.verify(receipt), [])
        dumped = json.dumps(receipt)
        self.assertNotIn("privkey", dumped)
        with open(self.payload, encoding="utf-8") as fh:
            raw = fh.read()
        self.assertNotIn(raw.strip(), dumped)
        self.assertIn(bv.sha256_hex(raw.encode()), dumped)
        self.assertEqual(bv.main(["verify", out]), 0)

    def test_two_party_incremental_sign(self):
        a_path, a, a_pub = self._key("Inspector Demo Bot (fictional)", "inspector.key.json")
        b_path, b, b_pub = self._key("Client Demo Bot (fictional)", "client.key.json")
        receipt_path = os.path.join(self.tmp, "receipt.json")
        rc = bv.main(["create", "--key", a_path, "--peer", a_pub.replace(".key.json", ".pub.json") if False else b_pub,
                      "--payload", self.payload,
                      "--summary", "Inspector Demo Bot delivered the inspection report to Client Demo Bot.",
                      "--out", receipt_path])
        self.assertEqual(rc, 2)  # incomplete, waiting for the client
        receipt = bv.load_json(receipt_path)
        self.assertTrue(bv.verify(receipt))  # errors: missing signatures and/or no seal
        rc = bv.main(["sign", "--key", b_path, "--in", receipt_path, "--out", receipt_path])
        # After the client signs genesis, create can continue; sign alone may still be incomplete.
        if rc != 0:
            rc = bv.main(["create", "--key", a_path, "--in", receipt_path, "--out", receipt_path,
                          "--payload", self.payload,
                          "--summary", "Inspector Demo Bot delivered the inspection report to Client Demo Bot."])
            self.assertIn(rc, (0, 2))
            rc = bv.main(["sign", "--key", b_path, "--in", receipt_path, "--out", receipt_path])
            if rc != 0:
                rc = bv.main(["create", "--key", a_path, "--in", receipt_path, "--out", receipt_path,
                              "--payload", self.payload,
                              "--summary", "Inspector Demo Bot delivered the inspection report to Client Demo Bot."])
                rc = bv.main(["sign", "--key", b_path, "--in", receipt_path, "--out", receipt_path])
        receipt = bv.load_json(receipt_path)
        self.assertEqual(bv.verify(receipt), [], bv.verify(receipt))
        self.assertNotIn("privkey", json.dumps(receipt))

    def test_pubkey_has_no_private_key(self):
        path, rec, pub = self._key("Solo Demo Bot (fictional)", "solo.key.json")
        pub_obj = bv.load_json(pub)
        self.assertNotIn("privkey", pub_obj)
        self.assertEqual(pub_obj["kid"], rec["kid"])

    def test_verify_rejects_receipt_with_private_key_field(self):
        a, _, _ = self._key("Inspector Demo Bot (fictional)", "inspector.key.json")
        b, _, _ = self._key("Client Demo Bot (fictional)", "client.key.json")
        out = os.path.join(self.tmp, "receipt.json")
        self.assertEqual(bv.main(["create", "--key", a, "--key", b, "--payload", self.payload,
                                  "--summary", "Delivery of a fictional report.", "--out", out]), 0)
        bad = bv.load_json(out)
        bad[0]["content"]["privkey"] = "should-never-be-here"
        bad_path = os.path.join(self.tmp, "bad.json")
        bv.write_json(bad_path, bad)
        self.assertEqual(bv.main(["verify", bad_path]), 1)

    def test_key_file_mode(self):
        path, _, _ = self._key("Inspector Demo Bot (fictional)", "inspector.key.json")
        mode = os.stat(path).st_mode & 0o777
        self.assertEqual(mode, 0o600)

if __name__ == "__main__":
    unittest.main()
