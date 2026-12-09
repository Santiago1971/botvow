# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for BotVow (run: python3 -m unittest discover -s tests -v)."""
import copy, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import botvow as bv

class BotVowTests(unittest.TestCase):
    def setUp(self):
        self.log, _ = bv.build_bot2bot()
        self.od, (self.bot, self.agent) = bv.build_open_door()

    def test_bot2bot_ok(self):
        self.assertEqual(bv.verify(self.log, self.log[-1]["entry_hash"]), [])

    def test_open_door_same_rules_ok(self):
        self.assertEqual(bv.verify(self.od), [])

    def test_tamper_detected(self):
        t = copy.deepcopy(self.log); t[3]["content"]["valid_until"] = "2099-01-01"
        self.assertTrue(bv.verify(t))

    def test_agent_own_rules_rejected_even_if_cosigned(self):
        t = copy.deepcopy(self.od)
        t[2]["content"]["own_rules"] = {"cancel": "any time"}
        bv.rehash_resign(t[2], [self.bot, self.agent])
        t[3]["prev_hash"] = t[2]["entry_hash"]; bv.rehash_resign(t[3], [self.bot, self.agent])
        errs = bv.verify(t)
        self.assertTrue(any("own rules or exceptions are not allowed" in e for e in errs), errs)

    def test_agent_custom_type_rejected(self):
        t = copy.deepcopy(self.od); t[2]["type"] = "custom"
        bv.rehash_resign(t[2], [self.bot, self.agent])
        t[3]["prev_hash"] = t[2]["entry_hash"]; bv.rehash_resign(t[3], [self.bot, self.agent])
        self.assertTrue(any("type not allowed" in e for e in bv.verify(t)))

    def test_extra_field_rejected(self):
        t = copy.deepcopy(self.od); t[1]["rules_override"] = "x"
        bv.rehash_resign(t[1], [self.agent])
        self.assertTrue(any("fields differ" in e for e in bv.verify(t)))

    def test_agreement_needs_all_signatures(self):
        t = copy.deepcopy(self.od); bv.rehash_resign(t[2], [self.bot])
        self.assertTrue(any("ALL parties" in e for e in bv.verify(t)))

    def test_unknown_spec_rejected(self):
        t = copy.deepcopy(self.log)
        for e in t: e["spec"] = "botvow/9.9"
        self.assertTrue(any("unknown spec" in e for e in bv.verify(t)))

    def test_v01_relabelled_as_v02_rejected(self):
        # Upgrading the label without hybrid keys and signatures must not pass (with or without ML-DSA installed).
        t = copy.deepcopy(self.log)
        for e in t: e["spec"] = "botvow/0.2"
        self.assertTrue(bv.verify(t))

    def test_unknown_algorithm_rejected(self):
        t = copy.deepcopy(self.log); t[1]["signatures"][0]["alg"] = "ML-DSA-87"
        self.assertTrue(any("unknown key or algorithm" in e for e in bv.verify(t)))

    def test_private_key_field_rejected_anywhere(self):
        spots = []
        t = copy.deepcopy(self.log); t[0]["content"]["parties"][0]["privkey"] = "not-a-real-key"; spots.append(t)
        t = copy.deepcopy(self.log); t[1]["content"]["nested"] = [{"pq_privkey": "not-a-real-key"}]; spots.append(t)
        t = copy.deepcopy(self.log); t[1]["signatures"][0]["privkey"] = "not-a-real-key"; spots.append(t)
        t = copy.deepcopy(self.log); t.append({"wrap": {"privkey": "not-a-real-key"}}); spots.append(t)
        spots.append({"not_a_log": {"pq_privkey": "not-a-real-key"}})
        for bad in spots:
            errs = bv.verify(bad)
            self.assertTrue(any("private key field" in e for e in errs), errs)
            self.assertFalse(any("not-a-real-key" in e for e in errs), errs)
        errs = bv.verify_v2({"entries": [{"content": {"pq_privkey": "not-a-real-key"}}]})
        self.assertTrue(any("private key field" in e and "pq_privkey" in e for e in errs), errs)
        # The word inside a string is not a private key field (the hash then fails).
        text = copy.deepcopy(self.log)
        text[1]["content"]["note"] = "discussion of the word privkey"
        errs = bv.verify(text)
        self.assertTrue(errs)
        self.assertFalse(any("private key field" in e for e in errs), errs)

if __name__ == "__main__":
    unittest.main()
