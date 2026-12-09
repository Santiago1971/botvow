# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Tests for the fictional agent-purchase example receipt."""
import copy
import importlib.util
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import botvow as bv

EXAMPLE_DIR = os.path.join(os.path.dirname(__file__), "..", "examples", "agent-purchase")
RECEIPT_PATH = os.path.join(EXAMPLE_DIR, "receipt.json")
RUN_PATH = os.path.join(EXAMPLE_DIR, "run.py")
PACKING_SLIP = os.path.join(EXAMPLE_DIR, "packing-slip.txt")


def load_example():
    spec = importlib.util.spec_from_file_location("agent_purchase_run", RUN_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AgentPurchaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ex = load_example()
        cls.receipt = bv.load_json(RECEIPT_PATH)

    def test_signatures_price_and_deadline(self):
        self.assertEqual(bv.verify(self.receipt), [])
        self.assertEqual(self.receipt[-1]["type"], "seal")
        self.assertEqual(self.ex.mandate_errors(self.receipt), [])
        entry, content = self.ex.agreement_content(self.receipt)
        self.assertLessEqual(content["order"]["price"], content["authorization"]["max_amount"])
        self.assertLessEqual(content["delivery"]["delivered_at"], content["authorization"]["expires"])
        self.assertLessEqual(entry["ts"], content["authorization"]["expires"])
        self.assertTrue(content["authorization"]["authorized_by"].startswith("sha256:"))
        self.assertNotIn("privkey", str(self.receipt))
        with open(PACKING_SLIP, encoding="utf-8") as f:
            slip = f.read().strip()
        with open(RECEIPT_PATH, encoding="utf-8") as f:
            dumped = f.read()
        self.assertNotIn(slip, dumped)

    def test_tampered_price_fails_verification(self):
        tampered = copy.deepcopy(self.receipt)
        agreement = next(e for e in tampered if e["type"] == "agreement")
        agreement["content"]["order"]["price"] = agreement["content"]["authorization"]["max_amount"] + 1
        errors = bv.verify(tampered)
        self.assertTrue(errors)
        self.assertTrue(
            any("entry_hash does not match" in e or "INVALID signature" in e for e in errors),
            errors,
        )

    def test_rebuild_matches_committed_receipt(self):
        self.assertEqual(self.ex.build_receipt(), self.receipt)


if __name__ == "__main__":
    unittest.main()
