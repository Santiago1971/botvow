# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""openid-aauth-8/0.1 offline resource-verdict vectors."""
import copy
import json
import os
import sys
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.join(ROOT, "ref"))

import openid_aauth_adapter as aa
import botvow

VECTORS_PATH = os.path.join(ROOT, "interop", "openid-aauth-8", "vectors.json")
README_PATH = os.path.join(ROOT, "interop", "openid-aauth-8", "README.md")


def load_bundle():
    with open(VECTORS_PATH, encoding="utf-8") as fh:
        return json.load(fh)


class ForbiddenExpected(dict):
    def get(self, key, default=None):
        if key == "expected":
            raise AssertionError("adapter read expected")
        return super().get(key, default)

    def __getitem__(self, key):
        if key == "expected":
            raise AssertionError("adapter read expected")
        return super().__getitem__(key)


class VectorFileTests(unittest.TestCase):
    def setUp(self):
        self.bundle = load_bundle()
        self.rows = {row["id"]: row for row in self.bundle["rows"]}

    def test_schema(self):
        self.assertEqual(self.bundle["schema"], "openid-aauth-8/0.1")
        self.assertEqual(self.bundle["source"], "openid/aauth#8")
        self.assertEqual(self.bundle["profile"], "openid-aauth-8-fixtures")

    def test_receipts_are_shared_and_hold_no_private_keys(self):
        blob = json.dumps(self.bundle)
        self.assertNotIn("privkey", blob)
        self.assertNotIn("pq_privkey", blob)
        receipts = self.bundle["receipts"]
        used = set()
        for row in self.bundle["rows"]:
            used.update(row["inputs"].get("approval_receipts") or [])
        self.assertTrue(used.issubset(set(receipts)))
        self.assertLess(len(receipts), len(self.bundle["rows"]))
        for receipt_id, receipt in receipts.items():
            self.assertEqual(receipt[0]["spec"], "botvow/0.3", receipt_id)

    def test_readme_states_offline_limit(self):
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("does **not** prove live authorization-server revocation state", text)
        self.assertIn("check_not_run", text)
        self.assertIn("r3_s256", text)
        self.assertIn("(ps, sub)", text)

    def test_every_row_matches_expected(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        _bundle, results, failures = aa.run_bundle(VECTORS_PATH)
        self.assertEqual(failures, [])
        self.assertEqual(len(results), len(self.bundle["rows"]))

    def test_case_2_executes(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        got = aa.evaluate_row(self.rows["case-2"], self.bundle)
        self.assertEqual(got["native_verdict"], "executed")
        self.assertEqual(got["disposition"], "pass")

    def test_alice_is_not_bob(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        got = aa.evaluate_row(self.rows["case-1"], self.bundle)
        self.assertEqual(got["finding"], "approver_not_authority_subject")
        self.assertEqual(got["steps"][0]["call"]["state"], "pending")

    def test_same_token_returns_retained_result(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        got = aa.evaluate_row(self.rows["case-11"], self.bundle)
        self.assertEqual(got["steps"][1]["result"], "R1")
        self.assertEqual(got["steps"][1]["executions"], 1)

    def test_decision_end_is_exclusive(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        got = aa.evaluate_row(self.rows["case-11h-unpaid-at-end"], self.bundle)
        self.assertEqual(got["finding"], "decision_ended")
        before = aa.evaluate_row(self.rows["case-11h-unpaid-before-end"], self.bundle)
        self.assertEqual(before["native_verdict"], "executed")

    def test_unknown_profile_and_origin_are_held(self):
        got = aa.evaluate_row(self.rows["proposed-amount-change-same-decision"], self.bundle)
        self.assertEqual(got["disposition"], "hold")
        self.assertEqual(got["finding"], "unknown_input")
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        origin = aa.evaluate_row(self.rows["unknown-origin-held"], self.bundle)
        self.assertEqual(origin["native_verdict"], "unknown_origin")
        self.assertEqual(origin["disposition"], "hold")

    def test_tampered_approval_is_invalid(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        got = aa.evaluate_row(self.rows["tampered-approval-record"], self.bundle)
        self.assertEqual(got["native_verdict"], "approval_record_invalid")

    def test_proposal_digest_uses_served_bytes(self):
        served = self.bundle["common"]["proposals"]["P1"]["served"]
        other = self.bundle["common"]["proposals"]["P2"]["served"]
        self.assertNotEqual(aa.proposal_digest(served), aa.proposal_digest(other))
        self.assertEqual(aa.proposal_digest(served), aa.proposal_digest(served))

    def test_adapter_never_reads_expected(self):
        for row in self.bundle["rows"]:
            wrapped = ForbiddenExpected(copy.deepcopy(row))
            got = aa.evaluate_row(wrapped, self.bundle)
            self.assertEqual(got["id"], row["id"])

    def test_hybrid_receipt_is_hold_not_invalid_without_mldsa(self):
        row = self.rows["case-2"]
        with patch.object(aa, "mldsa_available", return_value=False):
            got = aa.evaluate_row(row, self.bundle)
        self.assertEqual(got["finding"], "check_not_run")
        self.assertEqual(got["disposition"], "hold")
        self.assertEqual(got["native_verdict"], "check_not_run")
        self.assertNotEqual(got["native_verdict"], "approval_record_invalid")

    def test_cli_table_exits_zero_when_mldsa_available(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        from io import StringIO
        buf = StringIO()
        with patch("sys.stdout", buf):
            rc = aa.main(["--table"])
        self.assertEqual(rc, 0)
        table = buf.getvalue()
        self.assertIn("# schema: openid-aauth-8/0.1", table)
        self.assertIn("# passed: %d/%d" % (len(self.bundle["rows"]), len(self.bundle["rows"])), table)


if __name__ == "__main__":
    unittest.main()
