# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""wimse-aims-162/0.1 offline constraint-binding vectors."""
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

import wimse_aims_adapter as wa
import botvow

VECTORS_PATH = os.path.join(ROOT, "interop", "wimse-aims-162", "vectors.json")
README_PATH = os.path.join(ROOT, "interop", "wimse-aims-162", "README.md")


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
        self.assertEqual(self.bundle["schema"], "wimse-aims-162/0.1")
        self.assertEqual(self.bundle["source"], "ietf-wg-wimse/draft-ietf-wimse-aims#162")
        self.assertEqual(self.bundle["profile"], "wimse-aims-162-fixtures")
        self.assertEqual(len(self.bundle["rows"]), 28)

    def test_receipts_are_shared_and_hold_no_private_keys(self):
        blob = json.dumps(self.bundle)
        self.assertNotIn("privkey", blob)
        self.assertNotIn("pq_privkey", blob)
        receipts = self.bundle["receipts"]
        used = {row["inputs"].get("receipt_id") for row in self.bundle["rows"]}
        self.assertTrue(used.issubset(set(receipts)))
        self.assertLess(len(receipts), len(self.bundle["rows"]))
        for receipt_id, receipt in receipts.items():
            self.assertEqual(receipt[0]["spec"], "botvow/0.3", receipt_id)

    def test_readme_states_offline_limit(self):
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("does **not** prove live authorization-server", text)
        self.assertIn("check_not_run", text)
        self.assertIn("authorization_details", text)
        self.assertIn("EXPECTED_MISS", text)
        self.assertIn("account A", text)

    def test_every_row_matches_expected(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        _bundle, results, failures = wa.run_bundle(VECTORS_PATH)
        self.assertEqual(failures, [])
        self.assertEqual(len(results), 28)

    def test_transfer_20_to_account_a_is_enforced(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        got = wa.evaluate_row(self.rows["transfer-20-account-a-enforced"], self.bundle)
        self.assertEqual(got["native_verdict"], "constraints_enforced")
        self.assertEqual(got["disposition"], "pass")
        self.assertFalse(got["execution_authorized"])

    def test_amount_and_recipient_changes_fail_closed(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        amount = wa.evaluate_row(self.rows["transfer-amount-increased"], self.bundle)
        recipient = wa.evaluate_row(self.rows["transfer-recipient-changed"], self.bundle)
        self.assertEqual(amount["finding"], "amount_mismatch")
        self.assertEqual(recipient["finding"], "recipient_mismatch")
        self.assertEqual(amount["disposition"], "fail")

    def test_broad_scope_does_not_preserve_constraints(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        for row_id in ("broad-scope-different-transfer", "broad-scope-same-transfer-still-unbound"):
            got = wa.evaluate_row(self.rows[row_id], self.bundle)
            self.assertEqual(got["finding"], "constraints_not_preserved")
            self.assertEqual(got["disposition"], "fail")

    def test_target_team_is_part_of_confirmation(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        same = wa.evaluate_row(self.rows["remove-member-same-team"], self.bundle)
        other = wa.evaluate_row(self.rows["remove-member-different-team"], self.bundle)
        self.assertEqual(same["disposition"], "pass")
        self.assertEqual(other["finding"], "target_mismatch")

    def test_declaration_mismatch_and_expected_miss(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        for row_id in (
            "declaration-bundle-changed",
            "declaration-task-changed",
            "declaration-action-changed",
        ):
            got = wa.evaluate_row(self.rows[row_id], self.bundle)
            self.assertEqual(got["native_verdict"], "G1_SUBJECT_MISMATCH")
            self.assertFalse(got["execution_authorized"])
        miss = wa.evaluate_row(self.rows["expected-miss-tool-definition-changed"], self.bundle)
        self.assertEqual(miss["native_verdict"], "EXPECTED_MISS")
        self.assertEqual(miss["disposition"], "hold")
        self.assertFalse(miss["execution_authorized"])

    def test_front_enforcement_point_is_not_resource_server_enforcement(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        got = wa.evaluate_row(self.rows["enforcement-point-in-front"], self.bundle)
        self.assertEqual(got["finding"], "downstream_enforcement_not_shown")
        self.assertEqual(got["disposition"], "hold")

    def test_display_drift_and_salt(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        drift = wa.evaluate_row(self.rows["display-drawn-separately"], self.bundle)
        salted = wa.evaluate_row(self.rows["salted-digest-personal-data"], self.bundle)
        carried = wa.evaluate_row(self.rows["salt-carried-in-authorization"], self.bundle)
        unsalted = wa.evaluate_row(self.rows["unsalted-low-entropy-personal-data"], self.bundle)
        self.assertEqual(drift["finding"], "presented_content_mismatch")
        self.assertEqual(salted["disposition"], "pass")
        self.assertEqual(carried["finding"], "salt_carried_in_authorization")
        self.assertEqual(unsalted["disposition"], "hold")

    def test_tampered_binding_and_unknown_encoding(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        tampered = wa.evaluate_row(self.rows["tampered-authorization-constraints"], self.bundle)
        unknown = wa.evaluate_row(self.rows["unknown-digest-encoding"], self.bundle)
        left_out = wa.evaluate_row(self.rows["tool-definition-binding-left-out"], self.bundle)
        self.assertEqual(tampered["finding"], "tampered_binding")
        self.assertEqual(unknown["finding"], "unknown_input")
        self.assertEqual(unknown["disposition"], "hold")
        self.assertEqual(left_out["finding"], "unknown_input")

    def test_local_ui_confirmation_alone_is_not_authorization(self):
        got = wa.evaluate_row(self.rows["local-ui-confirmation-alone"], self.bundle)
        self.assertEqual(got["finding"], "missing_authorization_grant")
        self.assertEqual(got["disposition"], "fail")

    def test_adapter_never_reads_expected(self):
        for row in self.bundle["rows"]:
            wrapped = ForbiddenExpected(copy.deepcopy(row))
            got = wa.evaluate_row(wrapped, self.bundle)
            self.assertEqual(got["id"], row["id"])

    def test_hybrid_receipt_is_hold_not_invalid_without_mldsa(self):
        row = self.rows["transfer-20-account-a-enforced"]
        with patch.object(wa, "mldsa_available", return_value=False):
            got = wa.evaluate_row(row, self.bundle)
        self.assertEqual(got["finding"], "check_not_run")
        self.assertEqual(got["disposition"], "hold")
        self.assertEqual(got["native_verdict"], "check_not_run")
        self.assertNotEqual(got["finding"], "tampered_binding")

    def test_cli_table_exits_zero_when_mldsa_available(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        from io import StringIO
        buf = StringIO()
        with patch("sys.stdout", buf):
            rc = wa.main(["--table"])
        self.assertEqual(rc, 0)
        table = buf.getvalue()
        self.assertIn("# schema: wimse-aims-162/0.1", table)
        self.assertIn("# passed: 28/28", table)


if __name__ == "__main__":
    unittest.main()
