# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""ap2-346/0.1 offline consume-once and lookup vectors."""
import copy
import json
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.join(ROOT, "ref"))

import ap2_346_adapter as ap
import botvow

VECTORS_PATH = os.path.join(ROOT, "interop", "ap2-346", "vectors.json")
README_PATH = os.path.join(ROOT, "interop", "ap2-346", "README.md")
RUNNER = os.path.join(ROOT, "scripts", "run_ap2_346_vectors.py")
ROW_COUNT = 28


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


class Ap2VectorFileTests(unittest.TestCase):
    def setUp(self):
        self.bundle = load_bundle()
        self.rows = {row["id"]: row for row in self.bundle["rows"]}

    def result(self, row_id):
        return ap.evaluate_row(self.rows[row_id], self.bundle)

    def test_schema(self):
        self.assertEqual(self.bundle["schema"], "ap2-346/0.1")
        self.assertEqual(self.bundle["source"], "google-agentic-commerce/AP2#346")
        self.assertEqual(self.bundle["profile"], "ap2-346-fixtures")
        self.assertEqual(len(self.bundle["rows"]), ROW_COUNT)
        self.assertEqual(len(self.rows), ROW_COUNT)

    def test_receipts_are_shared_and_hold_no_private_keys(self):
        blob = json.dumps(self.bundle)
        self.assertNotIn("privkey", blob)
        self.assertNotIn("pq_privkey", blob)
        receipts = self.bundle["receipts"]
        used = {row["inputs"].get("receipt_id") for row in self.bundle["rows"] if row["inputs"].get("receipt_id")}
        self.assertTrue(used.issubset(set(receipts)))
        for receipt in receipts.values():
            self.assertEqual(receipt[0]["spec"], "botvow/0.3")

    def test_notes_say_not_a_maintainer_decision(self):
        self.assertTrue(any("Not a maintainer decision" in n for n in self.bundle["notes"]))

    def test_every_row_matches_expected(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        _bundle, results, failures = ap.run_bundle(VECTORS_PATH)
        self.assertEqual(failures, [])
        self.assertEqual(len(results), ROW_COUNT)

    def test_category_breakdown(self):
        cats = {}
        for row in self.bundle["rows"]:
            cats[row["category"]] = cats.get(row["category"], 0) + 1
        self.assertEqual(sum(cats.values()), ROW_COUNT)
        self.assertEqual(set(cats), {"positive", "replay", "conflict", "identity", "verification", "lookup", "binding"})

    def test_byte_identical_replay_is_refused_with_one_receipt(self):
        got = self.result("byte-identical-replay-refused")
        self.assertEqual([s["result"] for s in got["step_results"]], ["accepted", "mandate_already_used"])
        self.assertEqual(got["receipts_created"], 1)
        self.assertTrue(got["refusal_recorded"])

    def test_aud_and_nonce_do_not_prove_first_presentation(self):
        row = self.rows["aud-nonce-valid-second-presentation-refused"]
        mandate = row["inputs"]["steps"][0]["mandate"]
        self.assertTrue(mandate["aud_matches"])
        self.assertTrue(mandate["nonce_matches"])
        got = self.result(row["id"])
        self.assertEqual(got["native_verdict"], "mandate_already_used")
        self.assertTrue(got["step_results"][0]["reached_occurrence_boundary"])

    def test_lost_delivery_then_fresh_authorization_reaches_boundary(self):
        got = self.result("lost-receipt-delivery-fresh-authorization-refused")
        first, second = got["step_results"]
        self.assertFalse(first["caller_has_receipt"])
        self.assertTrue(second["reached_occurrence_boundary"])
        self.assertEqual(second["result"], "mandate_already_used")
        self.assertEqual(got["receipts_created"], 1)

    def test_resigning_changes_transaction_id_not_occurrence(self):
        row = self.rows["resigned-checkout-same-occurrence-refused"]
        presented = row["inputs"]["steps"][0]["checkout"]
        original = self.rows["first-presentation-accepted"]["inputs"]["steps"][0]["checkout"]
        self.assertNotEqual(ap.checkout_jwt_hash(presented), ap.checkout_jwt_hash(original))
        self.assertEqual(ap.occurrence_key(presented), ap.occurrence_key(original))
        self.assertEqual(self.result(row["id"])["receipts_created"], 0)

    def test_race_one_reservation_wins(self):
        got = self.result("race-two-signed-checkouts-one-occurrence")
        self.assertEqual([s["result"] for s in got["step_results"]], ["accepted", "mandate_already_used"])
        self.assertEqual(got["receipts_created"], 1)

    def test_changed_terms_are_conflicts(self):
        for name in ("amount", "currency", "payee"):
            got = self.result("same-occurrence-changed-%s-conflict" % name)
            self.assertEqual(got["native_verdict"], "terms_conflict", name)
            self.assertEqual(got["finding"], "occurrence_terms_conflict", name)
            self.assertEqual(got["receipts_created"], 0, name)

    def test_next_installment_same_amount_is_separately_payable(self):
        got = self.result("next-installment-same-amount-accepted")
        self.assertEqual(got["native_verdict"], "accepted")
        self.assertEqual(got["receipts_created"], 1)
        retry = self.result("installment-retry-resigned-refused")
        self.assertEqual(retry["native_verdict"], "mandate_already_used")

    def test_caller_label_and_key_rotation_do_not_create_occurrence(self):
        for row_id in ("caller-supplied-occurrence-label-ignored", "merchant-key-rotation-same-account-refused"):
            got = self.result(row_id)
            self.assertEqual(got["native_verdict"], "mandate_already_used", row_id)
            self.assertEqual(got["receipts_created"], 0, row_id)

    def test_restart_retains_and_unreadable_history_holds(self):
        got = self.result("restart-retains-reservation")
        self.assertEqual([s["result"] for s in got["step_results"]], ["accepted", "ledger_retained", "mandate_already_used"])
        held = self.result("unreadable-history-not-unused")
        self.assertEqual(held["disposition"], "hold")
        self.assertEqual(held["finding"], "occurrence_history_unreadable")
        self.assertEqual(held["receipts_created"], 0)

    def test_earlier_refusal_does_not_reach_boundary(self):
        for row_id in ("transaction-id-mismatch-refused-before-boundary", "checkout-signature-invalid-refused-before-boundary"):
            got = self.result(row_id)
            self.assertEqual(got["native_verdict"], "refused_before_boundary", row_id)
            self.assertFalse(got["step_results"][0]["reached_occurrence_boundary"], row_id)

    def test_lookup_states_stay_apart(self):
        a = self.result("lookup-consumption-confirmed-debit-unknown")
        b = self.result("lookup-debit-recorded-receipt-pending")
        c = self.result("lookup-original-receipt-recovered")
        self.assertEqual(a["open"], ["debit", "receipt"])
        self.assertEqual(b["open"], ["receipt"])
        self.assertEqual(c["open"], [])
        self.assertEqual(c["disposition"], "pass")
        for got in (a, b, c):
            self.assertEqual(got["receipts_created"], 0)
            self.assertEqual(got["payments_initiated_by_lookups"], 0)

    def test_lookup_different_payload_is_recorded_refusal(self):
        got = self.result("lookup-same-occurrence-different-payload-refused")
        self.assertEqual(got["native_verdict"], "replay_refused")
        self.assertTrue(got["refusal_recorded"])

    def test_evidence_is_monotonic_across_lookup_outage(self):
        none = self.result("lookup-unavailable-no-prior-evidence")
        self.assertEqual(none["native_verdict"], "consumption_unknown")
        self.assertEqual(none["open"], ["consumption", "debit", "receipt"])
        self.assertEqual(none["next_check"], "2027-01-15T10:15:00Z")
        debit = self.result("lookup-unavailable-after-verified-debit")
        self.assertEqual(debit["native_verdict"], "prior_evidence_retained")
        self.assertEqual(debit["open"], ["receipt"])
        self.assertNotIn("debit", debit["open"])
        consumption = self.result("lookup-unavailable-after-verified-consumption-only")
        self.assertEqual(consumption["open"], ["debit", "receipt"])
        for got in (none, debit, consumption):
            self.assertEqual(got["disposition"], "hold")
            self.assertEqual(got["receipts_created"], 0)

    def test_lookups_never_initiate_payment(self):
        for row in self.bundle["rows"]:
            got = ap.evaluate_row(row, self.bundle)
            self.assertEqual(got["payments_initiated_by_lookups"], 0, row["id"])
            self.assertFalse(got["execution_authorized"], row["id"])
            self.assertFalse(got["settlement_proven"], row["id"])
            if all(s.get("op") != "redeem" for s in row["inputs"]["steps"]):
                self.assertEqual(got["receipts_created"], 0, row["id"])

    def test_binding_failures(self):
        self.assertEqual(self.result("tampered-ledger-binding")["native_verdict"], "binding_invalid")
        self.assertEqual(self.result("missing-binding")["native_verdict"], "not_bound")

    def test_adapter_never_reads_expected(self):
        for row in self.bundle["rows"]:
            wrapped = ForbiddenExpected(copy.deepcopy(row))
            got = ap.evaluate_row(wrapped, self.bundle)
            self.assertEqual(got["id"], row["id"])

    def test_changing_expected_does_not_change_the_result(self):
        row = copy.deepcopy(self.rows["byte-identical-replay-refused"])
        before = ap.evaluate_row(row, self.bundle)
        row["expected"] = {"native_verdict": "accepted"}
        self.assertEqual(ap.evaluate_row(row, self.bundle), before)

    def test_hybrid_receipt_is_hold_not_invalid_without_mldsa(self):
        with patch.object(ap, "mldsa_available", return_value=False):
            got = self.result("first-presentation-accepted")
        self.assertEqual(got["finding"], "check_not_run")
        self.assertEqual(got["disposition"], "hold")
        self.assertEqual(got["native_verdict"], "check_not_run")

    def test_cli_table_and_json_exit_zero(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        table = subprocess.run([sys.executable, RUNNER, "--table"], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(table.returncode, 0, table.stderr)
        self.assertIn("# schema: ap2-346/0.1", table.stdout)
        self.assertIn("# passed: 28/28", table.stdout)
        js = subprocess.run([sys.executable, RUNNER, "--json"], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(js.returncode, 0, js.stderr)
        payload = json.loads(js.stdout)
        self.assertEqual(payload["count"], ROW_COUNT)
        self.assertEqual(payload["failed"], 0)

    def test_cli_fails_when_expected_disagrees(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        bundle = load_bundle()
        bundle["rows"][0]["expected"]["native_verdict"] = "mandate_already_used"
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(bundle, fh)
            path = fh.name
        try:
            proc = subprocess.run([sys.executable, RUNNER, "--table", "--vectors", path], capture_output=True, text=True, cwd=ROOT)
        finally:
            os.unlink(path)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("FAIL first-presentation-accepted", proc.stderr)

    def test_readme_states_offline_limit(self):
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("does **not** prove settlement", text)
        self.assertIn("scripts/run_ap2_346_vectors.py --table", text)
        self.assertIn("not a maintainer decision", text)
        self.assertNotIn("partnership", text.lower())


if __name__ == "__main__":
    unittest.main()
