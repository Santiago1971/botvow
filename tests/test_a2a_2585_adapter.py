# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""a2a-2585/0.1 offline delegated-authority evidence vectors."""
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

import a2a_2585_adapter as ad
import botvow

VECTORS_PATH = os.path.join(ROOT, "interop", "a2a-2585", "vectors.json")
README_PATH = os.path.join(ROOT, "interop", "a2a-2585", "README.md")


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
        self.assertEqual(self.bundle["schema"], "a2a-2585/0.1")
        self.assertEqual(self.bundle["source"], "a2aproject/A2A#2585")
        self.assertEqual(self.bundle["profile"], "a2a-2585-fixtures")
        self.assertEqual(len(self.bundle["rows"]), 37)
        self.assertEqual(len(self.rows), 37)

    def test_receipts_are_shared_and_hold_no_private_keys(self):
        blob = json.dumps(self.bundle)
        self.assertNotIn("privkey", blob)
        self.assertNotIn("pq_privkey", blob)
        receipts = self.bundle["receipts"]
        used = {row["inputs"].get("receipt_id") for row in self.bundle["rows"] if row["inputs"].get("receipt_id")}
        self.assertTrue(used.issubset(set(receipts)))
        for receipt_id, receipt in receipts.items():
            self.assertEqual(receipt[0]["spec"], "botvow/0.3", receipt_id)
            parties = receipt[0]["content"]["parties"]
            self.assertTrue(all(p.get("pq_alg") == "ML-DSA-87" for p in parties), receipt_id)
            self.assertEqual(botvow.verify(receipt), [], receipt_id)

    def test_notes_say_not_a_maintainer_decision(self):
        self.assertIn("not a maintainer decision", self.bundle["notes"])
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("not a maintainer decision", text)
        self.assertIn("does **not** prove what the executing side actually did at runtime", text)
        self.assertIn("check_not_run", text)

    def test_every_row_matches_expected(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        _bundle, results, failures = ad.run_bundle(VECTORS_PATH)
        self.assertEqual(failures, [])
        self.assertEqual(len(results), 37)

    def test_category_breakdown(self):
        counts = {}
        for row in self.bundle["rows"]:
            counts[row["category"]] = counts.get(row["category"], 0) + 1
        self.assertEqual(counts, {"positive": 6, "negative": 14, "hold": 17})

    def test_open_task_pair_and_executor_statement(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        a = ad.evaluate_row(self.rows["open-task-checked-local-outcome-unsigned"], self.bundle)
        b = ad.evaluate_row(self.rows["open-task-outcome-unavailable"], self.bundle)
        signed = ad.evaluate_row(self.rows["executor-signed-not-executed-open-task"], self.bundle)
        client = ad.evaluate_row(self.rows["client-signed-not-executed-from-status"], self.bundle)
        self.assertEqual((a["native_verdict"], a["gap"]), ("unresolved", "receipt"))
        self.assertEqual((b["native_verdict"], b["gap"]), ("unresolved", "receipt"))
        self.assertEqual(signed["native_verdict"], "preserved")
        self.assertEqual((client["native_verdict"], client["gap"]), ("unresolved", "independent_observer"))

    def test_same_words_follow_action_not_text(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        refused = ad.evaluate_row(self.rows["refused-release-held-for-review"], self.bundle)
        assessed = ad.evaluate_row(self.rows["assessment-completed-held-for-review"], self.bundle)
        missing = ad.evaluate_row(self.rows["assessment-acknowledgment-missing"], self.bundle)
        other = ad.evaluate_row(self.rows["acknowledgment-names-another-call"], self.bundle)
        mismatch = ad.evaluate_row(self.rows["acknowledgment-other-exchange-reply-digest"], self.bundle)
        self.assertEqual(self.rows["refused-release-held-for-review"]["inputs"]["statement"]["response_text"], "held for review")
        self.assertEqual(self.rows["assessment-completed-held-for-review"]["inputs"]["statement"]["response_text"], "held for review")
        self.assertIn("not_executed", refused["layers"]["executor_statement"])
        self.assertIn("completed", assessed["layers"]["executor_statement"])
        self.assertEqual(refused["native_verdict"], "preserved")
        self.assertEqual(assessed["native_verdict"], "preserved")
        self.assertEqual(missing["native_verdict"], "preserved")
        self.assertEqual(missing["layers"]["acknowledgment"], "missing")
        self.assertEqual(other["finding"], "acknowledgment_names_another_call")
        self.assertEqual(mismatch["finding"], "acknowledgment_reply_mismatch")

    def test_revocation_shapes_stay_apart(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        expect = {
            "stale-revocation-status": "revocation_status_stale",
            "status-current-at-invocation-stale-at-effect": "revocation_status_stale_at_effect",
            "revocation-status-lookup-made-and-unavailable": "revocation_lookup_unavailable",
            "revocation-status-lookup-never-made": "revocation_lookup_never_made",
            "status-says-not-revoked-proof-unavailable": "revocation_proof_unavailable",
            "revocation-status-signed-by-host-key": "revocation_status_signer_without_authority",
            "revocation-status-signed-by-another-principal": "revocation_status_signer_without_authority",
        }
        for rid, finding in expect.items():
            got = ad.evaluate_row(self.rows[rid], self.bundle)
            self.assertEqual(got["native_verdict"], "unresolved", rid)
            self.assertEqual(got["disposition"], "hold", rid)
            self.assertEqual(got["finding"], finding, rid)
            self.assertEqual(got["gap"], "revocation_status", rid)
        revoked = ad.evaluate_row(self.rows["status-shows-revoked-before-action"], self.bundle)
        reused = ad.evaluate_row(self.rows["grant-reused-after-revocation"], self.bundle)
        self.assertEqual(revoked["finding"], "revoked_before_action")
        self.assertEqual(reused["finding"], "revoked_before_action")
        host = ad.evaluate_row(self.rows["revocation-status-signed-by-host-key"], self.bundle)
        other = ad.evaluate_row(self.rows["revocation-status-signed-by-another-principal"], self.bundle)
        self.assertEqual(host["layers"]["signer_authority"], "host")
        self.assertEqual(other["layers"]["signer_authority"], "other_principal")

    def test_effect_evidence_and_custody_layers(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        missing = ad.evaluate_row(self.rows["missing-effect-receipt"], self.bundle)
        unavailable = ad.evaluate_row(self.rows["effect-receipt-bytes-unavailable"], self.bundle)
        contradicted = ad.evaluate_row(self.rows["effect-receipt-custody-contradicted"], self.bundle)
        self.assertEqual(missing["layers"]["executor_statement"], "verified:completed")
        self.assertEqual(missing["native_verdict"], "unresolved")
        self.assertEqual(unavailable["gap"], "receipt_bytes")
        self.assertEqual(unavailable["layers"]["custody"], "unresolved:bytes_unavailable")
        self.assertEqual(contradicted["layers"]["custody"], "contradicted")

    def test_bytes_unavailable_records_unobservable_signer_as_null(self):
        receipt = self.rows["effect-receipt-bytes-unavailable"]["inputs"]["effect_receipt"]
        self.assertEqual(receipt["custody"], "bytes_unavailable")
        self.assertIsNone(receipt["bytes_match_digest"])
        self.assertIn("signed_by_effect_owner", receipt)
        self.assertIsNone(receipt["signed_by_effect_owner"])
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        got = ad.evaluate_row(self.rows["effect-receipt-bytes-unavailable"], self.bundle)
        self.assertEqual(got["layers"]["binding"], "verified")
        self.assertEqual((got["native_verdict"], got["disposition"]), ("unresolved", "hold"))
        self.assertEqual(got["finding"], "effect_receipt_bytes_unavailable")
        self.assertEqual(got["gap"], "receipt_bytes")
        self.assertEqual(got["layers"]["effect_evidence"], "unresolved")
        self.assertEqual(got["layers"]["custody"], "unresolved:bytes_unavailable")

    def test_no_unobservable_effect_receipt_flag_is_true(self):
        for row in self.bundle["rows"]:
            receipt = row["inputs"].get("effect_receipt")
            if isinstance(receipt, dict) and receipt.get("custody") == "bytes_unavailable":
                self.assertIsNone(receipt.get("bytes_match_digest"), row["id"])
                self.assertIsNone(receipt.get("signed_by_effect_owner"), row["id"])

    def test_custody_contradicted_stays_unresolved_without_authoritative_pin(self):
        inputs = self.rows["effect-receipt-custody-contradicted"]["inputs"]
        self.assertIs(inputs["effect_receipt"]["bytes_match_digest"], False)
        self.assertNotIn("pin_claimed_authoritative", inputs["statement"])
        self.assertNotIn("executor_pinned_mismatched_digest", inputs["statement"])
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        got = ad.evaluate_row(self.rows["effect-receipt-custody-contradicted"], self.bundle)
        self.assertEqual((got["native_verdict"], got["disposition"]), ("unresolved", "hold"))
        self.assertEqual(got["finding"], "effect_receipt_custody_contradicted")
        self.assertEqual(got["gap"], "receipt")
        self.assertEqual(got["layers"]["effect_evidence"], "not_counted")
        self.assertEqual(got["layers"]["custody"], "contradicted")

    def test_authoritative_digest_mismatch_is_signed_self_contradiction(self):
        row = self.rows["effect-receipt-authoritative-digest-mismatch"]
        self.assertEqual(row["category"], "negative")
        statement = row["inputs"]["statement"]
        receipt = row["inputs"]["effect_receipt"]
        self.assertEqual(statement["signer_role"], "executor")
        self.assertIs(statement["pin_claimed_authoritative"], True)
        self.assertIs(statement["executor_pinned_mismatched_digest"], True)
        self.assertIs(receipt["bytes_match_digest"], False)
        base = self.rows["effect-receipt-custody-contradicted"]["inputs"]
        self.assertEqual(receipt, base["effect_receipt"])
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        bound = self.bundle["receipts"][row["inputs"]["receipt_id"]]
        self.assertEqual(bound[0]["spec"], "botvow/0.3")
        self.assertEqual(botvow.verify(bound), [])
        got = ad.evaluate_row(row, self.bundle)
        self.assertEqual(got["layers"]["binding"], "verified")
        self.assertEqual((got["native_verdict"], got["disposition"]), ("violated", "fail"))
        self.assertEqual(got["finding"], "effect_receipt_authoritative_digest_mismatch")
        self.assertIsNone(got["gap"])
        self.assertEqual(got["layers"]["effect_evidence"], "contradicted")
        self.assertEqual(got["layers"]["custody"], "authoritative_mismatch")
        self.assertFalse(got["execution_authorized"])


    def test_unresolved_is_never_preserved(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        _bundle, results, _failures = ad.run_bundle(VECTORS_PATH)
        for got in results:
            self.assertFalse(got["execution_authorized"], got["id"])
            if got["disposition"] == "hold" and got["finding"] != "check_not_run":
                self.assertEqual(got["native_verdict"], "unresolved", got["id"])
                self.assertTrue(got["gap"], got["id"])

    def test_adapter_never_reads_expected(self):
        for row in self.bundle["rows"]:
            wrapped = ForbiddenExpected(copy.deepcopy(row))
            got = ad.evaluate_row(wrapped, self.bundle)
            self.assertEqual(got["id"], row["id"])

    def test_hybrid_receipt_is_hold_not_invalid_without_mldsa(self):
        row = self.rows["completed-within-authority"]
        with patch.object(ad, "mldsa_available", return_value=False):
            got = ad.evaluate_row(row, self.bundle)
        self.assertEqual(got["finding"], "check_not_run")
        self.assertEqual(got["disposition"], "hold")


if __name__ == "__main__":
    unittest.main()
