# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""ucp-1311/0.1 offline intent-reference vectors."""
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

import ucp_1311_adapter as ad
import botvow

VECTORS_PATH = os.path.join(ROOT, "interop", "ucp-1311", "vectors.json")
README_PATH = os.path.join(ROOT, "interop", "ucp-1311", "README.md")
RUNNER = os.path.join(ROOT, "scripts", "run_ucp_1311_vectors.py")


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

    def need_mldsa(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")

    def got(self, row_id):
        self.need_mldsa()
        return ad.evaluate_row(self.rows[row_id], self.bundle)

    def rebind(self, row):
        """Point a modified row at a receipt that binds the modified bundle, if one exists."""
        digest = ad.evidence_sha256(row["inputs"])
        for rid, receipt in self.bundle["receipts"].items():
            if ad._receipt_payload_sha256(receipt) == digest:
                row["inputs"]["receipt_id"] = rid
                return True
        return False

    def test_schema(self):
        self.assertEqual(self.bundle["schema"], "ucp-1311/0.1")
        self.assertEqual(self.bundle["source"], "Universal-Commerce-Protocol/ucp#1311")
        self.assertEqual(self.bundle["profile"], "ucp-1311-fixtures")
        self.assertEqual(len(self.bundle["rows"]), 46)
        self.assertEqual(len(self.rows), 46)

    def test_receipts_are_shared_and_hold_no_private_keys(self):
        blob = json.dumps(self.bundle)
        self.assertNotIn("privkey", blob)
        self.assertNotIn("pq_privkey", blob)
        receipts = self.bundle["receipts"]
        used = {row["inputs"].get("receipt_id") for row in self.bundle["rows"] if row["inputs"].get("receipt_id")}
        self.assertTrue(used.issubset(set(receipts)))
        digests = [ad._receipt_payload_sha256(r) for r in receipts.values()]
        self.assertEqual(len(digests), len(set(digests)), "receipts are deduplicated by bound digest")
        for receipt_id, receipt in receipts.items():
            self.assertEqual(receipt[0]["spec"], "botvow/0.3", receipt_id)
            parties = receipt[0]["content"]["parties"]
            self.assertTrue(all(p.get("pq_alg") == "ML-DSA-87" for p in parties), receipt_id)
            self.assertEqual(botvow.verify(receipt), [], receipt_id)

    def test_every_expected_row_disclaims_execution(self):
        for row in self.bundle["rows"]:
            self.assertIs(row["expected"]["execution_authorized"], False, row["id"])

    def test_readme_states_offline_limit(self):
        self.assertIn("not a maintainer decision", self.bundle["notes"])
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("not a maintainer decision", text)
        self.assertIn("does **not** prove", text)
        self.assertIn("check_not_run", text)
        self.assertIn("ucp-1311/0.1", text)
        self.assertNotIn("partnership", text.lower())

    def test_every_row_matches_expected(self):
        self.need_mldsa()
        _bundle, results, failures = ad.run_bundle(VECTORS_PATH)
        self.assertEqual(failures, [])
        self.assertEqual(len(results), 46)
        for got in results:
            self.assertIs(got["execution_authorized"], False, got["id"])

    def test_category_breakdown(self):
        counts = {}
        for row in self.bundle["rows"]:
            counts[row["category"]] = counts.get(row["category"], 0) + 1
        self.assertEqual(sum(counts.values()), 46)
        self.assertEqual(set(counts), {"positive", "negative", "hold"})

    def test_three_checks_are_reported_separately(self):
        got = self.got("standing-limit-in-force-within-limits")
        self.assertEqual(got["checks"]["reference_check"], "matched")
        self.assertEqual(got["checks"]["in_force_check"], "in_force")
        self.assertEqual(got["checks"]["coverage_check"], "within_limits")
        self.assertEqual((got["native_verdict"], got["disposition"]), ("supported", "pass"))

    def test_matching_reference_does_not_establish_in_force_or_coverage(self):
        expired = self.got("matching-reference-authorization-expired")
        withdrawn = self.got("matching-reference-withdrawn-before-completion")
        over = self.got("order-amount-outside-standing-limit")
        for got in (expired, withdrawn, over):
            self.assertEqual(got["checks"]["reference_check"], "matched", got["id"])
            self.assertEqual((got["native_verdict"], got["disposition"]), ("violated", "fail"), got["id"])
        self.assertEqual(expired["finding"], "authorization_expired_before_completion")
        self.assertEqual(withdrawn["finding"], "authorization_withdrawn_before_completion")
        self.assertEqual(over["finding"], "order_outside_limits")
        self.assertEqual(over["checks"]["in_force_check"], "in_force")

    def test_echo_changes_are_named_refusals(self):
        expected = {
            "reference-truncated-on-order": "reference_truncated",
            "reference-reencoded-uppercase": "reference_reencoded",
            "reference-reencoded-base64url": "reference_reencoded",
            "scheme-substituted-on-order": "scheme_substituted",
            "newer-scheme-identifier-same-value": "scheme_version_mismatch",
            "reference-value-altered": "reference_altered",
            "reference-cleared-by-update-but-carried": "reference_cleared_but_carried",
            "reference-not-carried-onto-order": "reference_not_carried",
            "reference-added-on-order": "reference_added",
        }
        for row_id, finding in expected.items():
            got = self.got(row_id)
            self.assertEqual((got["disposition"], got["finding"]), ("fail", finding), row_id)

    def test_absence_and_unrecognized_scheme_are_not_failures(self):
        for row_id, finding in (
            ("order-has-no-intent-reference", "intent_reference_absent"),
            ("reference-cleared-by-update-and-absent-on-order", "intent_reference_absent"),
            ("unrecognized-scheme-echoed-unchanged", "scheme_unrecognized"),
            ("matching-reference-record-unavailable", "authorization_record_unavailable"),
        ):
            got = self.got(row_id)
            self.assertEqual((got["native_verdict"], got["disposition"], got["finding"]), ("unresolved", "hold", finding), row_id)
            self.assertTrue(got["gap"], row_id)

    def test_status_paired_controls(self):
        a = self.got("status-control-a-explicit-in-force")
        b = self.got("status-control-b-missing-map")
        c = self.got("status-control-c-dated-map-omits-record")
        self.assertEqual((a["native_verdict"], a["disposition"]), ("supported", "pass"))
        self.assertEqual((b["disposition"], b["finding"]), ("hold", "authorization_status_missing"))
        self.assertEqual((c["disposition"], c["finding"]), ("hold", "authorization_status_missing_entry"))
        self.assertEqual(c["checks"]["reference_check"], "matched")

    def test_omitted_null_and_unknown_status_entries_hold(self):
        for row_id, finding in (
            ("status-entry-null", "authorization_status_missing_entry"),
            ("status-entry-without-status", "authorization_status_missing_entry"),
            ("status-entry-unknown-value", "authorization_status_unknown"),
            ("status-map-undated", "authorization_status_undated"),
            ("status-map-stale", "authorization_status_stale"),
            ("status-map-expired", "authorization_status_expired"),
        ):
            got = self.got(row_id)
            self.assertEqual((got["disposition"], got["finding"]), ("hold", finding), row_id)

    def test_dated_map_without_records_object_holds(self):
        self.need_mldsa()
        row = copy.deepcopy(self.rows["status-control-a-explicit-in-force"])
        row["inputs"]["authorization_status"] = {"issued_at": "2026-12-20T11:55:00Z"}
        # The modified bundle is not bound by a stored receipt, so bind check fails first.
        # Evaluate the status view directly for the omitted-entry case.
        reason, value, _when = ad.status_view(row["inputs"]["authorization_status"], "auth-standing-1")
        self.assertEqual(reason, "authorization_status_missing_entry")
        self.assertIsNone(value)

    def test_withdrawal_after_completion_keeps_evidence(self):
        got = self.got("withdrawn-after-completion-still-evidence")
        self.assertEqual((got["disposition"], got["finding"]), ("pass", "valid"))
        self.assertEqual(got["checks"]["in_force_check"], "in_force_at_completion")
        later = self.got("withdrawal-seen-later-order-unknown")
        self.assertEqual((later["disposition"], later["finding"]), ("hold", "withdrawal_order_unknown"))

    def test_reuse_and_scope(self):
        ok = self.got("standing-limit-later-purchase-within-max")
        reuse = self.got("standing-limit-reuse-after-max-purchases")
        missing = self.got("prior-uses-unavailable")
        self.assertEqual(ok["disposition"], "pass")
        self.assertEqual((reuse["disposition"], reuse["finding"]), ("fail", "authorization_reuse_exceeded"))
        self.assertEqual((missing["disposition"], missing["finding"]), ("hold", "prior_uses_unavailable"))
        for row_id in ("merchant-outside-allowlist", "currency-mismatch", "order-amount-outside-standing-limit"):
            self.assertEqual(self.got(row_id)["finding"], "order_outside_limits", row_id)

    def test_tampering_and_missing_binding(self):
        tampered = self.got("tampered-evidence-bundle")
        missing = self.got("missing-binding")
        self.assertEqual((tampered["disposition"], tampered["finding"]), ("fail", "tampered_binding"))
        self.assertEqual((missing["disposition"], missing["finding"]), ("fail", "missing_binding"))
        self.need_mldsa()
        row = copy.deepcopy(self.rows["standing-limit-in-force-within-limits"])
        row["inputs"]["order"]["merchant"] = "other-shop.example"
        got = ad.evaluate_row(row, self.bundle)
        self.assertEqual(got["finding"], "tampered_binding")

    def test_schema_rejections(self):
        for row_id in ("schema-value-over-512", "schema-invalid-scheme"):
            got = self.got(row_id)
            self.assertEqual((got["disposition"], got["finding"]), ("fail", "intent_reference_schema_invalid"), row_id)

    def test_ap2_value_meaning_stays_open(self):
        got = self.got("ap2-scheme-value-meaning-open")
        self.assertEqual((got["native_verdict"], got["disposition"], got["finding"]), ("unresolved", "hold", "ap2_value_meaning_unresolved"))

    def test_unknown_profile_is_held(self):
        got = self.got("unknown-profile")
        self.assertEqual((got["disposition"], got["finding"]), ("hold", "unknown_input"))

    def test_unresolved_is_never_supported(self):
        self.need_mldsa()
        _bundle, results, _failures = ad.run_bundle(VECTORS_PATH)
        for got in results:
            self.assertIs(got["execution_authorized"], False, got["id"])
            if got["disposition"] == "hold" and got["finding"] != "check_not_run":
                self.assertEqual(got["native_verdict"], "unresolved", got["id"])
                self.assertTrue(got["gap"], got["id"])
            if got["disposition"] == "pass":
                self.assertEqual(got["native_verdict"], "supported", got["id"])

    def test_adapter_never_reads_expected(self):
        for row in self.bundle["rows"]:
            wrapped = ForbiddenExpected(copy.deepcopy(row))
            got = ad.evaluate_row(wrapped, self.bundle)
            self.assertEqual(got["id"], row["id"])

    def test_hybrid_receipt_is_hold_not_invalid_without_mldsa(self):
        row = self.rows["standing-limit-in-force-within-limits"]
        with patch.object(ad, "mldsa_available", return_value=False):
            got = ad.evaluate_row(row, self.bundle)
        self.assertEqual(got["finding"], "check_not_run")
        self.assertEqual(got["disposition"], "hold")
        self.assertEqual(got["native_verdict"], "check_not_run")

    def test_cli_table_and_json(self):
        self.need_mldsa()
        proc = subprocess.run([sys.executable, RUNNER, "--table"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("# schema: ucp-1311/0.1", proc.stdout)
        self.assertIn("# passed: 46/46", proc.stdout)
        proc = subprocess.run([sys.executable, RUNNER, "--json"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["count"], 46)
        self.assertEqual(payload["failed"], 0)
        self.assertTrue(all(r["execution_authorized"] is False for r in payload["rows"]))


if __name__ == "__main__":
    unittest.main()
