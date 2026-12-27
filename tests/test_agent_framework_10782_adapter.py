# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""agent-framework-10782/0.1 offline tool-approval decision vectors."""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.join(ROOT, "ref"))

import agent_framework_10782_adapter as af
import botvow

VECTORS_PATH = os.path.join(ROOT, "interop", "agent-framework-10782", "vectors.json")
README_PATH = os.path.join(ROOT, "interop", "agent-framework-10782", "README.md")
RUNNER = os.path.join(ROOT, "scripts", "run_agent_framework_10782_vectors.py")
ROW_COUNT = 31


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


class AgentFrameworkVectorFileTests(unittest.TestCase):
    def setUp(self):
        self.bundle = load_bundle()
        self.rows = {row["id"]: row for row in self.bundle["rows"]}

    def result(self, row_id):
        return af.evaluate_row(self.rows[row_id], self.bundle)

    def test_schema(self):
        self.assertEqual(self.bundle["schema"], "agent-framework-10782/0.1")
        self.assertEqual(self.bundle["source"], "microsoft/agent-framework#10782")
        self.assertEqual(self.bundle["profile"], "agent-framework-10782-fixtures")
        self.assertEqual(len(self.bundle["rows"]), ROW_COUNT)
        self.assertEqual(len(self.rows), ROW_COUNT)

    def test_receipts_hold_no_private_keys(self):
        blob = json.dumps(self.bundle)
        self.assertNotIn("privkey", blob)
        self.assertNotIn("pq_privkey", blob)
        used = {row["inputs"].get("receipt_id") for row in self.bundle["rows"] if row["inputs"].get("receipt_id")}
        self.assertTrue(used.issubset(set(self.bundle["receipts"])))
        for receipt in self.bundle["receipts"].values():
            self.assertEqual(receipt[0]["spec"], "botvow/0.3")

    def test_records_carry_no_raw_arguments(self):
        for row in self.bundle["rows"]:
            for record in row["inputs"]["records"]:
                self.assertNotIn("arguments", record, row["id"])

    def test_notes_say_not_a_maintainer_decision(self):
        self.assertTrue(any("Not a maintainer decision" in n for n in self.bundle["notes"]))

    def test_every_row_matches_expected(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        _bundle, results, failures = af.run_bundle(VECTORS_PATH)
        self.assertEqual(failures, [])
        self.assertEqual(len(results), ROW_COUNT)

    def test_fresh_and_standing_rule_print_differently(self):
        fresh = self.result("fresh-user-approval-recorded")
        reuse = self.result("standing-rule-reuse-recorded")
        self.assertEqual(fresh["native_verdict"], "fresh_approval_recorded")
        self.assertEqual(reuse["native_verdict"], "standing_rule_reuse_recorded")
        self.assertEqual(reuse["sources"], ["standing_rule"])

    def test_missing_provenance_is_unknown_never_fresh(self):
        for row_id in ("source-missing-is-unknown-not-fresh", "synthetic-approval-source-unknown"):
            got = self.result(row_id)
            self.assertEqual(got["native_verdict"], "source_unknown", row_id)
            self.assertEqual(got["sources"], ["unknown"], row_id)
            self.assertEqual(got["disposition"], "hold", row_id)
        held = self.result("standing-rule-without-grant-id")
        self.assertEqual(held["finding"], "grant_id_not_recorded")
        self.assertEqual(held["disposition"], "hold")

    def test_denial_and_abandonment_are_rows(self):
        denial = self.result("denial-recorded-without-execute-tool")
        self.assertEqual(denial["native_verdict"], "denial_recorded")
        self.assertEqual(denial["decision_count"], 1)
        abandoned = self.result("abandonment-host-emitted")
        self.assertEqual(abandoned["native_verdict"], "abandonment_recorded")
        self.assertEqual(abandoned["decision_count"], 1)

    def test_reemission_is_one_decision_with_new_record_ids(self):
        for row_id in ("same-process-replay-same-decision", "restart-replay-new-proof-id-same-decision"):
            row = self.rows[row_id]
            proofs = {r["proof_id"] for r in row["inputs"]["records"]}
            self.assertEqual(len(proofs), 2, row_id)
            got = self.result(row_id)
            self.assertEqual(got["record_count"], 2, row_id)
            self.assertEqual(got["decision_count"], 1, row_id)
            self.assertEqual(got["native_verdict"], "duplicate_same_decision", row_id)

    def test_identical_arguments_independent_approvals_stay_distinct(self):
        row = self.rows["identical-arguments-independent-approvals"]
        digests = {r["exercise"]["executed_arguments_digest"] for r in row["inputs"]["records"]}
        self.assertEqual(len(digests), 1)
        got = self.result(row["id"])
        self.assertEqual(got["decision_count"], 2)
        self.assertEqual(got["native_verdict"], "independent_decisions")

    def test_join_needs_call_id_and_scope(self):
        self.assertEqual(self.result("missing-call-id-not-joinable")["finding"], "call_id_missing")
        self.assertEqual(self.result("missing-scope-not-joinable")["finding"], "decision_scope_missing")
        joined = self.result("scoped-join-matches-execute-tool")
        self.assertEqual(joined["join"], "joined")
        self.assertEqual(joined["disposition"], "pass")
        cross = self.result("cross-run-call-id-reuse-refused-join")
        self.assertEqual(cross["native_verdict"], "join_refused_cross_scope")
        self.assertEqual(cross["disposition"], "fail")

    def test_exact_payload_and_policy_range_grade_differently(self):
        self.assertEqual(self.result("standing-exact-payload-match-covered")["coverage"], "covered")
        drift = self.result("standing-exact-payload-amount-changed-drift")
        self.assertEqual(drift["native_verdict"], "drift")
        self.assertEqual(drift["coverage"], "not_covered")
        for row_id in ("standing-policy-range-inside-range-covered", "standing-policy-range-inert-optional-field-covered"):
            got = self.result(row_id)
            self.assertEqual(got["coverage"], "covered", row_id)
            self.assertEqual(got["finding"], "within_policy_range", row_id)
        self.assertEqual(self.result("standing-policy-range-outside-range-not-covered")["finding"], "outside_policy_range")
        kind = self.result("standing-grant-kind-not-recorded")
        self.assertEqual(kind["coverage"], "unknown")
        self.assertEqual(kind["finding"], "grant_kind_not_recorded")

    def test_revised_schema_and_revoked_grant_are_not_covered(self):
        self.assertEqual(self.result("identical-arguments-revised-schema-not-covered")["finding"], "schema_revised_meaning_may_differ")
        self.assertEqual(self.result("revoked-grant-hash-match-not-covered")["finding"], "grant_revoked_at_exercise")
        self.assertEqual(self.result("fresh-approval-edited-before-execution-drift")["native_verdict"], "drift")

    def test_not_checked_and_continuity(self):
        unchecked = self.result("coverage-not-checked-is-unknown")
        self.assertEqual(unchecked["coverage"], "unknown")
        self.assertEqual(unchecked["disposition"], "hold")
        broken = self.result("evaluated-dispatched-revision-mismatch")
        self.assertEqual(broken["native_verdict"], "continuity_broken")
        self.assertEqual(broken["disposition"], "fail")

    def test_canonical_form_is_named(self):
        self.assertEqual(self.result("known-canonical-form-recorded")["disposition"], "pass")
        for row_id in ("unknown-canonical-form-held", "digest-without-canonical-form-held"):
            got = self.result(row_id)
            self.assertEqual(got["native_verdict"], "unknown_canonical_form", row_id)
            self.assertEqual(got["disposition"], "hold", row_id)

    def test_canonical_digest_is_order_independent(self):
        a = af.canonical_arguments_digest({"amount": 150, "recipient": "acct-a"})
        b = af.canonical_arguments_digest({"recipient": "acct-a", "amount": 150})
        c = af.canonical_arguments_digest({"amount": 2500, "recipient": "acct-a"})
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)

    def test_applied_at_absent_is_unknown(self):
        got = self.result("applied-at-absent-is-unknown")
        self.assertEqual(got["applied_at"], "unknown")
        self.assertEqual(got["native_verdict"], "applied_at_unknown")

    def test_binding_failures(self):
        self.assertEqual(self.result("tampered-source-binding")["native_verdict"], "binding_invalid")
        self.assertEqual(self.result("missing-binding")["native_verdict"], "not_bound")

    def test_execution_never_authorized(self):
        for row in self.bundle["rows"]:
            self.assertFalse(af.evaluate_row(row, self.bundle)["execution_authorized"], row["id"])

    def test_adapter_never_reads_expected(self):
        for row in self.bundle["rows"]:
            wrapped = ForbiddenExpected(copy.deepcopy(row))
            got = af.evaluate_row(wrapped, self.bundle)
            self.assertEqual(got["id"], row["id"])

    def test_changing_expected_does_not_change_the_result(self):
        row = copy.deepcopy(self.rows["standing-rule-reuse-recorded"])
        before = af.evaluate_row(row, self.bundle)
        row["expected"] = {"native_verdict": "fresh_approval_recorded"}
        self.assertEqual(af.evaluate_row(row, self.bundle), before)

    def test_hybrid_receipt_is_hold_not_invalid_without_mldsa(self):
        with patch.object(af, "mldsa_available", return_value=False):
            got = self.result("fresh-user-approval-recorded")
        self.assertEqual(got["finding"], "check_not_run")
        self.assertEqual(got["disposition"], "hold")

    def test_cli_table_and_json_exit_zero(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        table = subprocess.run([sys.executable, RUNNER, "--table"], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(table.returncode, 0, table.stderr)
        self.assertIn("# schema: agent-framework-10782/0.1", table.stdout)
        self.assertIn("# passed: 31/31", table.stdout)
        js = subprocess.run([sys.executable, RUNNER, "--json"], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(js.returncode, 0, js.stderr)
        payload = json.loads(js.stdout)
        self.assertEqual(payload["count"], ROW_COUNT)
        self.assertEqual(payload["failed"], 0)

    def test_cli_fails_when_expected_disagrees(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        bundle = load_bundle()
        bundle["rows"][0]["expected"]["native_verdict"] = "denial_recorded"
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(bundle, fh)
            path = fh.name
        try:
            proc = subprocess.run([sys.executable, RUNNER, "--table", "--vectors", path], capture_output=True, text=True, cwd=ROOT)
        finally:
            os.unlink(path)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("FAIL fresh-user-approval-recorded", proc.stderr)

    def test_readme_states_offline_limit(self):
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("does **not** prove what the framework emitted at runtime", text)
        self.assertIn("scripts/run_agent_framework_10782_vectors.py --table", text)
        self.assertIn("not a maintainer decision", text)
        self.assertNotIn("partnership", text.lower())


if __name__ == "__main__":
    unittest.main()
