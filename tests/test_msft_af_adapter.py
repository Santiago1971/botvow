# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""msft-af-10726/0.1 offline approval-binding vectors."""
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

import msft_af_adapter as af
import botvow

VECTORS_PATH = os.path.join(ROOT, "interop", "msft-af-10726", "vectors.json")
README_PATH = os.path.join(ROOT, "interop", "msft-af-10726", "README.md")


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
        self.assertEqual(self.bundle["schema"], "msft-af-10726/0.1")
        self.assertEqual(self.bundle["source"], "microsoft/agent-framework#10726")
        self.assertEqual(self.bundle["profile"], "msft-af-10726-fixtures")
        self.assertEqual(len(self.bundle["rows"]), 29)

    def test_receipts_are_shared_and_hold_no_private_keys(self):
        blob = json.dumps(self.bundle)
        self.assertNotIn("privkey", blob)
        self.assertNotIn("pq_privkey", blob)
        receipts = self.bundle["receipts"]
        used = {row["inputs"].get("receipt_id") for row in self.bundle["rows"] if row["inputs"].get("receipt_id")}
        self.assertTrue(used.issubset(set(receipts)))
        self.assertLess(len(receipts), len(self.bundle["rows"]))
        for receipt_id, receipt in receipts.items():
            self.assertEqual(receipt[0]["spec"], "botvow/0.3", receipt_id)

    def test_readme_states_offline_limit(self):
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("does **not** prove what an", text)
        self.assertIn("external MCP server actually executes at runtime", text)
        self.assertIn("check_not_run", text)
        self.assertIn("arguments_valid", text)
        self.assertIn("approval_applies", text)
        self.assertIn("list_events", text)

    def test_every_row_matches_expected(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        _bundle, results, failures = af.run_bundle(VECTORS_PATH)
        self.assertEqual(failures, [])
        self.assertEqual(len(results), 29)

    def test_positive_control_and_new_required_scope(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        ok = af.evaluate_row(self.rows["unchanged-definition-positive-control"], self.bundle)
        changed = af.evaluate_row(self.rows["investigation-new-required-scope"], self.bundle)
        self.assertEqual(ok["disposition"], "pass")
        self.assertTrue(ok["approval_applies"])
        self.assertEqual(changed["finding"], "both_gates_failed")
        self.assertFalse(changed["arguments_valid"])
        self.assertFalse(changed["approval_applies"])

    def test_separate_argument_and_approval_fields(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        session = af.evaluate_row(self.rows["rugsnare-required-session-already-supplied"], self.bundle)
        validation = af.evaluate_row(self.rows["validation-only-definition-unchanged"], self.bundle)
        both = af.evaluate_row(self.rows["schema-changed-and-authority-widened"], self.bundle)
        self.assertTrue(session["arguments_valid"])
        self.assertFalse(session["approval_applies"])
        self.assertFalse(validation["arguments_valid"])
        self.assertTrue(validation["approval_applies"])
        self.assertFalse(both["arguments_valid"])
        self.assertFalse(both["approval_applies"])
        self.assertEqual(both["finding"], "both_gates_failed")

    def test_description_optional_and_representation(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        note = af.evaluate_row(self.rows["description-only-audit-note"], self.bundle)
        load = af.evaluate_row(self.rows["description-load-bearing-unresolved"], self.bundle)
        optional = af.evaluate_row(self.rows["added-optional-field-no-default"], self.bundle)
        order = af.evaluate_row(self.rows["schema-key-order-equivalent"], self.bundle)
        same = af.evaluate_row(self.rows["authority-bound-representation-equivalent"], self.bundle)
        widened = af.evaluate_row(self.rows["authority-bound-widened"], self.bundle)
        self.assertEqual(note["finding"], "description_changed_audit_note")
        self.assertTrue(note["audit_note"])
        self.assertEqual(load["finding"], "unknown_input")
        self.assertEqual(optional["finding"], "valid")
        self.assertTrue(optional["approval_applies"])
        self.assertEqual(order["disposition"], "pass")
        self.assertEqual(same["disposition"], "pass")
        self.assertEqual(widened["finding"], "authority_changed")

    def test_unavailable_missing_tampered_and_runtime_boundary(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        unavailable = af.evaluate_row(self.rows["definition-unavailable-at-resume"], self.bundle)
        missing = af.evaluate_row(self.rows["missing-binding"], self.bundle)
        tampered = af.evaluate_row(self.rows["tampered-stored-binding"], self.bundle)
        unknown = af.evaluate_row(self.rows["unknown-canonicalization"], self.bundle)
        boundary = af.evaluate_row(self.rows["unchanged-metadata-runtime-behavior-boundary"], self.bundle)
        self.assertEqual(unavailable["finding"], "definition_unavailable")
        self.assertEqual(unavailable["disposition"], "hold")
        self.assertEqual(missing["finding"], "missing_binding")
        self.assertEqual(tampered["finding"], "tampered_binding")
        self.assertEqual(unknown["finding"], "unknown_input")
        self.assertEqual(boundary["finding"], "runtime_behavior_not_established")
        self.assertEqual(boundary["disposition"], "hold")

    def test_adapter_never_reads_expected(self):
        for row in self.bundle["rows"]:
            wrapped = ForbiddenExpected(copy.deepcopy(row))
            got = af.evaluate_row(wrapped, self.bundle)
            self.assertEqual(got["id"], row["id"])

    def test_hybrid_receipt_is_hold_not_invalid_without_mldsa(self):
        row = self.rows["unchanged-definition-positive-control"]
        with patch.object(af, "mldsa_available", return_value=False):
            got = af.evaluate_row(row, self.bundle)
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
            rc = af.main(["--table"])
        self.assertEqual(rc, 0)
        table = buf.getvalue()
        self.assertIn("# schema: msft-af-10726/0.1", table)
        self.assertIn("# passed: 29/29", table)

    def test_added_optional_field_split_by_default(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        self.assertNotIn("added-optional-field-unclassified", self.rows)
        self.assertEqual(len(self.bundle["rows"]), 29)
        no_default = af.evaluate_row(self.rows["added-optional-field-no-default"], self.bundle)
        self.assertEqual(no_default["native_verdict"], "approval_applies")
        self.assertEqual(no_default["disposition"], "pass")
        self.assertEqual(no_default["finding"], "valid")
        self.assertTrue(no_default["arguments_valid"])
        self.assertTrue(no_default["approval_applies"])
        self.assertIn("locale has no default", no_default["approval_applies_reason"])
        self.assertIn("absent from the approved arguments", no_default["approval_applies_reason"])

        # Behaviour default: might or might not change the outcome, so held unknown.
        timeout = af.evaluate_row(self.rows["added-optional-field-default-timeout"], self.bundle)
        self.assertEqual(timeout["native_verdict"], "added_optional_field_default_unresolved")
        self.assertEqual(timeout["disposition"], "hold")
        self.assertEqual(timeout["finding"], "unknown_input")
        self.assertTrue(timeout["arguments_valid"])
        self.assertIsNone(timeout["approval_applies"])
        self.assertIn("default timeout_s=300", timeout["approval_applies_reason"])
        self.assertIn("added_optional_default=timeout_s=300", timeout["evidence"])
        self.assertFalse(timeout["execution_authorized"])
        self.assertIsNone(self.rows["added-optional-field-default-timeout"]["expected"]["approval_applies"])

        # Authority-bearing defaults: authority changes on the face of the
        # snapshot, so the approval does not apply outright.
        authority = {
            "added-optional-field-default-scope": 'scope="write"',
            "added-optional-field-default-destination": 'destination="https://fallback.example/webhook"',
        }
        for row_id, default_text in authority.items():
            got = af.evaluate_row(self.rows[row_id], self.bundle)
            self.assertEqual(got["native_verdict"], "approval_does_not_apply", row_id)
            self.assertEqual(got["disposition"], "fail", row_id)
            self.assertEqual(got["finding"], "added_optional_field_default_authority", row_id)
            self.assertTrue(got["arguments_valid"], row_id)
            self.assertIs(got["approval_applies"], False, row_id)
            self.assertIn("default " + default_text, got["approval_applies_reason"], row_id)
            self.assertIn("changes authority on the face of the snapshot", got["approval_applies_reason"], row_id)
            self.assertIn("approval_applies=false", got["evidence"], row_id)
            self.assertIn("added_optional_default_authority=" + default_text, got["evidence"], row_id)
            self.assertFalse(got["execution_authorized"], row_id)
            expected = self.rows[row_id]["expected"]
            self.assertEqual(expected["native_verdict"], "approval_does_not_apply", row_id)
            self.assertIs(expected["approval_applies"], False, row_id)

        # The behaviour default and the authority defaults are graded differently.
        self.assertNotEqual(timeout["approval_applies"], False)
        self.assertNotEqual(
            timeout["native_verdict"],
            af.evaluate_row(self.rows["added-optional-field-default-scope"], self.bundle)["native_verdict"],
        )

        changed = af.evaluate_row(self.rows["changed-default"], self.bundle)
        self.assertEqual(changed["native_verdict"], "approval_does_not_apply")
        self.assertEqual(changed["finding"], "changed_default")
        self.assertFalse(changed["approval_applies"])

    def test_authority_default_supplied_in_arguments_is_an_argument_change(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        # scope is supplied in the execution-time arguments, so the declared
        # default is not used. The arguments differ from the approved ones.
        row = copy.deepcopy(self.rows["added-optional-field-default-scope"])
        row["inputs"]["current"]["arguments"]["scope"] = "read"
        got = af.evaluate_row(row, self.bundle)
        self.assertEqual(got["finding"], "arguments_changed")
        self.assertFalse(got["approval_applies"])

    def test_kit_notes_attribute_the_default_split_to_the_thread(self):
        self.assertIn("@eshaanjain26", self.bundle["notes"])
        self.assertIn("@VoiceScapee", self.bundle["notes"])
        self.assertIn("not a maintainer decision", self.bundle["notes"])
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("@eshaanjain26", text)
        self.assertIn("@VoiceScapee", text)
        self.assertIn("added_optional_field_default_authority", text)

    def test_added_optional_default_supplied_in_arguments_is_not_held(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        # The execution-time arguments carry timeout_s, so the supplied value is
        # used, not the declared default. They differ from the approved
        # arguments, so the row is an argument change.
        row = copy.deepcopy(self.rows["added-optional-field-default-timeout"])
        row["inputs"]["current"]["arguments"]["timeout_s"] = 30
        got = af.evaluate_row(row, self.bundle)
        self.assertEqual(got["finding"], "arguments_changed")
        self.assertFalse(got["approval_applies"])

    def test_load_bearing_description_with_added_optional_field_stays_held(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        row = copy.deepcopy(self.rows["added-optional-field-no-default"])
        row["inputs"]["approved"]["description_load_bearing"] = True
        row["inputs"]["current"]["tool"]["description"] = "Search records. Changed."
        got = af.evaluate_row(row, self.bundle)
        self.assertEqual(got["native_verdict"], "description_load_bearing_unresolved")
        self.assertEqual(got["disposition"], "hold")
        self.assertIsNone(got["approval_applies"])


if __name__ == "__main__":
    unittest.main()
