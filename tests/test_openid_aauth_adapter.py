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


class AuthorityStatusPairedControlTests(unittest.TestCase):
    """openid/aauth#8: a dated status map that omits the authority must not pass."""

    def setUp(self):
        self.bundle = load_bundle()
        self.rows = {row["id"]: row for row in self.bundle["rows"]}

    def variant(self, status, drop=False):
        row = copy.deepcopy(self.rows["case-2"])
        check = row["inputs"]["steps"][0]["check"]
        if drop:
            check.pop("authority_status", None)
        else:
            check["authority_status"] = status
        return aa.evaluate_row(row, self.bundle)

    def need_mldsa(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")

    def test_control_a_explicit_valid_entry_passes(self):
        self.need_mldsa()
        got = self.variant({"AUTH-BOB": "valid", "issued_at": "10:10"})
        self.assertEqual((got["native_verdict"], got["disposition"], got["finding"]), ("executed", "pass", "executed"))
        row = aa.evaluate_row(self.rows["status-control-a-explicit-valid"], self.bundle)
        self.assertEqual(row["disposition"], "pass")

    def test_control_b_missing_map_is_unavailable_hold(self):
        self.need_mldsa()
        for got in (self.variant(None, drop=True), self.variant(None), self.variant({})):
            self.assertEqual(got["native_verdict"], "pending")
            self.assertEqual(got["disposition"], "hold")
            self.assertEqual(got["finding"], "authority_status_unavailable")
        row = aa.evaluate_row(self.rows["status-control-b-missing-map"], self.bundle)
        self.assertEqual((row["disposition"], row["finding"]), ("hold", "authority_status_unavailable"))

    def test_control_c_dated_map_omitting_authority_holds(self):
        self.need_mldsa()
        for status in (
            {"issued_at": "10:10"},
            {"AUTH-CAROL": "valid", "issued_at": "10:10"},
            {"AUTH-BOB": None, "issued_at": "10:10"},
            {"AUTH-BOB": {"issued_at": "10:10"}},
        ):
            got = self.variant(status)
            self.assertEqual(got["native_verdict"], "pending", status)
            self.assertEqual(got["disposition"], "hold", status)
            self.assertEqual(got["finding"], "authority_status_missing_entry", status)
            self.assertEqual(got["steps"][0]["evidence"]["result"], "rejected", status)
        row = aa.evaluate_row(self.rows["status-control-c-dated-map-omits-authority"], self.bundle)
        self.assertEqual((row["disposition"], row["finding"]), ("hold", "authority_status_missing_entry"))

    def test_unrecognized_status_value_holds(self):
        self.need_mldsa()
        for value in ("suspended", "VALID", "", 1, True, ["valid"]):
            got = self.variant({"AUTH-BOB": value, "issued_at": "10:10"})
            self.assertEqual(got["disposition"], "hold", value)
            self.assertEqual(got["finding"], "authority_status_unknown", value)

    def test_known_status_values_keep_their_reasons(self):
        self.need_mldsa()
        revoked = self.variant({"AUTH-BOB": "revoked", "issued_at": "10:10"})
        self.assertEqual((revoked["disposition"], revoked["finding"]), ("hold", "authority_revoked_before_dispatch"))
        undated = self.variant({"AUTH-BOB": "valid"})
        self.assertEqual((undated["disposition"], undated["finding"]), ("hold", "authority_status_undated"))

    def test_missing_entry_is_rechecked_when_a_later_map_lists_it(self):
        self.need_mldsa()
        row = copy.deepcopy(self.rows["case-2"])
        row["inputs"]["steps"][0]["check"]["authority_status"] = {"issued_at": "10:10"}
        row["inputs"]["steps"].append(
            {"execute": {"time": "10:12"}, "check": {"time": "10:12", "authority_status": {"AUTH-BOB": "valid", "issued_at": "10:12"}}}
        )
        got = aa.evaluate_row(row, self.bundle)
        self.assertEqual(got["steps"][0]["evidence"]["reason"], "authority_status_missing_entry")
        self.assertEqual((got["native_verdict"], got["disposition"]), ("executed", "pass"))


class AuthorityStatusReasonSplitTests(unittest.TestCase):
    """openid/aauth#8: no status response, an undated status, and a dated status
    without an entry for the authority are three different holds."""

    UNAVAILABLE = "authority_status_unavailable"
    UNDATED = "authority_status_undated"
    MISSING_ENTRY = "authority_status_missing_entry"

    def setUp(self):
        self.bundle = load_bundle()
        self.rows = {row["id"]: row for row in self.bundle["rows"]}

    def need_mldsa(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")

    def variant(self, status, drop=False, base="case-2", policy=None):
        row = copy.deepcopy(self.rows[base])
        check = row["inputs"]["steps"][0]["check"]
        if drop:
            check.pop("authority_status", None)
        else:
            check["authority_status"] = status
        if policy is not None:
            row["inputs"]["policy"] = policy
        return aa.evaluate_row(row, self.bundle)

    def assert_hold(self, got, reason, label=None):
        self.assertEqual(got["native_verdict"], "pending", label)
        self.assertEqual(got["disposition"], "hold", label)
        self.assertEqual(got["finding"], reason, label)
        self.assertEqual(got["steps"][0]["evidence"]["result"], "rejected", label)
        self.assertEqual(got["steps"][0]["evidence"]["reason"], reason, label)

    def test_kit_rows_keep_the_three_reasons_apart(self):
        self.need_mldsa()
        expected = {
            "status-control-b-missing-map": self.UNAVAILABLE,
            "case-3g": self.UNDATED,
            "case-3g-no-policy": self.UNDATED,
            "status-control-c-dated-map-omits-authority": self.MISSING_ENTRY,
        }
        for row_id, reason in expected.items():
            got = aa.evaluate_row(self.rows[row_id], self.bundle)
            self.assert_hold(got, reason, row_id)
            exp = self.rows[row_id]["expected"]
            self.assertEqual((exp["disposition"], exp["finding"]), ("hold", reason), row_id)
        self.assertEqual(len(self.bundle["rows"]), 93)

    def test_no_status_response_is_unavailable(self):
        self.need_mldsa()
        for got in (self.variant(None, drop=True), self.variant(None), self.variant({})):
            self.assert_hold(got, self.UNAVAILABLE)

    def test_status_without_valid_time_is_undated(self):
        self.need_mldsa()
        for status in (
            {"AUTH-BOB": "valid"},
            {"AUTH-BOB": "valid", "issued_at": None},
            {"AUTH-BOB": {"status": "valid"}},
            {"AUTH-BOB": None},
            {"issued_at": None},
            {"AUTH-BOB": "valid", "issued_at": ""},
            {"AUTH-BOB": "valid", "issued_at": "bad"},
            {"AUTH-BOB": "valid", "issued_at": "10:xx"},
            {"AUTH-BOB": "valid", "issued_at": "25:00"},
            {"AUTH-BOB": "valid", "issued_at": 1010},
        ):
            for policy in (None, {"max_status_age_minutes": 15}):
                self.assert_hold(self.variant(status, policy=policy), self.UNDATED, (status, policy))

    def test_dated_status_without_entry_is_missing_entry(self):
        self.need_mldsa()
        for status in (
            {"issued_at": "10:10"},
            {"AUTH-CAROL": "valid", "issued_at": "10:10"},
            {"AUTH-BOB": None, "issued_at": "10:10"},
            {"AUTH-BOB": {"issued_at": "10:10"}},
        ):
            self.assert_hold(self.variant(status), self.MISSING_ENTRY, status)

    def test_unavailable_is_resolved_by_a_later_status_response(self):
        """As in 3j: no answer at 10:10, a valid dated status at 10:15."""
        self.need_mldsa()
        for missing in ("drop", None, {}):
            row = copy.deepcopy(self.rows["case-2"])
            check = row["inputs"]["steps"][0]["check"]
            if missing == "drop":
                check.pop("authority_status", None)
            else:
                check["authority_status"] = missing
            row["inputs"]["steps"].append(
                {"execute": {"time": "10:15"}, "check": {"time": "10:15", "authority_status": {"AUTH-BOB": "valid", "issued_at": "10:15"}}}
            )
            got = aa.evaluate_row(row, self.bundle)
            self.assertEqual(got["steps"][0]["evidence"]["reason"], self.UNAVAILABLE, missing)
            self.assertEqual((got["native_verdict"], got["disposition"]), ("executed", "pass"), missing)

    def test_undated_status_stays_held_until_the_source_adds_a_time(self):
        self.need_mldsa()
        row = copy.deepcopy(self.rows["case-3g"])
        row["inputs"]["steps"].append(
            {"execute": {"time": "10:15"}, "check": {"time": "10:15", "authority_status": {"AUTH-BOB": "valid"}}}
        )
        got = aa.evaluate_row(row, self.bundle)
        self.assertEqual(got["steps"][0]["evidence"]["reason"], self.UNDATED)
        self.assertEqual(got["steps"][1]["evidence"]["reason"], self.UNDATED)
        self.assertEqual((got["native_verdict"], got["disposition"]), ("pending", "hold"))
        row["inputs"]["steps"][1]["check"]["authority_status"]["issued_at"] = "10:15"
        got = aa.evaluate_row(row, self.bundle)
        self.assertEqual((got["native_verdict"], got["disposition"]), ("executed", "pass"))


class DecisionEndBoundaryTests(unittest.TestCase):
    """openid/aauth#8: a held request must not execute for the first time at or
    after the exclusive decision end, on deferred execution or on presentation."""

    BOUNDARY = (("before", "10:14"), ("at-end", "10:15"), ("after", "10:16"))

    def setUp(self):
        self.bundle = load_bundle()
        self.rows = {row["id"]: row for row in self.bundle["rows"]}

    def need_mldsa(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")

    def assert_first_execution(self, got, label):
        last = got["steps"][-1]
        if label == "before":
            self.assertEqual((got["native_verdict"], got["disposition"]), ("executed", "pass"))
            self.assertEqual(last["call"]["state"], "executed")
            self.assertEqual((last["executions"], last["result"]), (1, "R1"))
        else:
            self.assertEqual((got["native_verdict"], got["disposition"], got["finding"]), ("pending", "hold", "decision_ended"))
            self.assertEqual(last["evidence"], {"result": "rejected", "reason": "decision_ended"})
            self.assertEqual(last["call"]["state"], "pending")
            self.assertEqual(last["executions"], 0)
        for step in got["steps"][:-1]:
            self.assertEqual(step["call"]["state"], "pending")
            self.assertEqual(step["executions"], 0)

    def test_control_rows_are_present(self):
        ids = [row["id"] for row in self.bundle["rows"]]
        self.assertEqual(len(ids), 93)
        self.assertEqual(len(set(ids)), 93)
        for init in ("unavailable", "valid"):
            for path in ("deferred", "present"):
                for label, _t in self.BOUNDARY:
                    self.assertIn("decision-end-%s-%s-%s" % (init, path, label), self.rows)
        self.assertIn("decision-end-11g-deferred-retained", self.rows)
        for row_id in ids:
            if row_id.startswith("decision-end-") and not row_id.startswith("decision-end-joint-"):
                row = self.rows[row_id]
                self.assertEqual(row["inputs"]["approval_receipts"], ["rcpt-6e84724d844e"], row_id)
                approve = row["inputs"]["steps"][0]["approve"]
                self.assertEqual(approve["decision_end"], "10:15", row_id)
                self.assertEqual((approve["token"], approve["decision"]), ("T1", "D1"), row_id)

    def test_fixture_controls_match_on_both_paths(self):
        self.need_mldsa()
        for init in ("unavailable", "valid"):
            for path in ("deferred", "present"):
                for label, _t in self.BOUNDARY:
                    row_id = "decision-end-%s-%s-%s" % (init, path, label)
                    with self.subTest(row=row_id):
                        row = self.rows[row_id]
                        got = aa.evaluate_row(row, self.bundle)
                        self.assertEqual(aa.compare_row(got, row["expected"]), [])
                        self.assert_first_execution(got, label)

    def boundary_row(self, init, path, t):
        """Same construction as the fixture controls, at an arbitrary time."""
        row = copy.deepcopy(self.rows["decision-end-%s-%s-before" % (init, path)])
        last = row["inputs"]["steps"][-1]
        if path == "deferred":
            last["execute"]["time"] = t
        else:
            last["present"]["time"] = t
        last["check"] = {"time": t, "authority_status": {"AUTH-BOB": "valid", "issued_at": t}}
        return row

    def test_boundaries_on_both_paths_and_initial_status(self):
        self.need_mldsa()
        for init in ("unavailable", "valid"):
            for path in ("deferred", "present"):
                for label, t in self.BOUNDARY:
                    with self.subTest(init=init, path=path, time=t):
                        got = aa.evaluate_row(self.boundary_row(init, path, t), self.bundle)
                        self.assert_first_execution(got, label)

    def test_deferred_execution_stays_refused_after_the_end(self):
        self.need_mldsa()
        for init in ("unavailable", "valid"):
            row = self.boundary_row(init, "deferred", "10:15")
            row["inputs"]["steps"].append(
                {"present": {"token": "T1", "time": "10:20"}, "check": {"time": "10:20", "authority_status": {"AUTH-BOB": "valid", "issued_at": "10:20"}}}
            )
            got = aa.evaluate_row(row, self.bundle)
            self.assertEqual(got["finding"], "decision_ended", init)
            self.assertEqual(got["steps"][-1]["executions"], 0, init)
            self.assertEqual(got["steps"][-1]["evidence"]["reason"], "decision_ended", init)

    def test_case_11g_retained_result_after_decision_end(self):
        self.need_mldsa()
        for row_id in ("case-11g", "decision-end-11g-deferred-retained"):
            got = aa.evaluate_row(self.rows[row_id], self.bundle)
            self.assertEqual((got["native_verdict"], got["disposition"]), ("executed", "pass"), row_id)
            last = got["steps"][-1]
            self.assertEqual(last["call"]["state"], "executed", row_id)
            self.assertEqual((last["executions"], last["result"]), (1, "R1"), row_id)

    def test_committed_deferred_result_is_returned_by_later_presentation(self):
        self.need_mldsa()
        row = copy.deepcopy(self.rows["decision-end-11g-deferred-retained"])
        row["inputs"]["steps"][2] = {
            "present": {"token": "T1", "time": "10:40"},
            "check": {"time": "10:40", "authority_status": {"AUTH-BOB": "valid", "issued_at": "10:40"}},
        }
        got = aa.evaluate_row(row, self.bundle)
        self.assertEqual((got["native_verdict"], got["steps"][-1]["executions"], got["steps"][-1]["result"]), ("executed", 1, "R1"))

    def test_expired_hold_still_ends_as_hold_expired(self):
        self.need_mldsa()
        row = self.boundary_row("unavailable", "deferred", "11:05")
        got = aa.evaluate_row(row, self.bundle)
        self.assertEqual((got["native_verdict"], got["finding"]), ("ended", "hold_expired"))
        self.assertEqual(got["steps"][-1]["call"], {"hold": "H1", "state": "ended", "reason": "hold_expired"})
        self.assertIsNone(got["steps"][-1]["evidence"])
        self.assertEqual(got["steps"][-1]["executions"], 0)



class TokenReplacementBoundaryTests(unittest.TestCase):
    """openid/aauth#8 rule 8: a replacement token for the same decision must
    not create a first committed effect at or after the original exclusive
    decision end, on presentation or on deferred execution, even when it
    states a later decision end. An already committed result stays retrievable
    with no new effect."""

    BOUNDARY = (("before", "10:14"), ("at-end", "10:15"), ("after", "10:16"))
    FAMILIES = (
        "decision-end-replacement-unavailable-present",
        "decision-end-replacement-valid-present",
        "decision-end-replacement-unavailable-deferred",
        "decision-end-replacement-later-end-present",
        "decision-end-replacement-later-end-deferred",
    )
    RETAINED = (
        "decision-end-replacement-committed-retained",
        "decision-end-replacement-deferred-committed-retained",
    )

    def setUp(self):
        self.bundle = load_bundle()
        self.rows = {row["id"]: row for row in self.bundle["rows"]}

    def need_mldsa(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")

    def assert_first_execution(self, got, label):
        last = got["steps"][-1]
        if label == "before":
            self.assertEqual((got["native_verdict"], got["disposition"]), ("executed", "pass"))
            self.assertEqual((last["executions"], last["result"]), (1, "R1"))
        else:
            self.assertEqual((got["native_verdict"], got["disposition"], got["finding"]), ("pending", "hold", "decision_ended"))
            self.assertEqual(last["evidence"], {"result": "rejected", "reason": "decision_ended"})
            self.assertEqual(last["call"]["state"], "pending")
            self.assertEqual(last["executions"], 0)

    def test_replacement_rows_are_present(self):
        ids = [row["id"] for row in self.bundle["rows"]]
        self.assertEqual(len(ids), 93)
        self.assertEqual(len(set(ids)), 93)
        replacement = [i for i in ids if i.startswith("decision-end-replacement-")]
        self.assertEqual(len(replacement), 17)
        for family in self.FAMILIES:
            for label, _t in self.BOUNDARY:
                self.assertIn("%s-%s" % (family, label), self.rows)
        for row_id in self.RETAINED:
            self.assertIn(row_id, self.rows)
        for row_id in replacement:
            row = self.rows[row_id]
            self.assertEqual(row["inputs"]["approval_receipts"], ["rcpt-6e84724d844e"], row_id)
            approve = row["inputs"]["steps"][0]["approve"]
            self.assertEqual((approve["token"], approve["decision"], approve["decision_end"]), ("T1", "D1", "10:15"), row_id)
            presents = [s["present"] for s in row["inputs"]["steps"] if "present" in s]
            self.assertEqual(len(presents), 1, row_id)
            self.assertEqual((presents[0]["token"], presents[0]["decision"]), ("T3", "D1"), row_id)
            self.assertGreater(presents[0]["token_exp"], approve["decision_end"], row_id)
            if "later-end" in row_id:
                self.assertGreater(presents[0]["decision_end"], approve["decision_end"], row_id)

    def test_replacement_controls_match(self):
        self.need_mldsa()
        for family in self.FAMILIES:
            for label, _t in self.BOUNDARY:
                row_id = "%s-%s" % (family, label)
                with self.subTest(row=row_id):
                    row = self.rows[row_id]
                    got = aa.evaluate_row(row, self.bundle)
                    self.assertEqual(aa.compare_row(got, row["expected"]), [])
                    self.assert_first_execution(got, label)

    def runtime_row(self, family, t, later_end=None):
        label = {"10:14": "before", "10:15": "at-end", "10:16": "after"}.get(t, "before")
        row = copy.deepcopy(self.rows["%s-%s" % (family, label)])
        steps = row["inputs"]["steps"]
        if family.endswith("deferred"):
            steps[-1]["execute"]["time"] = t
        else:
            steps[-1]["present"]["time"] = t
        steps[-1]["check"] = {"time": t, "authority_status": {"AUTH-BOB": "valid", "issued_at": t}}
        if later_end is not None:
            for step in steps:
                if "present" in step:
                    step["present"]["decision_end"] = later_end
        return row

    def test_replacement_boundaries_at_runtime(self):
        self.need_mldsa()
        for family in self.FAMILIES:
            for label, t in self.BOUNDARY + (("later", "10:40"),):
                with self.subTest(family=family, time=t):
                    got = aa.evaluate_row(self.runtime_row(family, t), self.bundle)
                    self.assert_first_execution(got, "before" if label == "before" else "after")

    def test_later_presented_end_does_not_extend_the_original_decision(self):
        self.need_mldsa()
        for family in self.FAMILIES:
            for t in ("10:15", "10:16", "10:40"):
                with self.subTest(family=family, time=t):
                    got = aa.evaluate_row(self.runtime_row(family, t, later_end="11:00"), self.bundle)
                    self.assert_first_execution(got, "after")
        # The same token, presented again with a later end, is held to the original end too.
        row = self.runtime_row("decision-end-replacement-unavailable-present", "10:16", later_end="11:00")
        row["inputs"]["steps"][-1]["present"]["token"] = "T1"
        del row["inputs"]["steps"][-1]["present"]["decision"]
        got = aa.evaluate_row(row, self.bundle)
        self.assert_first_execution(got, "after")

    def test_later_presented_end_is_not_kept_for_a_later_presentation(self):
        self.need_mldsa()
        row = copy.deepcopy(self.rows["decision-end-replacement-later-end-deferred-before"])
        row["inputs"]["steps"][-1] = {
            "present": {"token": "T3", "time": "10:20"},
            "check": {"time": "10:20", "authority_status": {"AUTH-BOB": "valid", "issued_at": "10:20"}},
        }
        got = aa.evaluate_row(row, self.bundle)
        self.assert_first_execution(got, "after")

    def test_earlier_presented_end_and_missing_end_are_kept(self):
        self.need_mldsa()
        row = self.runtime_row("decision-end-replacement-unavailable-present", "10:14", later_end="10:13")
        got = aa.evaluate_row(row, self.bundle)
        self.assertEqual(got["steps"][-1]["evidence"], {"result": "rejected", "reason": "decision_ended"})
        self.assertEqual(got["steps"][-1]["executions"], 0)
        for row_id, reason in (("case-11f", "decision_end_missing"), ("case-11e", "decision_ended")):
            got = aa.evaluate_row(self.rows[row_id], self.bundle)
            self.assertEqual(got["steps"][-1]["evidence"]["reason"], reason, row_id)

    def test_committed_result_is_kept_when_replacement_is_presented_after_the_end(self):
        self.need_mldsa()
        for row_id in self.RETAINED:
            row = self.rows[row_id]
            got = aa.evaluate_row(row, self.bundle)
            self.assertEqual(aa.compare_row(got, row["expected"]), [], row_id)
            self.assertEqual((got["native_verdict"], got["disposition"]), ("executed", "pass"), row_id)
            last = got["steps"][-1]
            self.assertEqual(last["call"]["state"], "executed", row_id)
            self.assertEqual((last["executions"], last["result"]), (1, "R1"), row_id)
            self.assertEqual(max(s["executions"] for s in got["steps"]), 1, row_id)

    def test_readme_states_rule_8_invariant(self):
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        for phrase in (
            "Every execution path enforces the original human decision lifetime",
            "Recovery of authority status does not extend or renew the human decision.",
            "Retrieving an already committed result remains distinct from authorizing a",
            "immediate execution, deferred execution\nand token replacement",
            "The kit now has 93 rows",
        ):
            self.assertIn(phrase, text)


if __name__ == "__main__":
    unittest.main()
