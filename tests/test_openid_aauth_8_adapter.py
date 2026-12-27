# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""openid-aauth-8/0.1 Rule 8 joint-approval decision_end regressions."""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.join(ROOT, "ref"))

import openid_aauth_adapter as aa
import botvow

VECTORS_PATH = os.path.join(ROOT, "interop", "openid-aauth-8", "vectors.json")
README_PATH = os.path.join(ROOT, "interop", "openid-aauth-8", "README.md")

JOINT_ROWS = (
    "decision-end-joint-second-after-first-end",
    "decision-end-joint-second-before-first-end",
    "decision-end-joint-deferred-after-first-end",
    "decision-end-joint-deferred-before-first-end",
)


def load_bundle():
    with open(VECTORS_PATH, encoding="utf-8") as fh:
        return json.load(fh)


class JointDecisionEndTests(unittest.TestCase):
    """openid/aauth#8 Rule 8: every stored signatory approval is held to its
    own exclusive decision end on every path to a first payment."""

    def setUp(self):
        self.bundle = load_bundle()
        self.rows = {row["id"]: row for row in self.bundle["rows"]}

    def need_mldsa(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")

    def evaluate(self, row_id):
        row = self.rows[row_id]
        got = aa.evaluate_row(row, self.bundle)
        self.assertEqual(aa.compare_row(got, row["expected"]), [], row_id)
        return got

    def assert_step(self, step, *, state, executions, reason=None, evidence=None, result=None):
        self.assertEqual(step["call"]["state"], state)
        self.assertEqual(step["executions"], executions)
        if state != "executed":
            self.assertEqual(step["call"].get("reason"), reason)
        if evidence is not None:
            self.assertEqual(step["evidence"]["result"], evidence[0])
            self.assertEqual(step["evidence"].get("reason"), evidence[1])
        if result is not None:
            self.assertEqual(step.get("result"), result)

    def test_joint_rows_are_present(self):
        ids = [row["id"] for row in self.bundle["rows"]]
        self.assertEqual(len(ids), 93)
        self.assertEqual(len(set(ids)), 93)
        for row_id in JOINT_ROWS:
            self.assertIn(row_id, self.rows)
            row = self.rows[row_id]
            self.assertEqual(row["inputs"]["authority"], ["AUTH-BOB-JOINT", "AUTH-CAROL-JOINT"])
            bob = row["inputs"]["steps"][0]["approve"]
            carol = row["inputs"]["steps"][1]["approve"]
            self.assertEqual((bob["by"], bob["approval_time"], bob["decision_end"]), ("bob", "10:10", "10:15"))
            self.assertEqual((carol["by"], carol["decision_end"]), ("carol", "11:00"))
            self.assertEqual(row["inputs"]["approval_receipts"][0], "rcpt-5b096e1e36e0")

    def test_late_second_approval_after_first_decision_end_stays_pending(self):
        self.need_mldsa()
        got = self.evaluate("decision-end-joint-second-after-first-end")
        self.assertEqual((got["native_verdict"], got["disposition"], got["finding"]),
                         ("pending", "hold", "awaiting_second_signatory"))
        self.assertEqual(len(got["steps"]), 2)
        self.assert_step(
            got["steps"][0],
            state="pending",
            executions=0,
            reason="awaiting_second_signatory",
            evidence=("accepted", None),
        )
        self.assert_step(
            got["steps"][1],
            state="pending",
            executions=0,
            reason="awaiting_second_signatory",
            evidence=("accepted", None),
        )

    def test_second_approval_before_first_decision_end_executes_once(self):
        self.need_mldsa()
        got = self.evaluate("decision-end-joint-second-before-first-end")
        self.assertEqual((got["native_verdict"], got["disposition"], got["finding"]),
                         ("executed", "pass", "executed"))
        self.assertEqual(len(got["steps"]), 2)
        self.assert_step(
            got["steps"][0],
            state="pending",
            executions=0,
            reason="awaiting_second_signatory",
            evidence=("accepted", None),
        )
        self.assert_step(
            got["steps"][1],
            state="executed",
            executions=1,
            evidence=("accepted", None),
            result="R1",
        )

    def test_deferred_execute_after_first_decision_end_stays_pending(self):
        self.need_mldsa()
        got = self.evaluate("decision-end-joint-deferred-after-first-end")
        self.assertEqual((got["native_verdict"], got["disposition"], got["finding"]),
                         ("pending", "hold", "awaiting_second_signatory"))
        self.assertEqual(len(got["steps"]), 3)
        self.assert_step(
            got["steps"][0],
            state="pending",
            executions=0,
            reason="awaiting_second_signatory",
            evidence=("accepted", None),
        )
        self.assert_step(
            got["steps"][1],
            state="pending",
            executions=0,
            reason="awaiting_second_signatory",
            evidence=("rejected", "authority_status_unavailable"),
        )
        self.assert_step(
            got["steps"][2],
            state="pending",
            executions=0,
            reason="awaiting_second_signatory",
            evidence=("accepted", None),
        )

    def test_deferred_execute_before_first_decision_end_executes_once(self):
        self.need_mldsa()
        got = self.evaluate("decision-end-joint-deferred-before-first-end")
        self.assertEqual((got["native_verdict"], got["disposition"], got["finding"]),
                         ("executed", "pass", "executed"))
        self.assertEqual(len(got["steps"]), 3)
        self.assert_step(
            got["steps"][0],
            state="pending",
            executions=0,
            reason="awaiting_second_signatory",
            evidence=("accepted", None),
        )
        self.assert_step(
            got["steps"][1],
            state="pending",
            executions=0,
            reason="awaiting_second_signatory",
            evidence=("rejected", "authority_status_unavailable"),
        )
        self.assert_step(
            got["steps"][2],
            state="executed",
            executions=1,
            evidence=("accepted", None),
            result="R1",
        )

    def test_already_executed_hold_keeps_committed_result_after_decision_end(self):
        self.need_mldsa()
        for row_id in ("case-11g", "decision-end-11g-deferred-retained"):
            got = aa.evaluate_row(self.rows[row_id], self.bundle)
            self.assertEqual((got["native_verdict"], got["disposition"]), ("executed", "pass"), row_id)
            last = got["steps"][-1]
            self.assertEqual(last["call"]["state"], "executed", row_id)
            self.assertEqual((last["executions"], last["result"]), (1, "R1"), row_id)

    def test_readme_states_joint_decision_end_rule(self):
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn("\u2014", text)
        for phrase in (
            "Rule 8 enforces `decision_end` across every signatory's approval",
            "every path",
            "to a first payment",
            "decision-end-joint-second-after-first-end",
            "decision-end-joint-deferred-after-first-end",
            "The kit now has 93 rows",
        ):
            self.assertIn(phrase, text)


if __name__ == "__main__":
    unittest.main()
