# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""langchain-hitl-42463/0.1 offline approval-binding vectors."""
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

import langchain_hitl_adapter as hitl
from jcs import jcs_bytes
import botvow

VECTORS_PATH = os.path.join(ROOT, "interop", "langchain-hitl-42463", "vectors.json")
README_PATH = os.path.join(ROOT, "interop", "langchain-hitl-42463", "README.md")
SCHEMA = "langchain-hitl-42463/0.1"
ROW_IDS = (
    "hitl-positive-unused",
    "hitl-altered-args-digest",
    "hitl-tool-name-mismatch",
    "hitl-unknown-digest-scheme",
    "hitl-replayed-approval-id",
    "hitl-claimed-then-unknown-spent",
    "hitl-key-order-equivalent",
    "hitl-number-100-vs-100.0",
    "hitl-edit-binds-edited-action",
    "hitl-edit-then-args-changed",
    "hitl-tampered-stored-digest",
    "hitl-digest-mismatch-not-already-consumed",
    "hitl-unknown-downstream-checked-and-absent",
    "hitl-unknown-downstream-checked-and-present",
    "hitl-unknown-downstream-could-not-check",
    "hitl-retry-or-release-of-spent-refused",
    "hitl-fresh-approval-after-unknown",
    "hitl-missing-binding",
)
EARLY_ROWS_WITHOUT_PQ = {
    "hitl-unknown-digest-scheme",
    "hitl-tampered-stored-digest",
    "hitl-missing-binding",
}


class ForbiddenExpected(dict):
    """Dict that fails if the adapter reads expected."""

    def __getitem__(self, key):
        if key == "expected":
            raise AssertionError("adapter read forbidden field expected")
        return super().__getitem__(key)

    def get(self, key, default=None):
        if key == "expected":
            raise AssertionError("adapter read forbidden field expected")
        return super().get(key, default)


def load_bundle():
    with open(VECTORS_PATH, encoding="utf-8") as fh:
        return json.load(fh)


class VectorFileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = load_bundle()

    def test_schema_and_digest_profile(self):
        self.assertEqual(self.bundle["schema"], SCHEMA)
        self.assertEqual(self.bundle["digest_alg"], "sha256")
        self.assertEqual(self.bundle["canon"], "jcs-rfc8785")
        self.assertNotEqual(self.bundle["canon"], "hitl-json-v1")

    def test_eighteen_rows_in_stated_order(self):
        ids = [row["id"] for row in self.bundle["rows"]]
        self.assertEqual(tuple(ids), ROW_IDS)
        self.assertEqual(len(ids), 18)

    def test_receipts_are_shared_and_hold_no_private_keys(self):
        blob = json.dumps(self.bundle)
        self.assertNotIn("privkey", blob)
        self.assertNotIn("pq_privkey", blob)
        receipts = self.bundle["receipts"]
        self.assertGreaterEqual(len(receipts), 1)
        used = {row["inputs"]["receipt_id"] for row in self.bundle["rows"]}
        self.assertTrue(used.issubset(set(receipts)))
        self.assertLess(len(receipts), len(self.bundle["rows"]))
        for receipt_id, receipt in receipts.items():
            self.assertEqual(receipt[0]["spec"], "botvow/0.3", receipt_id)
            self.assertEqual(receipt[0]["type"], "genesis", receipt_id)

    def test_readme_states_offline_claim_limit(self):
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("claim_ledger", text)
        self.assertIn("does **not** prove an atomic claim", text)
        self.assertIn("jcs-rfc8785", text)
        self.assertIn("hitl-json-v1", text)
        self.assertIn("check_not_run", text)


class DigestTests(unittest.TestCase):
    def test_action_digest_is_sha256_of_jcs_tool_and_args(self):
        tool = "transfer"
        args = {"amount": 20, "recipient": "vendor"}
        expected = hitl.sha256_hex(jcs_bytes({"tool": tool, "args": args}))
        self.assertEqual(hitl.action_digest(tool, args), expected)

    def test_key_order_does_not_change_digest(self):
        a = hitl.action_digest("transfer", {"amount": 20, "recipient": "vendor"})
        b = hitl.action_digest("transfer", {"recipient": "vendor", "amount": 20})
        self.assertEqual(a, b)

    def test_integer_100_and_float_100_0_share_rfc8785_digest(self):
        a = hitl.action_digest("transfer", {"amount": 100, "recipient": "vendor"})
        b = hitl.action_digest("transfer", {"amount": 100.0, "recipient": "vendor"})
        self.assertEqual(a, b)
        self.assertEqual(jcs_bytes({"n": 100}), jcs_bytes({"n": 100.0}))


class RowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = load_bundle()
        cls.rows = {row["id"]: row for row in cls.bundle["rows"]}
        cls.receipts = cls.bundle["receipts"]
        cls.results = {
            row_id: hitl.evaluate_row(row, receipts=cls.receipts)
            for row_id, row in cls.rows.items()
        }

    def test_every_row_matches_expected(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        for row_id, row in self.rows.items():
            got = self.results[row_id]
            exp = row["expected"]
            self.assertEqual(got["schema"], SCHEMA, row_id)
            self.assertEqual(hitl.compare_row(got, exp), [], row_id)
            self.assertFalse(got["auto_retry"], row_id)

    def test_positive_unused_allows(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        got = self.results["hitl-positive-unused"]
        self.assertEqual(got["native_verdict"], "allow")
        self.assertEqual(got["disposition"], "pass")
        self.assertEqual(got["finding"], "valid")
        self.assertFalse(got["approval_spent"])
        self.assertFalse(got["re_review"])

    def test_unknown_scheme_names_hitl_json_v1(self):
        row = self.rows["hitl-unknown-digest-scheme"]
        self.assertEqual(row["inputs"]["approval"]["canon"], "hitl-json-v1")
        got = self.results["hitl-unknown-digest-scheme"]
        self.assertEqual(got["native_verdict"], "unknown_digest_scheme")
        self.assertEqual(got["finding"], "unknown_input")
        self.assertEqual(got["disposition"], "hold")

    def test_unknown_timeout_prints_basis(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        got = self.results["hitl-claimed-then-unknown-spent"]
        self.assertEqual(got["native_verdict"], "unknown")
        self.assertEqual(got["finding"], "claimed_then_unknown_spent")
        self.assertTrue(got["approval_spent"])
        self.assertEqual(got["claimed_at"], "2026-12-25T10:00:00Z")
        self.assertEqual(got["checked_at"], "2026-12-25T10:01:00Z")
        self.assertEqual(got["outcome_timeout_s"], 30)
        self.assertIn("claimed_at=2026-12-25T10:00:00Z", got["evidence"])
        self.assertIn("checked_at=2026-12-25T10:01:00Z", got["evidence"])
        self.assertIn("outcome_timeout_s=30", got["evidence"])

    def test_digest_mismatch_while_claimed_is_not_already_consumed(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        row = self.rows["hitl-digest-mismatch-not-already-consumed"]
        self.assertEqual(row["inputs"]["claim_ledger"]["hitl-a-01"]["status"], "claimed")
        got = self.results["hitl-digest-mismatch-not-already-consumed"]
        self.assertEqual(got["finding"], "approval_mismatch")
        self.assertNotEqual(got["finding"], "replayed_approval_id")
        self.assertTrue(got["re_review"])
        self.assertFalse(got["approval_spent"])

    def test_downstream_checks_stay_unknown_and_spent(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        mapping = {
            "hitl-unknown-downstream-checked-and-absent": "checked-and-absent",
            "hitl-unknown-downstream-checked-and-present": "checked-and-present",
            "hitl-unknown-downstream-could-not-check": "could-not-check",
        }
        for row_id, check in mapping.items():
            got = self.results[row_id]
            self.assertEqual(got["native_verdict"], "unknown", row_id)
            self.assertEqual(got["finding"], "claimed_then_unknown_spent", row_id)
            self.assertTrue(got["approval_spent"], row_id)
            self.assertFalse(got["auto_retry"], row_id)
            self.assertEqual(got["downstream_check"], check, row_id)

    def test_fresh_approval_after_unknown_is_unused(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        row = self.rows["hitl-fresh-approval-after-unknown"]
        ledger = row["inputs"]["claim_ledger"]
        self.assertEqual(ledger["hitl-a-01"]["status"], "dispatched")
        self.assertEqual(ledger["hitl-a-fresh"]["status"], "unused")
        self.assertEqual(row["inputs"]["approval"]["approval_id"], "hitl-a-fresh")
        got = self.results["hitl-fresh-approval-after-unknown"]
        self.assertEqual(got["finding"], "valid")
        self.assertFalse(got["approval_spent"])

    def test_receipts_bind_approval_fields(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        row = self.rows["hitl-positive-unused"]
        approval = row["inputs"]["approval"]
        receipt = self.receipts[row["inputs"]["receipt_id"]]
        verified = botvow.verify_result(receipt)
        self.assertTrue(verified["ok"], verified.get("errors"))
        self.assertEqual(verified["spec"], "botvow/0.3")
        payload = None
        for entry in receipt:
            digest = (entry.get("content") or {}).get("payload_sha256")
            if digest:
                payload = digest
        self.assertEqual(payload, hitl.binding_sha256(approval))
        for field in hitl.BINDING_FIELDS:
            self.assertIn(field, approval)


class IsolationTests(unittest.TestCase):
    def test_adapter_never_reads_expected(self):
        bundle = load_bundle()
        for row in bundle["rows"]:
            wrapped = ForbiddenExpected(copy.deepcopy(row))
            got = hitl.evaluate_row(wrapped, receipts=bundle["receipts"])
            self.assertEqual(got["id"], row["id"])

    def test_poisoned_expected_does_not_change_verdict(self):
        bundle = load_bundle()
        for row in bundle["rows"]:
            clean = hitl.evaluate_row(row, receipts=bundle["receipts"])
            poisoned = copy.deepcopy(row)
            poisoned["expected"] = {
                "native_verdict": "allow",
                "disposition": "pass",
                "finding": "valid",
                "approval_spent": False,
                "auto_retry": True,
                "re_review": False,
            }
            self.assertEqual(
                hitl.evaluate_row(poisoned, receipts=bundle["receipts"]),
                clean,
                row["id"],
            )


class MldsaUnavailableTests(unittest.TestCase):
    def test_hybrid_receipt_is_hold_not_invalid_without_mldsa(self):
        bundle = load_bundle()
        row = next(r for r in bundle["rows"] if r["id"] == "hitl-positive-unused")
        with patch.object(hitl, "mldsa_available", return_value=False):
            got = hitl.evaluate_row(row, receipts=bundle["receipts"])
        self.assertEqual(got["finding"], "check_not_run")
        self.assertEqual(got["disposition"], "hold")
        self.assertEqual(got["native_verdict"], "check_not_run")
        self.assertNotEqual(got["finding"], "tampered_approval_record")
        self.assertNotEqual(got["native_verdict"], "approval_record_invalid")

    def test_early_rows_still_grade_without_mldsa(self):
        bundle = load_bundle()
        receipts = bundle["receipts"]
        with patch.object(hitl, "mldsa_available", return_value=False):
            for row in bundle["rows"]:
                if row["id"] not in EARLY_ROWS_WITHOUT_PQ:
                    continue
                got = hitl.evaluate_row(row, receipts=receipts)
                self.assertEqual(hitl.compare_row(got, row["expected"]), [], row["id"])


class CliTests(unittest.TestCase):
    def test_cli_table_exits_zero_when_mldsa_available(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        from io import StringIO
        buf = StringIO()
        with patch("sys.stdout", buf):
            rc = hitl.main(["--table"])
        self.assertEqual(rc, 0)
        table = buf.getvalue()
        self.assertIn("# schema: langchain-hitl-42463/0.1", table)
        self.assertIn("# passed: 18/18", table)
        self.assertIn("hitl-claimed-then-unknown-spent", table)
        self.assertIn("claimed_at", table.splitlines()[1])
        for row_id in ROW_IDS:
            self.assertIn(row_id, table)


if __name__ == "__main__":
    unittest.main()
