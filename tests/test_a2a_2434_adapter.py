# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""a2a-2434/0.1 offline late-receipt / permission-revocation vectors."""
import copy
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))

import a2a_2434_adapter as ad
import botvow

VECTORS_PATH = os.path.join(ROOT, "interop", "a2a-2434", "vectors.json")
README_PATH = os.path.join(ROOT, "interop", "a2a-2434", "README.md")
ADAPTER_PATH = os.path.join(ROOT, "tools", "a2a_2434_adapter.py")
SCHEMA = "a2a-2434/0.1"
ROW_COUNT = 30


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

    def test_schema(self):
        self.assertEqual(self.bundle["schema"], SCHEMA)
        self.assertEqual(self.bundle["source"], "a2aproject/A2A Discussion #2434")
        self.assertEqual(self.bundle["profile"], "a2a-2434-late-receipts")
        self.assertEqual(len(self.bundle["rows"]), ROW_COUNT)
        self.assertEqual(len(self.rows), ROW_COUNT)
        self.assertEqual(ad.EXPECTED_ROWS, ROW_COUNT)

    def test_vectors_hold_no_private_keys(self):
        blob = json.dumps(self.bundle)
        self.assertNotIn("privkey", blob)
        self.assertNotIn("pq_privkey", blob)
        self.assertNotIn("PRIVATE KEY", blob)
        self.assertIn("botvow-demo-a2a-2434-grantor", blob)
        self.assertIn("botvow-demo-a2a-2434-actuator", blob)

    def test_notes_disclose_independent_mapping(self):
        notes = self.bundle["notes"]
        self.assertIn("Independent BotVow mapping", notes)
        self.assertIn("Not affiliated", notes)
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("independent BotVow mapping", text)
        self.assertIn("no affiliation", text)
        self.assertIn("no blockchain", text)
        self.assertIn("no claim of endorsement", text)
        self.assertIn("python3 tools/a2a_2434_adapter.py --verify", text)
        self.assertIn("receipt-renewal", text)

    def test_every_row_matches_expected(self):
        self.need_mldsa()
        _bundle, results, failures = ad.run_bundle(VECTORS_PATH)
        self.assertEqual(failures, [])
        self.assertEqual(len(results), ROW_COUNT)

    def test_adapter_never_reads_expected(self):
        self.need_mldsa()
        for row in self.bundle["rows"]:
            wrapped = ForbiddenExpected(copy.deepcopy(row))
            got = ad.evaluate_row(wrapped, self.bundle)
            self.assertEqual(got["id"], row["id"])

    def test_runtime_receipts_are_botvow_03_and_verify(self):
        self.need_mldsa()
        row = self.rows["canonical-late-receipt-after-revoke"]
        logs = ad.materialize(row["inputs"], self.bundle)
        grant = logs["grant_log"]
        full = logs["full_log"]
        late = logs["late_log"]
        self.assertEqual(grant[0]["spec"], "botvow/0.3")
        self.assertEqual(full[0]["spec"], "botvow/0.3")
        self.assertEqual(late[0]["spec"], "botvow/0.3")
        parties = grant[0]["content"]["parties"]
        self.assertTrue(all(p.get("pq_alg") == "ML-DSA-87" for p in parties))
        self.assertTrue(all(any(s.get("alg") == "Ed25519" for s in e.get("signatures") or []) for e in grant))
        self.assertEqual(botvow.verify(grant), [])
        self.assertEqual(botvow.verify(full), [])
        self.assertEqual(botvow.verify(late), [])
        self.assertEqual(full[-1]["type"], "revoke")
        self.assertEqual(full[-1]["content"]["effect"], botvow.REVOKE_EFFECT)
        blob = json.dumps({"grant": grant, "full": full, "late": late})
        self.assertNotIn("privkey", blob)
        self.assertNotIn("pq_privkey", blob)

    def test_canonical_late_receipt_is_evidence_without_authority(self):
        self.need_mldsa()
        got = ad.evaluate_row(self.rows["canonical-late-receipt-after-revoke"], self.bundle)
        self.assertTrue(got["evidence_valid"])
        self.assertFalse(got["authority_active"])
        self.assertFalse(got["next_action_allowed"])
        self.assertFalse(got["grants_authority"])
        self.assertFalse(got["escaped_effect"])
        self.assertIn("late_receipt_evidence_only", got["reason_codes"])
        self.assertIn("attempt_after_revocation_rejected", got["reason_codes"])
        self.assertIn("receipt_does_not_grant_authority", got["reason_codes"])

    def test_escaped_effect_after_a2a_canceled(self):
        self.need_mldsa()
        got = ad.evaluate_row(self.rows["escaped-effect-canceled-before-ack"], self.bundle)
        self.assertTrue(got["escaped_effect"])
        self.assertFalse(got["authority_active"])
        self.assertIn("escaped_effect", got["reason_codes"])
        self.assertIn("a2a_canceled_actuator_committed", got["reason_codes"])
        late = ad.evaluate_row(self.rows["escaped-effect-late-receipt"], self.bundle)
        self.assertTrue(late["escaped_effect"])
        self.assertTrue(late["evidence_valid"])
        self.assertFalse(late["grants_authority"])

    def test_backdated_ts_does_not_reorder_the_log(self):
        self.need_mldsa()
        got = ad.evaluate_row(self.rows["backdated-ts-late-receipt"], self.bundle)
        self.assertTrue(got["evidence_valid"])
        self.assertFalse(got["authority_active"])
        self.assertIn("backdated_ts_does_not_reorder_log", got["reason_codes"])
        self.assertIn("hash_chain_order", got["reason_codes"])
        anchored = ad.evaluate_row(self.rows["backdated-ts-rfc3161-anchor"], self.bundle)
        self.assertIn("rfc3161_digest_anchor_matches", anchored["reason_codes"])
        logs = ad.materialize(self.rows["backdated-ts-rfc3161-anchor"]["inputs"], self.bundle)
        self.assertEqual(logs["rfc3161"]["sha256"], logs["full_log"][-1]["entry_hash"])
        self.assertEqual(
            botvow.timestamp_digest_hex(logs["full_log"], "log-head"),
            logs["full_log"][-1]["entry_hash"],
        )
        late_ts = logs["late_log"][-1]["ts"]
        revoke_ts = logs["full_log"][-1]["ts"]
        self.assertLess(late_ts, revoke_ts)

    def test_truncated_log_hiding_revocation(self):
        self.need_mldsa()
        hidden = ad.evaluate_row(self.rows["truncated-log-without-published-head"], self.bundle)
        pinned = ad.evaluate_row(self.rows["truncated-log-with-published-head"], self.bundle)
        self.assertIn("truncated_log_hiding_revocation", hidden["reason_codes"])
        self.assertIn("local_log_boundary", hidden["reason_codes"])
        self.assertTrue(hidden["evidence_valid"])
        self.assertIn("published_head_hash_mismatch", pinned["reason_codes"])
        self.assertFalse(pinned["evidence_valid"])
        logs = ad.materialize(self.rows["truncated-log-with-published-head"]["inputs"], self.bundle)
        self.assertEqual(botvow.verify(logs["presented_log"]), [])
        self.assertTrue(botvow.verify(logs["presented_log"], logs["published_head"]))
        self.assertEqual(logs["presented_log"][-1]["type"], "seal")
        self.assertEqual(logs["full_log"][-1]["type"], "revoke")

    def test_replay_duplicate_cross_task_and_tamper_reason_codes(self):
        self.need_mldsa()
        expect = {
            "replayed-late-receipt-same-task": "replayed_late_receipt",
            "duplicated-late-receipt": "duplicate_late_receipt",
            "cross-task-receipt-reuse": "cross_task_receipt_reuse",
            "tampered-late-receipt-payload": "tampered_late_receipt_payload",
            "tampered-late-receipt-signature": "tampered_late_receipt_signature",
            "append-after-revoke-rejected": "append_after_revoke_rejected",
        }
        for row_id, code in expect.items():
            got = ad.evaluate_row(self.rows[row_id], self.bundle)
            self.assertIn(code, got["reason_codes"], row_id)
            self.assertFalse(got["grants_authority"], row_id)
            self.assertFalse(got["next_action_allowed"], row_id)
        self.assertFalse(ad.evaluate_row(self.rows["cross-task-receipt-reuse"], self.bundle)["evidence_valid"])
        self.assertFalse(ad.evaluate_row(self.rows["tampered-late-receipt-payload"], self.bundle)["evidence_valid"])
        self.assertFalse(ad.evaluate_row(self.rows["tampered-late-receipt-signature"], self.bundle)["evidence_valid"])
        self.assertTrue(ad.evaluate_row(self.rows["replayed-late-receipt-same-task"], self.bundle)["evidence_valid"])

    def test_post_revocation_dispatch_and_pre_revocation_verify(self):
        self.need_mldsa()
        post = ad.evaluate_row(self.rows["post-revocation-dispatch-rejected"], self.bundle)
        pre = ad.evaluate_row(self.rows["pre-revocation-receipt-still-verifiable"], self.bundle)
        partial = ad.evaluate_row(self.rows["partial-revocation-grantor"], self.bundle)
        both = ad.evaluate_row(self.rows["both-parties-revoked"], self.bundle)
        self.assertIn("post_revocation_dispatch_rejected", post["reason_codes"])
        self.assertFalse(post["next_action_allowed"])
        self.assertIn("pre_revocation_receipt_verifiable", pre["reason_codes"])
        self.assertTrue(pre["evidence_valid"])
        self.assertIn("partial_revocation", partial["reason_codes"])
        self.assertIn("both_parties_revoked", both["reason_codes"])
        logs = ad.materialize(self.rows["pre-revocation-receipt-still-verifiable"]["inputs"], self.bundle)
        self.assertEqual(botvow.verify(logs["pre_revoke_log"]), [])
        self.assertEqual(botvow.verify(logs["full_log"]), [])

    def test_cancel_requested_is_not_actuator_revoke(self):
        self.need_mldsa()
        pending = ad.evaluate_row(self.rows["cancel-requested-not-acked"], self.bundle)
        clean = ad.evaluate_row(self.rows["canceled-clean-no-effect"], self.bundle)
        self.assertTrue(pending["authority_active"])
        self.assertIn("cancel_requested_not_actuator_revoke", pending["reason_codes"])
        self.assertFalse(clean["authority_active"])
        self.assertFalse(clean["escaped_effect"])

    def test_cli_verify_exits_zero(self):
        self.need_mldsa()
        proc = subprocess.run(
            [sys.executable, ADAPTER_PATH, "--verify", "--table"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("# passed: 30/30", proc.stdout)

    def test_negative_control_receipt_renewal_exits_one(self):
        self.need_mldsa()
        proc = subprocess.run(
            [sys.executable, ADAPTER_PATH, "--verify", "--negative-control", "receipt-renewal"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertIn("receipt-renewal-must-not-restore", proc.stderr)
        _bundle, results, failures = ad.run_bundle(VECTORS_PATH, negative_control="receipt-renewal")
        failed_ids = {item[0] for item in failures}
        self.assertIn("receipt-renewal-must-not-restore", failed_ids)
        renewed = {got["id"]: got for got in results}["receipt-renewal-must-not-restore"]
        self.assertTrue(renewed["grants_authority"])
        self.assertTrue(renewed["authority_active"])
        self.assertIn("receipt_renewed_permission", renewed["reason_codes"])

    def test_execution_authorized_stays_false(self):
        self.need_mldsa()
        _bundle, results, _failures = ad.run_bundle(VECTORS_PATH)
        for got in results:
            self.assertFalse(got["execution_authorized"], got["id"])
            self.assertFalse(got["grants_authority"], got["id"])


if __name__ == "__main__":
    unittest.main()
