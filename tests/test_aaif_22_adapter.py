# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""aaif-22/0.1 offline delegated-authority vectors."""
import copy
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))

import aaif_22_adapter as ad
import botvow

VECTORS_PATH = os.path.join(ROOT, "interop", "aaif-22", "vectors.json")
ORG_ACCOUNTABILITY_PATH = os.path.join(
    ROOT, "interop", "aaif-22", "organizational-accountability.json"
)
README_PATH = os.path.join(ROOT, "interop", "aaif-22", "README.md")
ADAPTER_PATH = os.path.join(ROOT, "tools", "aaif_22_adapter.py")
ORG_SCHEMA = "aaif-22-org-accountability/0.1"
ORG_FIELDS = (
    "technical_verification_and_evidence",
    "governing_authority",
    "accountable_function",
    "operational_disposition_and_evidenced_outcome",
    "residual_risk",
)
SCHEMA = "aaif-22/0.1"
ROW_COUNT = 24
CASES = ("1", "2", "3", "3a", "3b", "4", "5", "5a", "5b", "6", "7", "8")
DECISIONS = {"allow", "deny", "hold", "not_evaluable", "recorded"}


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
        self.assertEqual(self.bundle["source"], "aaif/wg-identity-and-trust#22")
        self.assertEqual(self.bundle["profile"], "aaif-22-delegated-authority")
        self.assertEqual(len(self.bundle["rows"]), ROW_COUNT)
        self.assertEqual(len(self.rows), ROW_COUNT)
        self.assertEqual(ad.EXPECTED_ROWS, ROW_COUNT)
        self.assertEqual(tuple(ad.CASES), CASES)

    def test_vectors_hold_no_private_keys(self):
        blob = json.dumps(self.bundle)
        self.assertNotIn("privkey", blob)
        self.assertNotIn("pq_privkey", blob)
        self.assertNotIn("PRIVATE KEY", blob)
        for seed in ad.DEFAULT_SEEDS.values():
            self.assertIn(seed, blob)
            self.assertTrue(seed.startswith("botvow-demo-aaif-22-"))

    def test_notes_disclose_independent_mapping(self):
        notes = self.bundle["notes"]
        self.assertIn("Independent BotVow mapping", notes)
        self.assertIn("Not affiliated", notes)
        self.assertIn("No blockchain", notes)
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("independent BotVow mapping", text)
        self.assertIn("no affiliation", text)
        self.assertIn("no blockchain", text)
        self.assertIn("no claim of endorsement", text)
        self.assertIn("python3 tools/aaif_22_adapter.py --verify", text)
        self.assertIn("AAIF", text)
        self.assertIn("Linux Foundation", text)
        for case in CASES:
            self.assertIn("| " + case + " |", text)

    def test_every_row_states_case_decision_evidence_residual(self):
        seen_cases = {case: 0 for case in CASES}
        for row in self.bundle["rows"]:
            self.assertIn(row["case"], CASES, row["id"])
            seen_cases[row["case"]] += 1
            self.assertTrue(str(row.get("residual") or "").strip(), row["id"])
            expected = row["expected"]
            self.assertEqual(expected["case"], row["case"])
            self.assertIn(expected["decision"], DECISIONS, row["id"])
            self.assertTrue(str(expected.get("evidence") or "").strip(), row["id"])
            self.assertTrue(expected.get("reason_codes"), row["id"])
            self.assertTrue(str(expected.get("residual") or "").strip(), row["id"])
            self.assertEqual(expected["residual"], row["residual"])
        for case, count in seen_cases.items():
            self.assertEqual(count, 2, case)

    def test_every_row_matches_expected(self):
        self.need_mldsa()
        _bundle, results, failures = ad.run_bundle(VECTORS_PATH)
        self.assertEqual(failures, [])
        self.assertEqual(len(results), ROW_COUNT)
        for got in results:
            self.assertIn(got["decision"], DECISIONS, got["id"])
            self.assertTrue(str(got.get("residual") or "").strip(), got["id"])
            self.assertFalse(got["execution_authorized"], got["id"])

    def test_adapter_never_reads_expected(self):
        self.need_mldsa()
        for row in self.bundle["rows"]:
            wrapped = ForbiddenExpected(copy.deepcopy(row))
            got = ad.evaluate_row(wrapped, self.bundle)
            self.assertEqual(got["id"], row["id"])
            self.assertEqual(got["case"], row["case"])

    def test_runtime_receipts_are_botvow_03_and_verify(self):
        self.need_mldsa()
        logs = ad.cached_logs(self.bundle)
        parent = logs["parent_log"]
        revoked = logs["revoked_log"]
        derived = logs["derived_log"]
        truncated = logs["truncated_log"]
        self.assertEqual(parent[0]["spec"], "botvow/0.3")
        self.assertEqual(revoked[0]["spec"], "botvow/0.3")
        self.assertEqual(derived[0]["spec"], "botvow/0.3")
        parties = parent[0]["content"]["parties"]
        self.assertTrue(all(p.get("pq_alg") == "ML-DSA-87" for p in parties))
        self.assertTrue(all(any(s.get("alg") == "Ed25519" for s in e.get("signatures") or []) for e in parent))
        self.assertEqual(botvow.verify(parent), [])
        self.assertEqual(botvow.verify(revoked), [])
        self.assertEqual(botvow.verify(derived), [])
        self.assertEqual(botvow.verify(truncated), [])
        self.assertEqual(revoked[-1]["type"], "revoke")
        self.assertEqual(revoked[-1]["content"]["effect"], botvow.REVOKE_EFFECT)
        self.assertEqual(truncated[-1]["type"], "seal")
        self.assertTrue(botvow.verify(truncated, logs["revoked_head"]))
        self.assertEqual(botvow.verify(logs["appended_log"]) != [], True)
        self.assertEqual(botvow.verify(logs["contest_log"]), [])
        self.assertEqual(botvow.verify(logs["reissue_log"]), [])
        self.assertEqual(botvow.verify(logs["policy_log"]), [])
        self.assertEqual(botvow.verify(logs["budget_log"]), [])
        digest = botvow.timestamp_digest_hex(revoked, "log-head")
        self.assertEqual(digest, logs["rfc3161_digest"])
        self.assertEqual(len(digest), 64)
        blob = json.dumps({
            "parent": parent,
            "revoked": revoked,
            "derived": derived,
            "contest": logs["contest_log"],
            "reissue": logs["reissue_log"],
        })
        self.assertNotIn("privkey", blob)
        self.assertNotIn("pq_privkey", blob)

    def test_twelve_cases_cover_invariant_and_boundary(self):
        self.need_mldsa()
        by_case = {case: [] for case in CASES}
        _bundle, results, failures = ad.run_bundle(VECTORS_PATH)
        self.assertEqual(failures, [])
        for got in results:
            by_case[got["case"]].append(got)
            self.assertEqual(got["residual"], ad.CASE_RESIDUALS[got["case"]])
        for case in CASES:
            self.assertEqual(len(by_case[case]), 2, case)
            decisions = {item["decision"] for item in by_case[case]}
            self.assertTrue(decisions, case)

    def test_case_behaviours(self):
        self.need_mldsa()
        cascade = ad.evaluate_row(self.rows["case-1-cascade-revoke-rejects-derived"], self.bundle)
        truncated = ad.evaluate_row(self.rows["case-1-truncated-copy-without-published-head"], self.bundle)
        self.assertEqual(cascade["decision"], "deny")
        self.assertIn("cascade_derived_grant_rejected", cascade["reason_codes"])
        self.assertEqual(truncated["decision"], "hold")
        self.assertIn("truncated_log_hiding_revocation", truncated["reason_codes"])
        self.assertIn("published_head_hash", truncated["residual"])

        first = ad.evaluate_row(self.rows["case-2-matching-grant-first-use"], self.bundle)
        replay = ad.evaluate_row(self.rows["case-2-replayed-presentation"], self.bundle)
        self.assertEqual(first["decision"], "allow")
        self.assertEqual(replay["decision"], "deny")
        self.assertIn("replayed_presentation", replay["reason_codes"])

        fresh = ad.evaluate_row(self.rows["case-3-fresh-signed-status"], self.bundle)
        unreachable = ad.evaluate_row(self.rows["case-3-unreachable-status-source"], self.bundle)
        self.assertEqual(fresh["decision"], "allow")
        self.assertEqual(unreachable["decision"], "hold")
        self.assertIn("status_source_unreachable", unreachable["reason_codes"])

        rollback = ad.evaluate_row(self.rows["case-3a-rollback-v1-after-v2"], self.bundle)
        lost = ad.evaluate_row(self.rows["case-3a-restart-lost-high-water"], self.bundle)
        self.assertEqual(rollback["decision"], "deny")
        self.assertIn("status_rollback_rejected", rollback["reason_codes"])
        self.assertIn("enforced_rule_version=2", rollback["evidence"])
        self.assertIn("last_independently_confirmed_version=2", rollback["evidence"])
        self.assertEqual(lost["decision"], "hold")
        self.assertIn("retained_state_unavailable", lost["reason_codes"])

        before = ad.evaluate_row(self.rows["case-3b-hold-before-write"], self.bundle)
        unknown = ad.evaluate_row(self.rows["case-3b-completed-without-ordering"], self.bundle)
        self.assertEqual(before["decision"], "hold")
        self.assertEqual(unknown["decision"], "not_evaluable")
        self.assertIn("hold_not_denial", before["reason_codes"])
        self.assertIn("denial_recorded=false", unknown["evidence"])
        self.assertNotEqual(before["decision"], "deny")
        self.assertNotEqual(unknown["decision"], "allow")

        policy = ad.evaluate_row(self.rows["case-4-policy-attestation-in-bounds"], self.bundle)
        timeout = ad.evaluate_row(self.rows["case-4-approver-timeout-not-approval"], self.bundle)
        self.assertEqual(policy["decision"], "allow")
        self.assertEqual(timeout["decision"], "hold")
        self.assertIn("unavailable_not_approval", timeout["reason_codes"])

        narrow = ad.evaluate_row(self.rows["case-5-narrowing-hops"], self.bundle)
        wide = ad.evaluate_row(self.rows["case-5-widening-hop"], self.bundle)
        self.assertEqual(narrow["decision"], "allow")
        self.assertEqual(wide["decision"], "deny")
        self.assertIn("amplification_rejected", wide["reason_codes"])

        share_ok = ad.evaluate_row(self.rows["case-5a-within-fixed-share"], self.bundle)
        share_over = ad.evaluate_row(self.rows["case-5a-share-exceeded"], self.bundle)
        self.assertEqual(share_ok["decision"], "allow")
        self.assertEqual(share_over["decision"], "deny")

        reserved = ad.evaluate_row(self.rows["case-5b-reserved-in-path"], self.bundle)
        unreserved = ad.evaluate_row(self.rows["case-5b-unreserved-action"], self.bundle)
        self.assertEqual(reserved["decision"], "allow")
        self.assertEqual(unreserved["decision"], "deny")
        self.assertIn("unreserved_action", unreserved["reason_codes"])

        in_force = ad.evaluate_row(self.rows["case-6-identity-and-grant-in-force"], self.bundle)
        expired = ad.evaluate_row(self.rows["case-6-valid-identity-expired-grant"], self.bundle)
        self.assertEqual(in_force["decision"], "allow")
        self.assertEqual(expired["decision"], "deny")
        self.assertIn("grant_expired", expired["reason_codes"])
        self.assertIn("identity_signatures_verified", expired["reason_codes"])

        opaque = ad.evaluate_row(self.rows["case-7-opaque-key-ids-digest-only"], self.bundle)
        graph = ad.evaluate_row(self.rows["case-7-full-chain-shows-key-id-graph"], self.bundle)
        self.assertEqual(opaque["decision"], "recorded")
        self.assertEqual(graph["decision"], "recorded")
        self.assertIn("rfc3161_digest_only", opaque["reason_codes"])
        self.assertIn("intermediate_key_id_graph_visible", graph["reason_codes"])

        recorded = ad.evaluate_row(self.rows["case-8-revoke-preserves-prior-acts"], self.bundle)
        unrevoke = ad.evaluate_row(self.rows["case-8-unrevoke-rejected"], self.bundle)
        self.assertEqual(recorded["decision"], "recorded")
        self.assertIn("prior_acts_remain_accountable", recorded["reason_codes"])
        self.assertEqual(unrevoke["decision"], "deny")
        self.assertIn("unrevoke_rejected", unrevoke["reason_codes"])

    def test_cli_verify_exits_zero(self):
        self.need_mldsa()
        proc = subprocess.run(
            [sys.executable, ADAPTER_PATH, "--verify"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["schema"], SCHEMA)
        self.assertEqual(payload["passed"], ROW_COUNT)
        self.assertEqual(payload["count"], ROW_COUNT)

    def test_cli_table_and_json_parity(self):
        self.need_mldsa()
        table = subprocess.run(
            [sys.executable, ADAPTER_PATH, "--verify", "--table"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        js = subprocess.run(
            [sys.executable, ADAPTER_PATH, "--verify", "--json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(table.returncode, 0, table.stderr)
        self.assertEqual(js.returncode, 0, js.stderr)
        self.assertIn("# passed: 24/24", table.stdout)
        self.assertIn("id\tcase\tdecision\treason_codes\tresidual", table.stdout)
        payload = json.loads(js.stdout)
        self.assertEqual(payload["passed"], ROW_COUNT)
        table_ids = []
        for line in table.stdout.splitlines():
            if not line or line.startswith("#") or line.startswith("id\t"):
                continue
            parts = line.split("\t")
            self.assertEqual(len(parts), 5, line)
            table_ids.append(parts[0])
            json_row = {row["id"]: row for row in payload["rows"]}[parts[0]]
            self.assertEqual(parts[1], json_row["case"])
            self.assertEqual(parts[2], json_row["decision"])
            self.assertEqual(parts[3], ",".join(json_row["reason_codes"]))
            self.assertTrue(parts[4])
            self.assertTrue(json_row["residual"])
        self.assertEqual(table_ids, [row["id"] for row in payload["rows"]])
        self.assertEqual(len(table_ids), ROW_COUNT)

    def test_optional_org_accountability_mapping_is_informative_and_complete(self):
        self.need_mldsa()
        with open(ORG_ACCOUNTABILITY_PATH, encoding="utf-8") as fh:
            mapping = json.load(fh)
        self.assertEqual(mapping["schema"], ORG_SCHEMA)
        self.assertIs(mapping["informative_only"], True)
        self.assertIs(mapping["affects_pass_fail"], False)
        self.assertTrue(str(mapping.get("note") or "").strip())
        self.assertIn("illustrative", mapping["note"].lower())
        self.assertIn("optional", mapping["note"].lower())
        self.assertIn("does not affect technical pass/fail", mapping["note"])

        vector_cases = []
        for row in self.bundle["rows"]:
            if row["case"] not in vector_cases:
                vector_cases.append(row["case"])
        self.assertEqual(tuple(vector_cases), CASES)

        mapped_cases = [entry["case"] for entry in mapping["cases"]]
        self.assertEqual(tuple(mapped_cases), CASES)
        self.assertEqual(len(mapping["cases"]), len(CASES))

        residuals = {row["case"]: row["residual"] for row in self.bundle["rows"]}
        for entry in mapping["cases"]:
            for field in ORG_FIELDS:
                self.assertTrue(str(entry.get(field) or "").strip(), entry["case"] + ":" + field)
            self.assertEqual(entry["residual_risk"], residuals[entry["case"]], entry["case"])
        self.assertIn("Case 5b", mapping["cases"][CASES.index("7")]["residual_risk"])
        self.assertIn("Case 7", mapping["cases"][CASES.index("5b")]["residual_risk"])

        with open(README_PATH, encoding="utf-8") as fh:
            readme = " ".join(fh.read().split())
        self.assertIn("Optional organizational-accountability mapping (informative)", readme)
        self.assertIn("organizational-accountability.json", readme)
        self.assertIn("sits beside the technical table", readme)
        self.assertIn("completely separate from pass/fail", readme)
        self.assertIn(
            "Offline verification is not proof of production conformance or operational enforcement",
            readme,
        )

        proc = subprocess.run(
            [sys.executable, ADAPTER_PATH, "--verify"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["schema"], SCHEMA)
        self.assertEqual(payload["passed"], ROW_COUNT)
        self.assertEqual(payload["failed"], 0)
        self.assertEqual(payload["count"], ROW_COUNT)
        self.assertNotIn("organizational-accountability", proc.stdout)
        self.assertNotIn("organizational-accountability", proc.stderr)


if __name__ == "__main__":
    unittest.main()
