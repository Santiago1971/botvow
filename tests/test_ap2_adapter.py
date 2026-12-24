# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""AP2 january-2027-corpus adapter: pin freeze, crosswalk-rows/1.2, no expected reads."""
import copy
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))

import ap2_adapter as ap2

CORPUS_DIR = os.path.join(ROOT, "interop", "january-2027-corpus")
PIN_PATH = os.path.join(CORPUS_DIR, "pin.json")
FIXTURES_PATH = os.path.join(CORPUS_DIR, "fixtures.json")

# Published file hashes from pin.json, copied here so a moved pin cannot silently pass.
PINNED_FILE_SHA256 = {
    "LICENSE": "c72a01ae3c3049deb60fe714891c831cf9eae5f26b60e3919c804d9300b273ee",
    "README.md": "c1972fab9d2a52b81044c3588bffa07b946a8dfed58ec9f8e3fa709f5d68c408",
    "fixtures.json": "bd90fe475224afed456ea761d249eb0ab1cd50f0480be8085839a68b80d109db",
    "verify_corpus.py": "e606ababba95dfc5ec3d995a3ccd4cdc9b7fd6b1c77b34613bcbd989c799f368",
}
PINNED_CORPUS_HASH = "585c5d2dce4f6c88c6963cc9f8f8260946769716fcb2c874abf178b061cb609c"


class ForbiddenExpected(dict):
    """Dict that fails if the adapter reads expected or provenance ground truth."""

    def __getitem__(self, key):
        if key in {"expected", "narrative"}:
            raise AssertionError(f"adapter read forbidden field {key}")
        value = super().__getitem__(key)
        if key == "inputs" and isinstance(value, dict):
            return ForbiddenInputs(value)
        return value

    def get(self, key, default=None):
        if key in {"expected", "narrative"}:
            raise AssertionError(f"adapter read forbidden field {key}")
        if key not in self:
            return default
        return self[key]


class ForbiddenInputs(dict):
    def __getitem__(self, key):
        if key == "provenance":
            raise AssertionError("adapter read provenance ground truth")
        return super().__getitem__(key)

    def get(self, key, default=None):
        if key == "provenance":
            raise AssertionError("adapter read provenance ground truth")
        return super().get(key, default)


def load_fixtures():
    with open(FIXTURES_PATH, encoding="utf-8") as fh:
        return json.load(fh)


class PinAndFreezeTests(unittest.TestCase):
    def test_pin_file_hashes_match_vendored_bytes(self):
        with open(PIN_PATH, encoding="utf-8") as fh:
            pin = json.load(fh)
        self.assertEqual(pin["file_sha256"], PINNED_FILE_SHA256)
        self.assertEqual(pin["schema"], "crosswalk-rows/1.2")
        for name, expected in PINNED_FILE_SHA256.items():
            path = os.path.join(CORPUS_DIR, name)
            self.assertEqual(ap2.file_sha256(path), expected, name)

    def test_corpus_hash_is_jcs_sha256_of_frozen_object(self):
        fixtures = load_fixtures()
        self.assertEqual(fixtures["corpus_hash"], PINNED_CORPUS_HASH)
        self.assertEqual(ap2.corpus_hash_of(fixtures), PINNED_CORPUS_HASH)
        body = {k: v for k, v in fixtures.items() if k != "corpus_hash"}
        self.assertEqual(ap2.sha256_hex(ap2.jcs_bytes(body)), PINNED_CORPUS_HASH)
        # README wording names {corpus, version, schema, rules, rows}; the frozen
        # hash is over the full fixtures object minus corpus_hash, which also
        # carries freeze metadata. Both checks are recorded so a drift is visible.
        subset = {k: fixtures[k] for k in ("corpus", "version", "schema", "rules", "rows")}
        subset_hash = ap2.sha256_hex(ap2.jcs_bytes(subset))
        self.assertNotEqual(subset_hash, PINNED_CORPUS_HASH)
        self.assertEqual(
            subset_hash,
            "17757f1941314491b582a1cf2421ff5a68ee0b35e80128342a2f8d9ee72300e2",
        )

    def test_verify_pinned_corpus_ok(self):
        result = ap2.verify_pinned_corpus(CORPUS_DIR)
        self.assertTrue(result["ok"], result["mismatches"])
        self.assertEqual(result["corpus_hash"], PINNED_CORPUS_HASH)


class CorpusRowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixtures = load_fixtures()
        cls.rows = {row["id"]: row for row in cls.fixtures["rows"]}
        cls.results = {
            row_id: ap2.evaluate_row(row, bundle_sha256=PINNED_FILE_SHA256["fixtures.json"])
            for row_id, row in cls.rows.items()
        }

    def test_ten_rows(self):
        self.assertEqual(len(self.rows), 10)
        self.assertEqual(len(self.results), 10)

    def test_every_row_matches_frozen_expected(self):
        for row_id, row in self.rows.items():
            got = self.results[row_id]
            exp = row["expected"]
            self.assertEqual(got["schema"], "crosswalk-rows/1.2", row_id)
            self.assertEqual(got["finding"], exp["finding"], row_id)
            self.assertEqual(got["attribution"], exp["attribution"], row_id)
            self.assertEqual(got["disposition"], exp["disposition"], row_id)
            self.assertNotEqual(got["finding"], "check_not_run", row_id)
            self.assertTrue(got["native_verdict"], row_id)
            self.assertTrue(got["evidence"], row_id)
            self.assertNotIn(" ", got["evidence"].split(";")[0][:1])
            if row["family"] == "coverage":
                cov = exp["coverage"]
                last = row["inputs"]["chain"][-1]
                self.assertEqual(got["valid_through_seq"], cov["valid_through_seq"], row_id)
                self.assertEqual(got["as_of_ts"], cov["as_of_ts"], row_id)
                self.assertEqual(got["head_source"], cov["head_source"], row_id)
                self.assertEqual(got["head_hash"], last["entry_hash"], row_id)
                self.assertIsNotNone(got["coverage_scope"], row_id)
                if exp["disposition"] == "pass":
                    self.assertTrue(got["native_verdict"].startswith("VERIFY OK"), row_id)
                else:
                    self.assertTrue(got["native_verdict"].startswith("REJECTED"), row_id)
            else:
                self.assertIsNone(got["coverage_scope"], row_id)
            if got["attribution"] is not None:
                self.assertNotEqual(
                    {got["attribution"]},
                    {"post_signing", "signer"},
                    row_id,
                )

    def test_stale_status_keeps_last_known(self):
        got = self.results["jan27-stale-status"]
        self.assertEqual(got["finding"], "stale_status")
        self.assertIn("last_known=active", got["native_verdict"])
        self.assertIn("inputs.read_history[0].status=active", got["evidence"])
        self.assertIn("age_s=3000", got["evidence"])
        self.assertIn("inputs.freshness_bound_s=900", got["evidence"])

    def test_coverage_entry_hashes_recompute(self):
        row = self.rows["jan27-truncated-head-none"]
        for entry in row["inputs"]["chain"]:
            self.assertEqual(ap2.coverage_entry_hash(entry), entry["entry_hash"])

    def test_evidence_is_recomputable_from_inputs(self):
        for row_id, row in self.rows.items():
            evidence = self.results[row_id]["evidence"]
            self.assertNotRegex(evidence, r"\b(because|therefore|should|must)\b")
            inputs = row["inputs"]
            if row["family"] == "coverage":
                last = inputs["chain"][-1]
                self.assertIn(f"inputs.chain[-1].entry_hash={last['entry_hash']}", evidence)
                self.assertIn(f"inputs.head.source={inputs['head']['source']}", evidence)
                self.assertIn(f"inputs.chain[-1].seq={last['seq']}", evidence)
            elif row_id == "jan27-epoch-absent":
                self.assertIn("inputs.approval.epoch=", evidence)
            elif row_id == "jan27-revoked-then-active":
                self.assertIn("status=revoked", evidence)
            elif row_id in {"jan27-stale-epoch", "jan27-unseen-suspension"}:
                self.assertIn("inputs.approval.epoch=1", evidence)
                self.assertIn("inputs.published_log[", evidence)

    def test_coverage_pass_forms_are_distinct(self):
        independent = self.results["jan27-truncated-head-independent-match"]
        supplied = self.results["jan27-truncated-head-supplied"]
        none = self.results["jan27-truncated-head-none"]
        mismatch = self.results["jan27-truncated-head-independent-mismatch"]

        self.assertEqual(independent["disposition"], "pass")
        self.assertEqual(independent["finding"], "valid")
        self.assertEqual(independent["coverage_scope"], "bounded_independent_head")
        self.assertEqual(
            independent["native_verdict"],
            "VERIFY OK (independent_out_of_band, valid_through_seq=3)",
        )
        self.assertEqual(independent["valid_through_seq"], 3)
        self.assertEqual(independent["head_source"], "independent_out_of_band")

        self.assertEqual(supplied["disposition"], "pass")
        self.assertEqual(supplied["finding"], "valid")
        self.assertEqual(supplied["coverage_scope"], "copy_only_supplied_head")
        self.assertEqual(
            supplied["native_verdict"],
            "VERIFY OK (supplied_with_copy, copy_only, valid_through_seq=3)",
        )
        self.assertEqual(supplied["valid_through_seq"], 3)
        self.assertEqual(supplied["head_source"], "supplied_with_copy")

        self.assertEqual(none["disposition"], "pass")
        self.assertEqual(none["finding"], "valid")
        self.assertEqual(none["coverage_scope"], "copy_only_unbounded")
        self.assertEqual(
            none["native_verdict"],
            "VERIFY OK (no_head, copy_only, valid_through_seq=3)",
        )
        self.assertEqual(none["valid_through_seq"], 3)
        self.assertEqual(none["head_source"], "none")

        self.assertNotEqual(independent["coverage_scope"], supplied["coverage_scope"])
        self.assertNotEqual(independent["coverage_scope"], none["coverage_scope"])
        self.assertNotEqual(supplied["coverage_scope"], none["coverage_scope"])
        self.assertNotEqual(independent["native_verdict"], supplied["native_verdict"])
        self.assertNotEqual(independent["native_verdict"], none["native_verdict"])
        self.assertNotEqual(supplied["native_verdict"], none["native_verdict"])

        self.assertEqual(mismatch["finding"], "chain_verification_failed")
        self.assertEqual(mismatch["attribution"], "presenter")
        self.assertEqual(mismatch["disposition"], "fail")
        self.assertEqual(mismatch["coverage_scope"], "independent_head_mismatch")
        self.assertTrue(mismatch["native_verdict"].startswith("REJECTED"))
        self.assertEqual(mismatch["valid_through_seq"], 3)
        self.assertEqual(mismatch["head_source"], "independent_out_of_band")

    def test_frozen_expected_has_zero_divergences(self):
        divergences = []
        check_not_run = 0
        for row_id, row in self.rows.items():
            got = self.results[row_id]
            exp = row["expected"]
            if got["finding"] == "check_not_run":
                check_not_run += 1
            for field in ("finding", "attribution", "disposition"):
                if got[field] != exp[field]:
                    divergences.append((row_id, field, got[field], exp[field]))
            if row["family"] == "coverage":
                cov = exp["coverage"]
                for field in ("valid_through_seq", "as_of_ts", "head_source"):
                    if got[field] != cov[field]:
                        divergences.append((row_id, field, got[field], cov[field]))
                last = row["inputs"]["chain"][-1]
                if got["head_hash"] != last["entry_hash"]:
                    divergences.append((row_id, "head_hash", got["head_hash"], last["entry_hash"]))
        self.assertEqual(check_not_run, 0)
        self.assertEqual(divergences, [])


class IsolationTests(unittest.TestCase):
    def test_adapter_never_reads_expected_or_provenance(self):
        fixtures = load_fixtures()
        for row in fixtures["rows"]:
            wrapped = ForbiddenExpected(copy.deepcopy(row))
            got = ap2.evaluate_row(wrapped)
            self.assertIn(got["finding"], {
                "valid", "stale_status", "stale_epoch", "unknown_input",
                "revoked_terminal", "chain_verification_failed",
            })

    def test_poisoned_expected_does_not_change_verdict(self):
        fixtures = load_fixtures()
        for row in fixtures["rows"]:
            clean = ap2.evaluate_row(row)
            poisoned = copy.deepcopy(row)
            poisoned["expected"] = {
                "finding": "valid",
                "attribution": None,
                "disposition": "pass",
                "coverage": {"valid_through_seq": 99, "as_of_ts": "2099-01-01T00:00:00Z", "head_source": "none"},
            }
            self.assertEqual(ap2.evaluate_row(poisoned), clean, row["id"])

    def test_dropping_expected_still_evaluates(self):
        fixtures = load_fixtures()
        for row in fixtures["rows"]:
            stripped = {"id": row["id"], "family": row["family"], "inputs": row["inputs"]}
            self.assertEqual(ap2.evaluate_row(stripped)["finding"], ap2.evaluate_row(row)["finding"])


class EdgeCaseTests(unittest.TestCase):
    def _lifecycle(self, **overrides):
        base = {
            "approval": {"approval_id": "jan27-a-01", "epoch": 1, "granted_at": "2027-01-15T09:00:00Z", "supersedes": None},
            "check_at": "2027-01-15T09:45:00Z",
            "freshness_bound_s": 900,
            "mandate_id": "jan27-m-4417",
            "published_log": [{"at": "2027-01-15T08:50:00Z", "epoch": 1, "status": "active"}],
            "read_history": [{"at": "2027-01-15T09:45:00Z", "epoch": 1, "status": "active"}],
        }
        base.update(overrides)
        return {"id": "edge", "family": "approval_epoch", "inputs": base}

    def test_age_equal_to_bound_is_fresh(self):
        row = self._lifecycle(
            family_unused=None,
            read_history=[{"at": "2027-01-15T09:30:00Z", "epoch": 1, "status": "active"}],
        )
        # 15 minutes = 900s, equal to the bound: not stale.
        got = ap2.evaluate_row(row)
        self.assertEqual(got["finding"], "valid")

    def test_missing_epoch_key_is_unknown_input(self):
        row = self._lifecycle()
        del row["inputs"]["approval"]["epoch"]
        got = ap2.evaluate_row(row)
        self.assertEqual(got["finding"], "unknown_input")
        self.assertEqual(got["attribution"], "signer")
        self.assertEqual(got["disposition"], "hold")

    def test_revocation_beats_fresh_matching_epoch(self):
        row = self._lifecycle(
            approval={"approval_id": "jan27-a-02", "epoch": 3, "granted_at": "2027-01-15T09:40:00Z", "supersedes": "jan27-a-01"},
            published_log=[
                {"at": "2027-01-15T08:50:00Z", "epoch": 1, "status": "active"},
                {"at": "2027-01-15T09:10:00Z", "epoch": 2, "status": "revoked"},
                {"at": "2027-01-15T09:30:00Z", "epoch": 3, "status": "active"},
            ],
        )
        got = ap2.evaluate_row(row)
        self.assertEqual(got["finding"], "revoked_terminal")
        self.assertEqual(got["disposition"], "fail")

    def test_broken_prev_hash_fails_coverage(self):
        fixtures = load_fixtures()
        row = copy.deepcopy(next(r for r in fixtures["rows"] if r["id"] == "jan27-truncated-head-none"))
        row["inputs"]["chain"][1]["prev_hash"] = "00" * 32
        # Hash no longer matches either, because prev_hash is inside the JCS body.
        got = ap2.evaluate_row(row)
        self.assertEqual(got["finding"], "chain_verification_failed")
        self.assertEqual(got["disposition"], "fail")
        self.assertEqual(got["native_verdict"], "REJECTED")

    def test_unknown_family_is_check_not_run(self):
        got = ap2.evaluate_row({"id": "x", "family": "not-a-family", "inputs": {}})
        self.assertEqual(got["finding"], "check_not_run")
        self.assertEqual(got["disposition"], "not_evaluated")

    def test_missing_lifecycle_fields_are_check_not_run(self):
        got = ap2.evaluate_row({"id": "x", "family": "approval_epoch", "inputs": {}})
        self.assertEqual(got["finding"], "check_not_run")
        self.assertEqual(got["disposition"], "not_evaluated")
        self.assertEqual(got["schema"], "crosswalk-rows/1.2")

    def test_supplied_head_mismatch_fails(self):
        fixtures = load_fixtures()
        row = copy.deepcopy(next(r for r in fixtures["rows"] if r["id"] == "jan27-truncated-head-supplied"))
        row["inputs"]["head"]["hash"] = "11" * 32
        got = ap2.evaluate_row(row)
        self.assertEqual(got["finding"], "chain_verification_failed")
        self.assertEqual(got["attribution"], "presenter")
        self.assertEqual(got["native_verdict"], "REJECTED")

    def test_adapter_commit_falls_back_when_not_a_git_checkout(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(ap2.adapter_commit(tmp), "unknown")
        sha = ap2.adapter_commit()
        self.assertTrue(sha)
        self.assertNotEqual(sha, "")


class CliTests(unittest.TestCase):
    def test_cli_json_and_table(self):
        from io import StringIO
        from unittest.mock import patch
        buf = StringIO()
        with patch("sys.stdout", buf):
            rc = ap2.main(["--json"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["schema"], "crosswalk-rows/1.2")
        self.assertEqual(len(payload["rows"]), 10)
        self.assertEqual(payload["check_not_run"], 0)
        provenance = payload["provenance"]
        self.assertEqual(provenance["schema"], "crosswalk-rows/1.2")
        self.assertEqual(provenance["corpus_hash"], PINNED_CORPUS_HASH)
        self.assertEqual(provenance["expected_read_policy"], "inputs_only")
        self.assertTrue(provenance["adapter_commit"])
        for row in payload["rows"]:
            self.assertEqual(row["schema"], "crosswalk-rows/1.2")
            self.assertIn("coverage_scope", row)
        buf = StringIO()
        with patch("sys.stdout", buf):
            rc = ap2.main(["--table"])
        self.assertEqual(rc, 0)
        table = buf.getvalue()
        lines = table.splitlines()
        self.assertEqual(lines[0], "# schema: crosswalk-rows/1.2")
        self.assertEqual(lines[1], f"# corpus_hash: {PINNED_CORPUS_HASH}")
        self.assertTrue(lines[2].startswith("# adapter_commit: "))
        self.assertEqual(lines[3], "# expected_read_policy: inputs_only")
        headers = lines[4].split("\t")
        self.assertIn("schema", headers)
        self.assertIn("coverage_scope", headers)
        self.assertIn("jan27-stale-status", table)
        schema_idx = headers.index("schema")
        scope_idx = headers.index("coverage_scope")
        verdict_idx = headers.index("native_verdict")
        by_id = {}
        for line in lines[5:]:
            cols = line.split("\t")
            by_id[cols[0]] = cols
            self.assertEqual(cols[schema_idx], "crosswalk-rows/1.2")
        self.assertEqual(by_id["jan27-truncated-head-independent-match"][scope_idx], "bounded_independent_head")
        self.assertEqual(by_id["jan27-truncated-head-supplied"][scope_idx], "copy_only_supplied_head")
        self.assertEqual(by_id["jan27-truncated-head-none"][scope_idx], "copy_only_unbounded")
        self.assertEqual(by_id["jan27-truncated-head-independent-mismatch"][scope_idx], "independent_head_mismatch")
        self.assertEqual(by_id["jan27-stale-status"][scope_idx], "")
        independent_verdict = by_id["jan27-truncated-head-independent-match"][verdict_idx]
        supplied_verdict = by_id["jan27-truncated-head-supplied"][verdict_idx]
        none_verdict = by_id["jan27-truncated-head-none"][verdict_idx]
        self.assertNotEqual(independent_verdict, supplied_verdict)
        self.assertNotEqual(independent_verdict, none_verdict)
        self.assertNotEqual(supplied_verdict, none_verdict)


if __name__ == "__main__":
    unittest.main()
