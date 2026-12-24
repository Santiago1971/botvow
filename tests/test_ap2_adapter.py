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
                self.assertEqual(got["native_verdict"], "VERIFY OK" if exp["disposition"] == "pass" else "REJECTED")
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

    def test_supplied_head_mismatch_fails(self):
        fixtures = load_fixtures()
        row = copy.deepcopy(next(r for r in fixtures["rows"] if r["id"] == "jan27-truncated-head-supplied"))
        row["inputs"]["head"]["hash"] = "11" * 32
        got = ap2.evaluate_row(row)
        self.assertEqual(got["finding"], "chain_verification_failed")
        self.assertEqual(got["attribution"], "presenter")
        self.assertEqual(got["native_verdict"], "REJECTED")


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
        buf = StringIO()
        with patch("sys.stdout", buf):
            rc = ap2.main(["--table"])
        self.assertEqual(rc, 0)
        self.assertIn("jan27-stale-status", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
