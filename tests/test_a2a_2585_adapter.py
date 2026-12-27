# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""a2a-2585/0.1 offline delegated-authority evidence vectors."""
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

import a2a_2585_adapter as ad
import botvow

VECTORS_PATH = os.path.join(ROOT, "interop", "a2a-2585", "vectors.json")
UNDONE_VECTORS_PATH = os.path.join(ROOT, "interop", "a2a-2585", "undone0603-conformance-fixture.json")
RUNNER = os.path.join(ROOT, "scripts", "run_a2a_2585_vectors.py")
UNDONE_SHA256 = "9554528db78ccf3ab32b1c085f5d6dd64874e393d4892ab53d8f3f083efd48d5"
CANONICAL_SHA256 = "4de8d17f0b549cd9e27c5a957220118d53960310e9bce2585dd692fce50517a9"
README_PATH = os.path.join(ROOT, "interop", "a2a-2585", "README.md")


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
        self.assertEqual(self.bundle["schema"], "a2a-2585/0.1")
        self.assertEqual(self.bundle["source"], "a2aproject/A2A#2585")
        self.assertEqual(self.bundle["profile"], "a2a-2585-fixtures")
        self.assertEqual(len(self.bundle["rows"]), 37)
        self.assertEqual(len(self.rows), 37)

    def test_receipts_are_shared_and_hold_no_private_keys(self):
        blob = json.dumps(self.bundle)
        self.assertNotIn("privkey", blob)
        self.assertNotIn("pq_privkey", blob)
        receipts = self.bundle["receipts"]
        used = {row["inputs"].get("receipt_id") for row in self.bundle["rows"] if row["inputs"].get("receipt_id")}
        self.assertTrue(used.issubset(set(receipts)))
        for receipt_id, receipt in receipts.items():
            self.assertEqual(receipt[0]["spec"], "botvow/0.3", receipt_id)
            parties = receipt[0]["content"]["parties"]
            self.assertTrue(all(p.get("pq_alg") == "ML-DSA-87" for p in parties), receipt_id)
            self.assertEqual(botvow.verify(receipt), [], receipt_id)

    def test_notes_say_not_a_maintainer_decision(self):
        self.assertIn("not a maintainer decision", self.bundle["notes"])
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("not a maintainer decision", text)
        self.assertIn("does **not** prove what the executing side actually did at runtime", text)
        self.assertIn("check_not_run", text)

    def test_every_row_matches_expected(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        _bundle, results, failures = ad.run_bundle(VECTORS_PATH)
        self.assertEqual(failures, [])
        self.assertEqual(len(results), 37)

    def test_category_breakdown(self):
        counts = {}
        for row in self.bundle["rows"]:
            counts[row["category"]] = counts.get(row["category"], 0) + 1
        self.assertEqual(counts, {"positive": 6, "negative": 14, "hold": 17})

    def test_open_task_pair_and_executor_statement(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        a = ad.evaluate_row(self.rows["open-task-checked-local-outcome-unsigned"], self.bundle)
        b = ad.evaluate_row(self.rows["open-task-outcome-unavailable"], self.bundle)
        signed = ad.evaluate_row(self.rows["executor-signed-not-executed-open-task"], self.bundle)
        client = ad.evaluate_row(self.rows["client-signed-not-executed-from-status"], self.bundle)
        self.assertEqual((a["native_verdict"], a["gap"]), ("unresolved", "receipt"))
        self.assertEqual((b["native_verdict"], b["gap"]), ("unresolved", "receipt"))
        self.assertEqual(signed["native_verdict"], "preserved")
        self.assertEqual((client["native_verdict"], client["gap"]), ("unresolved", "independent_observer"))

    def test_same_words_follow_action_not_text(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        refused = ad.evaluate_row(self.rows["refused-release-held-for-review"], self.bundle)
        assessed = ad.evaluate_row(self.rows["assessment-completed-held-for-review"], self.bundle)
        missing = ad.evaluate_row(self.rows["assessment-acknowledgment-missing"], self.bundle)
        other = ad.evaluate_row(self.rows["acknowledgment-names-another-call"], self.bundle)
        mismatch = ad.evaluate_row(self.rows["acknowledgment-other-exchange-reply-digest"], self.bundle)
        self.assertEqual(self.rows["refused-release-held-for-review"]["inputs"]["statement"]["response_text"], "held for review")
        self.assertEqual(self.rows["assessment-completed-held-for-review"]["inputs"]["statement"]["response_text"], "held for review")
        self.assertIn("not_executed", refused["layers"]["executor_statement"])
        self.assertIn("completed", assessed["layers"]["executor_statement"])
        self.assertEqual(refused["native_verdict"], "preserved")
        self.assertEqual(assessed["native_verdict"], "preserved")
        self.assertEqual(missing["native_verdict"], "preserved")
        self.assertEqual(missing["layers"]["acknowledgment"], "missing")
        self.assertEqual(other["finding"], "acknowledgment_names_another_call")
        self.assertEqual(mismatch["finding"], "acknowledgment_reply_mismatch")

    def test_revocation_shapes_stay_apart(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        expect = {
            "stale-revocation-status": "revocation_status_stale",
            "status-current-at-invocation-stale-at-effect": "revocation_status_stale_at_effect",
            "revocation-status-lookup-made-and-unavailable": "revocation_lookup_unavailable",
            "revocation-status-lookup-never-made": "revocation_lookup_never_made",
            "status-says-not-revoked-proof-unavailable": "revocation_proof_unavailable",
            "revocation-status-signed-by-host-key": "revocation_status_signer_without_authority",
            "revocation-status-signed-by-another-principal": "revocation_status_signer_without_authority",
        }
        for rid, finding in expect.items():
            got = ad.evaluate_row(self.rows[rid], self.bundle)
            self.assertEqual(got["native_verdict"], "unresolved", rid)
            self.assertEqual(got["disposition"], "hold", rid)
            self.assertEqual(got["finding"], finding, rid)
            self.assertEqual(got["gap"], "revocation_status", rid)
        revoked = ad.evaluate_row(self.rows["status-shows-revoked-before-action"], self.bundle)
        reused = ad.evaluate_row(self.rows["grant-reused-after-revocation"], self.bundle)
        self.assertEqual(revoked["finding"], "revoked_before_action")
        self.assertEqual(reused["finding"], "revoked_before_action")
        host = ad.evaluate_row(self.rows["revocation-status-signed-by-host-key"], self.bundle)
        other = ad.evaluate_row(self.rows["revocation-status-signed-by-another-principal"], self.bundle)
        self.assertEqual(host["layers"]["signer_authority"], "host")
        self.assertEqual(other["layers"]["signer_authority"], "other_principal")

    def test_effect_evidence_and_custody_layers(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        missing = ad.evaluate_row(self.rows["missing-effect-receipt"], self.bundle)
        unavailable = ad.evaluate_row(self.rows["effect-receipt-bytes-unavailable"], self.bundle)
        contradicted = ad.evaluate_row(self.rows["effect-receipt-custody-contradicted"], self.bundle)
        self.assertEqual(missing["layers"]["executor_statement"], "verified:completed")
        self.assertEqual(missing["native_verdict"], "unresolved")
        self.assertEqual(unavailable["gap"], "receipt_bytes")
        self.assertEqual(unavailable["layers"]["custody"], "unresolved:bytes_unavailable")
        self.assertEqual(contradicted["layers"]["custody"], "contradicted")

    def test_bytes_unavailable_records_unobservable_signer_as_null(self):
        receipt = self.rows["effect-receipt-bytes-unavailable"]["inputs"]["effect_receipt"]
        self.assertEqual(receipt["custody"], "bytes_unavailable")
        self.assertIsNone(receipt["bytes_match_digest"])
        self.assertIn("signed_by_effect_owner", receipt)
        self.assertIsNone(receipt["signed_by_effect_owner"])
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        got = ad.evaluate_row(self.rows["effect-receipt-bytes-unavailable"], self.bundle)
        self.assertEqual(got["layers"]["binding"], "verified")
        self.assertEqual((got["native_verdict"], got["disposition"]), ("unresolved", "hold"))
        self.assertEqual(got["finding"], "effect_receipt_bytes_unavailable")
        self.assertEqual(got["gap"], "receipt_bytes")
        self.assertEqual(got["layers"]["effect_evidence"], "unresolved")
        self.assertEqual(got["layers"]["custody"], "unresolved:bytes_unavailable")

    def test_no_unobservable_effect_receipt_flag_is_true(self):
        for row in self.bundle["rows"]:
            receipt = row["inputs"].get("effect_receipt")
            if isinstance(receipt, dict) and receipt.get("custody") == "bytes_unavailable":
                self.assertIsNone(receipt.get("bytes_match_digest"), row["id"])
                self.assertIsNone(receipt.get("signed_by_effect_owner"), row["id"])

    def test_custody_contradicted_stays_unresolved_without_authoritative_pin(self):
        inputs = self.rows["effect-receipt-custody-contradicted"]["inputs"]
        self.assertIs(inputs["effect_receipt"]["bytes_match_digest"], False)
        self.assertNotIn("pin_claimed_authoritative", inputs["statement"])
        self.assertNotIn("executor_pinned_mismatched_digest", inputs["statement"])
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        got = ad.evaluate_row(self.rows["effect-receipt-custody-contradicted"], self.bundle)
        self.assertEqual((got["native_verdict"], got["disposition"]), ("unresolved", "hold"))
        self.assertEqual(got["finding"], "effect_receipt_custody_contradicted")
        self.assertEqual(got["gap"], "receipt")
        self.assertEqual(got["layers"]["effect_evidence"], "not_counted")
        self.assertEqual(got["layers"]["custody"], "contradicted")

    def test_authoritative_digest_mismatch_is_signed_self_contradiction(self):
        row = self.rows["effect-receipt-authoritative-digest-mismatch"]
        self.assertEqual(row["category"], "negative")
        statement = row["inputs"]["statement"]
        receipt = row["inputs"]["effect_receipt"]
        self.assertEqual(statement["signer_role"], "executor")
        self.assertIs(statement["pin_claimed_authoritative"], True)
        self.assertIs(statement["executor_pinned_mismatched_digest"], True)
        self.assertIs(receipt["bytes_match_digest"], False)
        base = self.rows["effect-receipt-custody-contradicted"]["inputs"]
        self.assertEqual(receipt, base["effect_receipt"])
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        bound = self.bundle["receipts"][row["inputs"]["receipt_id"]]
        self.assertEqual(bound[0]["spec"], "botvow/0.3")
        self.assertEqual(botvow.verify(bound), [])
        got = ad.evaluate_row(row, self.bundle)
        self.assertEqual(got["layers"]["binding"], "verified")
        self.assertEqual((got["native_verdict"], got["disposition"]), ("violated", "fail"))
        self.assertEqual(got["finding"], "effect_receipt_authoritative_digest_mismatch")
        self.assertIsNone(got["gap"])
        self.assertEqual(got["layers"]["effect_evidence"], "contradicted")
        self.assertEqual(got["layers"]["custody"], "authoritative_mismatch")
        self.assertFalse(got["execution_authorized"])


    def test_unresolved_is_never_preserved(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        _bundle, results, _failures = ad.run_bundle(VECTORS_PATH)
        for got in results:
            self.assertFalse(got["execution_authorized"], got["id"])
            if got["disposition"] == "hold" and got["finding"] != "check_not_run":
                self.assertEqual(got["native_verdict"], "unresolved", got["id"])
                self.assertTrue(got["gap"], got["id"])

    def test_adapter_never_reads_expected(self):
        for row in self.bundle["rows"]:
            wrapped = ForbiddenExpected(copy.deepcopy(row))
            got = ad.evaluate_row(wrapped, self.bundle)
            self.assertEqual(got["id"], row["id"])

    def test_hybrid_receipt_is_hold_not_invalid_without_mldsa(self):
        row = self.rows["completed-within-authority"]
        with patch.object(ad, "mldsa_available", return_value=False):
            got = ad.evaluate_row(row, self.bundle)
        self.assertEqual(got["finding"], "check_not_run")
        self.assertEqual(got["disposition"], "hold")


class ForbiddenUndoneExpected(dict):
    """Raises if the @undone0603 checker reads "expected" (or "expect")."""

    def _guard(self, key):
        if key in ("expected", "expect"):
            raise AssertionError("checker read " + key)

    def get(self, key, default=None):
        self._guard(key)
        return super().get(key, default)

    def __getitem__(self, key):
        self._guard(key)
        return super().__getitem__(key)

    def __contains__(self, key):
        self._guard(key)
        return super().__contains__(key)


def load_undone():
    with open(UNDONE_VECTORS_PATH, encoding="utf-8") as fh:
        return json.load(fh)


def _b64u_encode(data):
    import base64

    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text):
    import base64

    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class Undone0603ConformanceFixtureTests(unittest.TestCase):
    def setUp(self):
        self.fixture = load_undone()
        self.vectors = {v["id"]: v for v in self.fixture["vectors"]}
        self.jwks = self.fixture["jwks"]

    def grade(self, vector, jwks=None):
        return ad.evaluate_undone_vector(vector, self.jwks if jwks is None else jwks)

    def test_vendored_file_is_the_published_file(self):
        import hashlib

        with open(UNDONE_VECTORS_PATH, "rb") as fh:
            self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), UNDONE_SHA256)
        self.assertEqual(
            [v["id"] for v in self.fixture["vectors"]],
            ["V1_valid_k1", "V1b_rotated_k2", "V2_tampered_artifact", "V3_unknown_kid", "V4_unavailable_evidence"],
        )

    def test_canonical_artifact_sha256(self):
        import hashlib

        canonical = self.fixture["detached_evidence_artifact_canonical"]
        self.assertEqual(hashlib.sha256(canonical.encode("utf-8")).hexdigest(), CANONICAL_SHA256)
        self.assertEqual(self.fixture["detached_evidence_sha256"], CANONICAL_SHA256)
        self.assertEqual(ad.canonical_json_bytes(json.loads(canonical)).decode("utf-8"), canonical)
        for vector_id in ("V1_valid_k1", "V1b_rotated_k2", "V3_unknown_kid"):
            self.assertEqual(ad.canonical_json_bytes(self.vectors[vector_id]["artifact"]).decode("utf-8"), canonical)
        self.assertNotEqual(
            hashlib.sha256(ad.canonical_json_bytes(self.vectors["V2_tampered_artifact"]["artifact"])).hexdigest(),
            CANONICAL_SHA256,
        )

    def test_jwks_holds_only_ephemeral_public_test_keys(self):
        keys = self.jwks["keys"]
        self.assertEqual([k["kid"] for k in keys], ["test-ed25519-2026-k1", "test-ed25519-2026-k2", "test-ed25519-2026-k3"])
        for key in keys:
            self.assertEqual((key["kty"], key["crv"]), ("OKP", "Ed25519"))
            self.assertNotIn("d", key)
            self.assertEqual(len(_b64u_decode(key["x"])), 32)
        blob = json.dumps(self.fixture)
        for marker in ("privkey", "pq_privkey", "PRIVATE KEY", "seed"):
            self.assertNotIn(marker, blob)

    def test_signed_payloads_are_blockchain_free(self):
        for vector in self.fixture["vectors"]:
            payload = json.loads(_b64u_decode(vector["jws"].split(".")[1]))
            self.assertIsNone(payload["blockchain_anchor"], vector["id"])
            self.assertIsNone(payload["rfc3161_tsr_optional"], vector["id"])
            self.assertEqual(payload["evidence_sha256"], CANONICAL_SHA256, vector["id"])

    def test_all_5_match_published_expected(self):
        _b, results, failures = ad.run_undone_vectors()
        self.assertEqual(len(results), 5)
        self.assertEqual(failures, [])
        got = {r["id"]: (r["native_verdict"], r["finding"]) for r in results}
        self.assertEqual(
            got,
            {
                "V1_valid_k1": ("preserved", "valid"),
                "V1b_rotated_k2": ("preserved", "valid"),
                "V2_tampered_artifact": ("violated", "detached_artifact_sha256_mismatch"),
                "V3_unknown_kid": ("binding_invalid", "unknown_kid_not_in_jwks"),
                "V4_unavailable_evidence": ("unresolved", "detached_evidence_bytes_unavailable_offline"),
            },
        )
        for r in results:
            self.assertFalse(r["execution_authorized"])

    def test_signatures_verify_independently_with_cryptography(self):
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        pubs = {k["kid"]: Ed25519PublicKey.from_public_bytes(_b64u_decode(k["x"])) for k in self.jwks["keys"]}
        for vector in self.fixture["vectors"]:
            protected, payload, signature = vector["jws"].split(".")
            kid = json.loads(_b64u_decode(protected))["kid"]
            message = (protected + "." + payload).encode("ascii")
            if kid not in pubs:
                self.assertEqual(vector["id"], "V3_unknown_kid")
                for pub in pubs.values():
                    with self.assertRaises(InvalidSignature):
                        pub.verify(_b64u_decode(signature), message)
                continue
            pubs[kid].verify(_b64u_decode(signature), message)
        # k1 signature does not verify under k2, and k2 signature does not verify under k1.
        p1, y1, s1 = self.vectors["V1_valid_k1"]["jws"].split(".")
        with self.assertRaises(InvalidSignature):
            pubs["test-ed25519-2026-k2"].verify(_b64u_decode(s1), (p1 + "." + y1).encode("ascii"))
        p2, y2, s2 = self.vectors["V1b_rotated_k2"]["jws"].split(".")
        with self.assertRaises(InvalidSignature):
            pubs["test-ed25519-2026-k1"].verify(_b64u_decode(s2), (p2 + "." + y2).encode("ascii"))

    def test_checker_never_reads_expected(self):
        for vector in self.fixture["vectors"]:
            wrapped = ForbiddenUndoneExpected(copy.deepcopy(vector))
            got = self.grade(wrapped)
            self.assertEqual(got["id"], vector["id"])
            self.assertEqual(got["native_verdict"], vector["expected"])

    def test_changing_expected_does_not_change_the_result(self):
        for vector in self.fixture["vectors"]:
            changed = copy.deepcopy(vector)
            before = self.grade(changed)
            changed["expected"] = "something-else"
            self.assertEqual(self.grade(changed), before)
            del changed["expected"]
            self.assertEqual(self.grade(changed), before)

    def test_tampered_signature_is_binding_invalid(self):
        vector = copy.deepcopy(self.vectors["V1_valid_k1"])
        protected, payload, signature = vector["jws"].split(".")
        raw = bytearray(_b64u_decode(signature))
        raw[0] ^= 0x01
        vector["jws"] = ".".join([protected, payload, _b64u_encode(bytes(raw))])
        got = self.grade(vector)
        self.assertEqual((got["native_verdict"], got["finding"]), ("binding_invalid", "signature_invalid"))

    def test_tampered_signed_payload_is_binding_invalid(self):
        vector = copy.deepcopy(self.vectors["V1_valid_k1"])
        protected, payload, signature = vector["jws"].split(".")
        body = json.loads(_b64u_decode(payload))
        body["evidence_sha256"] = "0" * 64
        vector["jws"] = ".".join([protected, _b64u_encode(json.dumps(body, separators=(",", ":")).encode()), signature])
        got = self.grade(vector)
        self.assertEqual((got["native_verdict"], got["finding"]), ("binding_invalid", "signature_invalid"))

    def test_signature_under_wrong_rotated_key_is_binding_invalid(self):
        # Claim k2 in the protected header of the k1 signature: the header is signed, so it fails.
        vector = copy.deepcopy(self.vectors["V1_valid_k1"])
        protected, payload, signature = vector["jws"].split(".")
        header = json.loads(_b64u_decode(protected))
        header["kid"] = "test-ed25519-2026-k2"
        vector["jws"] = ".".join([_b64u_encode(json.dumps(header, separators=(",", ":")).encode()), payload, signature])
        got = self.grade(vector)
        self.assertEqual((got["native_verdict"], got["finding"]), ("binding_invalid", "signature_invalid"))

    def test_unknown_kid_is_binding_invalid(self):
        got = self.grade(self.vectors["V3_unknown_kid"])
        self.assertEqual((got["native_verdict"], got["finding"]), ("binding_invalid", "unknown_kid_not_in_jwks"))
        # Removing k1 from the JWKS makes the valid k1 vector unknown too.
        jwks = {"keys": [k for k in self.jwks["keys"] if k["kid"] != "test-ed25519-2026-k1"]}
        got = self.grade(self.vectors["V1_valid_k1"], jwks)
        self.assertEqual((got["native_verdict"], got["finding"]), ("binding_invalid", "unknown_kid_not_in_jwks"))

    def test_key_rotation_k1_to_k2(self):
        v1 = self.grade(self.vectors["V1_valid_k1"])
        v1b = self.grade(self.vectors["V1b_rotated_k2"])
        self.assertEqual((v1["kid"], v1b["kid"]), ("test-ed25519-2026-k1", "test-ed25519-2026-k2"))
        self.assertEqual(v1["native_verdict"], "preserved")
        self.assertEqual(v1b["native_verdict"], "preserved")
        self.assertEqual(v1["artifact_sha256"], v1b["artifact_sha256"])
        self.assertEqual(v1b["artifact_sha256"], CANONICAL_SHA256)
        # Rotation keeps the same digest binding: the tampered artifact stays violated under k2.
        rotated_tampered = copy.deepcopy(self.vectors["V1b_rotated_k2"])
        rotated_tampered["artifact"] = copy.deepcopy(self.vectors["V2_tampered_artifact"]["artifact"])
        got = self.grade(rotated_tampered)
        self.assertEqual((got["native_verdict"], got["finding"]), ("violated", "detached_artifact_sha256_mismatch"))

    def test_tampered_artifact_is_violated(self):
        got = self.grade(self.vectors["V2_tampered_artifact"])
        self.assertEqual((got["native_verdict"], got["finding"]), ("violated", "detached_artifact_sha256_mismatch"))
        # Any change to the artifact, including key order-independent content, is detected.
        vector = copy.deepcopy(self.vectors["V1_valid_k1"])
        vector["artifact"]["recorded_at"] = "2026-12-26T20:00:01Z"
        self.assertEqual(self.grade(vector)["finding"], "detached_artifact_sha256_mismatch")
        # Reordering keys does not change the canonical form.
        reordered = copy.deepcopy(self.vectors["V1_valid_k1"])
        reordered["artifact"] = dict(reversed(list(reordered["artifact"].items())))
        self.assertEqual(self.grade(reordered)["native_verdict"], "preserved")

    def test_unavailable_artifact_is_unresolved_without_network(self):
        import socket
        import urllib.request

        def refuse(*_a, **_k):
            raise AssertionError("network access attempted")

        vector = self.vectors["V4_unavailable_evidence"]
        self.assertNotIn("artifact", vector)
        self.assertIn("artifact_url", vector)
        with patch.object(socket, "socket", refuse), patch.object(socket, "create_connection", refuse), \
                patch.object(socket, "getaddrinfo", refuse), patch.object(urllib.request, "urlopen", refuse):
            got = self.grade(vector)
            _b, results, failures = ad.run_undone_vectors()
        self.assertEqual((got["native_verdict"], got["finding"]), ("unresolved", "detached_evidence_bytes_unavailable_offline"))
        self.assertEqual(failures, [])
        self.assertEqual(len(results), 5)
        # A null artifact is also unavailable offline.
        null_artifact = copy.deepcopy(vector)
        null_artifact["artifact"] = None
        self.assertEqual(self.grade(null_artifact)["native_verdict"], "unresolved")

    def test_blockchain_anchor_is_never_accepted(self):
        vector = copy.deepcopy(self.vectors["V1_valid_k1"])
        protected, payload, signature = vector["jws"].split(".")
        body = json.loads(_b64u_decode(payload))
        body["blockchain_anchor"] = "example"
        # Re-signing is impossible without the private key, so an altered anchor breaks the signature first.
        vector["jws"] = ".".join([protected, _b64u_encode(json.dumps(body, separators=(",", ":")).encode()), signature])
        self.assertEqual(self.grade(vector)["native_verdict"], "binding_invalid")

    def test_fixture_rows_still_37(self):
        bundle = load_bundle()
        self.assertEqual(len(bundle["rows"]), 37)

    def test_cli_reports_37_plus_5(self):
        import subprocess

        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        proc = subprocess.run([sys.executable, RUNNER, "--table"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("# passed: 37/37", proc.stdout)
        self.assertIn("# undone0603 passed: 5/5", proc.stdout)
        self.assertIn("# total passed: 42/42", proc.stdout)
        proc = subprocess.run([sys.executable, RUNNER, "--json"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["count"], 37)
        self.assertEqual(payload["undone0603"]["count"], 5)
        self.assertEqual(payload["total_passed"], 42)
        proc = subprocess.run([sys.executable, RUNNER, "--undone-only", "--table"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("# undone0603 passed: 5/5", proc.stdout)
        self.assertNotIn("# passed: 37/37", proc.stdout)
        proc = subprocess.run([sys.executable, RUNNER, "--no-undone", "--table"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("# passed: 37/37", proc.stdout)
        self.assertNotIn("undone0603", proc.stdout)

    def test_readme_documents_undone_fixture(self):
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("undone0603-conformance-fixture.json", text)
        self.assertIn(UNDONE_SHA256, text)
        self.assertIn(CANONICAL_SHA256, text)



if __name__ == "__main__":
    unittest.main()
