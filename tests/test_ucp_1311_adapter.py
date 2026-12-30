# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""ucp-1311/0.1 offline intent-reference vectors."""
import base64
import copy
import hashlib
import json
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.join(ROOT, "ref"))

import ucp_1311_adapter as ad
import botvow

VECTORS_PATH = os.path.join(ROOT, "interop", "ucp-1311", "vectors.json")
README_PATH = os.path.join(ROOT, "interop", "ucp-1311", "README.md")
RUNNER = os.path.join(ROOT, "scripts", "run_ucp_1311_vectors.py")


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

    def got(self, row_id):
        self.need_mldsa()
        return ad.evaluate_row(self.rows[row_id], self.bundle)

    def rebind(self, row):
        """Point a modified row at a receipt that binds the modified bundle, if one exists."""
        digest = ad.evidence_sha256(row["inputs"])
        for rid, receipt in self.bundle["receipts"].items():
            if ad._receipt_payload_sha256(receipt) == digest:
                row["inputs"]["receipt_id"] = rid
                return True
        return False

    def test_schema(self):
        self.assertEqual(self.bundle["schema"], "ucp-1311/0.1")
        self.assertEqual(self.bundle["source"], "Universal-Commerce-Protocol/ucp#1311")
        self.assertEqual(self.bundle["profile"], "ucp-1311-fixtures")
        self.assertEqual(len(self.bundle["rows"]), 57)
        self.assertEqual(len(self.rows), 57)

    def test_receipts_are_shared_and_hold_no_private_keys(self):
        blob = json.dumps(self.bundle)
        self.assertNotIn("privkey", blob)
        self.assertNotIn("pq_privkey", blob)
        receipts = self.bundle["receipts"]
        used = {row["inputs"].get("receipt_id") for row in self.bundle["rows"] if row["inputs"].get("receipt_id")}
        self.assertTrue(used.issubset(set(receipts)))
        digests = [ad._receipt_payload_sha256(r) for r in receipts.values()]
        self.assertEqual(len(digests), len(set(digests)), "receipts are deduplicated by bound digest")
        for receipt_id, receipt in receipts.items():
            self.assertEqual(receipt[0]["spec"], "botvow/0.3", receipt_id)
            parties = receipt[0]["content"]["parties"]
            self.assertTrue(all(p.get("pq_alg") == "ML-DSA-87" for p in parties), receipt_id)
            self.assertEqual(botvow.verify(receipt), [], receipt_id)

    def test_every_expected_row_disclaims_execution(self):
        for row in self.bundle["rows"]:
            self.assertIs(row["expected"]["execution_authorized"], False, row["id"])

    def test_readme_states_offline_limit(self):
        self.assertIn("not a maintainer decision", self.bundle["notes"])
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("not a maintainer decision", text)
        self.assertIn("does **not** prove", text)
        self.assertIn("check_not_run", text)
        self.assertIn("ucp-1311/0.1", text)
        self.assertNotIn("partnership", text.lower())

    def test_every_row_matches_expected(self):
        self.need_mldsa()
        _bundle, results, failures = ad.run_bundle(VECTORS_PATH)
        self.assertEqual(failures, [])
        self.assertEqual(len(results), 57)
        for got in results:
            self.assertIs(got["execution_authorized"], False, got["id"])

    def test_category_breakdown(self):
        counts = {}
        for row in self.bundle["rows"]:
            counts[row["category"]] = counts.get(row["category"], 0) + 1
        self.assertEqual(sum(counts.values()), 57)
        self.assertEqual(set(counts), {"positive", "negative", "hold"})

    def test_three_checks_are_reported_separately(self):
        got = self.got("standing-limit-in-force-within-limits")
        self.assertEqual(got["checks"]["reference_check"], "matched")
        self.assertEqual(got["checks"]["in_force_check"], "in_force")
        self.assertEqual(got["checks"]["coverage_check"], "within_limits")
        self.assertEqual((got["native_verdict"], got["disposition"]), ("supported", "pass"))

    def test_matching_reference_does_not_establish_in_force_or_coverage(self):
        expired = self.got("matching-reference-authorization-expired")
        withdrawn = self.got("matching-reference-withdrawn-before-completion")
        over = self.got("order-amount-outside-standing-limit")
        for got in (expired, withdrawn, over):
            self.assertEqual(got["checks"]["reference_check"], "matched", got["id"])
            self.assertEqual((got["native_verdict"], got["disposition"]), ("violated", "fail"), got["id"])
        self.assertEqual(expired["finding"], "authorization_expired_before_completion")
        self.assertEqual(withdrawn["finding"], "authorization_withdrawn_before_completion")
        self.assertEqual(over["finding"], "order_outside_limits")
        self.assertEqual(over["checks"]["in_force_check"], "in_force")

    def test_echo_changes_are_named_refusals(self):
        expected = {
            "reference-truncated-on-order": "reference_truncated",
            "reference-reencoded-uppercase": "reference_reencoded",
            "reference-reencoded-base64url": "reference_reencoded",
            "scheme-substituted-on-order": "scheme_substituted",
            "newer-scheme-identifier-same-value": "scheme_version_mismatch",
            "reference-value-altered": "reference_altered",
            "reference-cleared-by-update-but-carried": "reference_cleared_but_carried",
            "reference-not-carried-onto-order": "reference_not_carried",
            "reference-added-on-order": "reference_added",
        }
        for row_id, finding in expected.items():
            got = self.got(row_id)
            self.assertEqual((got["disposition"], got["finding"]), ("fail", finding), row_id)

    def test_absence_and_unrecognized_scheme_are_not_failures(self):
        for row_id, finding in (
            ("order-has-no-intent-reference", "intent_reference_absent"),
            ("reference-cleared-by-update-and-absent-on-order", "intent_reference_absent"),
            ("unrecognized-scheme-echoed-unchanged", "scheme_unrecognized"),
            ("matching-reference-record-unavailable", "authorization_record_unavailable"),
        ):
            got = self.got(row_id)
            self.assertEqual((got["native_verdict"], got["disposition"], got["finding"]), ("unresolved", "hold", finding), row_id)
            self.assertTrue(got["gap"], row_id)

    def test_status_paired_controls(self):
        a = self.got("status-control-a-explicit-in-force")
        b = self.got("status-control-b-missing-map")
        c = self.got("status-control-c-dated-map-omits-record")
        self.assertEqual((a["native_verdict"], a["disposition"]), ("supported", "pass"))
        self.assertEqual((b["disposition"], b["finding"]), ("hold", "authorization_status_missing"))
        self.assertEqual((c["disposition"], c["finding"]), ("hold", "authorization_status_missing_entry"))
        self.assertEqual(c["checks"]["reference_check"], "matched")

    def test_omitted_null_and_unknown_status_entries_hold(self):
        for row_id, finding in (
            ("status-entry-null", "authorization_status_missing_entry"),
            ("status-entry-without-status", "authorization_status_missing_entry"),
            ("status-entry-unknown-value", "authorization_status_unknown"),
            ("status-map-undated", "authorization_status_undated"),
            ("status-map-stale", "authorization_status_stale"),
            ("status-map-expired", "authorization_status_expired"),
        ):
            got = self.got(row_id)
            self.assertEqual((got["disposition"], got["finding"]), ("hold", finding), row_id)

    def test_dated_map_without_records_object_holds(self):
        self.need_mldsa()
        row = copy.deepcopy(self.rows["status-control-a-explicit-in-force"])
        row["inputs"]["authorization_status"] = {"issued_at": "2026-12-20T11:55:00Z"}
        # The modified bundle is not bound by a stored receipt, so bind check fails first.
        # Evaluate the status view directly for the omitted-entry case.
        reason, value, _when = ad.status_view(row["inputs"]["authorization_status"], "auth-standing-1")
        self.assertEqual(reason, "authorization_status_missing_entry")
        self.assertIsNone(value)

    def test_withdrawal_after_completion_keeps_evidence(self):
        got = self.got("withdrawn-after-completion-still-evidence")
        self.assertEqual((got["disposition"], got["finding"]), ("pass", "valid"))
        self.assertEqual(got["checks"]["in_force_check"], "in_force_at_completion")
        later = self.got("withdrawal-seen-later-order-unknown")
        self.assertEqual((later["disposition"], later["finding"]), ("hold", "withdrawal_order_unknown"))

    def test_reuse_and_scope(self):
        ok = self.got("standing-limit-later-purchase-within-max")
        reuse = self.got("standing-limit-reuse-after-max-purchases")
        missing = self.got("prior-uses-unavailable")
        self.assertEqual(ok["disposition"], "pass")
        self.assertEqual((reuse["disposition"], reuse["finding"]), ("fail", "authorization_reuse_exceeded"))
        self.assertEqual((missing["disposition"], missing["finding"]), ("hold", "prior_uses_unavailable"))
        for row_id in ("merchant-outside-allowlist", "currency-mismatch", "order-amount-outside-standing-limit"):
            self.assertEqual(self.got(row_id)["finding"], "order_outside_limits", row_id)

    def test_tampering_and_missing_binding(self):
        tampered = self.got("tampered-evidence-bundle")
        missing = self.got("missing-binding")
        self.assertEqual((tampered["disposition"], tampered["finding"]), ("fail", "tampered_binding"))
        self.assertEqual((missing["disposition"], missing["finding"]), ("fail", "missing_binding"))
        self.need_mldsa()
        row = copy.deepcopy(self.rows["standing-limit-in-force-within-limits"])
        row["inputs"]["order"]["merchant"] = "other-shop.example"
        got = ad.evaluate_row(row, self.bundle)
        self.assertEqual(got["finding"], "tampered_binding")

    def test_schema_rejections(self):
        for row_id in ("schema-value-over-512", "schema-invalid-scheme"):
            got = self.got(row_id)
            self.assertEqual((got["disposition"], got["finding"]), ("fail", "intent_reference_schema_invalid"), row_id)

    def test_ap2_value_meaning_stays_open(self):
        got = self.got("ap2-scheme-value-meaning-open")
        self.assertEqual((got["native_verdict"], got["disposition"], got["finding"]), ("unresolved", "hold", "ap2_value_meaning_unresolved"))

    def test_unknown_profile_is_held(self):
        got = self.got("unknown-profile")
        self.assertEqual((got["disposition"], got["finding"]), ("hold", "unknown_input"))

    def test_unresolved_is_never_supported(self):
        self.need_mldsa()
        _bundle, results, _failures = ad.run_bundle(VECTORS_PATH)
        for got in results:
            self.assertIs(got["execution_authorized"], False, got["id"])
            if got["disposition"] == "hold" and got["finding"] != "check_not_run":
                self.assertEqual(got["native_verdict"], "unresolved", got["id"])
                self.assertTrue(got["gap"], got["id"])
            if got["disposition"] == "pass":
                self.assertEqual(got["native_verdict"], "supported", got["id"])

    def test_existing_46_rows_keep_their_expected_results(self):
        original = [
            "standing-limit-in-force-within-limits",
            "order-has-no-intent-reference",
            "reference-cleared-by-update-and-absent-on-order",
            "reference-cleared-by-update-but-carried",
            "ap2-scheme-value-meaning-open",
        ]
        ids = [row["id"] for row in self.bundle["rows"]]
        self.assertEqual(len(ids[:46]), 46)
        for row_id in original:
            self.assertIn(row_id, ids[:46])
        self.assertTrue(all(i.startswith("cleared-reference-provenance-") for i in ids[46:50]))
        self.assertEqual(
            ids[50:],
            [
                "ap2-ucp-coexistence-standing-authorization-referenced",
                "ap2-closed-checkout-mandate-hash-without-scheme-rule",
                "ap2-mandate-and-intent-reference-rejected",
                "ucp-platform-held-checkout-mandate-digest-as-intent-reference",
                "ucp-platform-held-checkout-mandate-matches-checkout-receipt-reference",
                "ucp-platform-held-checkout-mandate-digest-includes-disclosures",
                "ucp-platform-held-checkout-mandate-digest-hex-encoded",
            ],
        )
        never = self.rows["order-has-no-intent-reference"]["expected"]
        cleared = self.rows["reference-cleared-by-update-and-absent-on-order"]["expected"]
        for expected in (never, cleared):
            self.assertEqual(
                (expected["native_verdict"], expected["disposition"], expected["finding"], expected["gap"]),
                ("unresolved", "hold", "intent_reference_absent", "intent_reference"),
            )

    def test_cleared_reference_provenance_rows_stay_unresolved(self):
        expected = {
            "cleared-reference-provenance-never-attached": ("never_attached", None),
            "cleared-reference-provenance-recorded": ("cleared_by_update", "recorded"),
            "cleared-reference-provenance-incomplete": ("cleared_by_update", "incomplete"),
            "cleared-reference-provenance-buyer-unaware": ("cleared_by_update", "buyer_unaware"),
        }
        seen = {}
        for row_id, (kind, status) in expected.items():
            got = self.got(row_id)
            self.assertEqual((got["native_verdict"], got["disposition"], got["finding"]), ("unresolved", "hold", "intent_reference_absent"), row_id)
            self.assertEqual(got["gap"], "intent_reference", row_id)
            self.assertIs(got["execution_authorized"], False, row_id)
            self.assertEqual(got["checks"]["reference_check"], "absent", row_id)
            self.assertEqual(got["checks"]["binding"], "verified", row_id)
            self.assertEqual(got["reference_absence_kind"], kind, row_id)
            if status is None:
                self.assertIsNone(got["clearing_provenance"], row_id)
            else:
                self.assertEqual(got["clearing_provenance"]["status"], status, row_id)
            seen[row_id] = got
        recorded = seen["cleared-reference-provenance-recorded"]["clearing_provenance"]
        self.assertEqual(recorded["cleared_by"], "buyer-agent.example")
        self.assertEqual(recorded["cleared_at"], "2026-12-20T11:58:00Z")
        self.assertIs(recorded["buyer_saw_cleared_state"], True)
        self.assertEqual(recorded["missing_fields"], [])
        incomplete = seen["cleared-reference-provenance-incomplete"]["clearing_provenance"]
        self.assertIsNone(incomplete["cleared_by"])
        self.assertIsNone(incomplete["buyer_saw_cleared_state"])
        self.assertEqual(incomplete["missing_fields"], ["cleared_by", "buyer_saw_cleared_state"])
        unaware = seen["cleared-reference-provenance-buyer-unaware"]["clearing_provenance"]
        self.assertIs(unaware["buyer_saw_cleared_state"], False)
        self.assertEqual(unaware["cleared_by"], "merchant-platform.example")
        self.assertEqual(unaware["missing_fields"], [])
        # The four stories behind the same empty Order field are told apart.
        kinds = {
            (g["reference_absence_kind"], None if g["clearing_provenance"] is None else g["clearing_provenance"]["status"])
            for g in seen.values()
        }
        self.assertEqual(len(kinds), 4)

    def test_existing_absence_rows_now_report_their_story(self):
        never = self.got("order-has-no-intent-reference")
        cleared = self.got("reference-cleared-by-update-and-absent-on-order")
        self.assertEqual((never["reference_absence_kind"], never["clearing_provenance"]), ("never_attached", None))
        self.assertEqual(cleared["reference_absence_kind"], "cleared_by_update")
        self.assertEqual(cleared["clearing_provenance"]["status"], "incomplete")
        self.assertEqual(
            cleared["clearing_provenance"]["missing_fields"],
            ["cleared_by", "cleared_at", "buyer_saw_cleared_state"],
        )
        for got in (never, cleared):
            self.assertEqual((got["disposition"], got["finding"]), ("hold", "intent_reference_absent"))

    def test_clearing_provenance_edge_cases(self):
        completed = ad.parse_ts("2026-12-20T12:00:00Z")
        full = {"cleared_by": "buyer-agent.example", "cleared_at": "2026-12-20T11:58:00Z", "buyer_saw_cleared_state": True}
        cases = [
            ({}, "incomplete", ["cleared_by", "cleared_at", "buyer_saw_cleared_state"]),
            (dict(full, cleared_by=""), "incomplete", ["cleared_by"]),
            (dict(full, cleared_by=7), "incomplete", ["cleared_by"]),
            ({k: v for k, v in full.items() if k != "cleared_at"}, "incomplete", ["cleared_at"]),
            (dict(full, cleared_at="yesterday"), "incomplete", ["cleared_at"]),
            (dict(full, cleared_at="2026-12-20T12:00:01Z"), "incomplete", ["cleared_at"]),
            ({k: v for k, v in full.items() if k != "buyer_saw_cleared_state"}, "incomplete", ["buyer_saw_cleared_state"]),
            (dict(full, buyer_saw_cleared_state=None), "incomplete", ["buyer_saw_cleared_state"]),
            (dict(full, buyer_saw_cleared_state="yes"), "incomplete", ["buyer_saw_cleared_state"]),
            (dict(full, buyer_saw_cleared_state=False), "buyer_unaware", []),
            (full, "recorded", []),
        ]
        for prov, status, missing in cases:
            view = ad.clearing_provenance_view({"op": "update", "clearing_provenance": prov}, completed)
            self.assertEqual((view["status"], view["missing_fields"]), (status, missing), prov)
        self.assertEqual(ad.clearing_provenance_view({"op": "update"}, completed)["status"], "incomplete")
        self.assertEqual(ad.clearing_provenance_view({"op": "update", "clearing_provenance": "x"}, completed)["status"], "incomplete")
        unaware_missing_who = ad.clearing_provenance_view(
            {"op": "update", "clearing_provenance": {"cleared_at": "2026-12-20T11:59:00Z", "buyer_saw_cleared_state": False}},
            completed,
        )
        self.assertEqual(unaware_missing_who["status"], "incomplete")
        self.assertIs(unaware_missing_who["buyer_saw_cleared_state"], False)

    def test_clearing_update_is_the_last_clear_of_a_held_reference(self):
        ref = {"scheme": "org.botvow.fixture.intent-record", "value": "a" * 64}
        self.assertIsNone(ad.clearing_update([{"op": "create"}, {"op": "update"}, {"op": "complete"}]))
        self.assertIsNone(ad.clearing_update([{"op": "create", "intent_reference": ref}, {"op": "complete"}]))
        cleared = ad.clearing_update([{"op": "create", "intent_reference": ref}, {"op": "update"}, {"op": "complete"}])
        self.assertEqual(cleared, {"op": "update"})
        # Cleared, then attached again: the reference is in effect, nothing is cleared.
        self.assertIsNone(
            ad.clearing_update(
                [{"op": "create", "intent_reference": ref}, {"op": "update"}, {"op": "update", "intent_reference": ref}, {"op": "complete"}]
            )
        )
        # An update that leaves intent_reference out clears it even when it carries other fields.
        again = ad.clearing_update(
            [
                {"op": "create", "intent_reference": ref},
                {"op": "update"},
                {"op": "update", "intent_reference": ref},
                {"op": "update", "clearing_provenance": {"cleared_by": "x"}},
                {"op": "complete"},
            ]
        )
        self.assertEqual(again["clearing_provenance"], {"cleared_by": "x"})

    def test_clearing_provenance_is_bound_by_the_receipt(self):
        self.need_mldsa()
        row = copy.deepcopy(self.rows["cleared-reference-provenance-buyer-unaware"])
        row["inputs"]["checkout_events"][1]["clearing_provenance"]["buyer_saw_cleared_state"] = True
        got = ad.evaluate_row(row, self.bundle)
        self.assertEqual((got["disposition"], got["finding"]), ("fail", "tampered_binding"))
        row = copy.deepcopy(self.rows["cleared-reference-provenance-recorded"])
        del row["inputs"]["checkout_events"][1]["clearing_provenance"]
        got = ad.evaluate_row(row, self.bundle)
        self.assertEqual((got["disposition"], got["finding"]), ("fail", "tampered_binding"))

    def test_provenance_is_not_reported_when_the_order_carries_a_reference(self):
        for row_id in ("standing-limit-in-force-within-limits", "reference-cleared-by-update-but-carried"):
            got = self.got(row_id)
            self.assertNotIn("reference_absence_kind", got, row_id)
            self.assertNotIn("clearing_provenance", got, row_id)

    def test_readme_documents_cleared_reference_provenance(self):
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        for row_id in (
            "cleared-reference-provenance-never-attached",
            "cleared-reference-provenance-recorded",
            "cleared-reference-provenance-incomplete",
            "cleared-reference-provenance-buyer-unaware",
        ):
            self.assertIn(row_id, text)
        self.assertIn("prove runtime UI visibility", text)
        self.assertIn("57", text)

    def test_ap2_ucp_coexistence_boundary(self):
        co = self.got("ap2-ucp-coexistence-standing-authorization-referenced")
        self.assertEqual((co["native_verdict"], co["disposition"], co["finding"]), ("supported", "pass", "valid"))
        self.assertEqual(co["checks"]["reference_check"], "absent")
        self.assertIs(co["ap2_mandates_extension"]["delivered_at_completion"], True)
        self.assertEqual(co["ap2_mandates_extension"]["graded_by"], "ap2_mandates_extension")
        order = self.rows["ap2-ucp-coexistence-standing-authorization-referenced"]["inputs"]["order"]
        self.assertNotIn("intent_reference", order)
        for event in self.rows["ap2-ucp-coexistence-standing-authorization-referenced"]["inputs"]["checkout_events"]:
            self.assertNotIn("intent_reference", event)

        dual = self.got("ap2-mandate-and-intent-reference-rejected")
        self.assertEqual(
            (dual["native_verdict"], dual["disposition"], dual["finding"]),
            ("violated", "fail", "intent_reference_with_ap2_mandate"),
        )
        self.assertIs(dual["ap2_mandates_extension"]["delivered_at_completion"], True)
        self.assertIn("intent_reference", self.rows["ap2-mandate-and-intent-reference-rejected"]["inputs"]["order"])

        closed = self.got("ap2-closed-checkout-mandate-hash-without-scheme-rule")
        self.assertEqual(
            (closed["native_verdict"], closed["disposition"], closed["finding"]),
            ("violated", "fail", "intent_reference_with_ap2_mandate"),
        )
        closed_ref = self.rows["ap2-closed-checkout-mandate-hash-without-scheme-rule"]["inputs"]["order"]["intent_reference"]
        self.assertEqual(closed_ref["value"], closed["ap2_mandates_extension"]["checkout_mandate_hash"])
        self.assertNotIn(closed_ref["scheme"], ad.SCHEME_FORMATS)

        still_open = self.got("ap2-scheme-value-meaning-open")
        self.assertEqual((still_open["disposition"], still_open["finding"]), ("hold", "ap2_value_meaning_unresolved"))
        self.assertNotIn("ap2_mandates_extension", still_open)
        for got in (co, dual, closed, still_open):
            self.assertIs(got["execution_authorized"], False, got["id"])

    def _issuer_jwt(self, sd_jwt):
        closed = sd_jwt.rsplit("~~", 1)[-1]
        issuer = closed.split("~", 1)[0]
        self.assertEqual(issuer.count("."), 2)
        self.assertIn("~", sd_jwt)
        return issuer

    def _ap2_reference(self, sd_jwt):
        issuer = self._issuer_jwt(sd_jwt)
        digest = hashlib.sha256(issuer.encode("ascii")).digest()
        return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")

    def test_held_checkout_mandate_digest_is_recomputed_from_stored_mandate(self):
        row = self.rows["ucp-platform-held-checkout-mandate-digest-as-intent-reference"]
        sd_jwt = row["inputs"]["policy"]["ap2_mandates_extension"]["checkout_mandate_sd_jwt"]
        recomputed = self._ap2_reference(sd_jwt)
        self.assertEqual(row["inputs"]["order"]["intent_reference"]["scheme"], "network.luca.ap2.checkout-mandate.1")
        self.assertEqual(row["inputs"]["order"]["intent_reference"]["value"], recomputed)
        self.assertIs(row["inputs"]["policy"]["ap2_mandates_extension"]["delivered_at_completion"], False)
        self.assertGreaterEqual(sd_jwt.count("~"), 2)
        self.assertNotIn("checkout_mandate", row["inputs"]["policy"]["ap2_mandates_extension"])
        jwk = row["inputs"]["policy"]["ap2_mandates_extension"]["issuer_public_jwk"]
        self.assertEqual(jwk["alg"], "ES256")
        self.assertNotIn("d", jwk)
        got = self.got("ucp-platform-held-checkout-mandate-digest-as-intent-reference")
        self.assertEqual((got["native_verdict"], got["disposition"], got["finding"]), ("supported", "pass", "valid"))
        self.assertEqual(got["checks"]["reference_check"], "matched")
        self.assertEqual(got["checks"]["record"], "identified")

        matched = self.rows["ucp-platform-held-checkout-mandate-matches-checkout-receipt-reference"]
        matched_sd = matched["inputs"]["policy"]["ap2_mandates_extension"]["checkout_mandate_sd_jwt"]
        matched_ref = self._ap2_reference(matched_sd)
        self.assertEqual(matched["inputs"]["order"]["intent_reference"]["value"], matched_ref)
        self.assertEqual(matched["inputs"]["policy"]["ap2_mandates_extension"]["checkout_receipt"]["reference"], matched_ref)
        got_matched = self.got("ucp-platform-held-checkout-mandate-matches-checkout-receipt-reference")
        self.assertEqual((got_matched["native_verdict"], got_matched["disposition"], got_matched["finding"]), ("supported", "pass", "valid"))
        self.assertEqual(got_matched["ap2_mandates_extension"]["checkout_receipt_reference"], matched_ref)

        disclosures = self.rows["ucp-platform-held-checkout-mandate-digest-includes-disclosures"]
        disclosures_sd = disclosures["inputs"]["policy"]["ap2_mandates_extension"]["checkout_mandate_sd_jwt"]
        closed = disclosures_sd.rsplit("~~", 1)[-1]
        disclosures_hash = base64.urlsafe_b64encode(hashlib.sha256(closed.encode("ascii")).digest()).decode("ascii").rstrip("=")
        self.assertEqual(disclosures["inputs"]["order"]["intent_reference"]["value"], disclosures_hash)
        self.assertNotEqual(disclosures_hash, self._ap2_reference(disclosures_sd))
        got_disclosures = self.got("ucp-platform-held-checkout-mandate-digest-includes-disclosures")
        self.assertEqual(
            (got_disclosures["native_verdict"], got_disclosures["disposition"], got_disclosures["finding"]),
            ("violated", "fail", "intent_reference_digest_mismatch"),
        )

        hex_row = self.rows["ucp-platform-held-checkout-mandate-digest-hex-encoded"]
        hex_sd = hex_row["inputs"]["policy"]["ap2_mandates_extension"]["checkout_mandate_sd_jwt"]
        hex_value = hashlib.sha256(self._issuer_jwt(hex_sd).encode("ascii")).hexdigest()
        self.assertEqual(hex_row["inputs"]["order"]["intent_reference"]["value"], hex_value)
        self.assertNotEqual(hex_value, self._ap2_reference(hex_sd))
        got_hex = self.got("ucp-platform-held-checkout-mandate-digest-hex-encoded")
        self.assertEqual(
            (got_hex["native_verdict"], got_hex["disposition"], got_hex["finding"]),
            ("violated", "fail", "intent_reference_encoding_mismatch"),
        )

    def test_ap2_extension_record_is_bound_and_does_not_grade(self):
        self.need_mldsa()
        row = copy.deepcopy(self.rows["ap2-ucp-coexistence-standing-authorization-referenced"])
        row["inputs"]["policy"]["ap2_mandates_extension"]["checkout_mandate_hash"] = "0" * 64
        got = ad.evaluate_row(row, self.bundle)
        self.assertEqual((got["disposition"], got["finding"]), ("fail", "tampered_binding"))
        self.assertNotIn("ap2_mandates_extension", got)
        held = copy.deepcopy(self.rows["ucp-platform-held-checkout-mandate-digest-as-intent-reference"])
        held["inputs"]["policy"]["ap2_mandates_extension"]["checkout_mandate_sd_jwt"] += "x"
        got = ad.evaluate_row(held, self.bundle)
        self.assertEqual((got["disposition"], got["finding"]), ("fail", "tampered_binding"))
        self.assertIsNone(ad.ap2_extension_view({"policy": {"max_status_age_seconds": 3600}}))
        self.assertIsNone(ad.ap2_extension_view({"policy": {"ap2_mandates_extension": "x"}}))

    def test_readme_documents_ap2_boundary(self):
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("ap2-ucp-coexistence-standing-authorization-referenced", text)
        self.assertIn("ap2-mandate-and-intent-reference-rejected", text)
        self.assertIn("ucp-platform-held-checkout-mandate-digest-as-intent-reference", text)
        self.assertIn("network.luca.ap2.checkout-mandate.1", text)
        self.assertIn("https://luca.network/ucp/schemes/ap2-checkout-mandate/", text)
        self.assertIn("intent_reference_with_ap2_mandate", text)
        self.assertIn("intent_reference_digest_mismatch", text)
        self.assertIn("intent_reference_encoding_mismatch", text)
        self.assertIn("issuecomment-8211963849", text)
        self.assertIn("AP2#406", text)
        self.assertIn("defines no scheme", text)

    def test_adapter_never_reads_expected(self):
        for row in self.bundle["rows"]:
            wrapped = ForbiddenExpected(copy.deepcopy(row))
            got = ad.evaluate_row(wrapped, self.bundle)
            self.assertEqual(got["id"], row["id"])

    def test_hybrid_receipt_is_hold_not_invalid_without_mldsa(self):
        row = self.rows["standing-limit-in-force-within-limits"]
        with patch.object(ad, "mldsa_available", return_value=False):
            got = ad.evaluate_row(row, self.bundle)
        self.assertEqual(got["finding"], "check_not_run")
        self.assertEqual(got["disposition"], "hold")
        self.assertEqual(got["native_verdict"], "check_not_run")

    def test_cli_table_and_json(self):
        self.need_mldsa()
        proc = subprocess.run([sys.executable, RUNNER, "--table"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("# schema: ucp-1311/0.1", proc.stdout)
        self.assertIn("# passed: 57/57", proc.stdout)
        proc = subprocess.run([sys.executable, RUNNER, "--json"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["count"], 57)
        self.assertEqual(payload["failed"], 0)
        self.assertTrue(all(r["execution_authorized"] is False for r in payload["rows"]))


LUCA_VECTORS_PATH = os.path.join(ROOT, "interop", "ucp-1311", "luca-spr-intent-nonce-vectors.json")
LUCA_VECTORS_SHA256 = "1f76dc38cd3498f24237058c5aff70b5ff7bb30c02a4756353f70bc0e4d646d5"


class ForbiddenExpect(dict):
    """Raises if the Luca checker reads the upstream "expect" (or "expected") member."""

    def _guard(self, key):
        if key in ("expect", "expected"):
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


def load_luca():
    with open(LUCA_VECTORS_PATH, encoding="utf-8") as fh:
        return json.load(fh)


class LucaSprIntentNonceTests(unittest.TestCase):
    def setUp(self):
        self.luca = load_luca()
        self.vectors = {v["id"]: v for v in self.luca["vectors"]}

    def test_vendored_file_is_the_published_file(self):
        import hashlib

        with open(LUCA_VECTORS_PATH, "rb") as fh:
            self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), LUCA_VECTORS_SHA256)
        self.assertEqual(self.luca["scheme"], "network.luca.spr.intent-nonce.1")
        self.assertEqual([v["id"] for v in self.luca["vectors"]], ["S%02d" % i for i in range(1, 20)])

    def test_fixture_file_still_has_57_rows(self):
        bundle = load_bundle()
        self.assertEqual(len(bundle["rows"]), 57)
        self.assertNotIn("network.luca.spr.intent-nonce.1", json.dumps(bundle))
        self.assertNotIn("luca-spr-intent-nonce", json.dumps(bundle))

    def test_all_19_match_upstream_expect(self):
        _b, results, failures = ad.run_luca_vectors()
        self.assertEqual(len(results), 19)
        self.assertEqual(failures, [])

    def test_checker_never_reads_expect(self):
        for vector in self.luca["vectors"]:
            wrapped = ForbiddenExpect(copy.deepcopy(vector))
            got = ad.evaluate_luca_vector(wrapped)
            self.assertEqual(got["id"], vector["id"])
            self.assertEqual(
                {k: got[k] for k in ("reference_check", "in_force_check", "coverage_check")},
                vector["expect"],
            )

    def test_changing_expect_does_not_change_the_result(self):
        vector = copy.deepcopy(self.vectors["S01"])
        before = ad.evaluate_luca_vector(vector)
        vector["expect"] = {"reference_check": "mismatch", "in_force_check": "expired", "coverage_check": "over_cap"}
        self.assertEqual(ad.evaluate_luca_vector(vector), before)

    def test_check_counts(self):
        _b, results, _f = ad.run_luca_vectors()
        from collections import Counter

        ref = Counter(r["reference_check"] for r in results)
        self.assertEqual(
            dict(ref),
            {
                "matched": 10,
                "malformed": 2,
                "mismatch": 2,
                "seal_invalid": 1,
                "not_the_companys_key": 1,
                "scheme_not_this": 1,
                "record_not_produced": 1,
                "seq_missing": 1,
            },
        )
        force = Counter(r["in_force_check"] for r in results)
        self.assertEqual(dict(force), {"in_force": 7, "not_evaluated": 9, "expired": 1, "withdrawn": 1, "unresolved": 1})
        cover = Counter(r["coverage_check"] for r in results)
        self.assertEqual(
            dict(cover),
            {"within_limits": 7, "not_evaluated": 9, "over_cap": 1, "currency_differs": 1, "payee_differs": 1},
        )

    def test_s07_nonce_of_changed_payload_is_still_seal_invalid(self):
        # The reference equals the nonce of the altered payload; the seal decides first.
        got = ad.evaluate_luca_vector(self.vectors["S07"])
        self.assertEqual(got["reference_check"], "seal_invalid")

    def test_s19_missing_order_payee_stays_within_limits(self):
        vector = self.vectors["S19"]
        self.assertNotIn("payee", vector["input"]["order"])
        self.assertNotIn("completed_at", vector["input"]["order"])
        got = ad.evaluate_luca_vector(vector)
        self.assertEqual(got["in_force_check"], "unresolved")
        self.assertEqual(got["coverage_check"], "within_limits")

    def test_withdrawal_after_completion_and_foreign_withdrawal(self):
        self.assertEqual(ad.evaluate_luca_vector(self.vectors["S14"])["in_force_check"], "in_force")
        self.assertEqual(ad.evaluate_luca_vector(self.vectors["S15"])["in_force_check"], "in_force")
        self.assertEqual(ad.evaluate_luca_vector(self.vectors["S13"])["in_force_check"], "withdrawn")

    def test_sequence_two_nonce(self):
        self.assertEqual(ad.evaluate_luca_vector(self.vectors["S02"])["reference_check"], "matched")
        self.assertEqual(ad.evaluate_luca_vector(self.vectors["S05"])["reference_check"], "mismatch")

    def test_cli_reports_57_plus_19(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        proc = subprocess.run([sys.executable, RUNNER, "--table"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("# passed: 57/57", proc.stdout)
        self.assertIn("# luca passed: 19/19", proc.stdout)
        self.assertIn("# luca ap2 passed: 22/22", proc.stdout)
        self.assertIn("# total passed: 98/98", proc.stdout)
        proc = subprocess.run([sys.executable, RUNNER, "--json"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["count"], 57)
        self.assertEqual(payload["luca"]["count"], 19)
        self.assertEqual(payload["luca_ap2"]["count"], 22)
        self.assertEqual(payload["total_count"], 98)
        self.assertEqual(payload["total_passed"], 98)
        proc = subprocess.run([sys.executable, RUNNER, "--luca-only", "--table"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("# luca passed: 19/19", proc.stdout)
        self.assertNotIn("# passed: 57/57", proc.stdout)

    def test_readme_documents_luca_scheme(self):
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("network.luca.spr.intent-nonce.1", text)
        self.assertIn("luca-spr-intent-nonce-vectors.json", text)
        self.assertIn(LUCA_VECTORS_SHA256, text)


LUCA_AP2_VECTORS_PATH = os.path.join(ROOT, "interop", "ucp-1311", "luca-ap2-checkout-mandate-1.vectors.json")
LUCA_AP2_MANIFEST_PATH = os.path.join(ROOT, "interop", "ucp-1311", "luca-ap2-checkout-mandate-1.manifest.json")
LUCA_AP2_VECTORS_SHA256 = "2e7da80e83599ec7ee0b49c1f548e500513d64c17c9c206fb6b3e907ed6e1d7f"
LUCA_AP2_DIVERGENCES = {}


class ForbiddenLucaAp2Expect(dict):
    def _guard(self, key):
        if key in ("expect", "expected"):
            raise AssertionError("checker read " + key)

    def get(self, key, default=None):
        self._guard(key)
        return super().get(key, default)

    def __getitem__(self, key):
        self._guard(key)
        return super().__getitem__(key)


class LucaAp2CheckoutMandateTests(unittest.TestCase):
    def setUp(self):
        with open(LUCA_AP2_VECTORS_PATH, encoding="utf-8") as fh:
            self.bundle = json.load(fh)

    def test_vendored_file_matches_manifest(self):
        with open(LUCA_AP2_VECTORS_PATH, "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        self.assertEqual(digest, LUCA_AP2_VECTORS_SHA256)
        with open(LUCA_AP2_MANIFEST_PATH, encoding="utf-8") as fh:
            manifest = json.load(fh)
        self.assertEqual(manifest["sha256"], LUCA_AP2_VECTORS_SHA256)
        self.assertEqual(manifest["source_url"], "https://luca.network/ucp/schemes/ap2-checkout-mandate/vectors.json")
        self.assertEqual(manifest["retrieved"], "2026-12-30")
        self.assertEqual(self.bundle["scheme"], "network.luca.ap2.checkout-mandate.1")
        self.assertEqual([c["id"] for c in self.bundle["selection"]], ["S%02d" % i for i in range(1, 6)])
        self.assertEqual([c["id"] for c in self.bundle["cases"]], ["C%02d" % i for i in range(1, 18)])

    def test_selection_uses_published_rsplit(self):
        for case in self.bundle["selection"]:
            wrapped = ForbiddenLucaAp2Expect(case)
            got = ad.evaluate_luca_ap2_selection(wrapped)
            published = case["input"].rsplit("~~", 1)[-1].split("~", 1)[0]
            self.assertEqual(got["closed_jwt"], published, case["id"])
            self.assertEqual(got["closed_jwt"], case["expect"], case["id"])

    def test_all_22_match_published_expect_or_are_documented_divergences(self):
        _bundle, results, failures = ad.run_luca_ap2_vectors(LUCA_AP2_VECTORS_PATH)
        self.assertEqual(len(results), 22)
        failed = {row_id: mismatches for row_id, mismatches, _got in failures}
        unexpected = {row_id: mismatches for row_id, mismatches in failed.items() if row_id not in LUCA_AP2_DIVERGENCES}
        self.assertEqual(unexpected, {})
        for row_id, reason in LUCA_AP2_DIVERGENCES.items():
            self.assertIn(row_id, failed, reason)

    def test_checker_never_reads_expect(self):
        for case in self.bundle["selection"]:
            got = ad.evaluate_luca_ap2_selection(ForbiddenLucaAp2Expect(copy.deepcopy(case)))
            self.assertEqual(got["closed_jwt"], case["expect"])
        for case in self.bundle["cases"]:
            wrapped = ForbiddenLucaAp2Expect(copy.deepcopy(case))
            got = ad.evaluate_luca_ap2_case(wrapped)
            self.assertEqual(
                {k: got[k] for k in ("reference_check", "in_force_check", "coverage_check")},
                case["expect"],
            )

    def test_cli_reports_22(self):
        proc = subprocess.run([sys.executable, RUNNER, "--luca-ap2-only", "--table"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("# luca ap2 passed: 22/22", proc.stdout)

    def test_readme_documents_luca_ap2_scheme(self):
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("network.luca.ap2.checkout-mandate.1", text)
        self.assertIn("luca-ap2-checkout-mandate-1.vectors.json", text)
        self.assertIn(LUCA_AP2_VECTORS_SHA256, text)
        self.assertIn("https://luca.network/ucp/schemes/ap2-checkout-mandate/", text)


if __name__ == "__main__":
    unittest.main()
