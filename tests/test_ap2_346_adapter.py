# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""ap2-346/0.1 offline consume-once and lookup vectors."""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.join(ROOT, "ref"))

import ap2_346_adapter as ap
import botvow

VECTORS_PATH = os.path.join(ROOT, "interop", "ap2-346", "vectors.json")
README_PATH = os.path.join(ROOT, "interop", "ap2-346", "README.md")
RUNNER = os.path.join(ROOT, "scripts", "run_ap2_346_vectors.py")
ROW_COUNT = 45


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


class Ap2VectorFileTests(unittest.TestCase):
    def setUp(self):
        self.bundle = load_bundle()
        self.rows = {row["id"]: row for row in self.bundle["rows"]}

    def result(self, row_id):
        return ap.evaluate_row(self.rows[row_id], self.bundle)

    def test_schema(self):
        self.assertEqual(self.bundle["schema"], "ap2-346/0.1")
        self.assertEqual(self.bundle["source"], "google-agentic-commerce/AP2#346")
        self.assertEqual(self.bundle["profile"], "ap2-346-fixtures")
        self.assertEqual(len(self.bundle["rows"]), ROW_COUNT)
        self.assertEqual(len(self.rows), ROW_COUNT)

    def test_receipts_are_shared_and_hold_no_private_keys(self):
        blob = json.dumps(self.bundle)
        self.assertNotIn("privkey", blob)
        self.assertNotIn("pq_privkey", blob)
        receipts = self.bundle["receipts"]
        used = {row["inputs"].get("receipt_id") for row in self.bundle["rows"] if row["inputs"].get("receipt_id")}
        self.assertTrue(used.issubset(set(receipts)))
        for receipt in receipts.values():
            self.assertEqual(receipt[0]["spec"], "botvow/0.3")

    def test_notes_say_not_a_maintainer_decision(self):
        self.assertTrue(any("Not a maintainer decision" in n for n in self.bundle["notes"]))

    def test_every_row_matches_expected(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        _bundle, results, failures = ap.run_bundle(VECTORS_PATH)
        self.assertEqual(failures, [])
        self.assertEqual(len(results), ROW_COUNT)

    def test_category_breakdown(self):
        cats = {}
        for row in self.bundle["rows"]:
            cats[row["category"]] = cats.get(row["category"], 0) + 1
        self.assertEqual(sum(cats.values()), ROW_COUNT)
        self.assertEqual(set(cats), {"positive", "replay", "conflict", "identity", "verification", "lookup", "binding",
                             "cumulative_cap", "release", "expiry"})
        self.assertEqual(cats["cumulative_cap"], 11)
        self.assertEqual(cats["release"], 4)
        self.assertEqual(cats["expiry"], 2)

    def test_byte_identical_replay_is_refused_with_one_receipt(self):
        got = self.result("byte-identical-replay-refused")
        self.assertEqual([s["result"] for s in got["step_results"]], ["accepted", "mandate_already_used"])
        self.assertEqual(got["receipts_created"], 1)
        self.assertTrue(got["refusal_recorded"])

    def test_aud_and_nonce_do_not_prove_first_presentation(self):
        row = self.rows["aud-nonce-valid-second-presentation-refused"]
        mandate = row["inputs"]["steps"][0]["mandate"]
        self.assertTrue(mandate["aud_matches"])
        self.assertTrue(mandate["nonce_matches"])
        got = self.result(row["id"])
        self.assertEqual(got["native_verdict"], "mandate_already_used")
        self.assertTrue(got["step_results"][0]["reached_occurrence_boundary"])

    def test_lost_delivery_then_fresh_authorization_reaches_boundary(self):
        got = self.result("lost-receipt-delivery-fresh-authorization-refused")
        first, second = got["step_results"]
        self.assertFalse(first["caller_has_receipt"])
        self.assertTrue(second["reached_occurrence_boundary"])
        self.assertEqual(second["result"], "mandate_already_used")
        self.assertEqual(got["receipts_created"], 1)

    def test_resigning_changes_transaction_id_not_occurrence(self):
        row = self.rows["resigned-checkout-same-occurrence-refused"]
        presented = row["inputs"]["steps"][0]["checkout"]
        original = self.rows["first-presentation-accepted"]["inputs"]["steps"][0]["checkout"]
        self.assertNotEqual(ap.checkout_jwt_hash(presented), ap.checkout_jwt_hash(original))
        self.assertEqual(ap.occurrence_key(presented), ap.occurrence_key(original))
        self.assertEqual(self.result(row["id"])["receipts_created"], 0)

    def test_race_one_reservation_wins(self):
        got = self.result("race-two-signed-checkouts-one-occurrence")
        self.assertEqual([s["result"] for s in got["step_results"]], ["accepted", "mandate_already_used"])
        self.assertEqual(got["receipts_created"], 1)

    def test_changed_terms_are_conflicts(self):
        for name in ("amount", "currency", "payee"):
            got = self.result("same-occurrence-changed-%s-conflict" % name)
            self.assertEqual(got["native_verdict"], "terms_conflict", name)
            self.assertEqual(got["finding"], "occurrence_terms_conflict", name)
            self.assertEqual(got["receipts_created"], 0, name)

    def test_next_installment_same_amount_is_separately_payable(self):
        got = self.result("next-installment-same-amount-accepted")
        self.assertEqual(got["native_verdict"], "accepted")
        self.assertEqual(got["receipts_created"], 1)
        retry = self.result("installment-retry-resigned-refused")
        self.assertEqual(retry["native_verdict"], "mandate_already_used")

    def test_caller_label_and_key_rotation_do_not_create_occurrence(self):
        for row_id in ("caller-supplied-occurrence-label-ignored", "merchant-key-rotation-same-account-refused"):
            got = self.result(row_id)
            self.assertEqual(got["native_verdict"], "mandate_already_used", row_id)
            self.assertEqual(got["receipts_created"], 0, row_id)

    def test_restart_retains_and_unreadable_history_holds(self):
        got = self.result("restart-retains-reservation")
        self.assertEqual([s["result"] for s in got["step_results"]], ["accepted", "ledger_retained", "mandate_already_used"])
        held = self.result("unreadable-history-not-unused")
        self.assertEqual(held["disposition"], "hold")
        self.assertEqual(held["finding"], "occurrence_history_unreadable")
        self.assertEqual(held["receipts_created"], 0)

    def test_earlier_refusal_does_not_reach_boundary(self):
        for row_id in ("transaction-id-mismatch-refused-before-boundary", "checkout-signature-invalid-refused-before-boundary"):
            got = self.result(row_id)
            self.assertEqual(got["native_verdict"], "refused_before_boundary", row_id)
            self.assertFalse(got["step_results"][0]["reached_occurrence_boundary"], row_id)

    def test_lookup_states_stay_apart(self):
        a = self.result("lookup-consumption-confirmed-debit-unknown")
        b = self.result("lookup-debit-recorded-receipt-pending")
        c = self.result("lookup-original-receipt-recovered")
        self.assertEqual(a["open"], ["debit", "receipt"])
        self.assertEqual(b["open"], ["receipt"])
        self.assertEqual(c["open"], [])
        self.assertEqual(c["disposition"], "pass")
        for got in (a, b, c):
            self.assertEqual(got["receipts_created"], 0)
            self.assertEqual(got["payments_initiated_by_lookups"], 0)

    def test_lookup_different_payload_is_recorded_refusal(self):
        got = self.result("lookup-same-occurrence-different-payload-refused")
        self.assertEqual(got["native_verdict"], "replay_refused")
        self.assertTrue(got["refusal_recorded"])

    def test_evidence_is_monotonic_across_lookup_outage(self):
        none = self.result("lookup-unavailable-no-prior-evidence")
        self.assertEqual(none["native_verdict"], "consumption_unknown")
        self.assertEqual(none["open"], ["consumption", "debit", "receipt"])
        self.assertEqual(none["next_check"], "2027-01-15T10:15:00Z")
        debit = self.result("lookup-unavailable-after-verified-debit")
        self.assertEqual(debit["native_verdict"], "prior_evidence_retained")
        self.assertEqual(debit["open"], ["receipt"])
        self.assertNotIn("debit", debit["open"])
        consumption = self.result("lookup-unavailable-after-verified-consumption-only")
        self.assertEqual(consumption["open"], ["debit", "receipt"])
        for got in (none, debit, consumption):
            self.assertEqual(got["disposition"], "hold")
            self.assertEqual(got["receipts_created"], 0)

    def test_lookups_never_initiate_payment(self):
        for row in self.bundle["rows"]:
            got = ap.evaluate_row(row, self.bundle)
            self.assertEqual(got["payments_initiated_by_lookups"], 0, row["id"])
            self.assertFalse(got["execution_authorized"], row["id"])
            self.assertFalse(got["settlement_proven"], row["id"])
            if all(s.get("op") != "redeem" for s in row["inputs"]["steps"]):
                self.assertEqual(got["receipts_created"], 0, row["id"])

    def test_binding_failures(self):
        self.assertEqual(self.result("tampered-ledger-binding")["native_verdict"], "binding_invalid")
        self.assertEqual(self.result("missing-binding")["native_verdict"], "not_bound")

    def test_adapter_never_reads_expected(self):
        for row in self.bundle["rows"]:
            wrapped = ForbiddenExpected(copy.deepcopy(row))
            got = ap.evaluate_row(wrapped, self.bundle)
            self.assertEqual(got["id"], row["id"])

    def test_changing_expected_does_not_change_the_result(self):
        row = copy.deepcopy(self.rows["byte-identical-replay-refused"])
        before = ap.evaluate_row(row, self.bundle)
        row["expected"] = {"native_verdict": "accepted"}
        self.assertEqual(ap.evaluate_row(row, self.bundle), before)

    def test_hybrid_receipt_is_hold_not_invalid_without_mldsa(self):
        with patch.object(ap, "mldsa_available", return_value=False):
            got = self.result("first-presentation-accepted")
        self.assertEqual(got["finding"], "check_not_run")
        self.assertEqual(got["disposition"], "hold")
        self.assertEqual(got["native_verdict"], "check_not_run")

    def test_cli_table_and_json_exit_zero(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        table = subprocess.run([sys.executable, RUNNER, "--table"], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(table.returncode, 0, table.stderr)
        self.assertIn("# schema: ap2-346/0.1", table.stdout)
        self.assertIn("# passed: 45/45", table.stdout)
        js = subprocess.run([sys.executable, RUNNER, "--json"], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(js.returncode, 0, js.stderr)
        payload = json.loads(js.stdout)
        self.assertEqual(payload["count"], ROW_COUNT)
        self.assertEqual(payload["failed"], 0)

    def test_table_open_column_matches_json(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        table = subprocess.run([sys.executable, RUNNER, "--table"], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(table.returncode, 0, table.stderr)
        js = subprocess.run([sys.executable, RUNNER, "--json"], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(js.returncode, 0, js.stderr)
        payload = json.loads(js.stdout)
        lines = [line for line in table.stdout.splitlines() if line and not line.startswith("#")]
        headers = lines[0].split("\t")
        self.assertIn("open", headers)
        self.assertEqual(headers[headers.index("refusal_recorded") + 1], "open")
        open_idx = headers.index("open")
        json_by_id = {row["id"]: row for row in payload["rows"]}
        self.assertEqual(len(lines) - 1, ROW_COUNT)
        for line in lines[1:]:
            cells = line.split("\t")
            row_id = cells[0]
            expected = json_by_id[row_id]["open"]
            expected_cell = "" if expected is None else json.dumps(expected, ensure_ascii=False)
            self.assertEqual(cells[open_idx], expected_cell, row_id)
        by_id = {line.split("\t")[0]: line.split("\t") for line in lines[1:]}
        self.assertEqual(
            by_id["lookup-unavailable-after-verified-consumption-only"][open_idx],
            '["debit", "receipt"]',
        )
        self.assertEqual(
            by_id["lookup-unavailable-after-verified-debit"][open_idx],
            '["receipt"]',
        )
        _bundle, results, _failures = ap.run_bundle(VECTORS_PATH)
        formatted = ap.format_table(results)
        self.assertIn("\topen", formatted.splitlines()[1])
        self.assertEqual(ap.format_table([{"id": "none-open", "open": None}]).splitlines()[-1].split("\t")[-1], "")
        self.assertEqual(ap.format_table([{"id": "empty-open", "open": []}]).splitlines()[-1].split("\t")[-1], "[]")

    def test_cli_fails_when_expected_disagrees(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        bundle = load_bundle()
        bundle["rows"][0]["expected"]["native_verdict"] = "mandate_already_used"
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(bundle, fh)
            path = fh.name
        try:
            proc = subprocess.run([sys.executable, RUNNER, "--table", "--vectors", path], capture_output=True, text=True, cwd=ROOT)
        finally:
            os.unlink(path)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("FAIL first-presentation-accepted", proc.stderr)

    def test_readme_states_offline_limit(self):
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("does **not** prove settlement", text)
        self.assertIn("scripts/run_ap2_346_vectors.py --table", text)
        self.assertIn("not a maintainer decision", text)
        self.assertNotIn("partnership", text.lower())


class OpenMandateCumulativeCapTests(unittest.TestCase):
    """Open-ended mandates with variable amounts: running total against the signed cap."""

    def setUp(self):
        self.bundle = load_bundle()
        self.rows = {row["id"]: row for row in self.bundle["rows"]}

    def result(self, row_id):
        return ap.evaluate_row(self.rows[row_id], self.bundle)

    def steps(self, row_id):
        return [s for s in self.result(row_id)["step_results"] if s["op"] == "redeem"]

    def test_concurrent_charges_that_fit_alone_commit_only_one(self):
        row = self.rows["open-mandate-concurrent-cap-race"]
        a, b = row["inputs"]["steps"]
        cap = a["mandate"]["open_mandate"]["cumulative_cap_minor"]
        amounts = [s["checkout"]["terms"]["amount_minor"] for s in (a, b)]
        self.assertTrue(all(x <= cap for x in amounts))
        self.assertGreater(sum(amounts), cap)
        self.assertNotEqual(ap.occurrence_key(a["checkout"]), ap.occurrence_key(b["checkout"]))
        got = self.result(row["id"])
        first, second = self.steps(row["id"])
        self.assertTrue(first["reached_occurrence_boundary"] and second["reached_occurrence_boundary"])
        self.assertEqual([first["result"], second["result"]], ["accepted", "cap_exceeded"])
        self.assertEqual(second["finding"], "cumulative_cap_exceeded")
        self.assertEqual(got["receipts_created"], 1)
        self.assertTrue(got["refusal_recorded"])
        self.assertEqual(got["committed_total_minor"], amounts[0])
        self.assertEqual(got["remaining_cap_minor"], cap - amounts[0])

    def test_refused_or_failed_charge_does_not_consume_remaining_cap(self):
        cases = {
            "open-mandate-refused-before-boundary-does-not-consume-cap": "refused_before_boundary",
            "open-mandate-failed-before-commit-does-not-consume-cap": "failed_before_commit",
            "open-mandate-oversized-refusal-does-not-consume-cap": "cap_exceeded",
            "open-mandate-terms-conflict-does-not-consume-cap": "terms_conflict",
            "open-mandate-replay-does-not-count-twice": "mandate_already_used",
            "open-mandate-currency-mismatch-does-not-consume-cap": "currency_mismatch",
        }
        for row_id, refused in cases.items():
            first, second = self.steps(row_id)
            self.assertEqual(first["result"], refused, row_id)
            self.assertEqual(first["committed_total_minor"], 3000, row_id)
            self.assertEqual(second["result"], "accepted", row_id)
            self.assertEqual(self.result(row_id)["receipts_created"], 1, row_id)
        self.assertEqual(self.steps("open-mandate-currency-mismatch-does-not-consume-cap")[0]["finding"],
                         "open_mandate_currency_mismatch")

    def test_progression_reaches_exact_cap_and_next_charge_is_refused(self):
        exact = self.result("open-mandate-cumulative-progression-exact-cap")
        self.assertEqual([s["committed_total_minor"] for s in self.steps(exact["id"])], [2500, 6000, 10000])
        self.assertEqual(exact["receipts_created"], 3)
        self.assertEqual(exact["remaining_cap_minor"], 0)
        over = self.result("open-mandate-charge-over-remaining-cap-refused")
        self.assertEqual(over["step_results"][-1]["result"], "cap_exceeded")
        self.assertEqual(over["receipts_created"], 3)
        self.assertTrue(over["refusal_recorded"])
        self.assertEqual(over["committed_total_minor"], 10000)

    def test_committed_total_survives_restart_and_unreadable_history_holds(self):
        got = self.result("open-mandate-restart-retains-cumulative-total")
        self.assertEqual([s["result"] for s in got["step_results"]],
                         ["accepted", "ledger_retained", "cap_exceeded", "accepted"])
        self.assertEqual(got["committed_total_minor"], 10000)
        held = self.result("open-mandate-unreadable-history-holds-cumulative-total")
        self.assertEqual(held["disposition"], "hold")
        self.assertEqual(held["finding"], "occurrence_history_unreadable")
        self.assertEqual(held["receipts_created"], 0)
        self.assertIsNone(held["committed_total_minor"])

    def test_cap_is_scoped_to_the_authenticated_merchant_account(self):
        row = copy.deepcopy(self.rows["open-mandate-charge-over-remaining-cap-refused"])
        ledger = {}
        inputs = row["inputs"]
        loaded = ap._load_ledger(inputs)
        self.assertEqual(ap.committed_total(loaded, ap._scope_text("merchant-a", "open-mandate-7")), 0)
        other = copy.deepcopy(inputs["steps"][-1])
        other["checkout"]["merchant_account"] = "merchant-b"
        other["checkout"]["terms"]["payee"] = "merchant-b"
        other["mandate"]["terms"] = copy.deepcopy(other["checkout"]["terms"])
        other["mandate"]["transaction_id"] = ap.checkout_jwt_hash(other["checkout"])
        counters = {"receipts": 0, "refusals": 0}
        for step in inputs["steps"][:3]:
            ap._redeem(step, loaded, True, counters)
        self.assertEqual(ap.committed_total(loaded, ap._scope_text("merchant-a", "open-mandate-7")), 10000)
        out = ap._redeem(other, loaded, True, counters)
        self.assertEqual(out["result"], "accepted")
        self.assertEqual(ap.committed_total(loaded, ap._scope_text("merchant-b", "open-mandate-7")), 1)
        self.assertEqual(ledger, {})

    def test_readme_states_cap_race_limit(self):
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("open-mandate-concurrent-cap-race", text)
        self.assertIn("cumulative cap", text)


def _open_redeem_step(cart, amount, jwt_suffix="sig-a"):
    jwt = "checkout-jwt-%s-%s" % (cart, jwt_suffix)
    digest = ap.sha256_hex(jwt)
    terms = {"amount_minor": amount, "currency": "EUR", "payee": "merchant-a"}
    return {
        "op": "redeem",
        "checkout": {
            "kind": "single",
            "merchant_account": "merchant-a",
            "signature_valid": True,
            "checkout_jwt": jwt,
            "checkout_id": cart,
            "terms": terms,
        },
        "mandate": {
            "mandate_hash": "mandate-%s" % cart,
            "transaction_id": digest,
            "signature_valid": True,
            "aud_matches": True,
            "nonce_matches": True,
            "terms": dict(terms),
            "open_mandate": {
                "id": "open-mandate-7",
                "cumulative_cap_minor": 10000,
                "currency": "EUR",
            },
        },
        "receipt_delivery": "delivered",
    }


class OpenMandateReleaseAndExpiryTests(unittest.TestCase):
    """Signed cap release, timeout without release, and mandate expiry."""

    def setUp(self):
        self.bundle = load_bundle()
        self.rows = {row["id"]: row for row in self.bundle["rows"]}

    def result(self, row_id):
        return ap.evaluate_row(self.rows[row_id], self.bundle)

    def test_signed_release_restores_remaining_cap(self):
        got = self.result("open-mandate-signed-release-restores-remaining-cap")
        self.assertEqual([s["result"] for s in got["step_results"]], ["accepted", "released", "accepted"])
        self.assertEqual([s["committed_total_minor"] for s in got["step_results"]], [6000, 0, 6000])
        self.assertEqual(got["receipts_created"], 2)
        self.assertEqual(got["remaining_cap_minor"], 4000)
        release = self.rows["open-mandate-signed-release-restores-remaining-cap"]["inputs"]["steps"][1]["release"]
        self.assertTrue(release["signed"])
        self.assertEqual(release["scope"], ["merchant-a", "open-mandate-7"])
        self.assertEqual(release["occurrence"], ["merchant-a", "open-cart-21", "payment"])

    def test_replay_after_release_still_consumed(self):
        got = self.result("open-mandate-replay-after-release-still-consumed")
        self.assertEqual([s["result"] for s in got["step_results"]],
                         ["accepted", "released", "mandate_already_used"])
        self.assertEqual(got["receipts_created"], 1)
        self.assertTrue(got["refusal_recorded"])
        self.assertEqual(got["committed_total_minor"], 0)

    def test_second_release_does_not_inflate_remaining_cap(self):
        got = self.result("open-mandate-second-release-does-not-inflate-cap")
        self.assertEqual([s["result"] for s in got["step_results"]],
                         ["accepted", "released", "release_already_recorded"])
        self.assertEqual(got["committed_total_minor"], 0)
        self.assertEqual(got["remaining_cap_minor"], 10000)
        self.assertTrue(got["refusal_recorded"])

    def test_timeout_without_release_keeps_amount_committed(self):
        got = self.result("open-mandate-timeout-without-release-keeps-committed")
        self.assertEqual([s["result"] for s in got["step_results"]],
                         ["accepted", "timeout_no_release", "cap_exceeded"])
        self.assertEqual([s["committed_total_minor"] for s in got["step_results"]], [6000, 6000, 6000])
        self.assertEqual(got["receipts_created"], 1)
        self.assertEqual(got["remaining_cap_minor"], 4000)

    def test_unsigned_release_does_not_restore_cap(self):
        ledger = {}
        counters = {"receipts": 0, "refusals": 0}
        first = _open_redeem_step("open-cart-21", 6000)
        ap._redeem(first, ledger, True, counters)
        release = copy.deepcopy(first)
        release["op"] = "release"
        release["release"] = {
            "signed": False,
            "scope": ["merchant-a", "open-mandate-7"],
            "occurrence": ["merchant-a", "open-cart-21", "payment"],
            "amount_minor": 6000,
        }
        out = ap._release(release, ledger, True, counters)
        self.assertEqual(out["result"], "release_refused")
        self.assertEqual(out["finding"], "release_record_not_signed")
        self.assertEqual(out["committed_total_minor"], 6000)
        later = ap._redeem(_open_redeem_step("open-cart-22", 6000), ledger, True, counters)
        self.assertEqual(later["result"], "cap_exceeded")
        self.assertEqual(later["committed_total_minor"], 6000)

    def test_expired_charge_is_refused_without_changing_committed_total(self):
        got = self.result("open-mandate-expired-charge-refused")
        step = got["step_results"][0]
        self.assertEqual(step["result"], "open_mandate_expired")
        self.assertEqual(step["finding"], "open_mandate_expired")
        self.assertTrue(step["refusal_recorded"])
        self.assertEqual(got["receipts_created"], 0)
        self.assertEqual(got["committed_total_minor"], 0)
        self.assertEqual(got["remaining_cap_minor"], 10000)
        row = self.rows["open-mandate-expired-charge-refused"]
        presented = row["inputs"]["steps"][0]
        self.assertGreater(presented["presented_at"], presented["mandate"]["open_mandate"]["expires_at"])

    def test_charge_at_expiry_instant_is_accepted(self):
        got = self.result("open-mandate-charge-before-expiry-accepted")
        self.assertEqual(got["native_verdict"], "accepted")
        self.assertEqual(got["receipts_created"], 1)
        self.assertEqual(got["committed_total_minor"], 6000)

    def test_readme_states_release_expiry_and_race_limits(self):
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("sum(committed) - sum(released)", text)
        self.assertIn("open_mandate_expired", text)
        self.assertIn("presented_at", text)
        self.assertIn("timeout_no_release", text)
        self.assertIn("two Python", text)
        self.assertIn("SQLite", text)
        self.assertNotIn("\u2014", text)


WORKER = r"""
import json, os, sys, time
sys.path.insert(0, sys.argv[1])
import ap2_346_adapter as ap
ledger, step_path, start_path, out_path = sys.argv[2:6]
deadline = time.time() + 10
while not os.path.exists(start_path):
    if time.time() > deadline:
        raise SystemExit("start barrier timed out")
    time.sleep(0.001)
with open(step_path, encoding="utf-8") as fh:
    step = json.load(fh)
out = ap.redeem_shared(ledger, step)
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(out, fh)
"""


class SharedLedgerRaceTests(unittest.TestCase):
    """Two processes share one SQLite ledger and race two 6000 charges against cap 10000."""

    def test_two_processes_one_receipt_one_cap_exceeded(self):
        tools = os.path.join(ROOT, "tools")
        with tempfile.TemporaryDirectory() as tmp:
            ledger = os.path.join(tmp, "ledger.sqlite")
            start = os.path.join(tmp, "start")
            ap.init_shared_ledger(ledger)
            procs = []
            outputs = []
            for i, cart in enumerate(("open-cart-race-a", "open-cart-race-b")):
                step_path = os.path.join(tmp, "step-%d.json" % i)
                out_path = os.path.join(tmp, "out-%d.json" % i)
                with open(step_path, "w", encoding="utf-8") as fh:
                    json.dump(_open_redeem_step(cart, 6000), fh)
                proc = subprocess.Popen(
                    [sys.executable, "-c", WORKER, tools, ledger, step_path, start, out_path],
                    cwd=ROOT,
                )
                procs.append(proc)
                outputs.append(out_path)
            with open(start, "w", encoding="utf-8") as fh:
                fh.write("go")
            results = []
            for proc, out_path in zip(procs, outputs):
                self.assertEqual(proc.wait(timeout=20), 0)
                with open(out_path, encoding="utf-8") as fh:
                    results.append(json.load(fh))
            verdicts = sorted(item["result"] for item in results)
            self.assertEqual(verdicts, ["accepted", "cap_exceeded"])
            snap = ap.shared_ledger_snapshot(ledger)
            self.assertEqual(snap["receipts"], 1)
            self.assertEqual(snap["refusals"], 1)
            scope = ap._scope_text("merchant-a", "open-mandate-7")
            self.assertEqual(ap.committed_total(snap["ledger"], scope), 6000)
            accepted = [item for item in results if item["result"] == "accepted"]
            refused = [item for item in results if item["result"] == "cap_exceeded"]
            self.assertEqual(len(accepted), 1)
            self.assertEqual(len(refused), 1)
            self.assertEqual(refused[0]["finding"], "cumulative_cap_exceeded")
            self.assertTrue(refused[0]["refusal_recorded"])
            self.assertEqual(accepted[0]["committed_total_minor"], 6000)
            self.assertEqual(refused[0]["committed_total_minor"], 6000)


if __name__ == "__main__":
    unittest.main()
