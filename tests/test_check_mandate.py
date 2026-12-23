# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""check-mandate: purchase result against a botvow/0.3 mandate. Needs cryptography>=48."""
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow as bv

HAS = bv.has_mldsa()
EXAMPLE = os.path.join(ROOT, "examples", "agent-purchase-mandate")
TOOL = os.path.join(ROOT, "tools", "botvow.py")


def run_cli(*args):
    return subprocess.run([sys.executable, TOOL, *args], capture_output=True, text=True)


def base_mandate(**overrides):
    mandate = {
        "profile": bv.PURCHASE_MANDATE_PROFILE,
        "mandate_id": "pm-0001",
        "max_amount_minor": 5000,
        "currency": "EUR",
        "merchant_allowlist": ["corner-shop.example"],
        "mcc_allowlist": ["5945"],
        "not_before": "2026-12-01T00:00:00Z",
        "expires": "2026-12-31T23:59:59Z",
        "purpose": "one fictional ceramic mug",
        "payment_instrument": {
            "provider": "stripe",
            "kind": "shared_payment_token",
            "ref_sha256": "ab" * 32,
        },
        "max_purchases": 1,
    }
    mandate.update(overrides)
    return mandate


def base_result(**overrides):
    result = {
        "profile": bv.PURCHASE_RESULT_PROFILE,
        "mandate_id": "pm-0001",
        "merchant": "corner-shop.example",
        "mcc": "5945",
        "amount_minor": 2400,
        "currency": "EUR",
        "status": "captured",
        "purchased_at": "2026-12-17T15:04:00Z",
    }
    result.update(overrides)
    return result


def append(log, parties, ts, etype, author_i, content, signers):
    privs = [p[0] for p in parties]
    kids = [p["kid"] for p in log[0]["content"]["parties"]]
    prev = log[-1]
    log.append(bv.make_entry(
        prev["chain_id"], prev["seq"] + 1, prev["entry_hash"], ts, etype,
        kids[author_i], content, [privs[i] for i in signers], bv.SPEC_V3,
    ))
    return log


def assemble(parties, mandate, results=None, cancel=False, label="test purchase mandate"):
    """One chain: agreement holds the mandate; each result is an amendment. Seal last."""
    results = [dict(item) for item in (results or [])]
    instrument = mandate.get("payment_instrument") if isinstance(mandate, dict) else None
    inst = instrument.get("ref_sha256") if isinstance(instrument, dict) and isinstance(instrument.get("ref_sha256"), str) else "ab" * 32
    mandate_id = mandate.get("mandate_id") if isinstance(mandate, dict) else None
    ref_id = mandate_id if isinstance(mandate_id, str) and mandate_id else "pm-0001"
    content = bv.summary(
        "Fictional test mandate.",
        payload_sha256="11" * 32,
        refs=[
            {"type": "botvow.purchase_mandate", "sha256": "22" * 32, "id": ref_id},
            {"type": "stripe.shared_payment_token", "sha256": inst},
        ],
        purchase_mandate=mandate,
    )
    log = bv.build_chain(
        parties,
        [
            ("2026-12-17T09:00:00Z", "genesis", 0, None, None),
            ("2026-12-17T09:01:00Z", "proposal", 0, {"payload_sha256": "11" * 32}, [0]),
            ("2026-12-17T09:02:00Z", "agreement", 0, content, [0, 1]),
        ],
        label,
        spec=bv.SPEC_V3,
    )
    entry_hash = next(e["entry_hash"] for e in log if e["type"] == "agreement")
    for i, result in enumerate(results):
        wrong = result.pop("_wrong_hash", False)
        result["mandate_entry_hash"] = "00" * 32 if wrong else entry_hash
        result.setdefault("mandate_id", mandate_id if isinstance(mandate_id, str) else "pm-0001")
        rcontent = bv.summary(
            "Fictional test purchase result.",
            refs=[
                {"type": "botvow.purchase_mandate", "sha256": result["mandate_entry_hash"], "id": result["mandate_id"]},
                {"type": "payment.receipt", "sha256": "33" * 32},
            ],
            purchase_result=result,
        )
        minute = f"{i:02d}"
        append(log, parties, f"2026-12-17T15:{minute}:00Z", "amendment", 1, rcontent, [0, 1])
    if cancel:
        cancel_id = mandate_id if isinstance(mandate_id, str) else "pm-0001"
        append(log, parties, "2026-12-17T16:00:00Z", "termination", 0, {
            "purchase_mandate_cancel": {"mandate_id": cancel_id, "mandate_entry_hash": entry_hash},
        }, [0, 1])
    append(log, parties, "2026-12-17T16:01:00Z", "seal", 1, {
        "entries": len(log), "note": "chain closed by both parties",
    }, [0, 1])
    return log


def result_chain(parties, mandate_log, result, label="test purchase result"):
    entry_hash = next(e["entry_hash"] for e in mandate_log if e["type"] == "agreement")
    body = dict(result)
    body["mandate_entry_hash"] = entry_hash
    content = bv.summary(
        "Fictional test purchase result on its own chain.",
        payload_sha256="44" * 32,
        refs=[
            {"type": "botvow.purchase_mandate", "sha256": entry_hash, "id": body["mandate_id"]},
            {"type": "payment.receipt", "sha256": "44" * 32},
        ],
        purchase_result=body,
    )
    return bv.build_chain(
        parties,
        [
            ("2026-12-17T15:00:00Z", "genesis", 0, None, None),
            ("2026-12-17T15:01:00Z", "proposal", 1, {"payload_sha256": "44" * 32}, [1]),
            ("2026-12-17T15:05:00Z", "agreement", 1, content, [0, 1]),
            ("2026-12-17T15:06:00Z", "seal", 0, {"entries": 3, "note": "chain closed by both parties"}, [0, 1]),
        ],
        label,
        spec=bv.SPEC_V3,
    )


def has(errors, text):
    return any(text in e for e in errors)


@unittest.skipUnless(HAS, "cryptography without ML-DSA: botvow/0.3 not testable here")
class CheckMandateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parties = [
            (bv.demo_hybrid("botvow-test-pm-owner"), "Owner Demo (fictional)", "bot", "bot"),
            (bv.demo_hybrid("botvow-test-pm-buyer"), "Buyer Demo Bot (fictional)", "agent", "bot"),
        ]

    def test_valid_result_on_the_same_chain(self):
        log = assemble(self.parties, base_mandate(), [base_result()])
        self.assertEqual(bv.verify(log), [])
        self.assertEqual(bv.check_mandate(log), [])
        self.assertIn("amendment", [e["type"] for e in log])

    def test_valid_result_on_a_second_chain(self):
        mandate = assemble(self.parties, base_mandate())
        result = result_chain(self.parties, mandate, base_result())
        self.assertEqual(bv.verify(mandate), [])
        self.assertEqual(bv.verify(result), [])
        self.assertEqual(bv.check_mandate([mandate, result]), [])
        self.assertEqual(bv.check_mandate(mandate), ["no purchase result to check"])

    def test_amount_equal_to_the_maximum(self):
        log = assemble(self.parties, base_mandate(), [base_result(amount_minor=5000)])
        self.assertEqual(bv.check_mandate(log), [])

    def test_over_limit(self):
        log = assemble(self.parties, base_mandate(), [base_result(amount_minor=6000)])
        self.assertEqual(bv.verify(log), [])
        errors = bv.check_mandate(log)
        self.assertTrue(has(errors, "amount_minor 6000 is greater than max_amount_minor 5000"), errors)
        self.assertFalse(has(errors, "INVALID"), errors)

    def test_wrong_currency(self):
        log = assemble(self.parties, base_mandate(), [base_result(currency="USD")])
        errors = bv.check_mandate(log)
        self.assertTrue(has(errors, "currency 'USD' does not match mandate currency 'EUR'"), errors)

    def test_disallowed_merchant(self):
        log = assemble(self.parties, base_mandate(), [base_result(merchant="other.example")])
        errors = bv.check_mandate(log)
        self.assertTrue(has(errors, "merchant 'other.example' is not in merchant_allowlist"), errors)

    def test_disallowed_mcc(self):
        log = assemble(self.parties, base_mandate(), [base_result(mcc="5411")])
        errors = bv.check_mandate(log)
        self.assertTrue(has(errors, "mcc '5411' is not in mcc_allowlist"), errors)

    def test_mcc_allowlist_alone_does_not_constrain_the_merchant(self):
        mandate = base_mandate()
        del mandate["merchant_allowlist"]
        log = assemble(self.parties, mandate, [base_result(merchant="anywhere.example")])
        self.assertEqual(bv.check_mandate(log), [])

    def test_wildcard_allowlist_rejected(self):
        log = assemble(self.parties, base_mandate(merchant_allowlist=["*"], mcc_allowlist=["5945"]), [base_result()])
        self.assertEqual(bv.verify(log), [])
        errors = bv.check_mandate(log)
        self.assertTrue(has(errors, "merchant_allowlist must not contain a wildcard"), errors)

    def test_wildcard_inside_an_otherwise_specific_mcc_list(self):
        log = assemble(self.parties, base_mandate(mcc_allowlist=["5945", "shop-*"]), [base_result()])
        errors = bv.check_mandate(log)
        self.assertTrue(has(errors, "mcc_allowlist must not contain a wildcard"), errors)
        self.assertFalse(has(errors, "is not in mcc_allowlist"), errors)

    def test_empty_allowlist_rejected(self):
        mandate = base_mandate(merchant_allowlist=[])
        del mandate["mcc_allowlist"]
        log = assemble(self.parties, mandate, [base_result()])
        errors = bv.check_mandate(log)
        self.assertTrue(has(errors, "merchant_allowlist must be a non-empty list"), errors)

    def test_missing_allowlists_rejected(self):
        mandate = base_mandate()
        del mandate["merchant_allowlist"]
        del mandate["mcc_allowlist"]
        log = assemble(self.parties, mandate, [base_result()])
        errors = bv.check_mandate(log)
        self.assertTrue(has(errors, "merchant_allowlist or mcc_allowlist is required"), errors)

    def test_purchased_before_not_before(self):
        log = assemble(self.parties, base_mandate(), [base_result(purchased_at="2026-11-30T23:59:59Z")])
        errors = bv.check_mandate(log)
        self.assertTrue(has(errors, "is before not_before 2026-12-01T00:00:00Z"), errors)

    def test_purchased_after_expires(self):
        log = assemble(self.parties, base_mandate(), [base_result(purchased_at="2027-01-01T00:00:00Z")])
        errors = bv.check_mandate(log)
        self.assertTrue(has(errors, "is after expires 2026-12-31T23:59:59Z"), errors)

    def test_window_is_inclusive(self):
        at_open = assemble(self.parties, base_mandate(), [base_result(purchased_at="2026-12-01T00:00:00Z")])
        at_close = assemble(self.parties, base_mandate(), [base_result(purchased_at="2026-12-31T23:59:59Z")])
        self.assertEqual(bv.check_mandate(at_open), [])
        self.assertEqual(bv.check_mandate(at_close), [])

    def test_cancelled_mandate(self):
        log = assemble(self.parties, base_mandate(), cancel=True)
        self.assertEqual(bv.verify(log), [])
        self.assertEqual([e["type"] for e in log], ["genesis", "proposal", "agreement", "termination", "seal"])
        errors = bv.check_mandate(log)
        self.assertTrue(has(errors, "mandate pm-0001 is cancelled"), errors)
        self.assertFalse(has(errors, "no purchase result"), errors)

    def test_result_after_cancellation_is_rejected(self):
        log = assemble(self.parties, base_mandate(), [base_result()], cancel=True)
        errors = bv.check_mandate(log)
        self.assertTrue(has(errors, "mandate pm-0001 is cancelled"), errors)

    def test_float_amount_rejected(self):
        log = assemble(self.parties, base_mandate(), [base_result(amount_minor=2400.5)])
        errors = bv.check_mandate(log)
        self.assertTrue(has(errors, "floating-point numbers are not allowed"), errors)
        self.assertTrue(has(errors, "amount_minor must be an integer (floats are rejected)"), errors)

    def test_float_maximum_rejected(self):
        log = assemble(self.parties, base_mandate(max_amount_minor=5000.0), [base_result()])
        errors = bv.check_mandate(log)
        self.assertTrue(has(errors, "max_amount_minor must be an integer (floats are rejected)"), errors)

    def test_string_amount_rejected(self):
        log = assemble(self.parties, base_mandate(), [base_result(amount_minor="2400")])
        self.assertEqual(bv.verify(log), [])
        errors = bv.check_mandate(log)
        self.assertTrue(has(errors, "amount_minor must be an integer"), errors)
        self.assertFalse(has(errors, "floats are rejected"), errors)

    def test_max_purchases_counts_captured_and_refunded(self):
        log = assemble(self.parties, base_mandate(), [
            base_result(status="captured"),
            base_result(status="refunded", amount_minor=1000),
        ])
        self.assertEqual(bv.verify(log), [])
        errors = bv.check_mandate(log)
        self.assertTrue(has(errors, "max_purchases 1 exceeded (2 purchases)"), errors)

    def test_declined_and_failed_do_not_count_as_purchases(self):
        log = assemble(self.parties, base_mandate(), [
            base_result(status="declined"),
            base_result(status="failed", amount_minor=100),
        ])
        self.assertEqual(bv.check_mandate(log), [])

    def test_declined_over_limit_still_fails_the_amount(self):
        log = assemble(self.parties, base_mandate(), [base_result(status="declined", amount_minor=9000)])
        errors = bv.check_mandate(log)
        self.assertTrue(has(errors, "amount_minor 9000 is greater than max_amount_minor 5000"), errors)
        self.assertFalse(has(errors, "max_purchases"), errors)

    def test_mandate_id_mismatch(self):
        log = assemble(self.parties, base_mandate(), [base_result(mandate_id="pm-9999")])
        errors = bv.check_mandate(log)
        self.assertTrue(has(errors, "mandate_id 'pm-9999' does not match the mandate entry"), errors)

    def test_mandate_entry_hash_mismatch(self):
        log = assemble(self.parties, base_mandate(), [base_result(_wrong_hash=True)])
        errors = bv.check_mandate(log)
        self.assertTrue(has(errors, "mandate_entry_hash does not match the mandate entry"), errors)

    def test_nested_rules_key_rejected(self):
        mandate = base_mandate()
        mandate["rules"] = {"cap": 1}
        log = assemble(self.parties, mandate, [base_result()])
        self.assertEqual(bv.verify(log), [])
        errors = bv.check_mandate(log)
        self.assertTrue(has(errors, "own rules or exceptions are not allowed"), errors)

    def test_card_secret_key_rejected(self):
        mandate = base_mandate()
        mandate["pan"] = "not-a-real-number"
        log = assemble(self.parties, mandate, [base_result()])
        errors = bv.check_mandate(log)
        self.assertTrue(has(errors, "payment secrets are not allowed"), errors)

    def test_tampered_chain_is_rejected(self):
        log = assemble(self.parties, base_mandate(), [base_result()])
        tampered = copy.deepcopy(log)
        result = next(e for e in tampered if e["type"] == "amendment")
        result["content"]["purchase_result"]["amount_minor"] = 1
        errors = bv.check_mandate(tampered)
        self.assertTrue(has(errors, "entry_hash does not match content"), errors)

    def test_later_entry_by_a_revoked_key_is_rejected(self):
        log = assemble(self.parties, base_mandate(), [base_result()])
        owner = self.parties[0][0]
        revoked = bv.revoke_vow({"kid": owner.kid, "_priv": owner}, log, ts="2026-12-17T18:00:00Z")
        self.assertEqual(bv.check_mandate(revoked), [])
        prev = revoked[-1]
        later = bv.make_entry(
            prev["chain_id"], prev["seq"] + 1, prev["entry_hash"], "2026-12-17T18:05:00Z",
            "proposal", owner.kid, {"payload_sha256": "55" * 32}, [owner], bv.SPEC_V3,
        )
        errors = bv.check_mandate(revoked + [later])
        self.assertTrue(has(errors, "signed by revoked key"), errors)

    def test_create_vow_seals_after_agreement(self):
        """The CLI path cannot append an amendment. The example uses a second chain for that reason."""
        owner, buyer = self.parties[0][0], self.parties[1][0]

        def rec(hk, name):
            record = bv.key_record_v2(hk, name)
            record["_priv"] = hk
            return record

        log, status = bv.create_vow(
            [rec(owner, "Owner Demo (fictional)"), rec(buyer, "Buyer Demo Bot (fictional)")],
            payload_sha256=bv.sha256_hex(b"fictional"),
            summary_text="Fictional.",
            spec_name="botvow/0.3",
        )
        self.assertEqual([e["type"] for e in log], ["genesis", "proposal", "agreement", "seal"])
        self.assertTrue(status["complete"])
        self.assertNotIn("privkey", json.dumps(log))
        opened = log[:-1]
        self.assertEqual(bv.receipt_status(opened)["next"], "seal")
        resumed, resumed_status = bv.create_vow(
            [rec(owner, "Owner Demo (fictional)"), rec(buyer, "Buyer Demo Bot (fictional)")],
            receipt=opened,
            spec_name="botvow/0.3",
        )
        self.assertEqual([e["type"] for e in resumed], ["genesis", "proposal", "agreement", "seal"])
        self.assertNotIn("amendment", [e["type"] for e in resumed])
        self.assertNotIn("termination", [e["type"] for e in resumed])
        self.assertTrue(resumed_status["complete"])


@unittest.skipUnless(HAS, "cryptography without ML-DSA: botvow/0.3 not testable here")
class ExamplePurchaseMandateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mandate = bv.load_json(os.path.join(EXAMPLE, "mandate.json"))
        cls.result = bv.load_json(os.path.join(EXAMPLE, "result.json"))
        cls.over = bv.load_json(os.path.join(EXAMPLE, "result-over-limit.json"))
        cls.cancelled = bv.load_json(os.path.join(EXAMPLE, "cancelled.json"))

    def test_committed_receipts(self):
        for log in (self.mandate, self.result, self.over, self.cancelled):
            self.assertEqual(bv.verify(log), [])
            self.assertEqual(log[0]["spec"], "botvow/0.3")
            self.assertTrue(all(p["kid"].startswith("bv2:") for p in log[0]["content"]["parties"]))
            self.assertNotIn("privkey", json.dumps(log))
        self.assertEqual(bv.check_mandate([self.mandate, self.result]), [])
        over_errs = bv.check_mandate([self.mandate, self.over])
        self.assertTrue(has(over_errs, "amount_minor 6000 is greater than max_amount_minor 5000"), over_errs)
        self.assertFalse(any("INVALID" in e or "entry_hash does not match" in e for e in over_errs), over_errs)
        cancel_errs = bv.check_mandate(self.cancelled)
        self.assertTrue(has(cancel_errs, "mandate pm-cancel-0001 is cancelled"), cancel_errs)
        self.assertEqual(self.cancelled[-2]["type"], "termination")
        self.assertEqual(self.cancelled[-1]["type"], "seal")
        names = [p["name"] for p in self.mandate[0]["content"]["parties"]]
        self.assertEqual(names, ["Owner Demo (fictional)", "Buyer Demo Bot (fictional)"])

    def test_schema(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema not installed")
        schema = bv.load_json(os.path.join(ROOT, "schema", "record-0.3.schema.json"))
        for log in (self.mandate, self.result, self.over, self.cancelled):
            for entry in log:
                jsonschema.validate(entry, schema)

    def test_cli_verify_check_ref_and_check_mandate(self):
        mandate = os.path.join(EXAMPLE, "mandate.json")
        result = os.path.join(EXAMPLE, "result.json")
        over = os.path.join(EXAMPLE, "result-over-limit.json")
        cancelled = os.path.join(EXAMPLE, "cancelled.json")
        for path in (mandate, result, over, cancelled):
            verified = run_cli("verify", path)
            self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
            self.assertIn("VERIFY OK", verified.stdout)
        ok = run_cli("check-mandate", mandate, result)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertIn("MANDATE OK", ok.stdout)
        blocked = run_cli("check-mandate", mandate, over)
        self.assertEqual(blocked.returncode, 1)
        self.assertIn("REJECTED", blocked.stdout)
        self.assertIn("amount_minor 6000 is greater than max_amount_minor 5000", blocked.stdout)
        stopped = run_cli("check-mandate", cancelled)
        self.assertEqual(stopped.returncode, 1)
        self.assertIn("cancelled", stopped.stdout)
        matched = run_cli("check-ref", mandate, os.path.join(EXAMPLE, "purchase-mandate.json"))
        self.assertEqual(matched.returncode, 0, matched.stdout + matched.stderr)
        self.assertIn("botvow.purchase_mandate", matched.stdout)
        receipt = run_cli("check-ref", result, os.path.join(EXAMPLE, "payment-receipt.txt"))
        self.assertEqual(receipt.returncode, 0, receipt.stdout + receipt.stderr)
        self.assertIn("payment.receipt", receipt.stdout)
        cancel_ref = run_cli("check-ref", cancelled, os.path.join(EXAMPLE, "cancelled-mandate.json"))
        self.assertEqual(cancel_ref.returncode, 0, cancel_ref.stdout + cancel_ref.stderr)

    def test_cli_does_not_write_or_sign(self):
        tmp = tempfile.mkdtemp(prefix="botvow-check-mandate-")
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        mandate = os.path.join(tmp, "mandate.json")
        result = os.path.join(tmp, "result.json")
        shutil.copy(os.path.join(EXAMPLE, "mandate.json"), mandate)
        shutil.copy(os.path.join(EXAMPLE, "result.json"), result)
        def snapshot():
            found = {}
            for name in os.listdir(tmp):
                with open(os.path.join(tmp, name), "rb") as fh:
                    found[name] = fh.read()
            return found

        before = snapshot()
        checked = run_cli("check-mandate", mandate, result)
        self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
        after = snapshot()
        self.assertEqual(before, after)
        self.assertNotIn("privkey", checked.stdout)

    def test_cli_tampered_receipt(self):
        tmp = tempfile.mkdtemp(prefix="botvow-check-mandate-tamper-")
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        mandate = os.path.join(tmp, "mandate.json")
        result_path = os.path.join(tmp, "result.json")
        shutil.copy(os.path.join(EXAMPLE, "mandate.json"), mandate)
        tampered = copy.deepcopy(self.result)
        agreement = next(e for e in tampered if e["type"] == "agreement")
        agreement["content"]["purchase_result"]["amount_minor"] = 1
        bv.write_json(result_path, tampered)
        checked = run_cli("check-mandate", mandate, result_path)
        self.assertNotEqual(checked.returncode, 0)
        self.assertIn("entry_hash does not match content", checked.stdout)


class McpToolsUnchangedTests(unittest.TestCase):
    def test_create_vow_verify_vow_and_check_mandate(self):
        import mcp_server
        self.assertEqual([tool["name"] for tool in mcp_server.TOOLS], ["create_vow", "verify_vow", "check_mandate"])


if __name__ == "__main__":
    unittest.main()
