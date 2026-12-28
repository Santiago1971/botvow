#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Offline consume-once and lookup adapter for google-agentic-commerce/AP2#346.

Schema: ap2-346/0.1

The rows replay the cases discussed on #346, "[Bug]: Verifiers never consume an
accepted closed Payment Mandate; one user consent can be redeemed for multiple
payments", and the follow-up discussion by @FutureEnterprises, @AAkhtanin,
@VoiceScapee and @taheri-h. Field names follow the thread where the thread names
them (transaction_id, mandate_already_used, the occurrence key K, next-check
time). The rest are fixture names. They are not proposed wire fields. The
grading follows the issue discussion. It is not a maintainer decision and it is
not an AP2 conformance result.

Each row is a scenario: a verifier-side occurrence ledger as it stood before
the row, and an ordered list of steps (redeem, lookup, restart, release,
timeout). The ledger is
keyed on the durable, merchant-scoped occurrence K, not on the checkout JWT
hash (AP2 transaction_id), which changes when the same checkout is re-signed.

Each row's inputs (ledger, ledger readability, steps) are bound by a co-signed
botvow/0.3 hybrid receipt (Ed25519 + ML-DSA-87). The receipt payload_sha256 is
the SHA-256 of the RFC 8785 JCS of those inputs. Receipts are stored once and
reused by receipt_id.

Open-ended mandates with variable amounts (follow-up by @taheri-h on #346): a
redeem whose signed mandate carries an open mandate (fixture field
open_mandate: id, cumulative_cap_minor, currency) is also checked against the
running committed total of that open mandate. The open mandate is scoped to the
authenticated merchant account: M = (merchant_account, open_mandate_id). The cap
check and the occurrence reservation on K are one atomic commit: the amount is
added to the committed total only when K is reserved and the receipt is
created. A refused charge (earlier check, occurrence replay or conflict, cap
exceeded, currency mismatch) or a charge that fails before commit adds nothing.
The committed total is derived from the occurrence ledger entries, so it
survives a restart with them, and unreadable history holds.

Follow-up agreed with @Santiago1971 on #346: a previously committed amount is
released back to the remaining cap only by an explicit signed release record
tied to M = (merchant_account, open_mandate_id) and the original occurrence K.
The running total is then sum(committed) - sum(released). K stays permanently
consumed after a release. A second release for the same K is refused. An
ambiguous settlement timeout without a signed release record keeps the amount
committed. Mandate expiry compares mandate.open_mandate.expires_at (RFC 3339
UTC) against the step timestamp presented_at. A charge after expires_at is
refused as open_mandate_expired, with a signed refusal record, no receipt, and
the committed total unchanged.

The adapter grades supplied records offline. A receipt or a lookup result here
is not settlement evidence. The adapter never reads expected. No network.
A shared SQLite ledger with BEGIN IMMEDIATE is available for the two-process
race test. Fixture rows stay in memory and stay deterministic.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import sqlite3
import sys
from datetime import datetime, timezone

SCHEMA = "ap2-346/0.1"
PROFILE = "ap2-346-fixtures"
DIGEST_ALG = "sha256"
CANON = "jcs-rfc8785"

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
DEFAULT_VECTORS = os.path.join(ROOT, "interop", "ap2-346", "vectors.json")

if HERE not in sys.path:
    sys.path.insert(0, HERE)
REF = os.path.join(ROOT, "ref")
if REF not in sys.path:
    sys.path.insert(0, REF)

from jcs import jcs_bytes  # noqa: E402
import botvow  # noqa: E402

EVIDENCE_KEYS = ("ledger_readable", "ledger", "steps")
KNOWN_OPS = {"redeem", "lookup", "restart", "release", "timeout"}
KNOWN_KINDS = {"single", "recurring"}
OUTCOMES = {"unknown", "debit_recorded", "receipt_created"}


def sha256_hex(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def mldsa_available():
    return bool(botvow.has_mldsa())


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def evidence_object(inputs):
    inputs = inputs if isinstance(inputs, dict) else {}
    return {key: inputs.get(key) for key in EVIDENCE_KEYS}


def evidence_sha256(inputs):
    return sha256_hex(jcs_bytes(evidence_object(inputs)))


def _receipt_payload_sha256(receipt):
    if not isinstance(receipt, list):
        return None
    found = None
    for entry in receipt:
        if not isinstance(entry, dict):
            continue
        content = entry.get("content") if isinstance(entry.get("content"), dict) else {}
        digest = content.get("payload_sha256")
        if isinstance(digest, str) and digest:
            found = digest
    return found


def verify_binding_receipt(receipt, inputs):
    if not isinstance(receipt, list) or not receipt:
        return False, "missing_binding", "receipt=missing"
    if not mldsa_available():
        return False, "check_not_run", "mldsa=unavailable"
    spec = receipt[0].get("spec") if isinstance(receipt[0], dict) else None
    if spec != "botvow/0.3":
        return False, "tampered_binding", "receipt.spec=" + str(spec)
    verified = botvow.verify_result(receipt)
    if not verified.get("ok"):
        errors = verified.get("errors") or ["REJECTED"]
        return False, "tampered_binding", "receipt.verify=" + ";".join(str(e) for e in errors[:3])
    expected = evidence_sha256(inputs)
    got = _receipt_payload_sha256(receipt)
    if got != expected:
        return False, "tampered_binding", "receipt.payload_sha256=" + str(got) + ";evidence_sha256=" + expected
    return True, None, "receipt.payload_sha256=" + str(got)


def _d(obj):
    return obj if isinstance(obj, dict) else {}


def occurrence_key(checkout):
    """Durable merchant-scoped occurrence K, derived from the verified checkout context.

    single:    (merchant_account, checkout_id, "payment")
    recurring: (merchant_account, subscription_id, installment_id)
    The checkout JWT hash (transaction_id) and any caller-supplied label are not part of K.
    """
    checkout = _d(checkout)
    kind = checkout.get("kind", "single")
    if kind == "recurring":
        return [checkout.get("merchant_account"), checkout.get("subscription_id"), checkout.get("installment_id")]
    return [checkout.get("merchant_account"), checkout.get("checkout_id"), "payment"]


def key_text(key):
    return json.dumps(key, ensure_ascii=False, separators=(",", ":"))


def normalize_terms(terms):
    terms = _d(terms)
    currency = terms.get("currency")
    return {
        "amount_minor": terms.get("amount_minor"),
        "currency": currency.upper() if isinstance(currency, str) else currency,
        "payee": terms.get("payee"),
    }


def checkout_jwt_hash(checkout):
    """AP2 transaction_id: the hash of the signed checkout JWT as presented."""
    checkout = _d(checkout)
    jwt = checkout.get("checkout_jwt")
    if not isinstance(jwt, str) or not jwt:
        return None
    return sha256_hex(jwt)


def _result(row_id, native, disposition, finding, **fields):
    out = {
        "schema": SCHEMA,
        "id": row_id,
        "native_verdict": native,
        "disposition": disposition,
        "finding": finding,
        "receipts_created": 0,
        "payments_initiated_by_lookups": 0,
        "refusal_recorded": False,
        "step_results": [],
        "execution_authorized": False,
        "settlement_proven": False,
    }
    out.update(fields)
    return out


class Malformed(Exception):
    pass


def _check_step_shape(step):
    if not isinstance(step, dict):
        raise Malformed("step is not an object")
    op = step.get("op")
    if op not in KNOWN_OPS:
        raise Malformed("unknown op " + str(op))
    if op == "restart":
        return
    checkout = step.get("checkout")
    if not isinstance(checkout, dict):
        raise Malformed("checkout missing")
    if checkout.get("kind", "single") not in KNOWN_KINDS:
        raise Malformed("unknown checkout kind " + str(checkout.get("kind")))
    if not isinstance(checkout.get("merchant_account"), str) or not checkout.get("merchant_account"):
        raise Malformed("merchant_account missing")
    if checkout.get("kind", "single") == "recurring":
        if not checkout.get("subscription_id") or not checkout.get("installment_id"):
            raise Malformed("recurring occurrence identity missing")
    elif not checkout.get("checkout_id"):
        raise Malformed("checkout_id missing")


def _verify_presentation(step):
    """Checks that come before the consume-once boundary. Returns a finding or None."""
    checkout = _d(step.get("checkout"))
    mandate = _d(step.get("mandate"))
    if checkout.get("signature_valid") is not True:
        return "checkout_signature_invalid"
    if mandate.get("signature_valid") is not True:
        return "mandate_signature_invalid"
    computed = checkout_jwt_hash(checkout)
    if computed is None or mandate.get("transaction_id") != computed:
        return "transaction_id_mismatch"
    if mandate.get("aud_matches") is not True or mandate.get("nonce_matches") is not True:
        return "aud_or_nonce_mismatch"
    if normalize_terms(mandate.get("terms")) != normalize_terms(checkout.get("terms")):
        return "mandate_terms_differ_from_checkout"
    return None


def _load_ledger(inputs):
    ledger = {}
    for entry in inputs.get("ledger") or []:
        if not isinstance(entry, dict) or not isinstance(entry.get("occurrence"), list):
            raise Malformed("ledger entry malformed")
        if entry.get("outcome", "unknown") not in OUTCOMES:
            raise Malformed("ledger outcome unknown value")
        ledger[key_text(entry["occurrence"])] = {
            "occurrence": list(entry["occurrence"]),
            "terms": normalize_terms(entry.get("terms")),
            "outcome": entry.get("outcome", "unknown"),
            "receipt_available": bool(entry.get("receipt_available", False)),
            "receipt_id": entry.get("receipt_id"),
            "mandate_hashes": list(entry.get("mandate_hashes") or []),
            "refusals": [],
        }
        if entry.get("open_mandate") is not None:
            ledger[key_text(entry["occurrence"])]["open_mandate"] = _scope_text(
                entry["occurrence"][0], entry.get("open_mandate"))
        if entry.get("released") is True:
            released_amount = entry.get("released_amount_minor", entry.get("terms", {}).get("amount_minor"))
            if not _is_minor(released_amount):
                raise Malformed("released amount malformed")
            ledger[key_text(entry["occurrence"])]["released"] = True
            ledger[key_text(entry["occurrence"])]["released_amount_minor"] = released_amount
            ledger[key_text(entry["occurrence"])]["release_record"] = entry.get("release_record")
    return ledger


def _scope_text(merchant_account, open_mandate_id):
    return key_text([merchant_account, open_mandate_id])


def _is_minor(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _open_mandate(step):
    """Signed open-mandate cap carried by the mandate, or None for a closed mandate."""
    om = _d(step.get("mandate")).get("open_mandate")
    if om is None:
        return None
    if not isinstance(om, dict):
        raise Malformed("open_mandate malformed")
    if not isinstance(om.get("id"), str) or not om.get("id"):
        raise Malformed("open_mandate id missing")
    if not _is_minor(om.get("cumulative_cap_minor")):
        raise Malformed("open_mandate cumulative_cap_minor malformed")
    if not isinstance(om.get("currency"), str) or not om.get("currency"):
        raise Malformed("open_mandate currency missing")
    out = {"id": om["id"], "cumulative_cap_minor": om["cumulative_cap_minor"],
            "currency": om["currency"].upper()}
    if om.get("expires_at") is not None:
        out["expires_at"] = _require_rfc3339_utc(om.get("expires_at"), "open_mandate expires_at")
    return out


def _require_rfc3339_utc(value, label):
    """Parse an RFC 3339 UTC timestamp. Offline replay uses the supplied value, not wall clock."""
    if not isinstance(value, str) or not value:
        raise Malformed(label + " missing")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise Malformed(label + " malformed")
    if parsed.tzinfo is None:
        raise Malformed(label + " missing timezone")
    return parsed.astimezone(timezone.utc)


def committed_total(ledger, scope):
    """Running total against one open mandate: sum(committed) - sum(released)."""
    total = 0
    for slot in ledger.values():
        if slot.get("open_mandate") == scope:
            amount = slot["terms"].get("amount_minor")
            if not _is_minor(amount):
                raise Malformed("committed amount malformed")
            total += amount
            if slot.get("released") is True:
                released = slot.get("released_amount_minor", amount)
                if not _is_minor(released):
                    raise Malformed("released amount malformed")
                total -= released
    return total


def _refuse(base, counters, result, finding):
    counters["refusals"] += 1
    base.update(result=result, finding=finding, refusal_recorded=True)
    return base


def _attach_open_totals(out, step, ledger, readable):
    om = _open_mandate(step) if isinstance(step.get("mandate"), dict) else None
    if om is None:
        return out
    scope = _scope_text(_d(step.get("checkout")).get("merchant_account"), om["id"])
    out["open_mandate"] = om["id"]
    out["cumulative_cap_minor"] = om["cumulative_cap_minor"]
    if readable:
        total = committed_total(ledger, scope)
        out["committed_total_minor"] = total
        out["remaining_cap_minor"] = om["cumulative_cap_minor"] - total
    else:
        # Unreadable history: the committed total is unknown, not zero.
        out["committed_total_minor"] = None
        out["remaining_cap_minor"] = None
    return out


def _redeem(step, ledger, readable, counters):
    out = _redeem_occurrence(step, ledger, readable, counters)
    return _attach_open_totals(out, step, ledger, readable)


def _redeem_occurrence(step, ledger, readable, counters):
    finding = _verify_presentation(step)
    key = occurrence_key(step.get("checkout"))
    base = {"op": "redeem", "occurrence": key, "reached_occurrence_boundary": False}
    if finding is not None:
        # An earlier refusal does not exercise the consume-once boundary.
        base.update(result="refused_before_boundary", finding=finding)
        return base
    base["reached_occurrence_boundary"] = True
    if not readable:
        # Unreadable history is not an unused occurrence.
        base.update(result="history_unreadable", finding="occurrence_history_unreadable")
        return base
    checkout = _d(step.get("checkout"))
    terms = normalize_terms(checkout.get("terms"))
    mandate_hash = _d(step.get("mandate")).get("mandate_hash")
    slot = ledger.get(key_text(key))
    om = _open_mandate(step)
    if om is not None and step.get("commit") == "failed":
        # Failed before commit: nothing is reserved and nothing is committed.
        base.update(result="failed_before_commit", finding="charge_failed_before_commit")
        return base
    if slot is None and om is not None:
        # Cap check and occurrence reservation are one atomic commit.
        if not _is_minor(terms.get("amount_minor")):
            raise Malformed("amount_minor malformed")
        if om.get("expires_at") is not None:
            presented_at = _require_rfc3339_utc(step.get("presented_at"), "presented_at")
            if presented_at > om["expires_at"]:
                return _refuse(base, counters, "open_mandate_expired", "open_mandate_expired")
        scope = _scope_text(checkout.get("merchant_account"), om["id"])
        if terms.get("currency") != om["currency"]:
            return _refuse(base, counters, "currency_mismatch", "open_mandate_currency_mismatch")
        total = committed_total(ledger, scope)
        if total + terms["amount_minor"] > om["cumulative_cap_minor"]:
            return _refuse(base, counters, "cap_exceeded", "cumulative_cap_exceeded")
    if slot is None:
        counters["receipts"] += 1
        receipt_id = "rcpt-%d" % counters["receipts"]
        lost = step.get("receipt_delivery") == "lost"
        ledger[key_text(key)] = {
            "occurrence": key,
            "terms": terms,
            "outcome": "receipt_created",
            "receipt_available": not lost,
            "receipt_id": receipt_id,
            "mandate_hashes": [mandate_hash],
            "refusals": [],
        }
        if om is not None:
            ledger[key_text(key)]["open_mandate"] = _scope_text(checkout.get("merchant_account"), om["id"])
        base.update(result="accepted", finding="occurrence_reserved", receipt_id=receipt_id,
                    caller_has_receipt=not lost)
        return base
    if slot["terms"] != terms:
        # Same reserved K with changed amount, currency or payee is a conflict.
        refusal = {"occurrence": key, "reason": "occurrence_terms_conflict", "signed": True}
        slot["refusals"].append(refusal)
        counters["refusals"] += 1
        base.update(result="terms_conflict", finding="occurrence_terms_conflict", refusal_recorded=True)
        return base
    refusal = {"occurrence": key, "reason": "mandate_already_used", "signed": True}
    slot["refusals"].append(refusal)
    counters["refusals"] += 1
    base.update(result="mandate_already_used", finding="mandate_already_used", refusal_recorded=True,
                prior_outcome=slot["outcome"])
    return base


def _release(step, ledger, readable, counters):
    """Release a previously committed amount only with an explicit signed release record.

    The record is tied to M = (merchant_account, open_mandate_id) and the original
    occurrence K. K stays reserved. A second release for the same K is refused.
    """
    finding = _verify_presentation(step)
    key = occurrence_key(step.get("checkout"))
    base = {"op": "release", "occurrence": key, "reached_occurrence_boundary": False}
    if finding is not None:
        base.update(result="refused_before_boundary", finding=finding)
        return _attach_open_totals(base, step, ledger, readable)
    base["reached_occurrence_boundary"] = True
    if not readable:
        base.update(result="history_unreadable", finding="occurrence_history_unreadable")
        return _attach_open_totals(base, step, ledger, readable)
    checkout = _d(step.get("checkout"))
    om = _open_mandate(step)
    if om is None:
        raise Malformed("release requires an open mandate")
    record = step.get("release")
    if not isinstance(record, dict) or record.get("signed") is not True:
        # Without an explicit signed release record the amount stays committed.
        return _attach_open_totals(
            _refuse(base, counters, "release_refused", "release_record_not_signed"),
            step, ledger, readable)
    expected_scope = [checkout.get("merchant_account"), om["id"]]
    presented_scope = record.get("scope")
    presented_occurrence = record.get("occurrence")
    if presented_scope != expected_scope or presented_occurrence != key:
        return _attach_open_totals(
            _refuse(base, counters, "release_refused", "release_record_mismatch"),
            step, ledger, readable)
    slot = ledger.get(key_text(key))
    if slot is None:
        return _attach_open_totals(
            _refuse(base, counters, "release_refused", "release_occurrence_not_reserved"),
            step, ledger, readable)
    scope = _scope_text(checkout.get("merchant_account"), om["id"])
    if slot.get("open_mandate") != scope:
        return _attach_open_totals(
            _refuse(base, counters, "release_refused", "release_record_mismatch"),
            step, ledger, readable)
    amount = slot["terms"].get("amount_minor")
    if not _is_minor(amount):
        raise Malformed("committed amount malformed")
    if record.get("amount_minor") != amount:
        return _attach_open_totals(
            _refuse(base, counters, "release_refused", "release_amount_mismatch"),
            step, ledger, readable)
    if slot.get("released") is True:
        # A second release must not inflate the remaining cap.
        return _attach_open_totals(
            _refuse(base, counters, "release_already_recorded", "release_already_recorded"),
            step, ledger, readable)
    slot["released"] = True
    slot["released_amount_minor"] = amount
    slot["release_record"] = {
        "signed": True,
        "scope": list(expected_scope),
        "occurrence": list(key),
        "amount_minor": amount,
    }
    base.update(result="released", finding="cap_released", release_recorded=True)
    return _attach_open_totals(base, step, ledger, readable)


def _timeout(step, ledger, readable, counters):
    """Ambiguous settlement timeout. Without a signed release the amount stays committed."""
    key = occurrence_key(step.get("checkout"))
    base = {"op": "timeout", "occurrence": key, "reached_occurrence_boundary": True}
    if not readable:
        base.update(result="history_unreadable", finding="occurrence_history_unreadable")
        return _attach_open_totals(base, step, ledger, readable)
    slot = ledger.get(key_text(key))
    if slot is None:
        base.update(result="timeout_occurrence_not_reserved", finding="timeout_occurrence_not_reserved")
        return _attach_open_totals(base, step, ledger, readable)
    # Silence is not a settlement-failure record. Do not release.
    base.update(result="timeout_no_release", finding="settlement_timeout_keeps_committed",
                released=False)
    return _attach_open_totals(base, step, ledger, readable)


def _lookup(step, ledger, readable):
    """Read-only lookup for one occurrence. Never initiates a payment, never creates a receipt."""
    key = occurrence_key(step.get("checkout"))
    prior = _d(step.get("prior_evidence"))
    base = {"op": "lookup", "occurrence": key, "payment_initiated": False}
    proven = set()
    if prior.get("consumption_confirmed") is True:
        proven.add("consumption")
    if prior.get("debit_recorded") is True:
        proven.add("debit")
    if prior.get("receipt_recovered") is True:
        proven.update(("consumption", "debit", "receipt"))

    if not readable:
        open_set = [item for item in ("consumption", "debit", "receipt") if item not in proven]
        if "debit" in proven:
            base.update(result="prior_evidence_retained", finding="lookup_unavailable_prior_evidence_retained")
        elif "consumption" in proven:
            base.update(result="prior_evidence_retained", finding="lookup_unavailable_prior_evidence_retained")
        else:
            base.update(result="consumption_unknown", finding="lookup_unavailable_consumption_unknown")
        base.update(consumption="confirmed" if "consumption" in proven else "unknown",
                    debit="recorded" if "debit" in proven else "unknown",
                    open=open_set, next_check=step.get("next_check"))
        return base

    slot = ledger.get(key_text(key))
    if slot is None:
        base.update(result="not_consumed", finding="occurrence_not_reserved", consumption="not_consumed",
                    debit="none", open=[], next_check=None)
        return base

    presented = normalize_terms(_d(step.get("checkout")).get("terms"))
    if presented != slot["terms"]:
        base.update(result="replay_refused", finding="same_occurrence_different_payload", consumption="confirmed",
                    debit="recorded" if slot["outcome"] in ("debit_recorded", "receipt_created") else "unknown",
                    refusal_recorded=True, open=[], next_check=None)
        return base

    proven.add("consumption")
    if slot["outcome"] in ("debit_recorded", "receipt_created"):
        proven.add("debit")
    if slot["receipt_available"]:
        proven.add("receipt")
        base.update(result="original_receipt_recovered", finding="original_receipt_matches_occurrence",
                    receipt_id=slot["receipt_id"])
    elif slot["outcome"] in ("debit_recorded", "receipt_created"):
        base.update(result="debit_recorded_receipt_pending", finding="original_receipt_unavailable")
    else:
        base.update(result="consumption_confirmed_debit_unknown", finding="outcome_unknown")
    open_set = [item for item in ("consumption", "debit", "receipt") if item not in proven]
    base.update(consumption="confirmed", debit="recorded" if "debit" in proven else "unknown",
                open=open_set, next_check=step.get("next_check") if open_set else None)
    return base


def evaluate_row(row, bundle=None):
    """Evaluate one vector row from id and inputs only. Never reads expected."""
    if not isinstance(row, dict):
        row = {}
    row_id = row.get("id")
    inputs = row.get("inputs") if isinstance(row.get("inputs"), dict) else {}
    bundle = bundle if isinstance(bundle, dict) else {}
    receipts = bundle.get("receipts") if isinstance(bundle.get("receipts"), dict) else {}

    profile = inputs.get("profile", PROFILE)
    if profile != PROFILE:
        return _result(row_id, "unknown_profile", "hold", "unknown_input")

    receipt_id = inputs.get("receipt_id")
    receipt = receipts.get(receipt_id) if receipt_id else None
    if not receipt_id or not isinstance(receipt, list) or not receipt:
        return _result(row_id, "not_bound", "fail", "missing_binding")
    ok, receipt_finding, _evidence = verify_binding_receipt(receipt, inputs)
    if receipt_finding == "check_not_run":
        return _result(row_id, "check_not_run", "hold", "check_not_run")
    if not ok:
        return _result(row_id, "binding_invalid", "fail", receipt_finding or "tampered_binding")

    readable = inputs.get("ledger_readable", True) is not False
    counters = {"receipts": 0, "refusals": 0}
    steps_out = []
    restarts = 0
    try:
        ledger = _load_ledger(inputs)
        steps = inputs.get("steps")
        if not isinstance(steps, list) or not steps:
            raise Malformed("steps missing")
        for step in steps:
            _check_step_shape(step)
            op = step.get("op")
            if op == "restart":
                # Durable state survives a restart; nothing is cleared.
                restarts += 1
                steps_out.append({"op": "restart", "result": "ledger_retained"})
            elif op == "redeem":
                steps_out.append(_redeem(step, ledger, readable, counters))
            elif op == "release":
                steps_out.append(_release(step, ledger, readable, counters))
            elif op == "timeout":
                steps_out.append(_timeout(step, ledger, readable, counters))
            else:
                steps_out.append(_lookup(step, ledger, readable))
    except Malformed as exc:
        return _result(row_id, "malformed_input", "fail", "unknown_input", evidence=str(exc))

    graded = [s for s in steps_out if s.get("op") != "restart"]
    last = graded[-1] if graded else steps_out[-1]
    native = last.get("result")
    finding = last.get("finding")
    if native == "accepted":
        disposition = "pass"
    elif native in ("original_receipt_recovered", "not_consumed", "released"):
        disposition = "pass"
    elif native in ("mandate_already_used", "terms_conflict", "replay_refused", "refused_before_boundary",
                    "cap_exceeded", "currency_mismatch", "failed_before_commit",
                    "open_mandate_expired", "release_refused", "release_already_recorded"):
        disposition = "fail"
    else:
        disposition = "hold"
    extra = {}
    if "committed_total_minor" in last:
        extra["committed_total_minor"] = last.get("committed_total_minor")
        extra["remaining_cap_minor"] = last.get("remaining_cap_minor")
    return _result(
        row_id,
        native,
        disposition,
        finding,
        **extra,
        receipts_created=counters["receipts"],
        payments_initiated_by_lookups=0,
        refusal_recorded=counters["refusals"] > 0 or any(s.get("refusal_recorded") for s in steps_out),
        step_results=steps_out,
        restarts=restarts,
        open=last.get("open"),
        next_check=last.get("next_check"),
    )


def evaluate_vectors(bundle):
    return [evaluate_row(row, bundle) for row in bundle.get("rows") or []]


def init_shared_ledger(path):
    """Create an empty SQLite occurrence ledger for multi-process tests."""
    conn = sqlite3.connect(path, timeout=30, isolation_level=None)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS ledger_state ("
            "id INTEGER PRIMARY KEY CHECK (id = 1), "
            "ledger TEXT NOT NULL, receipts INTEGER NOT NULL, refusals INTEGER NOT NULL)"
        )
        conn.execute(
            "INSERT OR IGNORE INTO ledger_state (id, ledger, receipts, refusals) VALUES (1, '{}', 0, 0)"
        )
    finally:
        conn.close()


def _sqlite_load(conn):
    row = conn.execute("SELECT ledger, receipts, refusals FROM ledger_state WHERE id = 1").fetchone()
    if row is None:
        raise Malformed("shared ledger missing")
    ledger = json.loads(row[0])
    if not isinstance(ledger, dict):
        raise Malformed("shared ledger malformed")
    return ledger, {"receipts": int(row[1]), "refusals": int(row[2])}


def _sqlite_save(conn, ledger, counters):
    conn.execute(
        "UPDATE ledger_state SET ledger = ?, receipts = ?, refusals = ? WHERE id = 1",
        (json.dumps(ledger, ensure_ascii=False, separators=(",", ":")),
         counters["receipts"], counters["refusals"]),
    )


def redeem_shared(path, step):
    """Atomically redeem one presentation against a shared SQLite ledger.

    BEGIN IMMEDIATE serializes concurrent processes so the cap check and the
    occurrence reservation stay one commit.
    """
    conn = sqlite3.connect(path, timeout=30, isolation_level=None)
    try:
        conn.execute("BEGIN IMMEDIATE")
        ledger, counters = _sqlite_load(conn)
        _check_step_shape(step)
        out = _redeem(step, ledger, True, counters)
        _sqlite_save(conn, ledger, counters)
        conn.execute("COMMIT")
        out["receipts_created"] = counters["receipts"]
        return out
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    finally:
        conn.close()


def shared_ledger_snapshot(path):
    """Read the shared ledger after the race. Does not mutate state."""
    conn = sqlite3.connect(path, timeout=30, isolation_level=None)
    try:
        ledger, counters = _sqlite_load(conn)
        return {"ledger": ledger, "receipts": counters["receipts"], "refusals": counters["refusals"]}
    finally:
        conn.close()


COMPARE_KEYS = (
    "native_verdict",
    "disposition",
    "finding",
    "receipts_created",
    "refusal_recorded",
    "payments_initiated_by_lookups",
    "open",
    "execution_authorized",
)


def compare_row(got, expected):
    mismatches = []
    if not isinstance(expected, dict):
        return ["expected missing"]
    for key in COMPARE_KEYS:
        if key in expected and got.get(key) != expected.get(key):
            mismatches.append("%s: got %r expected %r" % (key, got.get(key), expected.get(key)))
    steps_expected = expected.get("step_results")
    if isinstance(steps_expected, list):
        got_steps = [s.get("result") for s in got.get("step_results") or []]
        if got_steps != steps_expected:
            mismatches.append("step_results: got %r expected %r" % (got_steps, steps_expected))
    for key in ("committed_total_minor", "remaining_cap_minor"):
        if key in expected and (key not in got or got.get(key) != expected.get(key)):
            mismatches.append("%s: got %r expected %r" % (key, got.get(key), expected.get(key)))
    committed_steps = expected.get("committed_total_minor_steps")
    if isinstance(committed_steps, list):
        got_committed = [s.get("committed_total_minor") for s in got.get("step_results") or []
                         if s.get("op") in ("redeem", "release", "timeout")]
        if got_committed != committed_steps:
            mismatches.append("committed_total_minor_steps: got %r expected %r" % (got_committed, committed_steps))
    boundary_expected = expected.get("reached_occurrence_boundary")
    if isinstance(boundary_expected, list):
        got_boundary = [s.get("reached_occurrence_boundary") for s in got.get("step_results") or [] if s.get("op") == "redeem"]
        if got_boundary != boundary_expected:
            mismatches.append("reached_occurrence_boundary: got %r expected %r" % (got_boundary, boundary_expected))
    return mismatches


def format_table(results):
    headers = ["id", "native_verdict", "disposition", "finding", "receipts_created", "refusal_recorded", "open"]
    lines = ["# schema: " + SCHEMA, "\t".join(headers)]
    for got in results:
        values = [got.get(h) for h in headers]
        cells = []
        for v in values:
            if v is None:
                cells.append("")
            elif isinstance(v, bool):
                cells.append(str(v).lower())
            elif isinstance(v, list):
                cells.append(json.dumps(v, ensure_ascii=False))
            else:
                cells.append(str(v))
        lines.append("\t".join(cells))
    return "\n".join(lines)


def run_bundle(path=DEFAULT_VECTORS):
    bundle = load_json(path)
    results = evaluate_vectors(bundle)
    expected_by_id = {row.get("id"): row.get("expected") for row in bundle.get("rows") or []}
    failures = []
    for got in results:
        mismatches = compare_row(got, expected_by_id.get(got.get("id")))
        if mismatches:
            failures.append((got.get("id"), mismatches, got))
    return bundle, results, failures


def main(argv=None):
    parser = argparse.ArgumentParser(description="Evaluate ap2-346/0.1 offline consume-once and lookup vectors")
    parser.add_argument("--vectors", default=DEFAULT_VECTORS)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--table", action="store_true")
    args = parser.parse_args(argv)
    bundle, results, failures = run_bundle(args.vectors)
    payload = {
        "schema": SCHEMA,
        "rows": [
            {k: got.get(k) for k in (
                "id", "native_verdict", "disposition", "finding", "receipts_created",
                "refusal_recorded", "payments_initiated_by_lookups", "open", "execution_authorized",
            )}
            for got in results
        ],
        "passed": len(results) - len(failures),
        "failed": len(failures),
        "count": len(results),
    }
    if args.json or not args.table:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    if args.table:
        print(format_table(results))
        print("# passed: %d/%d" % (payload["passed"], payload["count"]))
    if failures:
        for row_id, mismatches, _got in failures:
            print("FAIL " + str(row_id) + ": " + "; ".join(mismatches), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
