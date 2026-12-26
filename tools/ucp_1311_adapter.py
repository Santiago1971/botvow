#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Offline intent-reference evaluator for Universal-Commerce-Protocol/ucp#1311.

Schema: ucp-1311/0.1

The rows replay the cases discussed on ucp#1311, "[Proposal]: Intent reference
extension for dispute evidence" (extension dev.ucp.common.payment.intent_reference,
fields intent_reference.scheme and intent_reference.value). Field names follow the
proposal where it names them. The rest (authorization_record, authorization_status,
order, checkout_events) are fixture names, not proposed wire fields. The grading
follows the issue discussion by @Qunlay1, @aeoess, @VoiceScapee and @maximusrufus.
It is not a maintainer decision and not a UCP conformance result.

The proposal says a reference alone is not proof of authorization, and that a
matching reference identifies the authorization record the Platform referenced at
checkout completion but does not establish that the authorization was still in
force, or that it covered the order, at that time. Each row therefore reports
three checks side by side:
  reference_check  the echo: the Order carries the reference in effect at completion, unchanged
  in_force_check   the record and separate status evidence at completion
  coverage_check   the order against the record's limits (check-mandate rules)
Only the first comes from the echo.

Results:
  supported   -> disposition pass   (all three checks established)
  violated    -> disposition fail   (a named refusal or a limit/status violation)
  unresolved  -> disposition hold   (evidence missing, stale, undated or unknown; gap names it)
Unresolved is never reported as supported. execution_authorized is always false.

Each row's evidence bundle is bound by a co-signed botvow/0.3 hybrid receipt
(Ed25519 + ML-DSA-87). The receipt payload_sha256 is the SHA-256 of the RFC 8785
JCS of that bundle. Receipts are stored once and reused by receipt_id.

When ML-DSA-87 is unavailable, a hybrid receipt is check_not_run / hold,
not invalid.

The adapter never reads expected. No network. No blockchain.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

SCHEMA = "ucp-1311/0.1"
PROFILE = "ucp-1311-fixtures"
DIGEST_ALG = "sha256"
CANON = "jcs-rfc8785"

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
DEFAULT_VECTORS = os.path.join(ROOT, "interop", "ucp-1311", "vectors.json")

if HERE not in sys.path:
    sys.path.insert(0, HERE)
REF = os.path.join(ROOT, "ref")
if REF not in sys.path:
    sys.path.insert(0, REF)

from jcs import jcs_bytes  # noqa: E402
import botvow  # noqa: E402

EVIDENCE_KEYS = (
    "checkout_events",
    "completed_at",
    "order",
    "known_schemes",
    "authorization_record",
    "authorization_status",
    "policy",
)

# Fixture scheme registry. UCP defines no scheme; these name how the fixture
# derives intent_reference.value from the record. One identifier, one format.
SCHEME_FORMATS = {
    "org.botvow.fixture.intent-record": "jcs-sha256-hex",
    "org.botvow.fixture.intent-record-b64": "jcs-sha256-b64url",
    "org.example.ap2-mandates": "ap2-closed-checkout-mandate",
}
AP2_FORMAT = "ap2-closed-checkout-mandate"

KNOWN_STATUS_VALUES = {"in_force", "withdrawn", "revoked", "not_yet_valid"}
WITHDRAWN_VALUES = {"withdrawn", "revoked"}

SCHEME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$")
TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def sha256_hex(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def mldsa_available():
    return bool(botvow.has_mldsa())


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def parse_ts(value):
    if not isinstance(value, str) or not TS_RE.match(value):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def record_digest_hex(record):
    return sha256_hex(jcs_bytes(record))


def expected_value(fmt, record):
    digest = hashlib.sha256(jcs_bytes(record)).digest()
    if fmt == "jcs-sha256-hex":
        return digest.hex()
    if fmt == "jcs-sha256-b64url":
        return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return None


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


def _result(row_id, native, disposition, finding, gap=None, evidence="", checks=None):
    return {
        "schema": SCHEMA,
        "id": row_id,
        "native_verdict": native,
        "disposition": disposition,
        "finding": finding,
        "gap": gap,
        "checks": checks or {},
        "execution_authorized": False,
        "evidence": evidence,
    }


def _d(obj):
    return obj if isinstance(obj, dict) else {}


def schema_error(ref):
    """Return a reason when a present intent_reference breaks the proposal's schema."""
    if not isinstance(ref, dict):
        return "intent_reference_not_object"
    scheme = ref.get("scheme")
    value = ref.get("value")
    if not isinstance(scheme, str) or not SCHEME_RE.match(scheme):
        return "scheme_not_reverse_domain"
    if not isinstance(value, str) or not (1 <= len(value) <= 512):
        return "value_length_out_of_range"
    return None


def reference_in_effect(events):
    """Replay create / update / complete. update_checkout replaces the Checkout,
    so an update that leaves out intent_reference clears it. A complete that
    leaves it out keeps the reference held. Returns (reference, cleared_reference)."""
    current = None
    cleared = None
    for event in events or []:
        if not isinstance(event, dict):
            continue
        op = event.get("op")
        if "intent_reference" in event and event.get("intent_reference") is not None:
            current = event.get("intent_reference")
            cleared = None
        elif op == "update":
            if current is not None:
                cleared = current
            current = None
        elif op == "create":
            current = None
    return current, cleared


def clearing_update(events):
    """Return the update event that last cleared a held reference, or None.

    Mirrors reference_in_effect: an update clears only when a reference was held,
    and a later event that sets intent_reference replaces the cleared state."""
    current = None
    clearing = None
    for event in events or []:
        if not isinstance(event, dict):
            continue
        op = event.get("op")
        if "intent_reference" in event and event.get("intent_reference") is not None:
            current = event.get("intent_reference")
            clearing = None
        elif op == "update":
            if current is not None:
                clearing = event
            current = None
        elif op == "create":
            current = None
    return clearing


def clearing_provenance_view(event, completed_at):
    """Grade the clearing-event record supplied on the update that cleared the reference.

    Fixture field: the update event may carry clearing_provenance with
    cleared_by (who cleared it), cleared_at (RFC 3339 UTC) and
    buyer_saw_cleared_state (true, false, or null/absent when unknown).
    status:
      recorded       who and when are present, and the record says the buyer saw the cleared state
      buyer_unaware  who and when are present, and the record says the buyer did not see it
      incomplete     who or when missing or invalid, or buyer observation unknown
    This never changes the verdict: an empty Order reference stays unresolved."""
    raw = event.get("clearing_provenance") if isinstance(event, dict) else None
    raw = raw if isinstance(raw, dict) else {}
    missing = []
    cleared_by = raw.get("cleared_by")
    if not isinstance(cleared_by, str) or not cleared_by.strip():
        cleared_by = None
        missing.append("cleared_by")
    cleared_at = raw.get("cleared_at")
    at = parse_ts(cleared_at)
    if at is None or (completed_at is not None and at > completed_at):
        missing.append("cleared_at")
    if not isinstance(cleared_at, str):
        cleared_at = None
    saw = raw.get("buyer_saw_cleared_state")
    if not isinstance(saw, bool):
        saw = None
        missing.append("buyer_saw_cleared_state")
    if missing:
        status = "incomplete"
    elif saw is False:
        status = "buyer_unaware"
    else:
        status = "recorded"
    return {
        "status": status,
        "cleared_by": cleared_by,
        "cleared_at": cleared_at,
        "buyer_saw_cleared_state": saw,
        "missing_fields": missing,
    }


def _b64url_to_hex(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except Exception:
        return None
    return raw.hex() if len(raw) == 32 else None


def classify_echo_change(in_effect, order_ref, cleared):
    """Name how the Order's reference differs from the one in effect at completion."""
    if order_ref is None:
        return "reference_not_carried"
    if in_effect is None:
        if cleared is not None and order_ref == cleared:
            return "reference_cleared_but_carried"
        return "reference_added"
    if not isinstance(order_ref, dict) or not isinstance(in_effect, dict):
        return "reference_altered"
    s_in, v_in = in_effect.get("scheme"), in_effect.get("value")
    s_out, v_out = order_ref.get("scheme"), order_ref.get("value")
    if s_in != s_out:
        if v_in == v_out:
            fmt_in = SCHEME_FORMATS.get(s_in)
            fmt_out = SCHEME_FORMATS.get(s_out)
            if fmt_in and fmt_out and fmt_in != fmt_out:
                return "scheme_version_mismatch"
        return "scheme_substituted"
    if isinstance(v_in, str) and isinstance(v_out, str):
        if v_out != v_in and len(v_out) < len(v_in) and v_in.startswith(v_out):
            return "reference_truncated"
        if v_out.lower() == v_in.lower():
            return "reference_reencoded"
        if _b64url_to_hex(v_out) == v_in or (HEX64_RE.match(v_out or "") and _b64url_to_hex(v_in) == v_out):
            return "reference_reencoded"
    return "reference_altered"


def status_view(status, record_id):
    """Fail-closed view of the supplied status map for one record.

    Returns (reason, value, withdrawn_at). reason is None only when the map is
    present, dated, and holds an explicit known entry for the record.
    """
    if not isinstance(status, dict):
        return "authorization_status_missing", None, None
    if parse_ts(status.get("issued_at")) is None:
        return "authorization_status_undated", None, None
    entries = status.get("records")
    if not isinstance(entries, dict) or record_id not in entries or entries.get(record_id) is None:
        return "authorization_status_missing_entry", None, None
    entry = entries.get(record_id)
    withdrawn_at = None
    if isinstance(entry, dict):
        withdrawn_at = entry.get("withdrawn_at")
        entry = entry.get("status")
    if entry is None:
        return "authorization_status_missing_entry", None, None
    if not isinstance(entry, str) or entry not in KNOWN_STATUS_VALUES:
        return "authorization_status_unknown", None, None
    return None, entry, withdrawn_at


def evaluate_row(row, bundle=None):
    """Evaluate one vector row from id and inputs only. Never reads expected."""
    result = _evaluate_row(row, bundle)
    inputs = row.get("inputs") if isinstance(row, dict) and isinstance(row.get("inputs"), dict) else {}
    view = ap2_extension_view(inputs)
    if view is not None and (result.get("checks") or {}).get("binding") == "verified":
        result["ap2_mandates_extension"] = view
    return result


def _evaluate_row(row, bundle=None):
    if not isinstance(row, dict):
        row = {}
    row_id = row.get("id")
    inputs = row.get("inputs") if isinstance(row.get("inputs"), dict) else {}
    bundle = bundle if isinstance(bundle, dict) else {}
    receipts = bundle.get("receipts") if isinstance(bundle.get("receipts"), dict) else {}
    checks = {"reference_check": "not_run", "in_force_check": "not_run", "coverage_check": "not_run"}

    def emit(native, disposition, finding, gap=None, evidence=""):
        return _result(row_id, native, disposition, finding, gap, evidence, dict(checks))

    def violated(finding, evidence=""):
        return emit("violated", "fail", finding, None, evidence)

    def unresolved(finding, gap, evidence=""):
        return emit("unresolved", "hold", finding, gap, evidence)

    profile = inputs.get("profile", PROFILE)
    if profile != PROFILE:
        return unresolved("unknown_input", "profile", "profile=" + str(profile))

    # 1. Signed binding over the evidence bundle.
    receipt_id = inputs.get("receipt_id")
    if not receipt_id or receipt_id not in receipts:
        checks["binding"] = "missing"
        return emit("not_bound", "fail", "missing_binding", "binding", "receipt_id=" + str(receipt_id))
    ok, finding, detail = verify_binding_receipt(receipts[receipt_id], inputs)
    if not ok:
        if finding == "check_not_run":
            checks["binding"] = "check_not_run"
            return emit("check_not_run", "hold", "check_not_run", "mldsa", detail)
        checks["binding"] = "invalid"
        return emit("binding_invalid", "fail", finding, None, detail)
    checks["binding"] = "verified"

    completed_at = parse_ts(inputs.get("completed_at"))
    if completed_at is None:
        return unresolved("completion_time_missing", "completed_at", "completed_at=" + str(inputs.get("completed_at")))

    # 2. Echo: the reference in effect at completion, carried onto the Order unchanged.
    in_effect, cleared = reference_in_effect(inputs.get("checkout_events"))
    order = _d(inputs.get("order"))
    order_ref = order.get("intent_reference") if isinstance(order.get("intent_reference"), dict) else None
    if "intent_reference" in order and order.get("intent_reference") is not None and order_ref is None:
        checks["reference_check"] = "violated:intent_reference_not_object"
        return violated("intent_reference_schema_invalid", "order.intent_reference is not an object")

    if in_effect is None and order_ref is None:
        checks["reference_check"] = "absent"
        result = unresolved(
            "intent_reference_absent",
            "intent_reference",
            "no intent_reference on the Order: authorization evidence not referenced; says nothing either way about authorization",
        )
        # Provenance behind the same empty field: never attached, or cleared by an update.
        # Reported alongside the unchanged absence verdict; it never turns absence into a pass or a fail.
        clearing = clearing_update(inputs.get("checkout_events"))
        if clearing is None:
            result["reference_absence_kind"] = "never_attached"
            result["clearing_provenance"] = None
        else:
            provenance = clearing_provenance_view(clearing, completed_at)
            result["reference_absence_kind"] = "cleared_by_update"
            result["clearing_provenance"] = provenance
            checks["clearing_provenance"] = provenance["status"]
        return result
    for label, ref in (("in_effect", in_effect), ("order", order_ref)):
        if ref is None:
            continue
        err = schema_error(ref)
        if err:
            checks["reference_check"] = "violated:" + err
            return violated("intent_reference_schema_invalid", label + ":" + err)

    if in_effect is None or order_ref is None or in_effect != order_ref:
        change = classify_echo_change(in_effect, order_ref, cleared)
        checks["reference_check"] = "violated:" + change
        return violated(change, "in_effect=" + json.dumps(in_effect, sort_keys=True) + ";order=" + json.dumps(order_ref, sort_keys=True))

    scheme = order_ref.get("scheme")
    known = inputs.get("known_schemes") if isinstance(inputs.get("known_schemes"), list) else []
    if scheme not in known or scheme not in SCHEME_FORMATS:
        checks["reference_check"] = "unrecognized_scheme"
        return unresolved(
            "scheme_unrecognized",
            "scheme_rules",
            "scheme=" + str(scheme) + " echoed unchanged; an unrecognized scheme says nothing either way about authorization",
        )
    checks["reference_check"] = "matched"
    fmt = SCHEME_FORMATS[scheme]

    # 3. The produced record. Only the reference travels; the record is produced later.
    produced = inputs.get("authorization_record")
    if not isinstance(produced, dict) or produced.get("available") is not True or not isinstance(produced.get("record"), dict):
        checks["record"] = "unavailable"
        return unresolved(
            "authorization_record_unavailable",
            "authorization_record",
            "reference matched; the authorization record was not produced",
        )
    record = produced["record"]
    record_id = record.get("record_id")
    if not isinstance(record_id, str) or not record_id:
        checks["record"] = "unresolved"
        return unresolved("authorization_record_unidentified", "authorization_record", "record_id missing")

    if fmt == AP2_FORMAT:
        checks["record"] = "unresolved:ap2_value_meaning"
        return unresolved(
            "ap2_value_meaning_unresolved",
            "scheme_definition",
            "ucp#1311: the closed Checkout Mandate hash stays with the AP2 Mandates extension; "
            "this extension defines no scheme, and AP2 has not defined one under its own namespace, "
            "so this fixture AP2 scheme string stays unresolved",
        )

    computed = expected_value(fmt, record)
    if order_ref.get("value") != computed:
        checks["record"] = "different_record"
        return violated(
            "reference_points_to_different_record",
            "value=" + str(order_ref.get("value")) + ";record_digest=" + str(computed),
        )
    checks["record"] = "identified"

    # 4. In force at completion: record window, then separate status evidence.
    not_before = parse_ts(record.get("not_before"))
    expires = parse_ts(record.get("expires"))
    if not_before is None or expires is None:
        checks["in_force_check"] = "unresolved:record_window_undated"
        return unresolved("authorization_record_undated", "authorization_record", "not_before or expires missing or not RFC 3339 UTC")
    if completed_at < not_before:
        checks["in_force_check"] = "violated:not_yet_valid"
        return violated("authorization_not_yet_valid_at_completion", "completed_at before not_before")
    if completed_at > expires:
        checks["in_force_check"] = "violated:expired"
        return violated("authorization_expired_before_completion", "completed_at after expires; the reference is unchanged")

    status = inputs.get("authorization_status")
    policy = _d(inputs.get("policy"))
    reason, value, withdrawn_at = status_view(status, record_id)
    if reason in ("authorization_status_missing", "authorization_status_undated"):
        checks["in_force_check"] = "unresolved:" + reason
        return unresolved(reason, "authorization_status", "reference matched; no dated status evidence for " + record_id)
    issued = parse_ts(status.get("issued_at"))
    valid_until = parse_ts(status.get("valid_until")) if status.get("valid_until") is not None else None
    if status.get("valid_until") is not None and valid_until is None:
        checks["in_force_check"] = "unresolved:authorization_status_undated"
        return unresolved("authorization_status_undated", "authorization_status", "valid_until is not RFC 3339 UTC")
    if valid_until is not None and completed_at > valid_until:
        checks["in_force_check"] = "unresolved:authorization_status_expired"
        return unresolved("authorization_status_expired", "authorization_status", "status valid_until before completion")
    max_age = policy.get("max_status_age_seconds")
    if isinstance(max_age, int) and not isinstance(max_age, bool) and (completed_at - issued).total_seconds() > max_age:
        checks["in_force_check"] = "unresolved:authorization_status_stale"
        return unresolved("authorization_status_stale", "authorization_status", "status older than max_status_age_seconds at completion")
    if reason:
        checks["in_force_check"] = "unresolved:" + reason
        return unresolved(reason, "authorization_status", "dated status map has no known entry for " + record_id)
    if value in WITHDRAWN_VALUES:
        when = parse_ts(withdrawn_at)
        if withdrawn_at is not None and when is None:
            checks["in_force_check"] = "unresolved:withdrawal_time_invalid"
            return unresolved("withdrawal_order_unknown", "withdrawal_time", "withdrawn_at is not RFC 3339 UTC")
        if when is None:
            if issued <= completed_at:
                checks["in_force_check"] = "violated:" + value
                return violated("authorization_" + value + "_before_completion", "status " + value + " as of " + status.get("issued_at"))
            checks["in_force_check"] = "unresolved:withdrawal_order_unknown"
            return unresolved("withdrawal_order_unknown", "withdrawal_time", "withdrawal seen after completion, time of withdrawal unknown")
        if when <= completed_at:
            checks["in_force_check"] = "violated:" + value
            return violated("authorization_" + value + "_before_completion", "withdrawn_at=" + str(withdrawn_at))
        checks["in_force_check"] = "in_force_at_completion"
        checks["later_status"] = value + "_after_completion"
    elif value == "not_yet_valid":
        checks["in_force_check"] = "violated:not_yet_valid"
        return violated("authorization_not_yet_valid_at_completion", "status not_yet_valid")
    else:
        if issued > completed_at:
            checks["in_force_check"] = "unresolved:authorization_status_after_completion"
            return unresolved("authorization_status_after_completion", "authorization_status", "status issued after completion")
        checks["in_force_check"] = "in_force"

    # 5. Coverage: the order against the record's limits (check-mandate rules).
    amount = order.get("amount_minor")
    currency = order.get("currency")
    max_amount = record.get("max_amount_minor")
    if not isinstance(amount, int) or isinstance(amount, bool) or not isinstance(max_amount, int) or isinstance(max_amount, bool):
        checks["coverage_check"] = "unresolved:amount_missing"
        return unresolved("order_amount_missing", "order_amount", "amount_minor or max_amount_minor missing or not an integer")
    if not isinstance(currency, str) or not isinstance(record.get("currency"), str):
        checks["coverage_check"] = "unresolved:currency_missing"
        return unresolved("order_currency_missing", "order_amount", "currency missing")
    if currency != record.get("currency"):
        checks["coverage_check"] = "violated:currency"
        return violated("order_outside_limits", "currency " + currency + " differs from " + record.get("currency"))
    if amount > max_amount:
        checks["coverage_check"] = "violated:amount"
        return violated("order_outside_limits", "amount_minor %d > max_amount_minor %d" % (amount, max_amount))
    merchants = record.get("merchant_allowlist")
    if isinstance(merchants, list) and order.get("merchant") not in merchants:
        checks["coverage_check"] = "violated:merchant"
        return violated("order_outside_limits", "merchant " + str(order.get("merchant")) + " not in merchant_allowlist")
    mccs = record.get("mcc_allowlist")
    if isinstance(mccs, list) and order.get("mcc") not in mccs:
        checks["coverage_check"] = "violated:mcc"
        return violated("order_outside_limits", "mcc " + str(order.get("mcc")) + " not in mcc_allowlist")
    max_purchases = record.get("max_purchases")
    if isinstance(max_purchases, int) and not isinstance(max_purchases, bool):
        prior = produced.get("prior_uses")
        if not isinstance(prior, int) or isinstance(prior, bool) or prior < 0:
            checks["coverage_check"] = "unresolved:prior_uses_unavailable"
            return unresolved("prior_uses_unavailable", "prior_uses", "max_purchases set; earlier uses of the standing authorization not supplied")
        if prior + 1 > max_purchases:
            checks["coverage_check"] = "violated:max_purchases"
            return violated("authorization_reuse_exceeded", "prior_uses %d + 1 > max_purchases %d" % (prior, max_purchases))
    checks["coverage_check"] = "within_limits"

    return emit(
        "supported",
        "pass",
        "valid",
        None,
        "reference matched and identifies the record; in force at completion; order within limits",
    )


def ap2_extension_view(inputs):
    """Report the fixture AP2 Mandates extension record supplied beside intent_reference.

    Qunlay1 on ucp#1311: the closed Checkout Mandate hash stays with the AP2 Mandates
    extension, and intent_reference points at an authorization AP2 does not deliver.
    The extension record is reported, not graded: it never changes the verdict of the
    intent_reference checks. Fixture field: policy.ap2_mandates_extension."""
    policy = inputs.get("policy") if isinstance(inputs, dict) else None
    ext = policy.get("ap2_mandates_extension") if isinstance(policy, dict) else None
    if not isinstance(ext, dict):
        return None
    digest = ext.get("checkout_mandate_hash")
    return {
        "delivered_at_completion": ext.get("delivered_at_completion") if isinstance(ext.get("delivered_at_completion"), bool) else None,
        "checkout_mandate_hash": digest if isinstance(digest, str) and digest else None,
        "graded_by": "ap2_mandates_extension",
    }


def evaluate_vectors(bundle):
    return [evaluate_row(row, bundle) for row in bundle.get("rows") or []]


COMPARE_KEYS = (
    "native_verdict",
    "disposition",
    "finding",
    "gap",
    "execution_authorized",
)


def compare_row(got, expected):
    mismatches = []
    if not isinstance(expected, dict):
        return ["expected missing"]
    for key in COMPARE_KEYS:
        if key in expected and got.get(key) != expected.get(key):
            mismatches.append("%s: got %r expected %r" % (key, got.get(key), expected.get(key)))
    for key in ("reference_absence_kind", "clearing_provenance"):
        if key in expected and got.get(key) != expected.get(key):
            mismatches.append("%s: got %r expected %r" % (key, got.get(key), expected.get(key)))
    exp_checks = expected.get("checks")
    if isinstance(exp_checks, dict):
        got_checks = got.get("checks") or {}
        for key, value in exp_checks.items():
            if got_checks.get(key) != value:
                mismatches.append("checks.%s: got %r expected %r" % (key, got_checks.get(key), value))
    return mismatches


def format_table(results):
    headers = ["id", "native_verdict", "disposition", "finding", "gap", "reference_check", "in_force_check", "coverage_check"]
    lines = ["# schema: " + SCHEMA, "\t".join(headers)]
    for got in results:
        checks = got.get("checks") or {}
        values = []
        for h in headers:
            v = got.get(h) if h in got else checks.get(h)
            values.append("" if v is None else str(v))
        lines.append("\t".join(values))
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
    parser = argparse.ArgumentParser(description="Evaluate ucp-1311/0.1 offline intent-reference vectors")
    parser.add_argument("--vectors", default=DEFAULT_VECTORS)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--table", action="store_true")
    args = parser.parse_args(argv)
    bundle, results, failures = run_bundle(args.vectors)
    payload = {
        "schema": SCHEMA,
        "rows": [
            dict(
                {k: got.get(k) for k in ("id", "native_verdict", "disposition", "finding", "gap", "execution_authorized")},
                checks=got.get("checks") or {},
                **({"ap2_mandates_extension": got.get("ap2_mandates_extension")} if "ap2_mandates_extension" in got else {}),
                **(
                    {
                        "reference_absence_kind": got.get("reference_absence_kind"),
                        "clearing_provenance": got.get("clearing_provenance"),
                    }
                    if "reference_absence_kind" in got
                    else {}
                ),
            )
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
