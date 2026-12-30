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
follows the issue discussion by @Qunlay1, @aeoess, @VoiceScapee and @maximusrufus,
and the later rule on ucp#1311 that intent_reference and a presented AP2 mandate
are not sent for the same purchase. It is not a maintainer decision and not a
UCP conformance result.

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

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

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
    "network.luca.ap2.checkout-mandate.1": "ap2-checkout-receipt-reference",
}
AP2_FORMAT = "ap2-closed-checkout-mandate"
AP2_CHECKOUT_RECEIPT_FORMAT = "ap2-checkout-receipt-reference"
LUCA_AP2_SCHEME = "network.luca.ap2.checkout-mandate.1"
LUCA_AP2_VALUE_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
DEFAULT_LUCA_AP2_VECTORS = os.path.join(ROOT, "interop", "ucp-1311", "luca-ap2-checkout-mandate-1.vectors.json")
DUAL_POINTER_FINDING = "intent_reference_with_ap2_mandate"
DIGEST_MISMATCH_FINDING = "intent_reference_digest_mismatch"
ENCODING_MISMATCH_FINDING = "intent_reference_encoding_mismatch"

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


def b64url_nopad(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def closed_jwt_from_presentation(presentation):
    """Published selection: presentation.rsplit("~~", 1)[-1].split("~", 1)[0]."""
    if not isinstance(presentation, str) or presentation == "":
        return None
    return presentation.rsplit("~~", 1)[-1].split("~", 1)[0]


def closed_issuer_jwt(presentation):
    """Issuer-signed JWT of the closed mandate, using the published selection."""
    issuer = closed_jwt_from_presentation(presentation)
    if not issuer or issuer.count(".") != 2:
        return None
    return issuer


def ap2_checkout_receipt_reference(presentation):
    """SHA-256, base64url without padding, over the ASCII bytes of the selected issuer-signed JWT."""
    issuer = closed_jwt_from_presentation(presentation)
    if not issuer:
        return None
    try:
        raw = issuer.encode("ascii")
    except UnicodeEncodeError:
        return None
    return b64url_nopad(hashlib.sha256(raw).digest())


def ap2_checkout_receipt_reference_hex(presentation):
    issuer = closed_jwt_from_presentation(presentation)
    if not issuer:
        return None
    try:
        raw = issuer.encode("ascii")
    except UnicodeEncodeError:
        return None
    return hashlib.sha256(raw).hexdigest()


def earlier_form_reference(presentation):
    """Earlier AP2 form: SHA-256 of the closed segment up to and including its last ~."""
    if not isinstance(presentation, str) or presentation == "":
        return None
    seg = presentation.rsplit("~~", 1)[-1]
    cut = seg.rfind("~")
    if cut < 0:
        return None
    try:
        raw = seg[: cut + 1].encode("ascii")
    except UnicodeEncodeError:
        return None
    return b64url_nopad(hashlib.sha256(raw).digest())


def sd_jwt_with_disclosures_reference(presentation):
    """SHA-256, base64url without padding, over the stored SD-JWT including disclosures."""
    if not isinstance(presentation, str) or not presentation:
        return None
    closed = presentation.rsplit("~~", 1)[-1]
    return b64url_nopad(hashlib.sha256(closed.encode("ascii")).digest())


def ap2_mandate_presented(inputs):
    """True when the fixture AP2 Mandates extension delivered the mandate at completion."""
    policy = inputs.get("policy") if isinstance(inputs, dict) else None
    ext = policy.get("ap2_mandates_extension") if isinstance(policy, dict) else None
    return isinstance(ext, dict) and ext.get("delivered_at_completion") is True


def held_checkout_mandate(inputs):
    """Return the Checkout Mandate SD-JWT the Platform holds, or None."""
    policy = inputs.get("policy") if isinstance(inputs, dict) else None
    ext = policy.get("ap2_mandates_extension") if isinstance(policy, dict) else None
    if not isinstance(ext, dict):
        return None
    mandate = ext.get("checkout_mandate_sd_jwt")
    return mandate if isinstance(mandate, str) and mandate else None


def held_checkout_receipt(inputs):
    policy = inputs.get("policy") if isinstance(inputs, dict) else None
    ext = policy.get("ap2_mandates_extension") if isinstance(policy, dict) else None
    if not isinstance(ext, dict):
        return None
    receipt = ext.get("checkout_receipt")
    return receipt if isinstance(receipt, dict) else None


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

    # ucp#1311 after review of #1312: a presented AP2 mandate and intent_reference
    # never travel together. The Order carries one pointer to the buyer's authorization.
    presented = ap2_mandate_presented(inputs)
    order_has_ref = "intent_reference" in order and order.get("intent_reference") is not None
    if presented and (in_effect is not None or order_has_ref):
        checks["reference_check"] = "violated:" + DUAL_POINTER_FINDING
        return violated(
            DUAL_POINTER_FINDING,
            "an AP2 mandate is presented and intent_reference is also present; "
            "an Order carries one pointer to the buyer's authorization",
        )
    if presented and in_effect is None and not order_has_ref:
        checks["reference_check"] = "absent"
        return emit(
            "supported",
            "pass",
            "valid",
            None,
            "AP2 mandate presented; Order carries no intent_reference",
        )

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

    if fmt == AP2_CHECKOUT_RECEIPT_FORMAT:
        mandate = held_checkout_mandate(inputs)
        if mandate is None:
            checks["record"] = "unavailable"
            return unresolved(
                "checkout_mandate_unavailable",
                "checkout_mandate",
                "reference matched; the held Checkout Mandate SD-JWT was not produced",
            )
        computed = ap2_checkout_receipt_reference(mandate)
        if computed is None:
            checks["record"] = "unavailable"
            return unresolved(
                "checkout_mandate_unavailable",
                "checkout_mandate",
                "held Checkout Mandate is not an SD-JWT with an issuer-signed JWT",
            )
        value = order_ref.get("value")
        if value != computed:
            checks["record"] = "different_record"
            hex_form = ap2_checkout_receipt_reference_hex(mandate)
            if isinstance(value, str) and hex_form and value.lower() == hex_form:
                return violated(
                    ENCODING_MISMATCH_FINDING,
                    "value=" + str(value) + ";reference=" + computed + ";hex=" + hex_form,
                )
            return violated(
                DIGEST_MISMATCH_FINDING,
                "value=" + str(value) + ";reference=" + computed,
            )
        receipt = held_checkout_receipt(inputs)
        if receipt is not None:
            receipt_ref = receipt.get("reference")
            if receipt_ref != computed or receipt_ref != value:
                checks["record"] = "different_record"
                return violated(
                    DIGEST_MISMATCH_FINDING,
                    "intent_reference=" + str(value) + ";checkout_receipt.reference=" + str(receipt_ref) + ";computed=" + computed,
                )
        checks["record"] = "identified"
        # Continue with the produced authorization record for in-force and coverage.
    else:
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
    """Report the fixture AP2 Mandates extension record.

    After review of ucp#1312, a presented AP2 mandate and intent_reference are not
    sent for the same purchase. A Platform that holds a Checkout Mandate without
    presenting it may carry that mandate's digest as intent_reference. The
    extension record is reported on every bound row that supplies it. Fixture
    field: policy.ap2_mandates_extension."""
    policy = inputs.get("policy") if isinstance(inputs, dict) else None
    ext = policy.get("ap2_mandates_extension") if isinstance(policy, dict) else None
    if not isinstance(ext, dict):
        return None
    digest = ext.get("checkout_mandate_hash")
    receipt = ext.get("checkout_receipt") if isinstance(ext.get("checkout_receipt"), dict) else None
    view = {
        "delivered_at_completion": ext.get("delivered_at_completion") if isinstance(ext.get("delivered_at_completion"), bool) else None,
        "checkout_mandate_hash": digest if isinstance(digest, str) and digest else None,
        "graded_by": "ap2_mandates_extension",
    }
    if receipt is not None and isinstance(receipt.get("reference"), str):
        view["checkout_receipt_reference"] = receipt.get("reference")
    return view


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



# ---------------------------------------------------------------------------
# Scheme network.luca.spr.intent-nonce.1 (published by Luca, Apache-2.0)
# Spec: https://luca.network/ucp/schemes/spr-intent-nonce/
# Vectors: https://luca.network/ucp/schemes/spr-intent-nonce/vectors.json
#
# The upstream file is vendored byte for byte as
# interop/ucp-1311/luca-spr-intent-nonce-vectors.json. Its 19 cases (S01-S19)
# are graded with the scheme's own three results, not with the ucp-1311/0.1
# fixture verdicts, and they are not rows of interop/ucp-1311/vectors.json.
#
#   value = "0x" + SHA-256("luca.intent-nonce/1:" + intent payload hash + ":" + seq)
#
# reference_check: scheme is this scheme; value is 0x + 64 lower-case hex; the
#   record was produced; the company's key is supplied; the seal checks (payload
#   hash and Ed25519 signature over the RFC 8785 canonical JSON, SPR sections 1-3);
#   the seal names the company's key; the intent has SPR's core fields; seq is
#   given; the value equals the nonce for that seq.
# in_force_check (only when matched): completion time known; declared before
#   completion allowing 120 s (C1); not expired (C2); no earlier withdrawal sealed
#   by the company (C3); inside mandate dates where named (C9).
# coverage_check (only when matched): currency (C4), cap (C4), payee where the
#   intent names one and the order names one (C5).
# The checker never reads "expect".
# ---------------------------------------------------------------------------

LUCA_SCHEME = "network.luca.spr.intent-nonce.1"
DEFAULT_LUCA_VECTORS = os.path.join(ROOT, "interop", "ucp-1311", "luca-spr-intent-nonce-vectors.json")
LUCA_VALUE_RE = re.compile(r"^0x[0-9a-f]{64}$")
LUCA_CLOCK_SKEW_SECONDS = 120
LUCA_NOT_EVALUATED = "not_evaluated"
LUCA_INTENT_CORE_FIELDS = (
    "schema",
    "intent_id",
    "purpose",
    "declared_at",
    "expires_at",
    "max_amount_minor",
    "currency",
)


def _luca_instant(value):
    if not isinstance(value, str):
        return None
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed


def _luca_key_id(public_key):
    from cryptography.hazmat.primitives import serialization

    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    b64 = base64.b64encode(der).decode("ascii")
    return "ed25519:" + hashlib.sha256(b64.encode("ascii")).hexdigest()[:16]


def _luca_load_key(pem):
    if not isinstance(pem, str) or not pem.strip():
        return None
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key

        key = load_pem_public_key(pem.encode("ascii"))
    except Exception:
        return None
    return key if isinstance(key, Ed25519PublicKey) else None


def _luca_seal_state(sealed, key):
    """'ok', 'hash_mismatch', 'bad_signature' or 'unknown_algorithm' for one sealed object."""
    if not isinstance(sealed, dict) or not isinstance(sealed.get("payload"), dict):
        return "hash_mismatch"
    seal = sealed.get("seal")
    if not isinstance(seal, dict):
        return "bad_signature"
    try:
        canonical = jcs_bytes(sealed["payload"])
    except (TypeError, ValueError):
        return "hash_mismatch"
    digest = sha256_hex(canonical)
    if seal.get("payload_sha256") != digest:
        return "hash_mismatch"
    algorithm = seal.get("algorithm", "ed25519")
    if algorithm == "ed25519":
        message = canonical
    elif algorithm == "ed25519-digest":
        message = ("luca.seal/1:" + digest).encode("utf-8")
    else:
        return "unknown_algorithm"
    try:
        signature = base64.b64decode(seal.get("signature"), validate=True)
        key.verify(signature, message)
    except Exception:
        return "bad_signature"
    return "ok"


def _luca_intent_core_ok(payload):
    if not isinstance(payload, dict):
        return False
    for field in LUCA_INTENT_CORE_FIELDS:
        if field not in payload:
            return False
    schema = payload.get("schema")
    if not isinstance(schema, str) or not schema.startswith("luca.intent/"):
        return False
    if not isinstance(payload.get("intent_id"), str) or not payload["intent_id"]:
        return False
    if not isinstance(payload.get("purpose"), str):
        return False
    if _luca_instant(payload.get("declared_at")) is None or _luca_instant(payload.get("expires_at")) is None:
        return False
    cap = payload.get("max_amount_minor")
    if cap is not None and (not isinstance(cap, int) or isinstance(cap, bool) or cap <= 0):
        return False
    currency = payload.get("currency")
    if currency is not None and not isinstance(currency, str):
        return False
    return True


def _luca_nonce(payload_hash, seq):
    return "0x" + sha256_hex("luca.intent-nonce/1:" + payload_hash + ":" + str(seq))


def _luca_reference_check(reference, evidence):
    """Returns (reference_check, context). context is set only when matched."""
    reference = reference if isinstance(reference, dict) else {}
    if reference.get("scheme") != LUCA_SCHEME:
        return "scheme_not_this", None
    value = reference.get("value")
    if not isinstance(value, str) or not LUCA_VALUE_RE.match(value):
        return "malformed", None
    if not isinstance(evidence, dict) or not isinstance(evidence.get("intent"), dict):
        return "record_not_produced", None
    key = _luca_load_key(evidence.get("key_pem"))
    if key is None:
        return "key_unavailable", None
    intent = evidence["intent"]
    seal = intent.get("seal") if isinstance(intent.get("seal"), dict) else {}
    state = _luca_seal_state(intent, key)
    if state == "hash_mismatch":
        return "seal_invalid", None
    if seal.get("key_id") != _luca_key_id(key):
        return "not_the_companys_key", None
    if state != "ok":
        return "seal_invalid", None
    payload = intent.get("payload")
    if not _luca_intent_core_ok(payload):
        return "intent_invalid", None
    seq = evidence.get("seq")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        return "seq_missing", None
    if value != _luca_nonce(seal.get("payload_sha256"), seq):
        return "mismatch", None
    return "matched", {"payload": payload, "key": key, "key_id": _luca_key_id(key), "payload_sha256": seal.get("payload_sha256")}


def _luca_company_withdrawal_times(evidence, context):
    times = []
    withdrawals = evidence.get("withdrawals")
    if not isinstance(withdrawals, list):
        return times
    payload = context["payload"]
    for item in withdrawals:
        if not isinstance(item, dict):
            continue
        seal = item.get("seal") if isinstance(item.get("seal"), dict) else {}
        # Only a withdrawal sealed by the company counts (S15).
        if seal.get("key_id") != context["key_id"]:
            continue
        if _luca_seal_state(item, context["key"]) != "ok":
            continue
        wp = item.get("payload") if isinstance(item.get("payload"), dict) else {}
        if wp.get("intent_id") != payload.get("intent_id"):
            continue
        if wp.get("intent_payload_sha256") not in (None, context["payload_sha256"]):
            continue
        when = _luca_instant(wp.get("cancelled_at"))
        if when is not None:
            times.append(when)
    return times


def _luca_in_force_check(evidence, order, context):
    from datetime import timedelta

    completed = _luca_instant(order.get("completed_at"))
    if completed is None:
        return "unresolved"
    payload = context["payload"]
    declared = _luca_instant(payload.get("declared_at"))
    expires = _luca_instant(payload.get("expires_at"))
    if completed + timedelta(seconds=LUCA_CLOCK_SKEW_SECONDS) < declared:
        return "not_yet_declared"
    if completed > expires:
        return "expired"
    for when in _luca_company_withdrawal_times(evidence, context):
        if when <= completed:
            return "withdrawn"
    mandate = payload.get("mandate")
    if isinstance(mandate, dict):
        start = _luca_instant(mandate.get("valid_from")) if mandate.get("valid_from") is not None else None
        end = _luca_instant(mandate.get("valid_until")) if mandate.get("valid_until") is not None else None
        if (start is not None and completed < start) or (end is not None and completed > end):
            return "outside_mandate_period"
    return "in_force"


def _luca_payee_text(payee):
    if isinstance(payee, dict) and isinstance(payee.get("scheme"), str) and isinstance(payee.get("value"), str):
        return payee["scheme"] + ":" + payee["value"]
    if isinstance(payee, str):
        return payee
    return None


def _luca_coverage_check(order, context):
    payload = context["payload"]
    amount = order.get("amount_minor")
    currency = order.get("currency")
    if not isinstance(amount, int) or isinstance(amount, bool) or not isinstance(currency, str):
        return "unresolved"
    intent_currency = payload.get("currency")
    if isinstance(intent_currency, str) and currency != intent_currency:
        return "currency_differs"
    cap = payload.get("max_amount_minor")
    if isinstance(cap, int) and not isinstance(cap, bool) and amount > cap:
        return "over_cap"
    intent_payee = _luca_payee_text(payload.get("payee"))
    order_payee = _luca_payee_text(order.get("payee"))
    # S19: the order names no payee and coverage is still within_limits.
    if intent_payee is not None and order_payee is not None and intent_payee.casefold() != order_payee.casefold():
        return "payee_differs"
    return "within_limits"


def evaluate_luca_vector(vector):
    """Grade one network.luca.spr.intent-nonce.1 vector from id and input only. Never reads expect."""
    vector = vector if isinstance(vector, dict) else {}
    inp = vector.get("input") if isinstance(vector.get("input"), dict) else {}
    evidence = inp.get("evidence")
    order = inp.get("order") if isinstance(inp.get("order"), dict) else {}
    reference_check, context = _luca_reference_check(inp.get("reference"), evidence)
    if reference_check != "matched":
        in_force_check = LUCA_NOT_EVALUATED
        coverage_check = LUCA_NOT_EVALUATED
    else:
        in_force_check = _luca_in_force_check(evidence, order, context)
        coverage_check = _luca_coverage_check(order, context)
    return {
        "id": vector.get("id"),
        "reference_check": reference_check,
        "in_force_check": in_force_check,
        "coverage_check": coverage_check,
    }


def compare_luca_vector(got, expect):
    if not isinstance(expect, dict):
        return ["expect missing"]
    return [
        "%s: got %r expected %r" % (key, got.get(key), expect.get(key))
        for key in ("reference_check", "in_force_check", "coverage_check")
        if got.get(key) != expect.get(key)
    ]


def run_luca_vectors(path=DEFAULT_LUCA_VECTORS):
    bundle = load_json(path)
    vectors = bundle.get("vectors") if isinstance(bundle.get("vectors"), list) else []
    results = [evaluate_luca_vector(v) for v in vectors]
    expect_by_id = {v.get("id"): v.get("expect") for v in vectors if isinstance(v, dict)}
    failures = []
    for got in results:
        mismatches = compare_luca_vector(got, expect_by_id.get(got.get("id")))
        if mismatches:
            failures.append((got.get("id"), mismatches, got))
    return bundle, results, failures


def format_luca_table(results, failures):
    failed_ids = {f[0] for f in failures}
    lines = [
        "# scheme: " + LUCA_SCHEME,
        "\t".join(["id", "reference_check", "in_force_check", "coverage_check", "match"]),
    ]
    for got in results:
        lines.append(
            "\t".join(
                [
                    str(got.get("id")),
                    got["reference_check"],
                    got["in_force_check"],
                    got["coverage_check"],
                    "FAIL" if got.get("id") in failed_ids else "ok",
                ]
            )
        )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Scheme network.luca.ap2.checkout-mandate.1
# Spec: https://luca.network/ucp/schemes/ap2-checkout-mandate/
# Vectors: https://luca.network/ucp/schemes/ap2-checkout-mandate/vectors.json
#
# The checker reads id and input only. Selection uses:
#   presentation.rsplit("~~", 1)[-1].split("~", 1)[0]
# ---------------------------------------------------------------------------

LUCA_AP2_NE = "not_evaluated"


def _b64d(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _jwk_public(jwk):
    x = int.from_bytes(_b64d(jwk["x"]), "big")
    y = int.from_bytes(_b64d(jwk["y"]), "big")
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()


def _verify_es256(jwk, token):
    header_b64, payload_b64, sig_b64 = token.split(".")
    sig = _b64d(sig_b64)
    if len(sig) != 64:
        raise ValueError("signature length")
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    _jwk_public(jwk).verify(der, (header_b64 + "." + payload_b64).encode("ascii"), ec.ECDSA(hashes.SHA256()))
    return json.loads(_b64d(payload_b64))


def _parse_disclosures(parts):
    found = []
    for item in parts:
        if item == "":
            continue
        found.append((item, b64url_nopad(hashlib.sha256(item.encode("ascii")).digest()), json.loads(_b64d(item))))
    return found


def _resolve_sd(payload, disclosures):
    by_digest = {digest: decoded for _raw, digest, decoded in disclosures}
    claims = dict(payload)
    resolved = []
    for item in claims.get("delegate_payload") or []:
        if isinstance(item, dict) and set(item) == {"..."}:
            decoded = by_digest.get(item["..."])
            if decoded is None:
                raise ValueError("missing delegate disclosure")
            if isinstance(decoded, list) and len(decoded) == 2:
                resolved.append(decoded[1])
            elif isinstance(decoded, list) and len(decoded) == 3:
                resolved.append({decoded[1]: decoded[2]})
            else:
                raise ValueError("delegate disclosure")
        else:
            resolved.append(item)
    if "delegate_payload" in claims:
        claims["_resolved_delegates"] = resolved
    for digest in list(claims.get("_sd") or []):
        decoded = by_digest.get(digest)
        if decoded is None:
            continue
        if not (isinstance(decoded, list) and len(decoded) == 3):
            raise ValueError("sd disclosure")
        claims[decoded[1]] = decoded[2]
    return claims


def _find_vct(claims, vct):
    for item in claims.get("_resolved_delegates") or []:
        if isinstance(item, dict) and item.get("vct") == vct:
            return item
    if claims.get("vct") == vct:
        return claims
    return None


def verify_luca_ap2_presentation(inp, current_time=None, check_time=False):
    pres = inp["presentation"]
    hops = pres.split("~~")
    if len(hops) < 2:
        raise ValueError("chain")
    open_hop = hops[0]
    open_parts = open_hop.split("~")
    open_payload = _verify_es256(inp["user_public_jwk"], open_parts[0])
    open_disclosures = _parse_disclosures(open_parts[1:])
    open_claims = _resolve_sd(open_payload, open_disclosures)
    open_mandate = _find_vct(open_claims, "mandate.checkout.open.1")
    if not isinstance(open_mandate, dict):
        raise ValueError("open mandate")
    agent = (open_mandate.get("cnf") or {}).get("jwk")
    if not isinstance(agent, dict):
        raise ValueError("cnf")

    closed_hop = hops[-1]
    closed_parts = closed_hop.split("~")
    jwt_parts = [p for p in closed_parts if p and p.count(".") == 2]
    if not jwt_parts:
        raise ValueError("closed jwt")
    closed_payload = _verify_es256(agent, jwt_parts[0])
    disc_parts = [p for p in closed_parts[1:] if p and p.count(".") != 2]
    closed_disclosures = _parse_disclosures(disc_parts)
    closed_claims = _resolve_sd(closed_payload, closed_disclosures)
    if closed_payload.get("aud") != inp.get("expected_aud") or closed_payload.get("nonce") != inp.get("expected_nonce"):
        raise ValueError("aud/nonce")
    if "sd_hash" in closed_payload:
        if closed_payload.get("sd_hash") != b64url_nopad(hashlib.sha256((open_hop + "~").encode("ascii")).digest()):
            raise ValueError("sd_hash")
    elif "issuer_jwt_hash" in closed_payload:
        if closed_payload.get("issuer_jwt_hash") != b64url_nopad(hashlib.sha256(open_parts[0].encode("ascii")).digest()):
            raise ValueError("issuer_jwt_hash")
    else:
        raise ValueError("binding")

    closed_mandate = _find_vct(closed_claims, "mandate.checkout.1")
    if isinstance(closed_mandate, dict) and "_sd" in closed_mandate and "checkout_jwt" not in closed_mandate:
        closed_mandate = _resolve_sd(closed_mandate, closed_disclosures)
    if not isinstance(closed_mandate, dict):
        raise ValueError("closed mandate")
    checkout_jwt = closed_mandate.get("checkout_jwt") or closed_claims.get("checkout_jwt")
    checkout_hash = closed_mandate.get("checkout_hash") or closed_claims.get("checkout_hash")
    if not isinstance(checkout_jwt, str):
        raise ValueError("checkout_jwt missing")
    checkout = _verify_es256(inp["merchant_public_jwk"], checkout_jwt)
    if checkout_hash != b64url_nopad(hashlib.sha256(checkout_jwt.encode("ascii")).digest()):
        raise ValueError("checkout_hash")

    if check_time:
        if not isinstance(current_time, int) or isinstance(current_time, bool):
            raise ValueError("no time")
        exp = open_mandate.get("exp")
        iat_open = open_mandate.get("iat")
        iat_closed = closed_payload.get("iat")
        if isinstance(exp, int) and current_time > exp:
            raise ValueError("expired")
        if isinstance(iat_open, int) and current_time < iat_open:
            raise ValueError("not_yet_valid")
        if isinstance(iat_closed, int) and current_time < iat_closed:
            raise ValueError("not_yet_valid")
    return {"open": open_mandate, "closed": closed_mandate, "checkout": checkout, "open_hop": open_hop}


def _luca_ap2_coverage(parsed, order, presentation):
    checkout = parsed["checkout"]
    total = next((t.get("amount") for t in checkout.get("totals") or [] if isinstance(t, dict) and t.get("type") == "total"), None)
    if (order.get("checkout_id"), order.get("total"), order.get("currency")) != (
        checkout.get("id"),
        total,
        checkout.get("currency"),
    ):
        return "order_differs"
    merchant = checkout.get("merchant") if isinstance(checkout.get("merchant"), dict) else {}
    disc = {}
    for part in parsed["open_hop"].split("~")[1:]:
        if part:
            disc[b64url_nopad(hashlib.sha256(part.encode("ascii")).digest())] = json.loads(_b64d(part))
    for constraint in parsed["open"].get("constraints") or []:
        if not isinstance(constraint, dict) or constraint.get("type") != "checkout.allowed_merchants":
            continue
        ids = []
        for item in constraint.get("allowed") or []:
            resolved = item
            if isinstance(item, dict) and set(item) == {"..."}:
                decoded = disc.get(item["..."])
                if isinstance(decoded, list) and len(decoded) == 2:
                    resolved = decoded[1]
                elif isinstance(decoded, list) and len(decoded) == 3:
                    resolved = decoded[2]
            if isinstance(resolved, dict) and "id" in resolved:
                ids.append(resolved["id"])
        if ids and merchant.get("id") not in ids:
            return "outside_constraints"
    return "within_mandate"


def evaluate_luca_ap2_selection(case):
    """Select the closed issuer-signed JWT. Never reads expect."""
    presentation = case.get("input") if isinstance(case, dict) else None
    return {"id": case.get("id") if isinstance(case, dict) else None, "closed_jwt": closed_jwt_from_presentation(presentation)}


def evaluate_luca_ap2_case(case):
    """Grade one published verification case. Never reads expect."""
    inp = case.get("input") if isinstance(case, dict) and isinstance(case.get("input"), dict) else {}
    ref = inp.get("intent_reference") if isinstance(inp.get("intent_reference"), dict) else {}
    if ref.get("scheme") != LUCA_AP2_SCHEME:
        result = {"reference_check": "scheme_not_this", "in_force_check": LUCA_AP2_NE, "coverage_check": LUCA_AP2_NE}
    elif not isinstance(ref.get("value"), str) or not LUCA_AP2_VALUE_RE.fullmatch(ref.get("value")):
        result = {"reference_check": "malformed", "in_force_check": LUCA_AP2_NE, "coverage_check": LUCA_AP2_NE}
    elif not inp.get("presentation"):
        result = {"reference_check": "record_not_produced", "in_force_check": LUCA_AP2_NE, "coverage_check": LUCA_AP2_NE}
    else:
        try:
            parsed = verify_luca_ap2_presentation(inp, check_time=False)
        except (InvalidSignature, ValueError, KeyError, TypeError, json.JSONDecodeError):
            result = {"reference_check": "mandate_invalid", "in_force_check": LUCA_AP2_NE, "coverage_check": LUCA_AP2_NE}
        else:
            value = ref.get("value")
            presentation = inp["presentation"]
            if value != ap2_checkout_receipt_reference(presentation):
                rc = "earlier_form" if value == earlier_form_reference(presentation) else "mismatch"
                result = {"reference_check": rc, "in_force_check": LUCA_AP2_NE, "coverage_check": LUCA_AP2_NE}
            else:
                order = inp.get("order") if isinstance(inp.get("order"), dict) else {}
                done = order.get("completed_at")
                if done is None:
                    in_force = "unresolved"
                else:
                    try:
                        verify_luca_ap2_presentation(inp, current_time=done, check_time=True)
                        in_force = "in_force"
                    except ValueError as exc:
                        in_force = "expired" if "expired" in str(exc) else "not_yet_valid"
                    except (InvalidSignature, KeyError, TypeError, json.JSONDecodeError):
                        in_force = "unresolved"
                result = {
                    "reference_check": "matched",
                    "in_force_check": in_force,
                    "coverage_check": _luca_ap2_coverage(parsed, order, presentation),
                }
    result["id"] = case.get("id") if isinstance(case, dict) else None
    return result


def run_luca_ap2_vectors(path=DEFAULT_LUCA_AP2_VECTORS):
    bundle = load_json(path)
    selection = bundle.get("selection") if isinstance(bundle.get("selection"), list) else []
    cases = bundle.get("cases") if isinstance(bundle.get("cases"), list) else []
    results = []
    failures = []
    for case in selection:
        got = evaluate_luca_ap2_selection(case)
        expect = case.get("expect") if isinstance(case, dict) else None
        results.append(got)
        if got.get("closed_jwt") != expect:
            failures.append((got.get("id"), ["closed_jwt: got %r expected %r" % (got.get("closed_jwt"), expect)], got))
    for case in cases:
        got = evaluate_luca_ap2_case(case)
        expect = case.get("expect") if isinstance(case, dict) else None
        results.append(got)
        if not isinstance(expect, dict):
            failures.append((got.get("id"), ["expect missing"], got))
            continue
        mismatches = [
            "%s: got %r expected %r" % (key, got.get(key), expect.get(key))
            for key in ("reference_check", "in_force_check", "coverage_check")
            if got.get(key) != expect.get(key)
        ]
        if mismatches:
            failures.append((got.get("id"), mismatches, got))
    return bundle, results, failures


def format_luca_ap2_table(results, failures):
    failed_ids = {f[0] for f in failures}
    lines = [
        "# scheme: " + LUCA_AP2_SCHEME,
        "\t".join(["id", "reference_check", "in_force_check", "coverage_check", "match"]),
    ]
    for got in results:
        if "closed_jwt" in got:
            lines.append("\t".join([str(got.get("id")), "selection", "", "", "FAIL" if got.get("id") in failed_ids else "ok"]))
        else:
            lines.append(
                "\t".join(
                    [
                        str(got.get("id")),
                        str(got.get("reference_check")),
                        str(got.get("in_force_check")),
                        str(got.get("coverage_check")),
                        "FAIL" if got.get("id") in failed_ids else "ok",
                    ]
                )
            )
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Evaluate ucp-1311/0.1 offline intent-reference vectors")
    parser.add_argument("--vectors", default=DEFAULT_VECTORS)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--table", action="store_true")
    parser.add_argument("--luca-vectors", default=DEFAULT_LUCA_VECTORS)
    parser.add_argument("--luca-ap2-vectors", default=DEFAULT_LUCA_AP2_VECTORS)
    parser.add_argument(
        "--luca-only",
        action="store_true",
        help="evaluate only the 19 network.luca.spr.intent-nonce.1 vectors (S01-S19)",
    )
    parser.add_argument(
        "--luca-ap2-only",
        action="store_true",
        help="evaluate only the 22 network.luca.ap2.checkout-mandate.1 vectors",
    )
    parser.add_argument(
        "--no-luca",
        action="store_true",
        help="evaluate only the ucp-1311/0.1 fixture rows",
    )
    args = parser.parse_args(argv)
    as_json = args.json or not args.table

    luca_results, luca_failures = [], []
    run_luca = not args.no_luca and not args.luca_ap2_only and (
        args.luca_only
        or os.path.abspath(args.vectors) == os.path.abspath(DEFAULT_VECTORS)
        or args.luca_vectors != DEFAULT_LUCA_VECTORS
    )
    if run_luca:
        _lb, luca_results, luca_failures = run_luca_vectors(args.luca_vectors)
    luca_passed = len(luca_results) - len(luca_failures)

    luca_ap2_results, luca_ap2_failures = [], []
    run_luca_ap2 = not args.no_luca and not args.luca_only and (
        args.luca_ap2_only
        or os.path.abspath(args.vectors) == os.path.abspath(DEFAULT_VECTORS)
        or args.luca_ap2_vectors != DEFAULT_LUCA_AP2_VECTORS
    )
    if run_luca_ap2:
        _ab, luca_ap2_results, luca_ap2_failures = run_luca_ap2_vectors(args.luca_ap2_vectors)
    luca_ap2_passed = len(luca_ap2_results) - len(luca_ap2_failures)

    if args.luca_ap2_only:
        if as_json:
            print(json.dumps({
                "scheme": LUCA_AP2_SCHEME,
                "vectors": luca_ap2_results,
                "passed": luca_ap2_passed,
                "failed": len(luca_ap2_failures),
                "count": len(luca_ap2_results),
            }, indent=2))
        if args.table:
            print(format_luca_ap2_table(luca_ap2_results, luca_ap2_failures))
            print("# luca ap2 passed: %d/%d" % (luca_ap2_passed, len(luca_ap2_results)))
        for row_id, mismatches, _got in luca_ap2_failures:
            print("FAIL " + str(row_id) + ": " + "; ".join(mismatches), file=sys.stderr)
        return 1 if luca_ap2_failures else 0

    if args.luca_only:
        if as_json:
            print(json.dumps({
                "scheme": LUCA_SCHEME,
                "vectors": luca_results,
                "passed": luca_passed,
                "failed": len(luca_failures),
                "count": len(luca_results),
            }, indent=2))
        if args.table:
            print(format_luca_table(luca_results, luca_failures))
            print("# luca passed: %d/%d" % (luca_passed, len(luca_results)))
        for row_id, mismatches, _got in luca_failures:
            print("FAIL " + str(row_id) + ": " + "; ".join(mismatches), file=sys.stderr)
        return 1 if luca_failures else 0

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
    if run_luca:
        payload["luca"] = {
            "scheme": LUCA_SCHEME,
            "vectors": luca_results,
            "passed": luca_passed,
            "failed": len(luca_failures),
            "count": len(luca_results),
        }
    if run_luca_ap2:
        payload["luca_ap2"] = {
            "scheme": LUCA_AP2_SCHEME,
            "vectors": luca_ap2_results,
            "passed": luca_ap2_passed,
            "failed": len(luca_ap2_failures),
            "count": len(luca_ap2_results),
        }
    if run_luca or run_luca_ap2:
        payload["total_passed"] = payload["passed"] + luca_passed + luca_ap2_passed
        payload["total_count"] = payload["count"] + len(luca_results) + len(luca_ap2_results)
    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    if args.table:
        print(format_table(results))
        print("# passed: %d/%d" % (payload["passed"], payload["count"]))
        if run_luca:
            print()
            print(format_luca_table(luca_results, luca_failures))
            print("# luca passed: %d/%d" % (luca_passed, len(luca_results)))
        if run_luca_ap2:
            print()
            print(format_luca_ap2_table(luca_ap2_results, luca_ap2_failures))
            print("# luca ap2 passed: %d/%d" % (luca_ap2_passed, len(luca_ap2_results)))
        if run_luca or run_luca_ap2:
            print("# total passed: %d/%d" % (payload["total_passed"], payload["total_count"]))
    if failures or luca_failures or luca_ap2_failures:
        for row_id, mismatches, _got in failures:
            print("FAIL " + str(row_id) + ": " + "; ".join(mismatches), file=sys.stderr)
        for row_id, mismatches, _got in luca_failures:
            print("FAIL " + str(row_id) + ": " + "; ".join(mismatches), file=sys.stderr)
        for row_id, mismatches, _got in luca_ap2_failures:
            print("FAIL " + str(row_id) + ": " + "; ".join(mismatches), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
