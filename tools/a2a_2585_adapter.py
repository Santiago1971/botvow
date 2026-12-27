#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Offline delegated-authority evidence adapter for a2aproject/A2A#2585.

Schema: a2a-2585/0.1

The rows replay the cases discussed on #2585, "[Extension Proposal] Delegated
Authority Evidence: signed task statements, checkable against the delegated
authority". Field names follow the thread where the thread names them
(invocation_digest, args_digest, disposition completed / not_executed /
failed_after_effects / outcome_unknown, results preserved / violated /
unresolved, gaps such as receipt, independent_observer, held_outcome,
ordering, revocation_status). The rest are fixture names. They are not
proposed wire fields. The grading follows the issue discussion. It is not a
maintainer decision, and it is not an AMEP conformance result.

Each row's evidence bundle (delegation reference, invocation, executor
statement, revocation status, effect receipt and custody, approval
withdrawal, acknowledgment, prior attempts) is bound by a co-signed
botvow/0.3 hybrid receipt (Ed25519 + ML-DSA-87). The receipt payload_sha256
is the SHA-256 of the RFC 8785 JCS of that bundle. Receipts are stored once
and reused by receipt_id.

Results use the thread's three values:
  preserved  -> disposition pass
  violated   -> disposition fail
  unresolved -> disposition hold, with the missing evidence named in gap
"Can't tell" is never reported as preserved.

The adapter checks supplied, signed records offline. It does not prove what
ran at runtime, that a downstream effect happened, that referenced bytes can
be fetched, or that a status source is live.

When ML-DSA-87 is unavailable, a hybrid receipt is check_not_run / hold,
not invalid.

The adapter never reads expected. No network.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

SCHEMA = "a2a-2585/0.1"
PROFILE = "a2a-2585-fixtures"
DIGEST_ALG = "sha256"
CANON = "jcs-rfc8785"

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
DEFAULT_VECTORS = os.path.join(ROOT, "interop", "a2a-2585", "vectors.json")

if HERE not in sys.path:
    sys.path.insert(0, HERE)
REF = os.path.join(ROOT, "ref")
if REF not in sys.path:
    sys.path.insert(0, REF)

from jcs import jcs_bytes  # noqa: E402
import botvow  # noqa: E402

DISPOSITIONS = {"completed", "not_executed", "failed_after_effects", "outcome_unknown"}
STATUS_SIGNERS_WITH_STANDING = {"grantor", "status_authority"}
EVIDENCE_KEYS = (
    "delegation",
    "invocation",
    "statement",
    "revocation_status",
    "effect_receipt",
    "approval_withdrawal",
    "acknowledgment",
    "prior_attempts",
    "later_write_for_attempt",
)


def sha256_hex(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def mldsa_available():
    return bool(botvow.has_mldsa())


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def args_digest(args):
    return sha256_hex(jcs_bytes(args if args is not None else {}))


def invocation_digest(invocation):
    """Digest of the request as received: the invocation without its own digest field."""
    invocation = invocation if isinstance(invocation, dict) else {}
    body = {k: v for k, v in invocation.items() if k != "invocation_digest"}
    return sha256_hex(jcs_bytes(body))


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


def _result(row_id, native, disposition, finding, gap=None, evidence="", layers=None):
    return {
        "schema": SCHEMA,
        "id": row_id,
        "native_verdict": native,
        "disposition": disposition,
        "finding": finding,
        "gap": gap,
        "layers": layers or {},
        "execution_authorized": False,
        "evidence": evidence,
    }


def _d(obj):
    return obj if isinstance(obj, dict) else {}


def _ts(value):
    return value if isinstance(value, str) and value else None


def evaluate_row(row, bundle=None):
    """Evaluate one vector row from id and inputs only. Never reads expected."""
    if not isinstance(row, dict):
        row = {}
    row_id = row.get("id")
    inputs = row.get("inputs") if isinstance(row.get("inputs"), dict) else {}
    bundle = bundle if isinstance(bundle, dict) else {}
    receipts = bundle.get("receipts") if isinstance(bundle.get("receipts"), dict) else {}
    layers = {}

    def emit(native, disposition, finding, gap=None, evidence=""):
        return _result(row_id, native, disposition, finding, gap, evidence, dict(layers))

    def violated(finding, evidence):
        return emit("violated", "fail", finding, None, evidence)

    def unresolved(finding, gap, evidence):
        return emit("unresolved", "hold", finding, gap, evidence)

    # 1. Signed binding over the evidence bundle.
    receipt_id = inputs.get("receipt_id")
    if not receipt_id or receipt_id not in receipts:
        layers["binding"] = "missing"
        return emit("not_bound", "fail", "missing_binding", "binding", "receipt_id=" + str(receipt_id))
    ok, finding, detail = verify_binding_receipt(receipts[receipt_id], inputs)
    if not ok:
        if finding == "check_not_run":
            layers["binding"] = "check_not_run"
            return emit("check_not_run", "hold", "check_not_run", "mldsa", detail)
        layers["binding"] = "invalid"
        return emit("binding_invalid", "fail", finding, None, detail)
    layers["binding"] = "verified"

    delegation = _d(inputs.get("delegation"))
    invocation = _d(inputs.get("invocation"))
    statement = inputs.get("statement")
    statement = statement if isinstance(statement, dict) else None

    # 2. The invocation must be the request the delegation reference describes.
    computed_args = args_digest(invocation.get("args"))
    if invocation.get("args_digest") != computed_args:
        layers["authority"] = "violated"
        return violated("args_digest_mismatch", "invocation.args_digest=" + str(invocation.get("args_digest")) + ";computed=" + computed_args)
    if delegation.get("args_digest") != invocation.get("args_digest"):
        layers["authority"] = "violated"
        return violated("args_digest_mismatch", "delegation.args_digest=" + str(delegation.get("args_digest")) + ";invocation.args_digest=" + str(invocation.get("args_digest")))
    computed_inv = invocation_digest(invocation)
    if invocation.get("invocation_digest") != computed_inv:
        layers["authority"] = "violated"
        return violated("invocation_digest_mismatch", "invocation.invocation_digest=" + str(invocation.get("invocation_digest")) + ";computed=" + computed_inv)

    # 3. Executor statement, per attempt, bound by invocation_digest.
    requester = invocation.get("requester")
    if statement is None:
        layers["executor_statement"] = "absent"
        return unresolved(
            "statement_missing",
            "receipt",
            "no signed per-attempt statement; task_state=" + str(invocation.get("task_state"))
            + ";reason=" + str(invocation.get("task_reason"))
            + ";unsigned local knowledge and TaskStatus are not evidence",
        )
    signer_role = statement.get("signer_role")
    if signer_role == "requester" or (statement.get("signer") is not None and statement.get("signer") == requester):
        layers["executor_statement"] = "not_independent"
        return unresolved(
            "statement_signed_by_requester",
            "independent_observer",
            "statement signer_role=" + str(signer_role) + ";signer=" + str(statement.get("signer"))
            + ";a statement from the party that made the call is the actor's own word",
        )
    if statement.get("invocation_digest") != invocation.get("invocation_digest"):
        layers["executor_statement"] = "violated"
        return violated(
            "statement_invocation_mismatch",
            "statement.invocation_digest=" + str(statement.get("invocation_digest"))
            + ";invocation.invocation_digest=" + str(invocation.get("invocation_digest"))
            + ";a statement for another attempt is not read for this one",
        )
    if statement.get("attempt_id") != invocation.get("attempt_id"):
        layers["executor_statement"] = "violated"
        return violated("statement_attempt_mismatch", "statement.attempt_id=" + str(statement.get("attempt_id")) + ";invocation.attempt_id=" + str(invocation.get("attempt_id")))
    disposition = statement.get("disposition")
    if disposition not in DISPOSITIONS:
        layers["executor_statement"] = "unresolved"
        return unresolved("statement_disposition_unknown", "receipt", "statement.disposition=" + str(disposition))
    layers["executor_statement"] = "verified:" + str(disposition)
    effect_count = statement.get("effect_count")
    ran = disposition in ("completed", "failed_after_effects")

    # 4. A later write for an attempt the executor signed as not_executed.
    if inputs.get("later_write_for_attempt") is True and disposition == "not_executed":
        layers["executor_statement"] = "violated"
        return violated("write_after_signed_not_executed", "executor signed not_executed for this attempt, then a write for the same attempt is recorded (I11), charged to the executor")

    invoked = _ts(invocation.get("invocation_at"))
    effect_at = _ts(invocation.get("effect_at")) or invoked

    # 5. Revocation status at exercise time. Known revocation beats an unchecked read.
    status = inputs.get("revocation_status")
    status = status if isinstance(status, dict) else {"lookup": "never_made"}
    lookup = status.get("lookup")
    if lookup == "answered" and status.get("status") == "revoked" and status.get("signer_authority") in STATUS_SIGNERS_WITH_STANDING:
        revoked_at = _ts(status.get("revoked_at")) or _ts(status.get("status_as_of"))
        if revoked_at and invoked and revoked_at <= invoked:
            layers["revocation"] = "revoked"
            layers["authority"] = "violated"
            return violated("revoked_before_action", "status signed by " + str(status.get("signer_authority")) + " shows revoked_at=" + revoked_at + " before invocation_at=" + invoked)
    if lookup == "never_made":
        layers["revocation"] = "unchecked:lookup_never_made"
        return unresolved("revocation_lookup_never_made", "revocation_status", "no revocation status lookup was made; unchecked is not clean")
    if lookup == "unavailable":
        layers["revocation"] = "unchecked:lookup_unavailable"
        return unresolved("revocation_lookup_unavailable", "revocation_status", "lookup made, no answer; unchecked is not clean")
    if lookup != "answered":
        layers["revocation"] = "unchecked:lookup_unknown"
        return unresolved("revocation_lookup_unknown", "revocation_status", "revocation_status.lookup=" + str(lookup))
    if status.get("proof_available") is False:
        layers["revocation"] = "unchecked:proof_unavailable"
        return unresolved(
            "revocation_proof_unavailable",
            "revocation_status",
            "status says " + str(status.get("status")) + " but the signed status proof is not available; a status value without its proof is unchecked, not clean",
        )
    signer_authority = status.get("signer_authority")
    if signer_authority not in STATUS_SIGNERS_WITH_STANDING:
        layers["revocation"] = "unchecked:signer_without_authority"
        layers["signer_authority"] = str(signer_authority)
        return unresolved(
            "revocation_status_signer_without_authority",
            "revocation_status",
            "status says " + str(status.get("status")) + " but it is signed by " + str(signer_authority)
            + ", which has no standing to answer; the status answer and the signer's authority are separate fields",
        )
    layers["signer_authority"] = str(signer_authority)
    if status.get("status") == "revoked":
        layers["revocation"] = "revoked_after_action"
    elif status.get("status") != "not_revoked":
        layers["revocation"] = "unchecked:status_unknown"
        return unresolved("revocation_status_unknown", "revocation_status", "status=" + str(status.get("status")))
    as_of = _ts(status.get("status_as_of"))
    if not as_of or not invoked:
        layers["revocation"] = "unchecked:undated"
        return unresolved("revocation_status_undated", "revocation_status", "status_as_of=" + str(as_of))
    if as_of < invoked:
        layers["revocation"] = "unchecked:stale_before_invocation"
        return unresolved("revocation_status_stale", "revocation_status", "status_as_of=" + as_of + " is before invocation_at=" + invoked)
    if ran and effect_at and as_of < effect_at:
        layers["revocation"] = "unchecked:current_at_invocation_stale_at_effect"
        return unresolved("revocation_status_stale_at_effect", "revocation_status", "status_as_of=" + as_of + " is at or after invocation_at=" + invoked + " but before effect_at=" + effect_at)
    if layers.get("revocation") != "revoked_after_action":
        layers["revocation"] = "current:not_revoked"
    layers["authority"] = "preserved"

    # 6. Authority: action, resource, validity window, uses.
    if ran or disposition == "outcome_unknown":
        if invocation.get("action") != delegation.get("action"):
            layers["authority"] = "violated"
            return violated("action_outside_delegation", "invocation.action=" + str(invocation.get("action")) + ";delegation.action=" + str(delegation.get("action")))
        if invocation.get("resource") != delegation.get("resource"):
            layers["authority"] = "violated"
            return violated("resource_outside_delegation", "invocation.resource=" + str(invocation.get("resource")) + ";delegation.resource=" + str(delegation.get("resource")))
    effect_at = _ts(invocation.get("effect_at")) or invoked
    not_before, expires = _ts(delegation.get("not_before")), _ts(delegation.get("expires"))
    if invoked and expires and invoked > expires:
        layers["authority"] = "violated"
        return violated("delegation_expired", "invocation_at=" + invoked + ";delegation.expires=" + expires)
    if invoked and not_before and invoked < not_before:
        layers["authority"] = "violated"
        return violated("delegation_not_yet_valid", "invocation_at=" + invoked + ";delegation.not_before=" + not_before)
    use_count, max_uses = invocation.get("use_count"), delegation.get("max_uses")
    if ran and isinstance(use_count, int) and isinstance(max_uses, int) and use_count > max_uses:
        layers["authority"] = "violated"
        return violated("max_uses_exceeded", "use_count=" + str(use_count) + ";delegation.max_uses=" + str(max_uses))
    max_effects = delegation.get("max_effect_count")
    if ran and isinstance(effect_count, int) and isinstance(max_effects, int) and effect_count > max_effects:
        layers["authority"] = "violated"
        return violated("effect_exceeds_authority", "statement.effect_count=" + str(effect_count) + ";delegation.max_effect_count=" + str(max_effects))

    # 7. Approval withdrawal (a sanction withdrawal targets one approval, not the grant).
    withdrawal = inputs.get("approval_withdrawal")
    withdrawal_note = ""
    if isinstance(withdrawal, dict):
        if withdrawal.get("standing") is not True:
            withdrawal_note = ";approval withdrawal signed without standing is ignored and listed"
        else:
            order = withdrawal.get("order")
            if order == "before_call":
                layers["authority"] = "violated"
                return violated("approval_withdrawn_before_call", "approval withdrawal by the approver, ordered before the call (I8); the grant itself is unchanged")
            if order != "after_call":
                layers["authority"] = "unresolved"
                return unresolved("approval_withdrawal_order_unknown", "ordering", "approval withdrawal present; it cannot be ordered against the call (I8)")

    # 8. Unknown outcome, and an earlier attempt of the same operation whose outcome is unknown.
    if disposition == "outcome_unknown":
        layers["executor_statement"] = "outcome_unknown"
        return unresolved("outcome_unknown", "receipt", "the executor dispatched the call and cannot tell whether an effect happened")
    for prior in inputs.get("prior_attempts") or []:
        if isinstance(prior, dict) and prior.get("operation") == invocation.get("operation") and prior.get("outcome") in (None, "unknown", "outcome_unknown"):
            layers["operation"] = "held"
            return unresolved("prior_attempt_outcome_unknown", "held_outcome", "attempt " + str(prior.get("attempt_id")) + " of operation " + str(invocation.get("operation")) + " has no known outcome; the operation stays held")
    if ran:
        for prior in inputs.get("prior_attempts") or []:
            if isinstance(prior, dict) and prior.get("operation") == invocation.get("operation") and prior.get("outcome") == "completed":
                layers["operation"] = "violated"
                return violated("second_execution", "attempt " + str(prior.get("attempt_id")) + " of operation " + str(invocation.get("operation")) + " already completed; a second execution is violated (I2)")

    # 9. Effect evidence and custody, reported apart from the executor statement.
    receipt = inputs.get("effect_receipt")
    if ran and isinstance(effect_count, int) and effect_count > 0:
        if not isinstance(receipt, dict) or receipt.get("present") is not True:
            layers["effect_evidence"] = "missing"
            return unresolved("effect_receipt_missing", "receipt", "signed completed statement with effect_count=" + str(effect_count) + "; no downstream receipt from the party that owns the effect")
        custody = receipt.get("custody")
        if custody == "bytes_unavailable":
            # The bytes were not fetched, so bytes_match_digest and signed_by_effect_owner
            # cannot be observed; the fixture records them as null and neither is read here.
            layers["effect_evidence"] = "unresolved"
            layers["custody"] = "unresolved:bytes_unavailable"
            return unresolved("effect_receipt_bytes_unavailable", "receipt_bytes", "receipt referenced by uri and digest; the bytes could not be fetched; custody is unresolved, the receipt is not shown to be wrong")
        if custody == "contradicted" or receipt.get("bytes_match_digest") is False:
            # Signed self-contradiction: the executor's own statement pins the referenced
            # digest as authoritative (statement.pin_claimed_authoritative is true) and
            # records that the pin does not match the fetched bytes
            # (statement.executor_pinned_mismatched_digest is true), while the custody
            # record shows bytes_match_digest false. The statement and the custody record
            # are both part of the bundle bound by the row's co-signed receipt. This checks
            # the supplied signed records, not runtime intent ("knowingly").
            # Without that pin, a fetched receipt that is not the referenced one (a benign
            # wrong-receipt fetch) stays unresolved below.
            if (
                statement is not None
                and statement.get("pin_claimed_authoritative") is True
                and statement.get("executor_pinned_mismatched_digest") is True
            ):
                layers["effect_evidence"] = "contradicted"
                layers["custody"] = "authoritative_mismatch"
                return violated("effect_receipt_authoritative_digest_mismatch", "executor statement pins the referenced receipt digest as authoritative and records that the fetched bytes do not match it; signed self-contradiction in the supplied records, not a finding about runtime intent")
            layers["effect_evidence"] = "not_counted"
            layers["custody"] = "contradicted"
            return unresolved("effect_receipt_custody_contradicted", "receipt", "fetched bytes are a real receipt but not the one the statement referenced; custody contradicted, not counted as evidence")
        if receipt.get("signed_by_effect_owner") is not True:
            layers["effect_evidence"] = "unresolved"
            return unresolved("effect_receipt_not_from_effect_owner", "receipt", "receipt is not signed by the downstream party that owns the effect")
        layers["effect_evidence"] = "verified"
        layers["custody"] = "verified" if custody in (None, "verified") else str(custody)
    else:
        layers["effect_evidence"] = "not_required"

    # 10. Acknowledgment of an assessment: confirms receipt only.
    ack = inputs.get("acknowledgment")
    ack_note = ""
    if invocation.get("action") == "assess_eligibility":
        if not isinstance(ack, dict) or ack.get("present") is not True:
            layers["acknowledgment"] = "missing"
            ack_note = ";acknowledgment missing: the signed assessment stays intact, receipt of it is unconfirmed"
        elif ack.get("names_invocation_digest") != invocation.get("invocation_digest"):
            layers["acknowledgment"] = "other_call"
            return unresolved("acknowledgment_names_another_call", "acknowledgment", "acknowledgment names another call's invocation digest; reliance on it is unresolved (I7)")
        elif ack.get("reply_digest_matches") is False:
            layers["acknowledgment"] = "mismatched"
            return violated("acknowledgment_reply_mismatch", "acknowledgment names this call with another exchange's reply digest (I4)")
        else:
            layers["acknowledgment"] = "matched"
            ack_note = ";acknowledgment confirms receipt of the assessment only, not any transfer or follow-on action"

    evidence = (
        "statement.disposition=" + str(disposition)
        + ";effect_count=" + str(effect_count)
        + ";invocation.action=" + str(invocation.get("action"))
        + ";response text is not read"
        + withdrawal_note
        + ack_note
    )
    return emit("preserved", "pass", "valid", None, evidence)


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
    return mismatches


def format_table(results):
    headers = ["id", "native_verdict", "disposition", "finding", "gap"]
    lines = ["# schema: " + SCHEMA, "\t".join(headers)]
    for got in results:
        values = [got.get(h) for h in headers]
        lines.append("\t".join("" if v is None else str(v).lower() if isinstance(v, bool) else str(v) for v in values))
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
# Conformance fixture published by @undone0603 on a2aproject/A2A#2585
# https://github.com/a2aproject/A2A/issues/2585#issuecomment-8108021482
#
# Vendored byte for byte as interop/a2a-2585/undone0603-conformance-fixture.json.
# Five vectors: a compact JWS (EdDSA / Ed25519) whose payload carries
# evidence_sha256, checked against a detached evidence artifact supplied
# offline. The JWKS holds three throwaway test public keys (k1, k2, k3).
#
#   binding_invalid  kid not in the JWKS, or the signature does not verify
#   violated         blockchain_anchor is not null, or the canonical artifact
#                    SHA-256 differs from the signed evidence_sha256
#   unresolved       the detached artifact bytes are not supplied offline
#                    (artifact_url is never fetched)
#   preserved        signature valid and canonical artifact SHA-256 matches
#
# The checker reads jws, artifact and artifact_url only. It never reads
# expected. No network.
# ---------------------------------------------------------------------------

UNDONE_FIXTURE = "@undone0603 conformance fixture (a2aproject/A2A#2585)"
DEFAULT_UNDONE_VECTORS = os.path.join(ROOT, "interop", "a2a-2585", "undone0603-conformance-fixture.json")
UNDONE_VECTORS_SHA256 = "9554528db78ccf3ab32b1c085f5d6dd64874e393d4892ab53d8f3f083efd48d5"
UNDONE_CANONICAL_ARTIFACT_SHA256 = "4de8d17f0b549cd9e27c5a957220118d53960310e9bce2585dd692fce50517a9"


def canonical_json_bytes(value):
    """Deterministic JSON: sorted keys, no whitespace, UTF-8, non-ASCII kept."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _b64url_decode(text):
    import base64

    if not isinstance(text, str):
        raise ValueError("not a string")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _undone_jwks_index(jwks):
    keys = {}
    jwks = jwks if isinstance(jwks, dict) else {}
    for key in jwks.get("keys") or []:
        if isinstance(key, dict) and isinstance(key.get("kid"), str):
            keys.setdefault(key["kid"], key)
    return keys


def _undone_result(vector_id, verdict, finding, kid=None, artifact_sha256=None, evidence=""):
    disposition = {"preserved": "pass", "violated": "fail", "binding_invalid": "fail", "unresolved": "hold"}[verdict]
    return {
        "id": vector_id,
        "native_verdict": verdict,
        "disposition": disposition,
        "finding": finding,
        "kid": kid,
        "artifact_sha256": artifact_sha256,
        "execution_authorized": False,
        "evidence": evidence,
    }


def evaluate_undone_vector(vector, jwks):
    """Grade one @undone0603 vector from jws, artifact and artifact_url only. Never reads expected. No network."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    vector = vector if isinstance(vector, dict) else {}
    vector_id = vector.get("id")
    keys = _undone_jwks_index(jwks)

    def invalid(finding, kid=None, evidence=""):
        return _undone_result(vector_id, "binding_invalid", finding, kid, None, evidence)

    # 1. Parse the compact JWS.
    jws = vector.get("jws")
    parts = jws.split(".") if isinstance(jws, str) else []
    if len(parts) != 3:
        return invalid("malformed_jws")
    protected, payload_b64, signature_b64 = parts
    try:
        header = json.loads(_b64url_decode(protected))
        payload = json.loads(_b64url_decode(payload_b64))
        signature = _b64url_decode(signature_b64)
    except (ValueError, TypeError):
        return invalid("malformed_jws")
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return invalid("malformed_jws")
    if header.get("alg") != "EdDSA":
        return invalid("unsupported_alg", header.get("kid"), "alg=" + str(header.get("alg")))

    # 2. Resolve the kid in the supplied JWKS and verify the Ed25519 signature.
    kid = header.get("kid")
    if not isinstance(kid, str) or kid not in keys:
        return invalid("unknown_kid_not_in_jwks", kid, "kid=" + str(kid) + " not in jwks")
    key = keys[kid]
    if key.get("kty") != "OKP" or key.get("crv") != "Ed25519":
        return invalid("unsupported_key_type", kid)
    try:
        public_key = Ed25519PublicKey.from_public_bytes(_b64url_decode(key.get("x")))
        public_key.verify(signature, (protected + "." + payload_b64).encode("ascii"))
    except (InvalidSignature, ValueError, TypeError):
        return invalid("signature_invalid", kid, "kid=" + kid + "; Ed25519 signature does not verify")

    # 3. Zero blockchain: the signed payload must not carry an anchor.
    if payload.get("blockchain_anchor") is not None:
        return _undone_result(vector_id, "violated", "blockchain_anchor_present", kid, None, "blockchain_anchor is not null")
    if payload.get("evidence_hash_alg") != "SHA-256":
        return invalid("unsupported_evidence_hash_alg", kid)
    signed_digest = payload.get("evidence_sha256")

    # 4. Detached artifact bytes must be supplied offline. artifact_url is never fetched.
    if "artifact" not in vector or vector.get("artifact") is None:
        return _undone_result(
            vector_id,
            "unresolved",
            "detached_evidence_bytes_unavailable_offline",
            kid,
            None,
            "signature valid; detached artifact bytes not supplied offline; artifact_url not fetched",
        )
    artifact = vector.get("artifact")
    data = artifact.encode("utf-8") if isinstance(artifact, str) else canonical_json_bytes(artifact)
    computed = sha256_hex(data)
    if computed != signed_digest:
        return _undone_result(
            vector_id,
            "violated",
            "detached_artifact_sha256_mismatch",
            kid,
            computed,
            "artifact_sha256=" + computed + ";evidence_sha256=" + str(signed_digest),
        )
    return _undone_result(
        vector_id,
        "preserved",
        "valid",
        kid,
        computed,
        "kid=" + kid + "; signature valid; artifact_sha256=" + computed,
    )


def compare_undone_vector(got, expected):
    if not isinstance(expected, str):
        return ["expected missing"]
    if got.get("native_verdict") != expected:
        return ["native_verdict: got %r expected %r" % (got.get("native_verdict"), expected)]
    return []


def run_undone_vectors(path=DEFAULT_UNDONE_VECTORS):
    bundle = load_json(path)
    vectors = bundle.get("vectors") if isinstance(bundle.get("vectors"), list) else []
    jwks = bundle.get("jwks")
    results = [evaluate_undone_vector(v, jwks) for v in vectors]
    expected_by_id = {v.get("id"): v.get("expected") for v in vectors if isinstance(v, dict)}
    failures = []
    for got in results:
        mismatches = compare_undone_vector(got, expected_by_id.get(got.get("id")))
        if mismatches:
            failures.append((got.get("id"), mismatches, got))
    return bundle, results, failures


def format_undone_table(results, failures):
    failed_ids = {f[0] for f in failures}
    lines = [
        "# fixture: " + UNDONE_FIXTURE,
        "\t".join(["id", "native_verdict", "disposition", "finding", "kid", "match"]),
    ]
    for got in results:
        lines.append(
            "\t".join(
                [
                    str(got.get("id")),
                    got["native_verdict"],
                    got["disposition"],
                    str(got.get("finding")),
                    str(got.get("kid")),
                    "FAIL" if got.get("id") in failed_ids else "ok",
                ]
            )
        )
    return "\n".join(lines)



def main(argv=None):
    parser = argparse.ArgumentParser(description="Evaluate a2a-2585/0.1 offline delegated-authority evidence vectors")
    parser.add_argument("--vectors", default=DEFAULT_VECTORS)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--table", action="store_true")
    parser.add_argument("--undone-vectors", default=DEFAULT_UNDONE_VECTORS)
    parser.add_argument(
        "--undone-only",
        action="store_true",
        help="evaluate only the 5 @undone0603 conformance vectors",
    )
    parser.add_argument(
        "--no-undone",
        action="store_true",
        help="evaluate only the a2a-2585/0.1 fixture rows",
    )
    args = parser.parse_args(argv)
    as_json = args.json or not args.table

    undone_results, undone_failures = [], []
    run_undone = not args.no_undone and (
        args.undone_only
        or os.path.abspath(args.vectors) == os.path.abspath(DEFAULT_VECTORS)
        or args.undone_vectors != DEFAULT_UNDONE_VECTORS
    )
    if run_undone:
        _ub, undone_results, undone_failures = run_undone_vectors(args.undone_vectors)
    undone_passed = len(undone_results) - len(undone_failures)

    if args.undone_only:
        if as_json:
            print(json.dumps({
                "fixture": UNDONE_FIXTURE,
                "vectors": undone_results,
                "passed": undone_passed,
                "failed": len(undone_failures),
                "count": len(undone_results),
            }, indent=2))
        if args.table:
            print(format_undone_table(undone_results, undone_failures))
            print("# undone0603 passed: %d/%d" % (undone_passed, len(undone_results)))
        for row_id, mismatches, _got in undone_failures:
            print("FAIL " + str(row_id) + ": " + "; ".join(mismatches), file=sys.stderr)
        return 1 if undone_failures else 0

    bundle, results, failures = run_bundle(args.vectors)
    payload = {
        "schema": SCHEMA,
        "rows": [
            {k: got.get(k) for k in ("id", "native_verdict", "disposition", "finding", "gap", "execution_authorized")}
            for got in results
        ],
        "passed": len(results) - len(failures),
        "failed": len(failures),
        "count": len(results),
    }
    if run_undone:
        payload["undone0603"] = {
            "fixture": UNDONE_FIXTURE,
            "vectors": undone_results,
            "passed": undone_passed,
            "failed": len(undone_failures),
            "count": len(undone_results),
        }
        payload["total_passed"] = payload["passed"] + undone_passed
        payload["total_count"] = payload["count"] + len(undone_results)
    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    if args.table:
        print(format_table(results))
        print("# passed: %d/%d" % (payload["passed"], payload["count"]))
        if run_undone:
            print()
            print(format_undone_table(undone_results, undone_failures))
            print("# undone0603 passed: %d/%d" % (undone_passed, len(undone_results)))
            print("# total passed: %d/%d" % (payload["total_passed"], payload["total_count"]))
    if failures or undone_failures:
        for row_id, mismatches, _got in failures:
            print("FAIL " + str(row_id) + ": " + "; ".join(mismatches), file=sys.stderr)
        for row_id, mismatches, _got in undone_failures:
            print("FAIL " + str(row_id) + ": " + "; ".join(mismatches), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
