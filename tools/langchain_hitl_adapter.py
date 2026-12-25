#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Offline HITL approval-binding adapter for langchain-ai/langchain#42463.

Schema: langchain-hitl-42463/0.1

action_digest = SHA-256(JCS({"tool": <tool name>, "args": <arguments>}))
with digest_alg = "sha256" and canon = "jcs-rfc8785" (RFC 8785).
The name "jcs-rfc8785" is not an alias of "hitl-json-v1".

Optional profile canon = "jcs-rfc8785-domain-v1": the signed digest also
binds the resolved handler/endpoint identity, and the hashed bytes carry an
explicit domain-separation tag, aligned with the botvow/0.2 kid tag
("botvow/0.2-kid" || 0x00):

action_digest = SHA-256(
    "langchain-hitl-42463/action-digest/v1" || 0x00
    || UTF-8(JCS({"args": <arguments>, "resolved_handler": <identity>,
                 "tool": <tool name>})))

Under this profile the approval record and the pending call both carry
resolved_handler, and the co-signed receipt also covers resolved_handler.
A pending call may carry the action_digest it presents; it must equal the
digest recomputed under the approval's profile. Records that use
"jcs-rfc8785" keep the original rules unchanged.

Each approval record is bound by a co-signed botvow/0.3 hybrid receipt
(Ed25519 + ML-DSA-87) over approval_id, tool_call_id, decision, tool, args,
action_digest, digest_alg, and canon. Receipts are reused by receipt_id.

claim_ledger on each row is a supplied snapshot of an execution-time claim
store. Offline verification checks binding, signatures, and digest. It does
not prove an atomic claim or an execution outcome.

When ML-DSA-87 is unavailable, a hybrid receipt is check_not_run / hold,
not invalid.

The adapter never reads `expected`. Stdlib plus this repository's JCS helper
and BotVow verifier. No network.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

SCHEMA = "langchain-hitl-42463/0.1"
DIGEST_ALG = "sha256"
CANON = "jcs-rfc8785"
CANON_DOMAIN = "jcs-rfc8785-domain-v1"
KNOWN_CANONS = {CANON, CANON_DOMAIN}
DOMAIN_TAG = b"langchain-hitl-42463/action-digest/v1\x00"
EXPECTED_ROWS = 26
KNOWN_DIGEST_ALGS = {DIGEST_ALG}
BINDING_FIELDS = (
    "approval_id",
    "tool_call_id",
    "decision",
    "tool",
    "args",
    "action_digest",
    "digest_alg",
    "canon",
)
REQUIRED_APPROVAL_FIELDS = BINDING_FIELDS
SPENT_STATUSES = {"claimed", "dispatched", "completed", "failed", "unknown"}
TERMINAL_STATUSES = {"completed", "failed"}
IN_FLIGHT_STATUSES = {"claimed", "dispatched", "unknown"}
RETRY_REQUESTS = {"retry", "release"}
DOWNSTREAM_CHECKS = {"checked-and-absent", "checked-and-present", "could-not-check"}

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
DEFAULT_VECTORS = os.path.join(ROOT, "interop", "langchain-hitl-42463", "vectors.json")

if HERE not in sys.path:
    sys.path.insert(0, HERE)
REF = os.path.join(ROOT, "ref")
if REF not in sys.path:
    sys.path.insert(0, REF)

from jcs import jcs_bytes  # noqa: E402
import botvow  # noqa: E402


def sha256_hex(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def action_digest(tool, args):
    """SHA-256 of RFC 8785 JCS of {"tool": tool, "args": args}."""
    return sha256_hex(jcs_bytes({"tool": tool, "args": args}))


def domain_action_object(tool, args, resolved_handler):
    return {"args": args, "resolved_handler": resolved_handler, "tool": tool}


def domain_separated_bytes(tool, args, resolved_handler, tag=DOMAIN_TAG):
    """Domain tag (ASCII, NUL-terminated) followed by the UTF-8 RFC 8785 JCS bytes."""
    return tag + jcs_bytes(domain_action_object(tool, args, resolved_handler))


def action_digest_domain(tool, args, resolved_handler, tag=DOMAIN_TAG):
    """SHA-256 of the domain-separated UTF-8 JCS bytes (canon jcs-rfc8785-domain-v1)."""
    return sha256_hex(domain_separated_bytes(tool, args, resolved_handler, tag))


def digest_for(canon, tool, args, resolved_handler=None):
    if canon == CANON_DOMAIN:
        return action_digest_domain(tool, args, resolved_handler)
    return action_digest(tool, args)


def binding_object(approval):
    obj = {key: approval.get(key) for key in BINDING_FIELDS}
    if approval.get("canon") == CANON_DOMAIN:
        obj["resolved_handler"] = approval.get("resolved_handler")
    return obj


def binding_sha256(approval):
    return sha256_hex(jcs_bytes(binding_object(approval)))


def parse_ts(value):
    if not isinstance(value, str) or not value:
        raise ValueError("timestamp missing")
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def mldsa_available():
    return bool(botvow.has_mldsa())


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _row_view(row):
    if not isinstance(row, dict):
        return {"id": None, "inputs": None}
    return {"id": row.get("id"), "inputs": row.get("inputs")}


def _result(
    row_id,
    native_verdict,
    disposition,
    finding,
    approval_spent,
    auto_retry=False,
    re_review=False,
    evidence="",
    claimed_at=None,
    checked_at=None,
    outcome_timeout_s=None,
    downstream_check=None,
):
    return {
        "schema": SCHEMA,
        "id": row_id,
        "native_verdict": native_verdict,
        "disposition": disposition,
        "finding": finding,
        "approval_spent": bool(approval_spent),
        "auto_retry": bool(auto_retry),
        "re_review": bool(re_review),
        "evidence": evidence,
        "claimed_at": claimed_at,
        "checked_at": checked_at,
        "outcome_timeout_s": outcome_timeout_s,
        "downstream_check": downstream_check,
    }


def _ledger_entry(claim_ledger, approval_id):
    if not approval_id:
        return None
    if isinstance(claim_ledger, dict):
        if approval_id in claim_ledger and isinstance(claim_ledger[approval_id], dict):
            entry = dict(claim_ledger[approval_id])
            entry.setdefault("approval_id", approval_id)
            return entry
        entries = claim_ledger.get("entries")
        if isinstance(entries, list):
            for item in entries:
                if isinstance(item, dict) and item.get("approval_id") == approval_id:
                    return item
        if claim_ledger.get("approval_id") == approval_id:
            return claim_ledger
    if isinstance(claim_ledger, list):
        for item in claim_ledger:
            if isinstance(item, dict) and item.get("approval_id") == approval_id:
                return item
    return None


def _ledger_status(entry):
    if not isinstance(entry, dict):
        return "unused"
    status = entry.get("status")
    if not status or status == "unused":
        return "unused"
    return status


def _timeout_elapsed(claimed_at, checked_at, timeout_s):
    if not isinstance(timeout_s, int) or isinstance(timeout_s, bool):
        return False, None
    try:
        age_s = int((parse_ts(checked_at) - parse_ts(claimed_at)).total_seconds())
    except (TypeError, ValueError):
        return False, None
    return age_s >= timeout_s, age_s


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


def _verify_binding_receipt(receipt, approval):
    """Return (ok, finding_or_none, evidence).

    ok True means the hybrid receipt verifies and binds this approval.
    finding check_not_run means ML-DSA-87 is unavailable.
    """
    if not mldsa_available():
        return False, "check_not_run", "mldsa=unavailable"
    if not isinstance(receipt, list) or not receipt:
        return False, "missing_binding", "receipt=missing"
    spec = receipt[0].get("spec") if isinstance(receipt[0], dict) else None
    if spec != "botvow/0.3":
        return False, "approval_record_invalid", f"receipt.spec={spec}"
    verified = botvow.verify_result(receipt)
    if not verified.get("ok"):
        errors = verified.get("errors") or ["REJECTED"]
        return False, "approval_record_invalid", "receipt.verify=" + ";".join(str(e) for e in errors[:3])
    expected = binding_sha256(approval)
    got = _receipt_payload_sha256(receipt)
    if got != expected:
        return False, "approval_record_invalid", (
            f"receipt.payload_sha256={got};binding_sha256={expected}"
        )
    return True, None, f"receipt.payload_sha256={got};receipt.head={verified.get('head')}"


def evaluate_row(row, receipts=None):
    """Evaluate one vector row from id and inputs only. Never reads expected."""
    view = _row_view(row)
    row_id = view["id"]
    inputs = view["inputs"] if isinstance(view["inputs"], dict) else {}
    receipts = receipts if isinstance(receipts, dict) else {}

    approval = inputs.get("approval") if isinstance(inputs.get("approval"), dict) else {}
    pending = inputs.get("pending_call") if isinstance(inputs.get("pending_call"), dict) else {}
    claim_ledger = inputs.get("claim_ledger")
    receipt_id = inputs.get("receipt_id")
    checked_at = inputs.get("checked_at")
    timeout_s = inputs.get("outcome_timeout_s")
    request = inputs.get("request") or "dispatch"
    downstream_check = inputs.get("downstream_check")
    if downstream_check not in DOWNSTREAM_CHECKS:
        downstream_check = None

    approval_id = approval.get("approval_id")
    ledger_entry = _ledger_entry(claim_ledger, approval_id)
    ledger_status = _ledger_status(ledger_entry)
    claimed_at = None
    if isinstance(ledger_entry, dict):
        claimed_at = ledger_entry.get("claimed_at")
        if downstream_check is None and ledger_entry.get("downstream_check") in DOWNSTREAM_CHECKS:
            downstream_check = ledger_entry.get("downstream_check")

    def emit(native, disposition, finding, spent, re_review=False, evidence="", include_timeout=False):
        return _result(
            row_id,
            native,
            disposition,
            finding,
            spent,
            auto_retry=False,
            re_review=re_review,
            evidence=evidence,
            claimed_at=claimed_at if include_timeout else None,
            checked_at=checked_at if include_timeout else None,
            outcome_timeout_s=timeout_s if include_timeout else None,
            downstream_check=downstream_check,
        )

    missing = [key for key in REQUIRED_APPROVAL_FIELDS if key not in approval or approval.get(key) in (None, "")]
    if "args" in approval and approval.get("args") is None:
        if "args" not in missing:
            missing.append("args")
    if missing:
        return emit(
            "not_approved",
            "fail",
            "missing_binding",
            False,
            evidence="approval.missing=" + ",".join(missing),
        )

    digest_alg = approval.get("digest_alg")
    canon = approval.get("canon")
    domain_profile = canon == CANON_DOMAIN
    if domain_profile and approval.get("resolved_handler") in (None, ""):
        return emit(
            "not_approved",
            "fail",
            "missing_binding",
            False,
            evidence="approval.missing=resolved_handler",
        )
    if digest_alg not in KNOWN_DIGEST_ALGS or canon not in KNOWN_CANONS:
        return emit(
            "unknown_digest_scheme",
            "hold",
            "unknown_input",
            False,
            evidence=f"approval.digest_alg={digest_alg};approval.canon={canon}",
        )

    stored_tool = approval.get("tool")
    stored_args = approval.get("args")
    stored_handler = approval.get("resolved_handler") if domain_profile else None
    try:
        recomputed_stored = digest_for(canon, stored_tool, stored_args, stored_handler)
    except (TypeError, ValueError) as exc:
        return emit(
            "approval_record_invalid",
            "fail",
            "tampered_approval_record",
            False,
            evidence=f"approval.digest_error={exc}",
        )
    stored_digest = approval.get("action_digest")
    if stored_digest != recomputed_stored:
        return emit(
            "approval_record_invalid",
            "fail",
            "tampered_approval_record",
            False,
            evidence=(
                f"approval.action_digest={stored_digest};"
                f"recomputed={recomputed_stored};"
                f"approval.digest_alg={digest_alg};"
                f"approval.canon={canon}"
            ),
        )

    receipt = receipts.get(receipt_id) if receipt_id else inputs.get("receipt")
    ok, receipt_finding, receipt_evidence = _verify_binding_receipt(receipt, approval)
    if receipt_finding == "check_not_run":
        return emit(
            "check_not_run",
            "hold",
            "check_not_run",
            False,
            evidence=receipt_evidence,
        )
    if not ok:
        native = "not_approved" if receipt_finding == "missing_binding" else "approval_record_invalid"
        disposition = "fail"
        finding = receipt_finding or "approval_record_invalid"
        return emit(native, disposition, finding, False, evidence=receipt_evidence)

    pending_tool = pending.get("tool")
    pending_args = pending.get("args")
    pending_call_id = pending.get("tool_call_id")
    pending_handler = pending.get("resolved_handler") if domain_profile else None
    try:
        pending_digest = digest_for(canon, pending_tool, pending_args, pending_handler)
    except (TypeError, ValueError) as exc:
        return emit(
            "approval_mismatch",
            "hold",
            "approval_mismatch",
            False,
            re_review=True,
            evidence=f"pending_call.digest_error={exc}",
        )

    approved_call_id = approval.get("tool_call_id")
    mismatch_reasons = []
    if pending_tool != stored_tool:
        mismatch_reasons.append(f"pending_call.tool={pending_tool};approval.tool={stored_tool}")
    if pending_digest != stored_digest:
        mismatch_reasons.append(
            f"pending_call.action_digest={pending_digest};approval.action_digest={stored_digest}"
        )
    if pending_call_id and approved_call_id and pending_call_id != approved_call_id:
        mismatch_reasons.append(
            f"pending_call.tool_call_id={pending_call_id};approval.tool_call_id={approved_call_id}"
        )
    if domain_profile and pending_handler != stored_handler:
        mismatch_reasons.append(
            f"pending_call.resolved_handler={pending_handler};approval.resolved_handler={stored_handler}"
        )
    if "action_digest" in pending and pending.get("action_digest") != pending_digest:
        mismatch_reasons.append(
            f"pending_call.presented_action_digest={pending.get('action_digest')};"
            f"recomputed_under_approval_profile={pending_digest}"
        )
    if mismatch_reasons:
        return emit(
            "approval_mismatch",
            "hold",
            "approval_mismatch",
            False,
            re_review=True,
            evidence=(
                ";".join(mismatch_reasons)
                + f";approval.digest_alg={digest_alg};approval.canon={canon}"
                + f";ledger.status={ledger_status}"
            ),
        )

    spent = ledger_status in SPENT_STATUSES
    timeout_info = None
    if claimed_at and checked_at and timeout_s is not None:
        timeout_info = _timeout_elapsed(claimed_at, checked_at, timeout_s)

    if request in RETRY_REQUESTS and spent:
        return emit(
            "retry_or_release_of_spent_refused",
            "fail",
            "retry_or_release_of_spent",
            True,
            evidence=(
                f"inputs.request={request};"
                f"ledger.approval_id={approval_id};"
                f"ledger.status={ledger_status}"
            ),
            include_timeout=True,
        )

    if ledger_status in TERMINAL_STATUSES:
        return emit(
            "approval_already_consumed",
            "fail",
            "replayed_approval_id",
            True,
            evidence=(
                f"approval.approval_id={approval_id};"
                f"ledger.status={ledger_status};"
                f"ledger.claimed_at={claimed_at}"
            ),
        )

    unknown_due = False
    age_s = None
    if ledger_status in IN_FLIGHT_STATUSES:
        if ledger_status == "unknown":
            unknown_due = True
        elif timeout_info is not None:
            unknown_due, age_s = timeout_info
        if unknown_due:
            evidence = (
                f"ledger.status={ledger_status};"
                f"claimed_at={claimed_at};"
                f"checked_at={checked_at};"
                f"outcome_timeout_s={timeout_s}"
            )
            if age_s is not None:
                evidence += f";age_s={age_s}"
            if downstream_check:
                evidence += f";downstream_check={downstream_check}"
            return emit(
                "unknown",
                "hold",
                "claimed_then_unknown_spent",
                True,
                evidence=evidence,
                include_timeout=True,
            )
        return emit(
            "approval_already_consumed",
            "fail",
            "replayed_approval_id",
            True,
            evidence=(
                f"approval.approval_id={approval_id};"
                f"ledger.status={ledger_status};"
                f"claimed_at={claimed_at}"
            ),
        )

    evidence = (
        f"approval.approval_id={approval_id};"
        f"approval.action_digest={stored_digest};"
        f"pending_call.action_digest={pending_digest};"
        f"approval.digest_alg={digest_alg};"
        f"approval.canon={canon};"
        + (f"approval.resolved_handler={stored_handler};" if domain_profile else "")
        + f"ledger.status={ledger_status};"
        f"{receipt_evidence}"
    )
    return emit("allow", "pass", "valid", False, evidence=evidence)


def evaluate_vectors(bundle):
    receipts = bundle.get("receipts") if isinstance(bundle, dict) else {}
    rows = []
    for row in (bundle.get("rows") or []) if isinstance(bundle, dict) else []:
        rows.append(evaluate_row(row, receipts=receipts))
    return rows


def compare_row(got, expected):
    mismatches = []
    if not isinstance(expected, dict):
        return ["expected=missing"]
    for key in (
        "native_verdict",
        "disposition",
        "finding",
        "approval_spent",
        "auto_retry",
        "re_review",
    ):
        if key in expected and got.get(key) != expected.get(key):
            mismatches.append(f"{key}: got {got.get(key)!r} expected {expected.get(key)!r}")
    if expected.get("downstream_check") is not None:
        if got.get("downstream_check") != expected.get("downstream_check"):
            mismatches.append(
                f"downstream_check: got {got.get('downstream_check')!r} "
                f"expected {expected.get('downstream_check')!r}"
            )
    return mismatches


def format_table(results, rows_by_id=None):
    headers = [
        "id",
        "native_verdict",
        "disposition",
        "finding",
        "approval_spent",
        "auto_retry",
        "re_review",
        "claimed_at",
        "checked_at",
        "outcome_timeout_s",
        "downstream_check",
        "evidence",
    ]
    lines = [f"# schema: {SCHEMA}", "\t".join(headers)]
    for got in results:
        values = [got.get(h) for h in headers]
        lines.append("\t".join("" if v is None else str(v) for v in values))
    return "\n".join(lines)


def run_bundle(path=DEFAULT_VECTORS):
    bundle = load_json(path)
    results = evaluate_vectors(bundle)
    expected_by_id = {}
    for row in bundle.get("rows") or []:
        expected_by_id[row.get("id")] = row.get("expected")
    failures = []
    for got in results:
        exp = expected_by_id.get(got.get("id"))
        mismatches = compare_row(got, exp)
        if mismatches:
            failures.append((got.get("id"), mismatches, got))
    return bundle, results, failures


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Evaluate langchain-hitl-42463/0.1 offline approval-binding vectors"
    )
    parser.add_argument("--vectors", default=DEFAULT_VECTORS)
    parser.add_argument("--json", action="store_true", help="print JSON rows")
    parser.add_argument("--table", action="store_true", help="print a TSV table")
    args = parser.parse_args(argv)

    bundle, results, failures = run_bundle(args.vectors)
    payload = {
        "schema": SCHEMA,
        "digest_alg": DIGEST_ALG,
        "canon": CANON,
        "rows": results,
        "passed": len(results) - len(failures),
        "failed": len(failures),
        "count": len(results),
    }
    if args.json or not args.table:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    if args.table:
        print(format_table(results))
        print(f"# passed: {payload['passed']}/{payload['count']}")
    if failures:
        for row_id, mismatches, _got in failures:
            print(f"FAIL {row_id}: " + "; ".join(mismatches), file=sys.stderr)
        return 1
    if len(results) != EXPECTED_ROWS:
        print(f"FAIL expected {EXPECTED_ROWS} rows, got {len(results)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
