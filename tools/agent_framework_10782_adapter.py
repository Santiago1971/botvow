#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Offline tool-approval decision record adapter for microsoft/agent-framework#10782.

Schema: agent-framework-10782/0.1

The rows replay the cases discussed on #10782, "[Feature]: Record tool-approval
decisions in telemetry, and mark reuse of an \"always approve\" answer", and the
follow-up discussion by @arjun2075, @VoiceScapee, @gioherazo, @BrandonDucar and
@dipankar. Field names follow the thread where the thread names them (request
id, call id, grant_id, source user_response / standing_rule / unknown, applied
time). The rest are fixture names. They are not proposed wire fields. The
grading follows the issue discussion. It is not a maintainer decision and it is
not a Microsoft Agent Framework conformance result.

Each row is a set of approval-decision records as a downstream consumer would
hold them, plus the execute_tool rows a trace reader would join them to. The
adapter groups records into decisions, checks the join, and grades provenance,
coverage at exercise time, evaluated-versus-dispatched continuity, the named
canonical form of any argument digest, and the applied time.

Decision identity is (scope, request id, call id). Record identity is the
proof id of one emission. A re-emission mints a new proof id and must not mint
a new decision.

Each row's inputs are bound by a co-signed botvow/0.3 hybrid receipt (Ed25519 +
ML-DSA-87). The receipt payload_sha256 is the SHA-256 of the RFC 8785 JCS of
those inputs. Receipts are stored once and reused by receipt_id.

The adapter grades supplied records offline. It does not observe what the
framework emitted at runtime. The adapter never reads expected. No network.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

SCHEMA = "agent-framework-10782/0.1"
PROFILE = "agent-framework-10782-fixtures"
DIGEST_ALG = "sha256"
CANON = "jcs-rfc8785"

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
DEFAULT_VECTORS = os.path.join(ROOT, "interop", "agent-framework-10782", "vectors.json")

if HERE not in sys.path:
    sys.path.insert(0, HERE)
REF = os.path.join(ROOT, "ref")
if REF not in sys.path:
    sys.path.insert(0, REF)

from jcs import jcs_bytes  # noqa: E402
import botvow  # noqa: E402

EVIDENCE_KEYS = ("records", "executions")

# Named digest forms. A form name covers the whole recipe: serialization,
# digest algorithm, and number and Unicode rules. The fixture records carry
# digests as opaque values; the adapter checks the name, it does not re-derive.
KNOWN_CANONICAL_FORMS = {
    "sorted-key-compact-utf8-json-sha256/1",
    "jcs-rfc8785-sha256/1",
}
KNOWN_SOURCES = {"user_response", "standing_rule", "unknown"}
KNOWN_OUTCOMES = {"approved", "rejected", "abandoned"}
KNOWN_GRANT_KINDS = {"exact_payload", "policy_range"}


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


def canonical_arguments_digest(arguments):
    """Digest under sorted-key-compact-utf8-json-sha256/1 (sorted keys, compact separators, UTF-8)."""
    text = json.dumps(arguments if arguments is not None else {}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return sha256_hex(text.encode("utf-8"))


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


def _s(value):
    return value if isinstance(value, str) and value else None


def decision_key(record):
    """(scope, request id, call id), or None when any part is missing."""
    scope = _s(record.get("scope_id"))
    request = _s(record.get("request_id"))
    call = _s(record.get("call_id"))
    if scope is None or request is None or call is None:
        return None
    return (scope, request, call)


def source_of(record):
    """Provenance. Absent or unrecognised source is unknown, never a person's answer."""
    source = record.get("source")
    if source in ("user_response", "standing_rule"):
        return source
    return "unknown"


def coverage_of(record, source):
    """Exercise-time coverage of an approved call by the decision relied on.

    Returns (coverage, finding). coverage is covered / not_covered / unknown / not_applicable.
    """
    if record.get("outcome") != "approved":
        return "not_applicable", None
    exercise = record.get("exercise")
    if not isinstance(exercise, dict) or exercise.get("check") != "performed":
        return "unknown", "coverage_not_checked"
    if source == "standing_rule" and exercise.get("grant_revoked_at_exercise") is True:
        return "not_covered", "grant_revoked_at_exercise"
    kind = exercise.get("grant_kind")
    if source == "standing_rule":
        if kind not in KNOWN_GRANT_KINDS:
            return "unknown", "grant_kind_not_recorded"
    else:
        # A fresh answer is bound to the call it was given for: exact payload.
        kind = "exact_payload"
    if exercise.get("schema_revised") is True:
        # Identical arguments under a revised schema can pass an exact comparison
        # while their meaning has moved.
        return "not_covered", "schema_revised_meaning_may_differ"
    if kind == "exact_payload":
        granted = _s(exercise.get("granted_arguments_digest"))
        executed = _s(exercise.get("executed_arguments_digest"))
        if granted is None or executed is None:
            return "unknown", "argument_digest_missing"
        if granted != executed or exercise.get("key_set_changed") is True:
            return "not_covered", "exact_payload_drift"
        return "covered", "exact_payload_match"
    inside = exercise.get("within_policy_range")
    if inside is True:
        return "covered", "within_policy_range"
    if inside is False:
        return "not_covered", "outside_policy_range"
    return "unknown", "policy_range_not_evaluated"


def _result(row_id, native, disposition, finding, **fields):
    out = {
        "schema": SCHEMA,
        "id": row_id,
        "native_verdict": native,
        "disposition": disposition,
        "finding": finding,
        "record_count": 0,
        "decision_count": 0,
        "sources": [],
        "coverage": None,
        "join": None,
        "applied_at": None,
        "execution_authorized": False,
    }
    out.update(fields)
    return out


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

    records = inputs.get("records")
    executions = inputs.get("executions") if isinstance(inputs.get("executions"), list) else []
    if not isinstance(records, list) or not records or not all(isinstance(r, dict) for r in records):
        return _result(row_id, "malformed_input", "fail", "unknown_input")
    for record in records:
        if record.get("outcome") not in KNOWN_OUTCOMES:
            return _result(row_id, "malformed_input", "fail", "unknown_input", record_count=len(records))

    # 1. Named canonical form of any argument digest.
    for record in records:
        if "arguments_digest" in record:
            form = record.get("canonical_form")
            if form not in KNOWN_CANONICAL_FORMS:
                return _result(row_id, "unknown_canonical_form", "hold", "canonical_form_unknown",
                               record_count=len(records))

    # 2. Decision identity: scope + request id + call id. Missing call id: not joinable.
    keys = [decision_key(r) for r in records]
    if any(k is None for k in keys):
        missing_call = any(_s(r.get("call_id")) is None for r in records)
        return _result(
            row_id, "not_joinable", "hold",
            "call_id_missing" if missing_call else "decision_scope_missing",
            record_count=len(records), join="not_joinable",
        )

    decisions = {}
    for key, record in zip(keys, records):
        decisions.setdefault(key, []).append(record)

    # Records of one decision must agree on outcome.
    for key, group in decisions.items():
        if len({g.get("outcome") for g in group}) > 1:
            return _result(row_id, "decision_records_conflict", "fail", "same_decision_conflicting_outcomes",
                           record_count=len(records), decision_count=len(decisions))

    sources = sorted({source_of(g[0]) for g in decisions.values()})
    base = {"record_count": len(records), "decision_count": len(decisions), "sources": sources}

    # 3. Join to execute_tool rows, scoped.
    join = "not_requested"
    if executions:
        join = "joined"
        for execution in executions:
            execution = _d(execution)
            e_scope, e_call = _s(execution.get("scope_id")), _s(execution.get("call_id"))
            same_scope = [k for k in decisions if k[0] == e_scope and k[2] == e_call]
            other_scope = [k for k in decisions if k[0] != e_scope and k[2] == e_call]
            if same_scope:
                continue
            if other_scope:
                return _result(row_id, "join_refused_cross_scope", "fail", "call_id_reused_in_another_scope",
                               join="refused", **base)
            join = "no_matching_decision"
        if join == "no_matching_decision":
            return _result(row_id, "not_joinable", "hold", "no_decision_for_execution", join=join, **base)
    base["join"] = join

    # 4. One decision per row from here on; multi-decision rows are graded on identity.
    if len(decisions) > 1:
        return _result(row_id, "independent_decisions", "pass", "distinct_decision_identities", **base)

    group = next(iter(decisions.values()))
    record = group[0]
    outcome = record.get("outcome")
    source = source_of(record)
    applied = _s(record.get("applied_at"))
    base["applied_at"] = applied if applied else "unknown"

    if len(group) > 1:
        return _result(row_id, "duplicate_same_decision", "pass", "reemission_same_decision_identity",
                       coverage="not_applicable", **base)

    if outcome == "rejected":
        return _result(row_id, "denial_recorded", "pass", "denial_is_a_row", coverage="not_applicable", **base)
    if outcome == "abandoned":
        return _result(row_id, "abandonment_recorded", "pass", "host_emitted_terminal_outcome",
                       coverage="not_applicable", **base)

    evaluated = _s(record.get("evaluated_revision"))
    dispatched = _s(record.get("dispatched_revision"))
    if evaluated is not None and dispatched is not None and evaluated != dispatched:
        return _result(row_id, "continuity_broken", "fail", "evaluated_revision_differs_from_dispatched",
                       coverage="unknown", **base)

    coverage, cov_finding = coverage_of(record, source)
    base["coverage"] = coverage

    if source == "unknown":
        return _result(row_id, "source_unknown", "hold", "provenance_not_recorded", **base)
    if applied is None:
        return _result(row_id, "applied_at_unknown", "hold", "applied_at_not_recorded", **base)
    if coverage == "unknown":
        return _result(row_id, "coverage_unknown", "hold", cov_finding, **base)
    if coverage == "not_covered":
        native = "drift" if cov_finding == "exact_payload_drift" else "not_covered"
        return _result(row_id, native, "fail", cov_finding, **base)
    if source == "standing_rule":
        if _s(record.get("grant_id")) is None:
            return _result(row_id, "standing_rule_grant_id_not_recorded", "hold", "grant_id_not_recorded", **base)
        return _result(row_id, "standing_rule_reuse_recorded", "pass", cov_finding, **base)
    return _result(row_id, "fresh_approval_recorded", "pass", cov_finding, **base)


def evaluate_vectors(bundle):
    return [evaluate_row(row, bundle) for row in bundle.get("rows") or []]


COMPARE_KEYS = (
    "native_verdict",
    "disposition",
    "finding",
    "record_count",
    "decision_count",
    "sources",
    "coverage",
    "join",
    "applied_at",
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
    headers = ["id", "native_verdict", "disposition", "finding", "record_count", "decision_count", "coverage", "join"]
    lines = ["# schema: " + SCHEMA, "\t".join(headers)]
    for got in results:
        values = [got.get(h) for h in headers]
        lines.append("\t".join("" if v is None else str(v).lower() if isinstance(v, bool) else
                               ",".join(v) if isinstance(v, list) else str(v) for v in values))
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
    parser = argparse.ArgumentParser(description="Evaluate agent-framework-10782/0.1 offline approval-decision vectors")
    parser.add_argument("--vectors", default=DEFAULT_VECTORS)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--table", action="store_true")
    args = parser.parse_args(argv)
    bundle, results, failures = run_bundle(args.vectors)
    payload = {
        "schema": SCHEMA,
        "rows": [
            {k: got.get(k) for k in (
                "id", "native_verdict", "disposition", "finding", "record_count", "decision_count",
                "sources", "coverage", "join", "applied_at", "execution_authorized",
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
