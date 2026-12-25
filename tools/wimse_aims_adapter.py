#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Offline constraint-binding adapter for ietf-wg-wimse/draft-ietf-wimse-aims#162.

Schema: wimse-aims-162/0.1

The rows replay the cases discussed on #162 and in the Human in the Loop
section (Section 10.7 in the issue's numbering; Section 10.8 in
draft-ietf-wimse-aims-01). Field names are fixture names. They are not
proposed wire fields.

Each confirmation record is bound by a co-signed botvow/0.3 hybrid receipt
(Ed25519 + ML-DSA-87) over the confirmed operation, its target, the
authorization-relevant parameters, the authorization scope, whether those
constraints were preserved and made available, and the presented-content
digest. Receipts are stored once and reused by receipt_id.

Fixture presented-content digest:
  unsalted: SHA-256 of RFC 8785 JCS of the presented content
  salted:   SHA-256 of RFC 8785 JCS of {"content": <presented>, "salt": <salt>}
The salt stays with the record of the content. The digest encoding is a
fixture rule. #162 says "for example through a digest" and does not ratify
an encoding.

Request, declaration, enforcement-point and content-record values are
supplied snapshots. Offline replay checks the signed constraint binding,
the digest and canonicalization, and the enforcement logic against those
snapshots. It does not prove live authorization-server issuance, online
revocation, transport-layer proof of possession, or resource-server
execution.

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

SCHEMA = "wimse-aims-162/0.1"
PROFILE = "wimse-aims-162-fixtures"
DIGEST_ALG = "sha256"
CANON = "jcs-rfc8785"
KNOWN_DIGEST_ALGS = {DIGEST_ALG}
KNOWN_CANONS = {CANON}
AVAILABLE = {"access_token", "introspection"}
DECLARATION_FIELDS = ("bundle", "task", "action")

BINDING_FIELDS = (
    "confirmation_id",
    "decision",
    "operation",
    "target",
    "parameters",
    "scope",
    "constraints_preserved",
    "available_to_resource_server",
    "presented_digest",
    "digest_alg",
    "canon",
    "salt_covered",
)

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
DEFAULT_VECTORS = os.path.join(ROOT, "interop", "wimse-aims-162", "vectors.json")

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


def presented_digest(content, salt=None, salt_covered=False):
    """Fixture digest of the content presented for confirmation."""
    if salt_covered:
        if not isinstance(salt, str) or not salt:
            raise ValueError("salt missing from the content record")
        payload = {"content": content, "salt": salt}
    else:
        payload = content
    return sha256_hex(jcs_bytes(payload))


def declaration_subject_digest(declaration):
    subject = {key: (declaration or {}).get(key) for key in DECLARATION_FIELDS}
    return sha256_hex(jcs_bytes(subject))


def binding_object(confirmation, authorization):
    confirmation = confirmation if isinstance(confirmation, dict) else {}
    authorization = authorization if isinstance(authorization, dict) else {}
    return {
        "confirmation_id": confirmation.get("confirmation_id"),
        "decision": confirmation.get("decision"),
        "operation": authorization.get("operation"),
        "target": authorization.get("target"),
        "parameters": authorization.get("parameters"),
        "scope": authorization.get("scope"),
        "constraints_preserved": authorization.get("constraints_preserved"),
        "available_to_resource_server": authorization.get("available_to_resource_server"),
        "presented_digest": authorization.get("presented_digest"),
        "digest_alg": authorization.get("digest_alg"),
        "canon": authorization.get("canon"),
        "salt_covered": authorization.get("salt_covered"),
    }


def binding_sha256(confirmation, authorization):
    return sha256_hex(jcs_bytes(binding_object(confirmation, authorization)))


def mldsa_available():
    return bool(botvow.has_mldsa())


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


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


def verify_binding_receipt(receipt, confirmation, authorization):
    if not mldsa_available():
        return False, "check_not_run", "mldsa=unavailable"
    if not isinstance(receipt, list) or not receipt:
        return False, "missing_binding", "receipt=missing"
    spec = receipt[0].get("spec") if isinstance(receipt[0], dict) else None
    if spec != "botvow/0.3":
        return False, "tampered_binding", "receipt.spec=" + str(spec)
    verified = botvow.verify_result(receipt)
    if not verified.get("ok"):
        errors = verified.get("errors") or ["REJECTED"]
        return False, "tampered_binding", "receipt.verify=" + ";".join(str(e) for e in errors[:3])
    expected = binding_sha256(confirmation, authorization)
    got = _receipt_payload_sha256(receipt)
    if got != expected:
        return False, "tampered_binding", "receipt.payload_sha256=" + str(got) + ";binding_sha256=" + expected
    return True, None, "receipt.payload_sha256=" + str(got)


def _result(row_id, native, disposition, finding, evidence="", execution_authorized=False):
    return {
        "schema": SCHEMA,
        "id": row_id,
        "native_verdict": native,
        "disposition": disposition,
        "finding": finding,
        "execution_authorized": bool(execution_authorized),
        "evidence": evidence,
    }


def _same(left, right):
    return left == right


def evaluate_row(row, bundle=None):
    """Evaluate one vector row from id and inputs only. Never reads expected."""
    if not isinstance(row, dict):
        row = {}
    row_id = row.get("id")
    inputs = row.get("inputs") if isinstance(row.get("inputs"), dict) else {}
    bundle = bundle if isinstance(bundle, dict) else {}
    receipts = bundle.get("receipts") if isinstance(bundle.get("receipts"), dict) else {}

    def emit(native, disposition, finding, evidence=""):
        return _result(row_id, native, disposition, finding, evidence, execution_authorized=False)

    profile = inputs.get("profile", PROFILE)
    if profile != PROFILE:
        return emit("unknown_profile", "hold", "unknown_input", "inputs.profile=" + str(profile))

    question = inputs.get("question")
    if question == "tool_definition_binding":
        return emit(
            "tool_definition_binding_unresolved",
            "hold",
            "unknown_input",
            "question=tool_definition_binding; left out of #162",
        )
    if question not in (None, ""):
        return emit("unknown_question", "hold", "unknown_input", "question=" + str(question))

    confirmation = inputs.get("confirmation") if isinstance(inputs.get("confirmation"), dict) else {}
    authorization = inputs.get("authorization") if isinstance(inputs.get("authorization"), dict) else {}
    request = inputs.get("request") if isinstance(inputs.get("request"), dict) else {}
    enforcement = inputs.get("enforcement") if isinstance(inputs.get("enforcement"), dict) else {}
    declaration = inputs.get("declaration") if isinstance(inputs.get("declaration"), dict) else None

    digest_alg = authorization.get("digest_alg", DIGEST_ALG)
    canon = authorization.get("canon", CANON)
    if digest_alg not in KNOWN_DIGEST_ALGS or canon not in KNOWN_CANONS:
        return emit(
            "unknown_digest_scheme",
            "hold",
            "unknown_input",
            "authorization.digest_alg=" + str(digest_alg) + ";authorization.canon=" + str(canon),
        )

    if authorization.get("grant_bound") is False or confirmation.get("local_ui_only") is True:
        return emit(
            "local_confirmation_not_authorization",
            "fail",
            "missing_authorization_grant",
            "authorization.grant_bound=false",
        )

    missing = []
    for key in ("confirmation_id", "decision", "operation", "target", "parameters"):
        if key not in confirmation or confirmation.get(key) in (None, ""):
            missing.append("confirmation." + key)
    if confirmation.get("decision") not in (None, "", "confirm"):
        return emit(
            "confirmation_not_confirmed",
            "fail",
            "missing_authorization_grant",
            "confirmation.decision=" + str(confirmation.get("decision")),
        )
    if missing:
        return emit("not_bound", "fail", "missing_binding", "missing=" + ",".join(missing))

    receipt_id = inputs.get("receipt_id")
    receipt = receipts.get(receipt_id) if receipt_id else inputs.get("receipt")
    ok, receipt_finding, receipt_evidence = verify_binding_receipt(receipt, confirmation, authorization)
    if receipt_finding == "check_not_run":
        return emit("check_not_run", "hold", "check_not_run", receipt_evidence)
    if not ok:
        native = "not_bound" if receipt_finding == "missing_binding" else "binding_invalid"
        return emit(native, "fail", receipt_finding or "tampered_binding", receipt_evidence)

    if "salt" in authorization:
        return emit(
            "salt_carried_in_authorization",
            "fail",
            "salt_carried_in_authorization",
            "authorization.salt=present; salt is kept with the record of the content",
        )

    presented = confirmation.get("presented")
    bound_content = confirmation.get("bound_content", presented)
    salt_covered = bool(authorization.get("salt_covered"))
    salt = confirmation.get("salt")
    try:
        recomputed = presented_digest(bound_content, salt, salt_covered)
    except (TypeError, ValueError) as exc:
        return emit("presented_binding_invalid", "fail", "presented_content_mismatch", "digest_error=" + str(exc))
    stored = authorization.get("presented_digest")
    if stored != recomputed:
        return emit(
            "presented_binding_invalid",
            "fail",
            "presented_content_mismatch",
            "authorization.presented_digest=" + str(stored) + ";recomputed=" + recomputed,
        )
    if presented != bound_content:
        return emit(
            "presented_content_mismatch",
            "fail",
            "presented_content_mismatch",
            "confirmation.presented differs from the content the authorization digest covers",
        )

    if declaration is not None:
        earlier = declaration.get("earlier") if isinstance(declaration.get("earlier"), dict) else {}
        current = declaration.get("current") if isinstance(declaration.get("current"), dict) else {}
        earlier_digest = declaration_subject_digest(earlier)
        current_digest = declaration_subject_digest(current)
        changed = [key for key in DECLARATION_FIELDS if earlier.get(key) != current.get(key)]
        tool_changed = earlier.get("tool_definition") != current.get("tool_definition")
        if changed or earlier_digest != current_digest:
            return emit(
                "G1_SUBJECT_MISMATCH",
                "fail",
                "subject_mismatch",
                "declaration.changed=" + ",".join(changed) + ";execution_authorized=false",
            )
        if tool_changed:
            return emit(
                "EXPECTED_MISS",
                "hold",
                "expected_miss",
                "only tool_definition changed; declaration subject digest unchanged; execution_authorized=false",
            )

    if enforcement.get("tool_contract_integrity") == "hold":
        return emit(
            "tool_contract_integrity_hold",
            "hold",
            "tool_contract_integrity_hold",
            "a previously granted approval cannot resolve a tool-contract integrity hold",
        )

    if enforcement.get("schema_unchanged_behavior_change") is True:
        return emit(
            "tool_behavior_not_established",
            "hold",
            "tool_behavior_not_established",
            "an unchanged input schema can still conceal a change in the tool's behavior",
        )

    if authorization.get("constraints_preserved") is not True:
        return emit(
            "constraints_not_preserved",
            "fail",
            "constraints_not_preserved",
            "authorization.scope=" + str(authorization.get("scope"))
            + ";constraints_preserved=" + str(authorization.get("constraints_preserved")),
        )

    available = authorization.get("available_to_resource_server")
    if available not in AVAILABLE:
        return emit(
            "constraints_not_available",
            "fail",
            "constraints_not_available",
            "authorization.available_to_resource_server=" + str(available),
        )

    confirmed_operation = confirmation.get("operation")
    confirmed_target = confirmation.get("target")
    confirmed_parameters = confirmation.get("parameters")
    if (
        authorization.get("operation") != confirmed_operation
        or authorization.get("target") != confirmed_target
        or authorization.get("parameters") != confirmed_parameters
    ):
        return emit(
            "authorization_differs_from_confirmation",
            "fail",
            "constraints_not_preserved",
            "authorization constraints differ from the confirmed operation, target or parameters",
        )

    mismatches = []
    if request.get("operation") != confirmed_operation:
        mismatches.append("operation_mismatch")
    if request.get("target") != confirmed_target:
        mismatches.append("target_mismatch")
    req_params = request.get("parameters") if isinstance(request.get("parameters"), dict) else {}
    conf_params = confirmed_parameters if isinstance(confirmed_parameters, dict) else {}
    if req_params.get("amount") != conf_params.get("amount") and (
        "amount" in req_params or "amount" in conf_params
    ):
        mismatches.append("amount_mismatch")
    if req_params.get("recipient") != conf_params.get("recipient") and (
        "recipient" in req_params or "recipient" in conf_params
    ):
        mismatches.append("recipient_mismatch")
    if req_params.get("member") != conf_params.get("member") and (
        "member" in req_params or "member" in conf_params
    ):
        mismatches.append("member_mismatch")
    extra_req = {k: v for k, v in req_params.items() if k not in ("amount", "recipient", "member")}
    extra_conf = {k: v for k, v in conf_params.items() if k not in ("amount", "recipient", "member")}
    if extra_req != extra_conf:
        mismatches.append("parameter_mismatch")
    if mismatches:
        finding = mismatches[0]
        return emit(
            "constraint_mismatch",
            "fail",
            finding,
            "request differs from confirmed constraints: " + ",".join(mismatches),
        )

    point = enforcement.get("point", "resource_server")
    if point == "in_front_of_resource_server":
        return emit(
            "enforcement_point_match",
            "hold",
            "downstream_enforcement_not_shown",
            "match at an enforcement point in front of the resource server; downstream enforcement not shown",
        )
    if point not in ("resource_server", "in_front_of_resource_server"):
        return emit("unknown_enforcement_point", "hold", "unknown_input", "enforcement.point=" + str(point))

    if confirmation.get("personal_data") is True and not salt_covered:
        return emit(
            "unsalted_presented_digest",
            "hold",
            "unsalted_presented_digest",
            "presented content can hold personal data and the digest does not cover a high-entropy random value",
        )

    evidence = (
        "confirmation.operation=" + str(confirmed_operation)
        + ";confirmation.target=" + str(confirmed_target)
        + ";available_to_resource_server=" + str(available)
        + ";" + receipt_evidence
        + ";execution_authorized=false"
    )
    return emit("constraints_enforced", "pass", "valid", evidence)


def evaluate_vectors(bundle):
    rows = []
    for row in bundle.get("rows") or []:
        rows.append(evaluate_row(row, bundle))
    return rows


def compare_row(got, expected):
    mismatches = []
    if not isinstance(expected, dict):
        return ["expected missing"]
    for key in ("native_verdict", "disposition", "finding"):
        if got.get(key) != expected.get(key):
            mismatches.append("%s: got %r expected %r" % (key, got.get(key), expected.get(key)))
    if "execution_authorized" in expected and got.get("execution_authorized") != expected.get("execution_authorized"):
        mismatches.append(
            "execution_authorized: got %r expected %r" % (got.get("execution_authorized"), expected.get("execution_authorized"))
        )
    return mismatches


def format_table(results):
    headers = ["id", "native_verdict", "disposition", "finding"]
    lines = ["# schema: " + SCHEMA, "\t".join(headers)]
    for got in results:
        values = [got.get(h) for h in headers]
        lines.append("\t".join("" if v is None else str(v) for v in values))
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
    parser = argparse.ArgumentParser(description="Evaluate wimse-aims-162/0.1 offline constraint-binding vectors")
    parser.add_argument("--vectors", default=DEFAULT_VECTORS)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--table", action="store_true")
    args = parser.parse_args(argv)
    bundle, results, failures = run_bundle(args.vectors)
    payload = {
        "schema": SCHEMA,
        "rows": [
            {k: got.get(k) for k in ("id", "native_verdict", "disposition", "finding", "execution_authorized")}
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
