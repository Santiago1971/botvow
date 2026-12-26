#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Offline approval-binding adapter for microsoft/agent-framework#10726.

Schema: msft-af-10726/0.1

The rows replay the cases discussed on #10726, "Python: Pending MCP tool
approval may not be revalidated when the approved tool definition changes".
Field names are fixture names. They are not proposed wire fields, and the
materiality split used here is the one proposed in the issue comments. It is
not a maintainer decision.

Each approval record is bound by a co-signed botvow/0.3 hybrid receipt
(Ed25519 + ML-DSA-87) over the approved tool-definition snapshot, the
approved arguments, and the record fields named in the discussion
(descriptor digest, argument digest, policy version, approver, scope,
expiry). Receipts are stored once and reused by receipt_id.

Fixture descriptor digest:
  SHA-256 of RFC 8785 JCS of the canonical descriptor:
  server name, server origin, remote tool name, inputSchema, annotations,
  approval_mode, and authority fields (side_effect, scope, bounds).
  Object key order does not matter. 100 and 100.0 are the same JSON number.
  authority.scope is compared as a set, so scope order does not matter.
  description is digested separately, because a description-only change is
  discussed as an audit note rather than a fresh approval.
The digest encoding is a fixture rule. #10726 does not ratify one.

The approved snapshot and the execution-time snapshot are supplied inputs.
Offline replay checks the signed binding and compares those snapshots. It
does not prove what an external MCP server executes at runtime, whether the
server changed behavior behind unchanged schema or metadata, or that a live
tools/list result is fresh.

arguments_valid and approval_applies are recorded separately, each with its
own reason, including when an earlier check already stops the call.

When ML-DSA-87 is unavailable, a hybrid receipt is check_not_run / hold,
not invalid.

The adapter never reads expected. No network.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import sys

SCHEMA = "msft-af-10726/0.1"
PROFILE = "msft-af-10726-fixtures"
DIGEST_ALG = "sha256"
CANON = "jcs-rfc8785"
KNOWN_DIGEST_ALGS = {DIGEST_ALG}
KNOWN_CANONS = {CANON}

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
DEFAULT_VECTORS = os.path.join(ROOT, "interop", "msft-af-10726", "vectors.json")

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


def mldsa_available():
    return bool(botvow.has_mldsa())


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _canon_equal(left, right):
    return jcs_bytes(left) == jcs_bytes(right)


def _authority(tool):
    authority = tool.get("authority") if isinstance(tool.get("authority"), dict) else {}
    scope = authority.get("scope")
    if isinstance(scope, list):
        scope = sorted(scope, key=lambda item: jcs_bytes(item))
    return {
        "side_effect": authority.get("side_effect"),
        "scope": scope,
        "bounds": authority.get("bounds"),
    }


def descriptor_object(server, tool):
    """Canonical descriptor covered by the fixture descriptor digest."""
    server = server if isinstance(server, dict) else {}
    tool = tool if isinstance(tool, dict) else {}
    return {
        "server_name": server.get("name"),
        "server_origin": server.get("origin"),
        "name": tool.get("name"),
        "inputSchema": tool.get("inputSchema"),
        "annotations": tool.get("annotations"),
        "approval_mode": tool.get("approval_mode"),
        "authority": _authority(tool),
    }


def descriptor_digest(server, tool):
    return sha256_hex(jcs_bytes(descriptor_object(server, tool)))


def description_digest(tool):
    tool = tool if isinstance(tool, dict) else {}
    return sha256_hex(jcs_bytes(tool.get("description") or ""))


def argument_digest(arguments):
    return sha256_hex(jcs_bytes(arguments if arguments is not None else {}))


def binding_object(approved):
    approved = approved if isinstance(approved, dict) else {}
    server = approved.get("server") if isinstance(approved.get("server"), dict) else {}
    tool = approved.get("tool") if isinstance(approved.get("tool"), dict) else {}
    return {
        "approval_id": approved.get("approval_id"),
        "approved": approved.get("approved"),
        "server": {"name": server.get("name"), "origin": server.get("origin")},
        "tool": {
            "name": tool.get("name"),
            "description": tool.get("description"),
            "inputSchema": tool.get("inputSchema"),
            "annotations": tool.get("annotations"),
            "approval_mode": tool.get("approval_mode"),
            "authority": tool.get("authority"),
        },
        "arguments": approved.get("arguments"),
        "descriptor_digest": approved.get("descriptor_digest"),
        "description_digest": approved.get("description_digest"),
        "argument_digest": approved.get("argument_digest"),
        "policy_version": approved.get("policy_version"),
        "approver": approved.get("approver"),
        "scope": approved.get("scope"),
        "expiry": approved.get("expiry"),
        "digest_alg": approved.get("digest_alg", DIGEST_ALG),
        "canon": approved.get("canon", CANON),
    }


def binding_sha256(approved):
    return sha256_hex(jcs_bytes(binding_object(approved)))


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


def verify_binding_receipt(receipt, approved):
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
    expected = binding_sha256(approved)
    got = _receipt_payload_sha256(receipt)
    if got != expected:
        return False, "tampered_binding", "receipt.payload_sha256=" + str(got) + ";binding_sha256=" + expected
    return True, None, "receipt.payload_sha256=" + str(got)


def _type_ok(value, expected):
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "null":
        return value is None
    return True


def validate_arguments(schema, arguments):
    """Small JSON Schema subset used by the fixtures: required, type, enum."""
    if not isinstance(schema, dict):
        return False, "inputSchema missing"
    if not isinstance(arguments, dict):
        return False, "arguments are not an object"
    required = schema.get("required") if isinstance(schema.get("required"), list) else []
    missing = [name for name in required if name not in arguments]
    if missing:
        return False, "missing required " + ",".join(missing)
    properties = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    for name, value in arguments.items():
        spec = properties.get(name)
        if not isinstance(spec, dict):
            continue
        expected_type = spec.get("type")
        if isinstance(expected_type, str) and not _type_ok(value, expected_type):
            return False, name + " is not " + expected_type
        enum = spec.get("enum")
        if isinstance(enum, list) and value not in enum:
            return False, name + " is not in enum"
    return True, "arguments match the execution-time inputSchema"


def _properties(schema):
    if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
        return schema["properties"]
    return {}


def _required(schema):
    if isinstance(schema, dict) and isinstance(schema.get("required"), list):
        return list(schema["required"])
    return []


def classify_schema_change(before, after):
    """Return material reasons, whether added optional fields are the only schema change,
    and the names of those added optional fields."""
    if _canon_equal(before, after):
        return [], False, []
    reasons = []
    before_props = _properties(before)
    after_props = _properties(after)
    before_req = set(_required(before))
    after_req = set(_required(after))
    added_required = sorted(after_req - before_req)
    if added_required:
        reasons.append("added_required_field:" + ",".join(added_required))
    removed_required = sorted(before_req - after_req)
    if removed_required:
        reasons.append("required_field_removed:" + ",".join(removed_required))
    for name in sorted(set(before_props) & set(after_props)):
        left = before_props[name] if isinstance(before_props[name], dict) else {}
        right = after_props[name] if isinstance(after_props[name], dict) else {}
        if "default" in left or "default" in right:
            if not _canon_equal(left.get("default"), right.get("default")):
                reasons.append("changed_default:" + name)
        left_enum = left.get("enum")
        right_enum = right.get("enum")
        if isinstance(left_enum, list) and isinstance(right_enum, list):
            if set(map(jcs_bytes, right_enum)) < set(map(jcs_bytes, left_enum)):
                reasons.append("narrowed_enum:" + name)
            elif not _canon_equal(left_enum, right_enum) and set(map(jcs_bytes, right_enum)) != set(map(jcs_bytes, left_enum)):
                reasons.append("enum_changed:" + name)
        if left.get("type") != right.get("type"):
            reasons.append("type_changed:" + name)
    removed_props = sorted(set(before_props) - set(after_props))
    if removed_props:
        reasons.append("property_removed:" + ",".join(removed_props))
    added_props = sorted(set(after_props) - set(before_props))
    added_optional = [name for name in added_props if name not in after_req]
    only_optional = False
    if added_optional and not reasons and not added_required:
        # Rebuild the earlier schema with the added optional properties and compare the rest.
        probe = copy.deepcopy(before) if isinstance(before, dict) else {}
        probe_props = dict(_properties(probe))
        for name in added_optional:
            probe_props[name] = copy.deepcopy(after_props[name])
        probe["properties"] = probe_props
        if _canon_equal(probe, after):
            only_optional = True
    if not reasons and not only_optional:
        reasons.append("inputSchema_changed")
    return reasons, only_optional, added_optional if only_optional else []


def _added_optional_defaults(schema, names, arguments):
    """Added optional fields that are absent from the arguments, split by declared default.

    Returns (absent_without_default, with_default); with_default holds
    (name, default) pairs. A field supplied in the arguments is not listed:
    the supplied value is used, not the default.
    """
    props = _properties(schema)
    arguments = arguments if isinstance(arguments, dict) else {}
    without_default = []
    with_default = []
    for name in names:
        if name in arguments:
            continue
        spec = props.get(name) if isinstance(props.get(name), dict) else {}
        if "default" in spec:
            with_default.append((name, spec.get("default")))
        else:
            without_default.append(name)
    return without_default, with_default


# Added optional fields whose declared default changes authority on the face of
# the snapshot (issue discussion, not a maintainer decision).
AUTHORITY_BEARING_DEFAULT_FIELDS = frozenset({"scope", "destination"})


def _format_default(name, value):
    return name + "=" + jcs_bytes(value).decode("utf-8")


def _result(row_id, native, disposition, finding, evidence="", arguments_valid=None,
            arguments_valid_reason=None, approval_applies=None, approval_applies_reason=None,
            audit_note=None):
    return {
        "schema": SCHEMA,
        "id": row_id,
        "native_verdict": native,
        "disposition": disposition,
        "finding": finding,
        "arguments_valid": arguments_valid,
        "arguments_valid_reason": arguments_valid_reason,
        "approval_applies": approval_applies,
        "approval_applies_reason": approval_applies_reason,
        "audit_note": audit_note,
        "execution_authorized": False,
        "evidence": evidence,
    }


def evaluate_row(row, bundle=None):
    """Evaluate one vector row from id and inputs only. Never reads expected."""
    if not isinstance(row, dict):
        row = {}
    row_id = row.get("id")
    inputs = row.get("inputs") if isinstance(row.get("inputs"), dict) else {}
    bundle = bundle if isinstance(bundle, dict) else {}
    receipts = bundle.get("receipts") if isinstance(bundle.get("receipts"), dict) else {}

    def emit(native, disposition, finding, evidence="", **fields):
        return _result(row_id, native, disposition, finding, evidence, **fields)

    profile = inputs.get("profile", PROFILE)
    if profile != PROFILE:
        return emit("unknown_profile", "hold", "unknown_input", "inputs.profile=" + str(profile))

    approved = inputs.get("approved") if isinstance(inputs.get("approved"), dict) else {}
    current = inputs.get("current") if isinstance(inputs.get("current"), dict) else {}

    digest_alg = approved.get("digest_alg", DIGEST_ALG)
    canon = approved.get("canon", CANON)
    if digest_alg not in KNOWN_DIGEST_ALGS or canon not in KNOWN_CANONS:
        return emit(
            "unknown_canonicalization",
            "hold",
            "unknown_input",
            "approved.digest_alg=" + str(digest_alg) + ";approved.canon=" + str(canon),
        )

    receipt_id = inputs.get("receipt_id")
    receipt = receipts.get(receipt_id) if receipt_id else inputs.get("receipt")
    if not receipt_id or not isinstance(receipt, list) or not receipt:
        return emit("not_bound", "fail", "missing_binding", "receipt=missing")

    ok, receipt_finding, receipt_evidence = verify_binding_receipt(receipt, approved)
    if receipt_finding == "check_not_run":
        return emit("check_not_run", "hold", "check_not_run", receipt_evidence)
    if not ok:
        return emit("binding_invalid", "fail", receipt_finding or "tampered_binding", receipt_evidence)

    approved_server = approved.get("server") if isinstance(approved.get("server"), dict) else {}
    approved_tool = approved.get("tool") if isinstance(approved.get("tool"), dict) else {}
    recomputed_descriptor = descriptor_digest(approved_server, approved_tool)
    recomputed_description = description_digest(approved_tool)
    recomputed_arguments = argument_digest(approved.get("arguments"))
    stored = {
        "descriptor_digest": approved.get("descriptor_digest"),
        "description_digest": approved.get("description_digest"),
        "argument_digest": approved.get("argument_digest"),
    }
    if (
        stored["descriptor_digest"] != recomputed_descriptor
        or stored["description_digest"] != recomputed_description
        or stored["argument_digest"] != recomputed_arguments
    ):
        return emit(
            "stored_binding_mismatch",
            "fail",
            "tampered_binding",
            "stored digests do not match the approved snapshot",
        )

    if current.get("definition_available") is False or current.get("tool") in (None, {}):
        return emit(
            "definition_unavailable",
            "hold",
            "definition_unavailable",
            "definition unavailable at resume; approval stays reserved",
            arguments_valid=None,
            arguments_valid_reason="definition_unavailable",
            approval_applies=None,
            approval_applies_reason="definition_unavailable",
        )

    current_server = current.get("server") if isinstance(current.get("server"), dict) else {}
    current_tool = current.get("tool") if isinstance(current.get("tool"), dict) else {}
    current_arguments = current.get("arguments", approved.get("arguments"))

    schema_reasons, only_optional, added_optional = classify_schema_change(
        approved_tool.get("inputSchema"), current_tool.get("inputSchema")
    )
    material = []
    if approved_server.get("name") != current_server.get("name"):
        material.append("server_name_changed")
    if approved_server.get("origin") != current_server.get("origin"):
        material.append("server_origin_changed")
    if approved_tool.get("name") != current_tool.get("name"):
        material.append("tool_name_changed")
    material.extend(schema_reasons)
    if not _canon_equal(approved_tool.get("annotations"), current_tool.get("annotations")):
        material.append("annotations_changed")
    if approved_tool.get("approval_mode") != current_tool.get("approval_mode"):
        material.append("approval_mode_changed")
    if not _canon_equal(_authority(approved_tool), _authority(current_tool)):
        material.append("authority_changed")
    if not _canon_equal(approved.get("arguments"), current_arguments):
        material.append("arguments_changed")
    if approved.get("policy_version") != current.get("policy_version", approved.get("policy_version")):
        material.append("policy_version_changed")

    resume_at = current.get("resume_at")
    expiry = approved.get("expiry")
    expired = isinstance(resume_at, str) and isinstance(expiry, str) and resume_at > expiry
    if expired:
        material.append("approval_expired")

    description_changed = (approved_tool.get("description") or "") != (current_tool.get("description") or "")
    audit_note = None
    if description_changed:
        audit_note = (
            "description_changed;approved_description_digest="
            + recomputed_description
            + ";current_description_digest="
            + description_digest(current_tool)
        )

    valid, valid_reason = validate_arguments(current_tool.get("inputSchema"), current_arguments)

    if current.get("runtime_behavior_changed") is True and not material and not description_changed:
        return emit(
            "runtime_behavior_not_established",
            "hold",
            "runtime_behavior_not_established",
            "published definition and metadata unchanged; runtime behavior is outside the snapshot",
            arguments_valid=valid,
            arguments_valid_reason=valid_reason,
            approval_applies=None,
            approval_applies_reason="runtime_behavior_not_established",
        )

    if description_changed and approved.get("description_load_bearing") is True and not material and not only_optional:
        return emit(
            "description_load_bearing_unresolved",
            "hold",
            "unknown_input",
            "description changed and was marked load-bearing; the discussion requires at least an audit note and does not settle fresh approval",
            arguments_valid=valid,
            arguments_valid_reason=valid_reason,
            approval_applies=None,
            approval_applies_reason="unknown_input",
            audit_note=audit_note,
        )

    # Added optional fields split by declared default (issue discussion, not a
    # maintainer decision):
    # no default and absent from the arguments: nothing the approval covered changes,
    # so evaluation falls through and the approval still applies;
    # a declared default and absent from the arguments, split by what the default changes:
    #   authority-bearing default (scope, destination): the default changes authority
    #   on the face of the snapshot, so the approval does not apply and the default
    #   is recorded;
    #   behaviour default (for example timeout_s): the default may or may not change
    #   the outcome, so hold and record the default.
    optional_without_default = []
    authority_default_recorded = None
    other_default_recorded = ""
    if only_optional and not material:
        if description_changed and approved.get("description_load_bearing") is True:
            return emit(
                "description_load_bearing_unresolved",
                "hold",
                "unknown_input",
                "description changed and was marked load-bearing; the discussion requires at least an audit note and does not settle fresh approval",
                arguments_valid=valid,
                arguments_valid_reason=valid_reason,
                approval_applies=None,
                approval_applies_reason="unknown_input",
                audit_note=audit_note,
            )
        optional_without_default, optional_with_default = _added_optional_defaults(
            current_tool.get("inputSchema"), added_optional, current_arguments
        )
        authority_defaults = [
            (name, value) for name, value in optional_with_default
            if name in AUTHORITY_BEARING_DEFAULT_FIELDS
        ]
        behaviour_defaults = [
            (name, value) for name, value in optional_with_default
            if name not in AUTHORITY_BEARING_DEFAULT_FIELDS
        ]
        if authority_defaults:
            # Authority-bearing defaults refuse the approval outright. Any other
            # default added alongside is recorded in the reason as well.
            authority_default_recorded = ",".join(
                _format_default(name, value) for name, value in authority_defaults
            )
            other_default_recorded = ",".join(
                _format_default(name, value) for name, value in behaviour_defaults
            )
            material.extend(
                "added_optional_field_default_authority:" + name for name, _value in authority_defaults
            )
        elif behaviour_defaults:
            optional_with_default = behaviour_defaults
            recorded = ",".join(_format_default(name, value) for name, value in optional_with_default)
            fields = ",".join(name for name, _value in optional_with_default)
            reason = (
                "added optional field " + fields + " declares a default and is absent from the approved arguments"
                + "; default " + recorded
                + "; the call that runs can change without changing the approved arguments"
                + "; whether the default alters behaviour is not established offline"
            )
            return emit(
                "added_optional_field_default_unresolved",
                "hold",
                "unknown_input",
                "arguments_valid=" + str(valid).lower()
                + ";approval_applies=unknown;added_optional_default=" + recorded
                + ";" + receipt_evidence + ";execution_authorized=false",
                arguments_valid=valid,
                arguments_valid_reason=valid_reason,
                approval_applies=None,
                approval_applies_reason=reason,
                audit_note=audit_note,
            )

    approval_applies = not material
    if approval_applies:
        approval_reason = "approved descriptor and arguments unchanged"
        if optional_without_default:
            approval_reason = (
                "added optional field " + ",".join(optional_without_default)
                + " has no default and is absent from the approved arguments"
                + "; nothing the approval covered changes"
            )
        if description_changed:
            approval_reason = "description-only change; audit note recorded"
            if optional_without_default:
                approval_reason += (
                    "; added optional field " + ",".join(optional_without_default)
                    + " has no default and is absent from the approved arguments"
                )
    elif authority_default_recorded is not None:
        fields = ",".join(item.split("=", 1)[0] for item in authority_default_recorded.split(","))
        approval_reason = (
            "added optional field " + fields + " declares a default and is absent from the approved arguments"
            + "; default " + authority_default_recorded
            + "; the default changes authority on the face of the snapshot, with no extra runtime evidence needed"
            + "; the approval does not apply"
        )
        if other_default_recorded:
            approval_reason += "; other added optional default " + other_default_recorded
        others = [item for item in material if not item.startswith("added_optional_field_default_authority:")]
        if others:
            approval_reason += ";" + ",".join(others)
    else:
        approval_reason = ",".join(material)

    if approval_applies and valid and description_changed:
        native, disposition, finding = "description_changed_audit_note", "pass", "description_changed_audit_note"
    elif approval_applies and valid:
        native, disposition, finding = "approval_applies", "pass", "valid"
    elif approval_applies and not valid:
        native, disposition, finding = "arguments_invalid", "fail", "arguments_invalid"
    elif (not approval_applies) and (not valid):
        native, disposition, finding = "arguments_invalid_and_approval_does_not_apply", "fail", "both_gates_failed"
    else:
        native, disposition, finding = "approval_does_not_apply", "fail", material[0].split(":")[0]

    evidence = (
        "arguments_valid=" + str(valid).lower()
        + ";approval_applies=" + str(approval_applies).lower()
        + ";" + receipt_evidence
        + ";execution_authorized=false"
    )
    if authority_default_recorded is not None:
        evidence = (
            "arguments_valid=" + str(valid).lower()
            + ";approval_applies=" + str(approval_applies).lower()
            + ";added_optional_default_authority=" + authority_default_recorded
            + ";" + receipt_evidence
            + ";execution_authorized=false"
        )
    return emit(
        native,
        disposition,
        finding,
        evidence,
        arguments_valid=valid,
        arguments_valid_reason=valid_reason,
        approval_applies=approval_applies,
        approval_applies_reason=approval_reason,
        audit_note=audit_note,
    )


def evaluate_vectors(bundle):
    return [evaluate_row(row, bundle) for row in bundle.get("rows") or []]


COMPARE_KEYS = (
    "native_verdict",
    "disposition",
    "finding",
    "arguments_valid",
    "approval_applies",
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
    headers = ["id", "native_verdict", "disposition", "finding", "arguments_valid", "approval_applies"]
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


def main(argv=None):
    parser = argparse.ArgumentParser(description="Evaluate msft-af-10726/0.1 offline approval-binding vectors")
    parser.add_argument("--vectors", default=DEFAULT_VECTORS)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--table", action="store_true")
    args = parser.parse_args(argv)
    bundle, results, failures = run_bundle(args.vectors)
    payload = {
        "schema": SCHEMA,
        "rows": [
            {k: got.get(k) for k in (
                "id", "native_verdict", "disposition", "finding",
                "arguments_valid", "approval_applies", "execution_authorized",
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
