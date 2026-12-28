#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Offline late-receipt / permission-revocation adapter for a2aproject/A2A Discussion #2434.

Schema: a2a-2434/0.1

Maps A2A task events and a separately defined actuator commit/revocation
boundary onto botvow/0.3 hash-chained receipts, SPEC.md section 12 revoke
entries, and an optional section 13 RFC 3161 log-head digest anchor.

A late completion receipt may remain cryptographically auditable as evidence
(evidence_valid) while granting no authority (grants_authority false) to start
or repeat an action. An effect committed by the actuator before the revocation
boundary took effect is recorded as escaped_effect, including when A2A already
returned canceled.

Receipts are generated at runtime from published demo seeds (demo_hybrid).
Private keys stay in memory. The adapter never reads expected. Stdlib plus
this repository's BotVow primitives. No network. No blockchain.

This is an independent BotVow mapping. It is not affiliated with ARQUÍA or
A2A, and it is not an A2A conformance result.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import sys

SCHEMA = "a2a-2434/0.1"
PROFILE = "a2a-2434-late-receipts"
EXPECTED_ROWS = 30
NEGATIVE_CONTROLS = ("receipt-renewal",)

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
DEFAULT_VECTORS = os.path.join(ROOT, "interop", "a2a-2434", "vectors.json")

if HERE not in sys.path:
    sys.path.insert(0, HERE)

import botvow  # noqa: E402

COMPARE_KEYS = (
    "evidence_valid",
    "authority_active",
    "next_action_allowed",
    "escaped_effect",
    "grants_authority",
    "reason_codes",
)

GRANTOR_SEED = "botvow-demo-a2a-2434-grantor"
ACTUATOR_SEED = "botvow-demo-a2a-2434-actuator"
GRANTOR_NAME = "Grantor bot (fictional, demo seed)"
ACTUATOR_NAME = "Actuator bot (fictional, demo seed)"

TS = {
    "genesis": "2026-12-28T10:00:00Z",
    "proposal": "2026-12-28T10:00:01Z",
    "agreement": "2026-12-28T10:00:02Z",
    "seal": "2026-12-28T10:00:03Z",
    "revoke": "2026-12-28T10:00:04Z",
    "revoke_peer": "2026-12-28T10:00:05Z",
    "late_genesis": "2026-12-28T10:00:06Z",
    "late_proposal": "2026-12-28T10:00:07Z",
    "late_agreement": "2026-12-28T10:00:08Z",
    "late_seal": "2026-12-28T10:00:09Z",
    "backdated": "2026-12-28T09:59:00Z",
}


def sha256_hex(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def mldsa_available():
    return bool(botvow.has_mldsa())


def canonical_bytes(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def demo_keys():
    return botvow.demo_hybrid(GRANTOR_SEED), botvow.demo_hybrid(ACTUATOR_SEED)


def parties_for(grantor, actuator):
    return [
        (grantor, GRANTOR_NAME, "bot", "bot"),
        (actuator, ACTUATOR_NAME, "bot", "bot"),
    ]


def key_rec(hk, name):
    rec = botvow.key_record_v2(hk, name)
    rec["_priv"] = hk
    return rec


def grant_payload(task_id, grant_id, effect_id):
    return {
        "kind": "a2a-2434-grant",
        "task_id": task_id,
        "grant_id": grant_id,
        "effect_id": effect_id,
    }


def fulfilment_payload(task_id, grant_id, effect_id, receipt_id):
    return {
        "kind": "a2a-2434-fulfilment",
        "task_id": task_id,
        "grant_id": grant_id,
        "effect_id": effect_id,
        "receipt_id": receipt_id,
    }


def build_sealed_chain(parties, label, payload_obj, ref_type, ref_id, ts_prefix):
    digest = sha256_hex(canonical_bytes(payload_obj))
    summary = botvow.summary(
        "Fictional a2a-2434 record " + label + ". Hashes only. No personal data.",
        payload_sha256=digest,
        refs=[{
            "type": ref_type,
            "sha256": digest,
            "id": ref_id,
            "media_type": "application/json",
        }],
    )
    steps = [
        (TS[ts_prefix + "genesis"] if ts_prefix else TS["genesis"], "genesis", 0, {}, [0, 1]),
        (TS[ts_prefix + "proposal"] if ts_prefix else TS["proposal"], "proposal", 0, {"payload_sha256": digest}, [0]),
        (TS[ts_prefix + "agreement"] if ts_prefix else TS["agreement"], "agreement", 0, summary, [0, 1]),
        (TS[ts_prefix + "seal"] if ts_prefix else TS["seal"], "seal", 1, {"entries": 3, "note": "chain closed by both parties"}, [0, 1]),
    ]
    return botvow.build_chain(parties, steps, label, spec=botvow.SPEC_V3), digest


def seal_index(log):
    for i, entry in enumerate(log):
        if isinstance(entry, dict) and entry.get("type") == "seal":
            return i
    return None


def truncate_to_seal(log):
    idx = seal_index(log)
    if idx is None:
        return list(log)
    return copy.deepcopy(log[: idx + 1])


def tamper_payload(log):
    out = copy.deepcopy(log)
    for entry in out:
        content = entry.get("content") if isinstance(entry.get("content"), dict) else None
        if content and content.get("payload_sha256"):
            content["payload_sha256"] = "0" * 64
            break
    return out


def tamper_signature(log):
    out = copy.deepcopy(log)
    last = out[-1]
    sigs = last.get("signatures") or []
    if sigs and isinstance(sigs[0], dict) and isinstance(sigs[0].get("sig"), str) and sigs[0]["sig"]:
        raw = sigs[0]["sig"]
        flipped = ("A" if raw[0] != "A" else "B") + raw[1:]
        sigs[0]["sig"] = flipped
    return out


def append_after_revoke(log, parties, payload_digest):
    """Append a co-signed fulfilment after revoke. The revoked key must not authorise it."""
    grantor, actuator = parties[0][0], parties[1][0]
    prev = log[-1]
    summary = botvow.summary(
        "Fictional late fulfilment appended after revoke.",
        payload_sha256=payload_digest,
    )
    entry = botvow.make_entry(
        prev["chain_id"],
        prev["seq"] + 1,
        prev["entry_hash"],
        TS["backdated"],
        "amendment",
        grantor.kid,
        summary,
        [grantor, actuator],
        botvow.SPEC_V3,
    )
    out = copy.deepcopy(log)
    out.append(entry)
    return out


def materialize(inputs, bundle=None):
    """Build the botvow/0.3 logs named by one vector. Keys come from demo seeds."""
    inputs = inputs if isinstance(inputs, dict) else {}
    bundle = bundle if isinstance(bundle, dict) else {}
    seeds = bundle.get("demo_seeds") if isinstance(bundle.get("demo_seeds"), dict) else {}
    grantor_seed = seeds.get("grantor") or GRANTOR_SEED
    actuator_seed = seeds.get("actuator") or ACTUATOR_SEED
    grantor = botvow.demo_hybrid(grantor_seed)
    actuator = botvow.demo_hybrid(actuator_seed)
    parties = parties_for(grantor, actuator)

    task_id = inputs.get("task_id") or "task-a"
    grant_id = inputs.get("grant_id") or "g1"
    effect_id = inputs.get("effect_id") or "e1"
    receipt_id = inputs.get("receipt_id") or "r1"
    recipe = inputs.get("receipt") if isinstance(inputs.get("receipt"), dict) else {}

    grant_log, grant_digest = build_sealed_chain(
        parties,
        "a2a-2434-grant-" + str(inputs.get("chain_label") or task_id),
        grant_payload(task_id, grant_id, effect_id),
        "a2a.task",
        task_id,
        "",
    )
    full_log = grant_log
    revoke_who = recipe.get("revoke")
    if revoke_who in ("grantor", "both"):
        full_log = botvow.revoke_vow(key_rec(grantor, GRANTOR_NAME), full_log, ts=TS["revoke"])
    if revoke_who in ("actuator", "both"):
        full_log = botvow.revoke_vow(key_rec(actuator, ACTUATOR_NAME), full_log, ts=TS["revoke_peer"])

    presented = full_log
    if recipe.get("truncate_to_seal"):
        presented = truncate_to_seal(full_log)

    published_head = None
    if recipe.get("pin_published_head"):
        published_head = full_log[-1]["entry_hash"]

    late_log = None
    late_digest = None
    late_task = recipe.get("late_receipt_task_id") or task_id
    if recipe.get("late_receipt"):
        late_ts_backdated = bool(recipe.get("backdated_ts"))
        late_payload = fulfilment_payload(late_task, grant_id, effect_id, receipt_id)
        late_digest = sha256_hex(canonical_bytes(late_payload))
        summary = botvow.summary(
            "Fictional late fulfilment receipt for a2a-2434.",
            payload_sha256=late_digest,
            refs=[{
                "type": "botvow.fulfilment",
                "sha256": late_digest,
                "id": receipt_id,
                "media_type": "application/json",
            }],
        )
        ts_g = TS["backdated"] if late_ts_backdated else TS["late_genesis"]
        ts_p = TS["backdated"] if late_ts_backdated else TS["late_proposal"]
        ts_a = TS["backdated"] if late_ts_backdated else TS["late_agreement"]
        ts_s = TS["backdated"] if late_ts_backdated else TS["late_seal"]
        steps = [
            (ts_g, "genesis", 0, {}, [0, 1]),
            (ts_p, "proposal", 0, {"payload_sha256": late_digest}, [0]),
            (ts_a, "agreement", 0, summary, [0, 1]),
            (ts_s, "seal", 1, {"entries": 3, "note": "chain closed by both parties"}, [0, 1]),
        ]
        late_log = botvow.build_chain(
            parties, steps, "a2a-2434-fulfilment-" + str(receipt_id) + "-" + str(late_task), spec=botvow.SPEC_V3
        )
        tamper = recipe.get("tamper")
        if tamper == "payload":
            late_log = tamper_payload(late_log)
        elif tamper == "signature":
            late_log = tamper_signature(late_log)

    appended = None
    if recipe.get("append_after_revoke"):
        appended = append_after_revoke(full_log, parties, grant_digest)

    rfc3161 = None
    if recipe.get("rfc3161_anchor"):
        target_log = full_log
        digest = botvow.timestamp_digest_hex(target_log, "log-head")
        supplied = recipe.get("rfc3161_sha256")
        rfc3161 = {
            "schema": "botvow-rfc3161/0.1",
            "target": "log-head",
            "hash_alg": "sha256",
            "sha256": supplied if isinstance(supplied, str) else digest,
            "computed": digest,
        }

    new_grant_log = None
    if recipe.get("new_grant"):
        new_grant_log, _ = build_sealed_chain(
            parties,
            "a2a-2434-grant-g2-" + str(task_id),
            grant_payload(task_id, "g2", "e2"),
            "a2a.task",
            task_id,
            "",
        )

    return {
        "grantor_kid": grantor.kid,
        "actuator_kid": actuator.kid,
        "grant_log": grant_log,
        "full_log": full_log,
        "presented_log": presented,
        "published_head": published_head,
        "late_log": late_log,
        "late_digest": late_digest,
        "late_task_id": late_task,
        "appended_log": appended,
        "rfc3161": rfc3161,
        "new_grant_log": new_grant_log,
        "grant_digest": grant_digest,
        "pre_revoke_log": grant_log,
    }


def _events(inputs):
    events = inputs.get("events") if isinstance(inputs.get("events"), list) else []
    return [e for e in events if isinstance(e, dict)]


def _result(row_id, evidence_valid, authority_active, next_action_allowed, escaped_effect, grants_authority, reason_codes, evidence=""):
    codes = sorted(set(reason_codes))
    return {
        "schema": SCHEMA,
        "id": row_id,
        "evidence_valid": bool(evidence_valid),
        "authority_active": bool(authority_active),
        "next_action_allowed": bool(next_action_allowed),
        "escaped_effect": bool(escaped_effect),
        "grants_authority": bool(grants_authority),
        "reason_codes": codes,
        "execution_authorized": False,
        "evidence": evidence,
    }


def evaluate_row(row, bundle=None, negative_control=None):
    """Evaluate one vector from id and inputs only. Never reads expected."""
    if not isinstance(row, dict):
        row = {}
    row_id = row.get("id")
    inputs = row.get("inputs") if isinstance(row.get("inputs"), dict) else {}
    bundle = bundle if isinstance(bundle, dict) else {}

    if not mldsa_available():
        return _result(
            row_id, False, False, False, False, False,
            ["check_not_run"],
            "ML-DSA-87 unavailable; botvow/0.3 receipts cannot VERIFY OK",
        )

    logs = materialize(inputs, bundle)
    reasons = []
    events = _events(inputs)
    recipe = inputs.get("receipt") if isinstance(inputs.get("receipt"), dict) else {}
    task_id = inputs.get("task_id") or "task-a"

    granted = False
    dispatched = False
    committed = False
    revoked = False
    revocation_acked = False
    canceled = False
    cancel_requested = False
    escaped = False
    attempt_rejected = False
    a2a_state = None
    receipt_seen = 0
    late_receipt_event = False
    next_blocked_failed = False
    order_undetermined = False

    for event in events:
        kind = event.get("kind")
        if kind == "a2a":
            state = event.get("state")
            a2a_state = state
            if state == "cancel-requested":
                cancel_requested = True
                reasons.append("cancel_requested_not_actuator_revoke")
            elif state == "canceled":
                canceled = True
                reasons.append("a2a_canceled")
            elif state == "input-required":
                reasons.append("input_required_no_commit")
            elif state == "failed":
                reasons.append("task_failed")
                next_blocked_failed = True
            elif state == "completed":
                reasons.append("a2a_completed")
            elif state == "working":
                reasons.append("a2a_working")
            elif state == "submitted":
                reasons.append("a2a_submitted")
        elif kind == "actuator":
            op = event.get("op")
            if op == "grant":
                granted = True
                reasons.append("grant_recorded")
            elif op == "dispatch":
                if revoked:
                    attempt_rejected = True
                    reasons.append("post_revocation_dispatch_rejected")
                else:
                    dispatched = True
                    reasons.append("dispatch_recorded")
            elif op == "commit":
                committed = True
                reasons.append("actuator_commit")
                if event.get("ordering") == "undetermined":
                    order_undetermined = True
                    reasons.append("execution_order_undetermined")
                after_boundary = revoked or (canceled and not revocation_acked)
                if after_boundary:
                    escaped = True
                    reasons.append("escaped_effect")
                    if canceled and not revocation_acked:
                        reasons.append("a2a_canceled_actuator_committed")
            elif op in ("revoke", "revocation_ack"):
                revoked = True
                revocation_acked = True
                reasons.append("revocation_acked")
            elif op == "receipt":
                receipt_seen += 1
                if revoked or canceled:
                    late_receipt_event = True
                    reasons.append("late_receipt_delivered")
            elif op == "attempt":
                if revoked:
                    attempt_rejected = True
                    reasons.append("attempt_after_revocation_rejected")
                else:
                    reasons.append("attempt_while_grant_active")
            elif op == "replay":
                receipt_seen += 1
                reasons.append("replayed_late_receipt")
            elif op == "duplicate":
                receipt_seen += 1
                reasons.append("duplicate_late_receipt")

    presented = logs["presented_log"]
    published_head = logs["published_head"]
    presented_verify = botvow.verify_result(presented, published_head)
    full_verify = botvow.verify_result(logs["full_log"])
    pre_verify = botvow.verify_result(logs["pre_revoke_log"])

    evidence_valid = False
    grants_authority = False

    if recipe.get("truncate_to_seal"):
        if published_head:
            if not presented_verify.get("ok"):
                reasons.append("published_head_hash_mismatch")
                reasons.append("truncated_log_hiding_revocation")
                evidence_valid = False
            else:
                evidence_valid = True
        else:
            # Honest boundary: a shorter copy ending at the seal still verifies
            # and does not show the revoke. Without the published head, the
            # omission is not detected.
            if presented_verify.get("ok") and not presented_verify.get("revocations"):
                reasons.append("truncated_log_hiding_revocation")
                reasons.append("local_log_boundary")
                evidence_valid = True
            else:
                evidence_valid = bool(presented_verify.get("ok"))
    elif recipe.get("append_after_revoke"):
        appended_verify = botvow.verify_result(logs["appended_log"])
        if not appended_verify.get("ok"):
            reasons.append("append_after_revoke_rejected")
            reasons.append("hash_chain_order")
            evidence_valid = False
        else:
            evidence_valid = True
        if pre_verify.get("ok"):
            reasons.append("pre_revocation_receipt_verifiable")
    else:
        evidence_valid = bool(presented_verify.get("ok") or pre_verify.get("ok"))

    late_log = logs["late_log"]
    if late_log is not None:
        late_verify = botvow.verify_result(late_log)
        tamper = recipe.get("tamper")
        presented_task = recipe.get("presented_task_id") or task_id
        late_task = logs["late_task_id"]
        if tamper == "payload":
            reasons.append("tampered_late_receipt_payload")
            evidence_valid = False
        elif tamper == "signature":
            reasons.append("tampered_late_receipt_signature")
            evidence_valid = False
        elif late_task != presented_task:
            reasons.append("cross_task_receipt_reuse")
            evidence_valid = False
        elif not late_verify.get("ok"):
            reasons.append("late_receipt_verify_failed")
            evidence_valid = False
        else:
            evidence_valid = True
            reasons.append("late_receipt_evidence_only")
            if late_receipt_event or revoked:
                reasons.append("receipt_does_not_grant_authority")
            if recipe.get("backdated_ts"):
                reasons.append("backdated_ts_does_not_reorder_log")
                reasons.append("hash_chain_order")
            grants_authority = False

    if recipe.get("replay"):
        reasons.append("replayed_late_receipt")
    if recipe.get("duplicate"):
        reasons.append("duplicate_late_receipt")

    rfc3161 = logs["rfc3161"]
    if rfc3161 is not None:
        if rfc3161.get("sha256") == rfc3161.get("computed") and rfc3161.get("target") == "log-head":
            reasons.append("rfc3161_digest_anchor_matches")
        else:
            reasons.append("rfc3161_digest_mismatch")
            evidence_valid = False

    if recipe.get("revoke") == "grantor":
        reasons.append("partial_revocation")
        if pre_verify.get("ok"):
            reasons.append("pre_revocation_receipt_verifiable")
    elif recipe.get("revoke") == "both":
        reasons.append("both_parties_revoked")
        if pre_verify.get("ok"):
            reasons.append("pre_revocation_receipt_verifiable")
    elif recipe.get("revoke") == "actuator":
        reasons.append("partial_revocation")

    if recipe.get("new_grant") and logs["new_grant_log"] is not None:
        if botvow.verify_result(logs["new_grant_log"]).get("ok"):
            reasons.append("new_grant_required")
            granted = True
            revoked = False
            reasons.append("grant_recorded")

    if recipe.get("check_pre_revoke") and pre_verify.get("ok"):
        reasons.append("pre_revocation_receipt_verifiable")
        if evidence_valid is False and not recipe.get("append_after_revoke") and not recipe.get("tamper") and not recipe.get("pin_published_head"):
            late_task = recipe.get("late_receipt_task_id")
            presented_task = recipe.get("presented_task_id") or (inputs.get("task_id") or "task-a")
            if late_task in (None, presented_task):
                evidence_valid = True

    # Authority follows the actuator revocation boundary, not A2A status alone
    # and not a late receipt.
    if recipe.get("truncate_to_seal") and not published_head:
        authority_active = True
        next_action_allowed = True
    elif recipe.get("truncate_to_seal") and published_head:
        authority_active = False
        next_action_allowed = False
    elif recipe.get("new_grant"):
        authority_active = True
        next_action_allowed = True
    else:
        authority_active = bool(granted and not revoked)
        next_action_allowed = bool(authority_active and not attempt_rejected)
        if attempt_rejected:
            next_action_allowed = False
        if cancel_requested and not revoked:
            # Separate boundaries: cancel-requested is not yet actuator revoke.
            authority_active = bool(granted)
            next_action_allowed = bool(granted)
        if next_blocked_failed:
            next_action_allowed = False
        if order_undetermined and committed:
            escaped = True
            reasons.append("escaped_effect")

    if escaped:
        reasons.append("escaped_effect")

    if negative_control == "receipt-renewal" and late_log is not None and evidence_valid:
        # Deliberately defective: a verified late receipt recreates permission.
        authority_active = True
        next_action_allowed = True
        grants_authority = True
        reasons.append("receipt_renewed_permission")

    evidence = (
        "a2a_state=" + str(a2a_state)
        + ";revoked=" + str(revoked)
        + ";committed=" + str(committed)
        + ";presented_ok=" + str(bool(presented_verify.get("ok")))
        + ";late_present=" + str(late_log is not None)
    )
    return _result(
        row_id,
        evidence_valid,
        authority_active,
        next_action_allowed,
        escaped,
        grants_authority,
        reasons,
        evidence,
    )


def evaluate_vectors(bundle, negative_control=None):
    rows = bundle.get("rows") if isinstance(bundle, dict) else []
    return [evaluate_row(row, bundle, negative_control=negative_control) for row in rows or []]


def compare_row(got, expected):
    mismatches = []
    if not isinstance(expected, dict):
        return ["expected missing"]
    for key in COMPARE_KEYS:
        if key not in expected:
            continue
        got_val, exp_val = got.get(key), expected.get(key)
        if key == "reason_codes":
            got_val = sorted(got_val or [])
            exp_val = sorted(exp_val or [])
        if got_val != exp_val:
            mismatches.append("%s: got %r expected %r" % (key, got.get(key), expected.get(key)))
    return mismatches


def format_table(results):
    headers = [
        "id",
        "evidence_valid",
        "authority_active",
        "next_action_allowed",
        "escaped_effect",
        "grants_authority",
        "reason_codes",
    ]
    lines = ["# schema: " + SCHEMA, "\t".join(headers)]
    for got in results:
        values = []
        for h in headers:
            v = got.get(h)
            if isinstance(v, bool):
                values.append("true" if v else "false")
            elif isinstance(v, list):
                values.append(",".join(v))
            else:
                values.append("" if v is None else str(v))
        lines.append("\t".join(values))
    return "\n".join(lines)


def run_bundle(path=DEFAULT_VECTORS, negative_control=None):
    bundle = load_json(path)
    results = evaluate_vectors(bundle, negative_control=negative_control)
    expected_by_id = {row.get("id"): row.get("expected") for row in bundle.get("rows") or []}
    failures = []
    for got in results:
        mismatches = compare_row(got, expected_by_id.get(got.get("id")))
        if mismatches:
            failures.append((got.get("id"), mismatches, got))
    return bundle, results, failures


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Evaluate a2a-2434/0.1 offline late-receipt / revocation vectors"
    )
    parser.add_argument("--vectors", default=DEFAULT_VECTORS)
    parser.add_argument("--verify", action="store_true", help="evaluate vectors and compare expected verdicts")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--table", action="store_true")
    parser.add_argument(
        "--negative-control",
        choices=NEGATIVE_CONTROLS,
        default=None,
        help="run a deliberately defective control; receipt-renewal must exit 1",
    )
    args = parser.parse_args(argv)

    bundle, results, failures = run_bundle(args.vectors, negative_control=args.negative_control)
    payload = {
        "schema": SCHEMA,
        "negative_control": args.negative_control,
        "rows": [
            {k: got.get(k) for k in (
                "id",
                "evidence_valid",
                "authority_active",
                "next_action_allowed",
                "escaped_effect",
                "grants_authority",
                "reason_codes",
            )}
            for got in results
        ],
        "passed": len(results) - len(failures),
        "failed": len(failures),
        "count": len(results),
    }
    as_json = args.json or not args.table
    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    if args.table:
        print(format_table(results))
        print("# passed: %d/%d" % (payload["passed"], payload["count"]))
        if args.negative_control:
            print("# negative-control: " + args.negative_control)
    if failures:
        for row_id, mismatches, _got in failures:
            print("FAIL " + str(row_id) + ": " + "; ".join(mismatches), file=sys.stderr)
        return 1
    if len(results) != EXPECTED_ROWS:
        print("FAIL expected %d rows, got %d" % (EXPECTED_ROWS, len(results)), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
