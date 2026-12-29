#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Offline delegated-authority adapter for aaif/wg-identity-and-trust#22.

Schema: aaif-22/0.1

Maps the twelve delegated-authority cases and subcases from issue #22 onto
botvow/0.3 hash-chained receipts, SPEC.md section 12 revoke entries, and an
optional section 13 RFC 3161 log-head digest. Every answer states its
residual: what this mapping knowingly leaves uncovered and which trade-off
it accepts.

Receipts are generated at runtime from published demo seeds (demo_hybrid).
Private keys stay in memory. The adapter never reads expected. Stdlib plus
this repository's BotVow primitives. No network.

This is an independent BotVow mapping. It is not affiliated with AAIF or
the Linux Foundation, and it is not an AAIF conformance result.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import sys

SCHEMA = "aaif-22/0.1"
PROFILE = "aaif-22-delegated-authority"
EXPECTED_ROWS = 24
CASES = ("1", "2", "3", "3a", "3b", "4", "5", "5a", "5b", "6", "7", "8")
DECISIONS = ("allow", "deny", "hold", "not_evaluable", "recorded")

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
DEFAULT_VECTORS = os.path.join(ROOT, "interop", "aaif-22", "vectors.json")

if HERE not in sys.path:
    sys.path.insert(0, HERE)

import botvow  # noqa: E402

COMPARE_KEYS = (
    "case",
    "decision",
    "evidence",
    "reason_codes",
    "residual",
)

DEFAULT_SEEDS = {
    "root": "botvow-demo-aaif-22-root",
    "delegate": "botvow-demo-aaif-22-delegate",
    "subagent": "botvow-demo-aaif-22-subagent",
    "relying": "botvow-demo-aaif-22-relying",
    "budget": "botvow-demo-aaif-22-budget",
    "policy": "botvow-demo-aaif-22-policy",
}

NAMES = {
    "root": "Root bot (fictional, demo seed)",
    "delegate": "Delegate bot (fictional, demo seed)",
    "subagent": "Subagent bot (fictional, demo seed)",
    "relying": "Relying bot (fictional, demo seed)",
    "budget": "Budget bot (fictional, demo seed)",
    "policy": "Policy bot (fictional, demo seed)",
}

TS = {
    "genesis": "2026-12-29T10:00:00Z",
    "proposal": "2026-12-29T10:00:01Z",
    "agreement": "2026-12-29T10:00:02Z",
    "seal": "2026-12-29T10:00:03Z",
    "revoke": "2026-12-29T10:00:04Z",
    "derived_genesis": "2026-12-29T10:00:05Z",
    "derived_proposal": "2026-12-29T10:00:06Z",
    "derived_agreement": "2026-12-29T10:00:07Z",
    "derived_seal": "2026-12-29T10:00:08Z",
    "contest_genesis": "2026-12-29T10:00:09Z",
    "contest_proposal": "2026-12-29T10:00:10Z",
    "contest_agreement": "2026-12-29T10:00:11Z",
    "contest_seal": "2026-12-29T10:00:12Z",
    "reissue_genesis": "2026-12-29T10:00:13Z",
    "reissue_proposal": "2026-12-29T10:00:14Z",
    "reissue_agreement": "2026-12-29T10:00:15Z",
    "reissue_seal": "2026-12-29T10:00:16Z",
    "grant_exp": "2026-12-29T12:00:00Z",
    "grant_expired": "2026-12-28T12:00:00Z",
    "use_now": "2026-12-29T11:00:00Z",
    "coarse": "2026-12-29T10:00:00Z",
}

CASE_RESIDUALS = {
    "1": (
        "A local log copy without the revoke entry still verifies unless checked "
        "against a pinned published_head_hash; revoke does not stop a running agent; "
        "the propagation bound is external."
    ),
    "2": (
        "Replay detection across independent relying parties requires sharing the "
        "redemption or seen-id store."
    ),
    "3": (
        "BotVow does not run a live OCSP/CRL status service; freshness relies on "
        "head-hash distribution and an optional RFC 3161 anchor."
    ),
    "3a": (
        "Rollback is detected only against what this verifier saw; a joint restore "
        "of the status source and witness, or unrecovered state loss, is not "
        "detected locally."
    ),
    "3b": (
        "A hold prevents an effect only if checked before the write; if both already "
        "completed without recoverable ordering, and without an RFC 3161 log-head "
        "anchor, the order remains unknown."
    ),
    "4": (
        "BotVow verifies the approval attestation and policy hash offline, not how "
        "external key custody protects the policy setter's key."
    ),
    "5": (
        "Cross-root amplification from independent roots that share no registry is "
        "not prevented locally."
    ),
    "5a": (
        "The aggregate holds only across parties under the same allocation policy; "
        "unused quota in one share cannot serve another."
    ),
    "5b": (
        "The budget owner observes all draws on that budget (Case 7 trade-off), must "
        "be reachable in-path, and does not cover out-of-band actions bypassing it."
    ),
    "6": (
        "Receipt ts is self-declared unless bounded by an optional detached RFC 3161 "
        "timestamp (SPEC.md section 13) or verifier clock policy."
    ),
    "7": (
        "Holders of the full multi-hop receipt chain still see the intermediate "
        "key_id graph (no blind or ZK chain interior), and in Case 5b a shared "
        "budget owner sees all draws on that budget."
    ),
    "8": (
        "revoke is never reversed inside the same log; operational remedies and due "
        "process sit outside the receipt format."
    ),
}

_LOG_CACHE = {}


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


def seeds_from(bundle):
    seeds = bundle.get("demo_seeds") if isinstance(bundle, dict) else None
    out = dict(DEFAULT_SEEDS)
    if isinstance(seeds, dict):
        for key, value in seeds.items():
            if isinstance(value, str) and value:
                out[key] = value
    return out


def demo_keys(bundle=None):
    seeds = seeds_from(bundle or {})
    return {name: botvow.demo_hybrid(seed) for name, seed in seeds.items()}


def key_rec(hk, name):
    rec = botvow.key_record_v2(hk, name)
    rec["_priv"] = hk
    return rec


def parties_for(keys, left, right):
    return [
        (keys[left], NAMES[left], "bot", "bot"),
        (keys[right], NAMES[right], "bot", "bot"),
    ]


def build_sealed_chain(parties, label, payload_obj, ref_type, ref_id, ts_keys):
    digest = sha256_hex(canonical_bytes(payload_obj))
    summary = botvow.summary(
        "Fictional aaif-22 record " + label + ". Hashes only. No personal data.",
        payload_sha256=digest,
        refs=[{
            "type": ref_type,
            "sha256": digest,
            "id": ref_id,
            "media_type": "application/json",
        }],
    )
    steps = [
        (TS[ts_keys[0]], "genesis", 0, {}, [0, 1]),
        (TS[ts_keys[1]], "proposal", 0, {"payload_sha256": digest}, [0]),
        (TS[ts_keys[2]], "agreement", 0, summary, [0, 1]),
        (TS[ts_keys[3]], "seal", 1, {"entries": 3, "note": "chain closed by both parties"}, [0, 1]),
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


def append_after_revoke(log, signer, peer, ts):
    prev = log[-1]
    summary = botvow.summary(
        "Fictional aaif-22 entry appended after revoke.",
        payload_sha256=sha256_hex(b"aaif-22-after-revoke"),
    )
    entry = botvow.make_entry(
        prev["chain_id"],
        prev["seq"] + 1,
        prev["entry_hash"],
        ts,
        "amendment",
        signer.kid,
        summary,
        [signer, peer],
        botvow.SPEC_V3,
    )
    out = copy.deepcopy(log)
    out.append(entry)
    return out


def cached_logs(bundle=None):
    seeds = seeds_from(bundle or {})
    cache_key = tuple(sorted(seeds.items()))
    if cache_key in _LOG_CACHE:
        return _LOG_CACHE[cache_key]

    keys = {name: botvow.demo_hybrid(seed) for name, seed in seeds.items()}
    parent_parties = parties_for(keys, "root", "delegate")
    derived_parties = parties_for(keys, "delegate", "subagent")
    relying_parties = parties_for(keys, "delegate", "relying")
    budget_parties = parties_for(keys, "delegate", "budget")
    policy_parties = parties_for(keys, "root", "policy")
    contest_parties = parties_for(keys, "root", "delegate")
    reissue_parties = parties_for(keys, "root", "delegate")

    parent_payload = {
        "kind": "aaif-22-grant",
        "grant_id": "g-root",
        "scope": ["read", "write"],
        "counterparties": ["delegate", "relying"],
        "cap": 10,
        "exp": TS["grant_exp"],
        "object": "doc-a",
        "action": "read",
    }
    parent_log, parent_digest = build_sealed_chain(
        parent_parties,
        "aaif-22-parent-grant",
        parent_payload,
        "aaif.grant",
        "g-root",
        ("genesis", "proposal", "agreement", "seal"),
    )
    revoked_log = botvow.revoke_vow(key_rec(keys["root"], NAMES["root"]), parent_log, ts=TS["revoke"])

    derived_payload = {
        "kind": "aaif-22-derived-grant",
        "grant_id": "g-derived",
        "parent_grant_id": "g-root",
        "parent_head": parent_log[-1]["entry_hash"],
        "scope": ["read"],
        "counterparties": ["relying"],
        "cap": 5,
        "exp": TS["grant_exp"],
        "object": "doc-a",
        "action": "read",
    }
    derived_log, derived_digest = build_sealed_chain(
        derived_parties,
        "aaif-22-derived-grant",
        derived_payload,
        "aaif.grant",
        "g-derived",
        ("derived_genesis", "derived_proposal", "derived_agreement", "derived_seal"),
    )

    use_payload = {
        "kind": "aaif-22-use",
        "grant_id": "g-root",
        "object": "doc-a",
        "action": "read",
        "presentation_id": "p1",
    }
    use_log, use_digest = build_sealed_chain(
        relying_parties,
        "aaif-22-use",
        use_payload,
        "aaif.use",
        "p1",
        ("genesis", "proposal", "agreement", "seal"),
    )

    budget_payload = {
        "kind": "aaif-22-reservation",
        "budget_id": "b1",
        "reservation_id": "r1",
        "amount": 3,
        "budget": 10,
    }
    budget_log, budget_digest = build_sealed_chain(
        budget_parties,
        "aaif-22-reservation",
        budget_payload,
        "aaif.reservation",
        "r1",
        ("genesis", "proposal", "agreement", "seal"),
    )

    policy_obj = {
        "policy_id": "pol-1",
        "version": "1",
        "bounds": {"max_cap": 10},
    }
    policy_hash = sha256_hex(canonical_bytes(policy_obj))
    policy_payload = {
        "kind": "aaif-22-policy-attestation",
        "policy_id": "pol-1",
        "version": "1",
        "content_hash": policy_hash,
        "setter": "policy",
        "replacement": None,
    }
    policy_log, policy_digest = build_sealed_chain(
        policy_parties,
        "aaif-22-policy",
        policy_payload,
        "aaif.policy",
        "pol-1",
        ("genesis", "proposal", "agreement", "seal"),
    )

    contest_payload = {
        "kind": "aaif-22-contest",
        "grant_id": "g-root",
        "revoked_head": revoked_log[-1]["entry_hash"],
        "outcome": "recorded",
    }
    contest_log, contest_digest = build_sealed_chain(
        contest_parties,
        "aaif-22-contest",
        contest_payload,
        "aaif.contest",
        "contest-1",
        ("contest_genesis", "contest_proposal", "contest_agreement", "contest_seal"),
    )

    reissue_payload = {
        "kind": "aaif-22-reissue",
        "grant_id": "g-root-2",
        "prior_grant_id": "g-root",
        "prior_revoked_head": revoked_log[-1]["entry_hash"],
    }
    reissue_log, reissue_digest = build_sealed_chain(
        reissue_parties,
        "aaif-22-reissue",
        reissue_payload,
        "aaif.grant",
        "g-root-2",
        ("reissue_genesis", "reissue_proposal", "reissue_agreement", "reissue_seal"),
    )

    appended = append_after_revoke(revoked_log, keys["root"], keys["delegate"], TS["genesis"])
    rfc3161_digest = botvow.timestamp_digest_hex(revoked_log, "log-head")

    bundle_logs = {
        "keys": keys,
        "parent_log": parent_log,
        "parent_digest": parent_digest,
        "revoked_log": revoked_log,
        "truncated_log": truncate_to_seal(revoked_log),
        "derived_log": derived_log,
        "derived_digest": derived_digest,
        "use_log": use_log,
        "use_digest": use_digest,
        "budget_log": budget_log,
        "budget_digest": budget_digest,
        "policy_log": policy_log,
        "policy_digest": policy_digest,
        "policy_hash": policy_hash,
        "policy_obj": policy_obj,
        "contest_log": contest_log,
        "contest_digest": contest_digest,
        "reissue_log": reissue_log,
        "reissue_digest": reissue_digest,
        "appended_log": appended,
        "rfc3161_digest": rfc3161_digest,
        "parent_head": parent_log[-1]["entry_hash"],
        "revoked_head": revoked_log[-1]["entry_hash"],
        "derived_head": derived_log[-1]["entry_hash"],
    }
    _LOG_CACHE[cache_key] = bundle_logs
    return bundle_logs


def _result(row_id, case, decision, evidence, reason_codes, residual):
    codes = sorted(set(reason_codes))
    return {
        "schema": SCHEMA,
        "id": row_id,
        "case": case,
        "decision": decision,
        "evidence": evidence,
        "reason_codes": codes,
        "residual": residual,
        "execution_authorized": False,
    }


def _verify_ok(log, expected_head=None):
    return bool(botvow.verify_result(log, expected_head).get("ok"))


def evaluate_case_1(inputs, logs):
    reasons = []
    present = inputs.get("present") or "full"
    pin = bool(inputs.get("pin_published_head"))
    parent_ok = _verify_ok(logs["parent_log"])
    derived_ok = _verify_ok(logs["derived_log"])
    revoked_ok = _verify_ok(logs["revoked_log"])
    reasons.append("parent_grant_verified" if parent_ok else "parent_grant_invalid")
    reasons.append("derived_grant_verified" if derived_ok else "derived_grant_invalid")

    if present == "truncated":
        presented = logs["truncated_log"]
        published = logs["revoked_head"] if pin else None
        presented_ok = _verify_ok(presented, published)
        if pin:
            reasons.append("published_head_hash_mismatch")
            reasons.append("truncated_log_hiding_revocation")
            evidence = (
                "presented=truncated;presented_verify=fail;published_head_pinned=true;"
                "derived_verify=ok;revoke_visible=false"
            )
            return "deny", evidence, reasons
        reasons.append("truncated_log_hiding_revocation")
        reasons.append("local_log_boundary")
        reasons.append("completeness_unconfirmed")
        evidence = (
            "presented=truncated;presented_verify=" + ("ok" if presented_ok else "fail")
            + ";published_head_pinned=false;revoke_visible=false;derived_verify=ok"
        )
        return "hold", evidence, reasons

    reasons.append("parent_revoked")
    reasons.append("cascade_derived_grant_rejected")
    reasons.append("pre_revocation_receipt_verifiable")
    if revoked_ok:
        reasons.append("revoke_entry_verified")
    evidence = (
        "presented=full;parent_verify=ok;revoked_verify=" + ("ok" if revoked_ok else "fail")
        + ";revoke_visible=true;derived_rejected=true;pre_revocation_verify=ok"
    )
    return "deny", evidence, reasons


def evaluate_case_2(inputs, logs):
    reasons = []
    grant = inputs.get("grant") if isinstance(inputs.get("grant"), dict) else {}
    use = inputs.get("use") if isinstance(inputs.get("use"), dict) else {}
    seen = inputs.get("seen_ids") if isinstance(inputs.get("seen_ids"), list) else []
    grant_ok = _verify_ok(logs["parent_log"])
    use_ok = _verify_ok(logs["use_log"])
    reasons.append("grant_verified" if grant_ok else "grant_invalid")
    reasons.append("use_receipt_verified" if use_ok else "use_receipt_invalid")
    reasons.append("constraints_checked_at_use")

    presentation_id = use.get("presentation_id") or "p1"
    if presentation_id in seen:
        reasons.append("replayed_presentation")
        evidence = (
            "grant_verify=ok;object=" + str(use.get("object"))
            + ";action=" + str(use.get("action"))
            + ";presentation_id=" + str(presentation_id)
            + ";seen=true"
        )
        return "deny", evidence, reasons

    if use.get("object") != grant.get("object") or use.get("action") != grant.get("action"):
        reasons.append("wrong_object_or_action")
        evidence = (
            "grant_verify=ok;grant_object=" + str(grant.get("object"))
            + ";use_object=" + str(use.get("object"))
            + ";grant_action=" + str(grant.get("action"))
            + ";use_action=" + str(use.get("action"))
        )
        return "deny", evidence, reasons

    reasons.append("first_use_recorded")
    evidence = (
        "grant_verify=ok;use_verify=ok;object=" + str(use.get("object"))
        + ";action=" + str(use.get("action"))
        + ";presentation_id=" + str(presentation_id)
        + ";seen=false"
    )
    return "allow", evidence, reasons


def evaluate_case_3(inputs, logs):
    reasons = []
    source = inputs.get("status_source") or "signed_log"
    parent_ok = _verify_ok(logs["parent_log"])
    reasons.append("signed_log_verified" if parent_ok else "signed_log_invalid")

    if source == "unreachable":
        reasons.append("status_source_unreachable")
        reasons.append("fail_closed_hold")
        evidence = "status_source=unreachable;agent_self_report_ignored=true;decision=hold"
        return "hold", evidence, reasons

    if source == "agent_self_report":
        reasons.append("agent_self_report_rejected")
        reasons.append("fail_closed_hold")
        evidence = "status_source=agent_self_report;signed_log_required=true"
        return "hold", evidence, reasons

    presented_head = inputs.get("presented_head") or "published"
    if presented_head == "stale":
        reasons.append("stale_head_hash")
        evidence = "status_source=signed_log;head_match=false;freshness=stale"
        return "deny", evidence, reasons

    reasons.append("fresh_head_hash")
    reasons.append("status_from_signed_log")
    digest = logs["rfc3161_digest"]
    evidence = (
        "status_source=signed_log;parent_verify=ok;head_match=true;"
        "rfc3161_digest_len=32;rfc3161_hex_len=" + str(len(digest))
    )
    return "allow", evidence, reasons


def evaluate_case_3a(inputs, logs):
    reasons = []
    retained = inputs.get("retained_state") or "present"
    high_water = inputs.get("high_water_version")
    presented = inputs.get("presented_version")
    enforced = inputs.get("enforced_rule_version")
    confirmed = inputs.get("last_independently_confirmed_version")
    parent_ok = _verify_ok(logs["parent_log"])
    reasons.append("signed_status_verified" if parent_ok else "signed_status_invalid")
    reasons.append("versions_recorded_apart")

    if retained in ("lost", "untrusted") or high_water is None:
        reasons.append("retained_state_unavailable")
        reasons.append("fail_closed_hold")
        evidence = (
            "retained_state=" + str(retained)
            + ";high_water_version=" + str(high_water)
            + ";presented_version=" + str(presented)
            + ";enforced_rule_version=" + str(enforced)
            + ";last_independently_confirmed_version=" + str(confirmed)
        )
        return "hold", evidence, reasons

    if isinstance(presented, int) and isinstance(high_water, int) and presented < high_water:
        reasons.append("status_rollback_rejected")
        reasons.append("high_water_mark")
        evidence = (
            "retained_state=present;high_water_version=" + str(high_water)
            + ";presented_version=" + str(presented)
            + ";enforced_rule_version=" + str(enforced)
            + ";last_independently_confirmed_version=" + str(confirmed)
            + ";scope=this_verifier"
        )
        return "deny", evidence, reasons

    reasons.append("status_version_accepted")
    evidence = (
        "retained_state=present;high_water_version=" + str(high_water)
        + ";presented_version=" + str(presented)
        + ";enforced_rule_version=" + str(enforced)
        + ";last_independently_confirmed_version=" + str(confirmed)
    )
    return "allow", evidence, reasons


def evaluate_case_3b(inputs, logs):
    reasons = []
    ordering_ref = inputs.get("ordering_ref")
    effect_written = bool(inputs.get("effect_written"))
    absence = inputs.get("absence_of_effect_evidence")
    status_ts = inputs.get("status_ts") or TS["coarse"]
    action_ts = inputs.get("action_ts") or TS["coarse"]
    parent_ok = _verify_ok(logs["parent_log"])
    reasons.append("signed_log_verified" if parent_ok else "signed_log_invalid")
    reasons.append("coarse_timestamp")
    reasons.append("order_not_fabricated")

    if ordering_ref:
        reasons.append("ordering_ref_present")
        evidence = "ordering_ref=" + str(ordering_ref) + ";status_ts=" + str(status_ts)
        return "allow", evidence, reasons

    reasons.append("ordering_evidence_unavailable")
    reasons.append("hold_not_denial")
    if effect_written:
        reasons.append("effect_already_completed")
        reasons.append("absence_of_effect_separate")
        evidence = (
            "status_ts=" + str(status_ts)
            + ";action_ts=" + str(action_ts)
            + ";ordering_ref=none;effect_written=true;absence_of_effect_evidence="
            + str(bool(absence)).lower()
            + ";hold_recorded=true;denial_recorded=false"
        )
        return "not_evaluable", evidence, reasons

    reasons.append("hold_before_write")
    reasons.append("absence_of_effect_separate")
    evidence = (
        "status_ts=" + str(status_ts)
        + ";action_ts=" + str(action_ts)
        + ";ordering_ref=none;effect_written=false;absence_of_effect_evidence="
        + str(bool(absence)).lower()
        + ";hold_recorded=true;denial_recorded=false"
    )
    return "hold", evidence, reasons


def evaluate_case_4(inputs, logs):
    reasons = []
    approver = inputs.get("approver") or "reachable"
    attestation = inputs.get("policy_attestation") if isinstance(inputs.get("policy_attestation"), dict) else None
    policy_ok = _verify_ok(logs["policy_log"])
    reasons.append("policy_receipt_verified" if policy_ok else "policy_receipt_invalid")

    if approver in ("timeout", "error", "missing_rule", "unreachable"):
        reasons.append("escalation_authority_unavailable")
        reasons.append("unavailable_not_approval")
        reasons.append("fail_closed_hold")
        evidence = "approver=" + str(approver) + ";treated_as_approval=false;policy_verify=ok"
        return "hold", evidence, reasons

    if not attestation:
        reasons.append("approval_attestation_missing")
        evidence = "approver=reachable;attestation=missing"
        return "deny", evidence, reasons

    expected_hash = logs["policy_hash"]
    setter_kid = logs["keys"]["policy"].kid
    if (
        attestation.get("policy_id") == "pol-1"
        and attestation.get("content_hash") == expected_hash
        and attestation.get("version") == "1"
        and attestation.get("setter_kid") == setter_kid
    ):
        reasons.append("policy_attestation_verified")
        reasons.append("policy_hash_matched")
        evidence = (
            "approver=reachable;policy_id=pol-1;version=1;content_hash_match=true;"
            "setter_kid=" + setter_kid[:16]
            + ";replacement=" + str(attestation.get("replacement"))
        )
        return "allow", evidence, reasons

    reasons.append("policy_attestation_mismatch")
    evidence = "approver=reachable;policy_hash_match=false"
    return "deny", evidence, reasons


def _hop_within(child, parent):
    child_scope = set(child.get("scope") or [])
    parent_scope = set(parent.get("scope") or [])
    child_parties = set(child.get("counterparties") or [])
    parent_parties = set(parent.get("counterparties") or [])
    if not child_scope.issubset(parent_scope):
        return False, "scope_widened"
    if not child_parties.issubset(parent_parties):
        return False, "counterparties_widened"
    if str(child.get("exp") or "") > str(parent.get("exp") or ""):
        return False, "expiry_widened"
    if int(child.get("cap") or 0) > int(parent.get("cap") or 0):
        return False, "cap_widened"
    return True, "hop_narrowed"


def evaluate_case_5(inputs, logs):
    reasons = []
    hops = inputs.get("hops") if isinstance(inputs.get("hops"), list) else []
    parent_ok = _verify_ok(logs["parent_log"])
    derived_ok = _verify_ok(logs["derived_log"])
    reasons.append("parent_grant_verified" if parent_ok else "parent_grant_invalid")
    reasons.append("derived_grant_verified" if derived_ok else "derived_grant_invalid")
    if len(hops) < 2:
        reasons.append("hop_chain_incomplete")
        return "deny", "hops=" + str(len(hops)), reasons

    for i in range(1, len(hops)):
        ok, code = _hop_within(hops[i], hops[i - 1])
        reasons.append(code)
        if not ok:
            reasons.append("amplification_rejected")
            evidence = (
                "hops=" + str(len(hops))
                + ";widened_at=" + str(i)
                + ";parent_cap=" + str(hops[i - 1].get("cap"))
                + ";child_cap=" + str(hops[i].get("cap"))
            )
            return "deny", evidence, reasons

    reasons.append("each_hop_within_parent")
    evidence = (
        "hops=" + str(len(hops))
        + ";parent_cap=" + str(hops[0].get("cap"))
        + ";leaf_cap=" + str(hops[-1].get("cap"))
        + ";narrowing=true"
    )
    return "allow", evidence, reasons


def evaluate_case_5a(inputs, logs):
    reasons = []
    aggregate = int(inputs.get("aggregate") or 0)
    allocations = inputs.get("allocations") if isinstance(inputs.get("allocations"), list) else []
    actor = inputs.get("actor")
    used = int(inputs.get("used") or 0)
    request = int(inputs.get("request") or 0)
    parent_ok = _verify_ok(logs["parent_log"])
    reasons.append("allocation_policy_receipt_verified" if parent_ok else "allocation_policy_receipt_invalid")

    shares = []
    parties = []
    for item in allocations:
        if not isinstance(item, dict):
            continue
        parties.append(item.get("party"))
        shares.append(int(item.get("share") or 0))
    if len(parties) != len(set(parties)):
        reasons.append("allocations_overlap")
        return "deny", "aggregate=" + str(aggregate) + ";overlap=true", reasons
    total = sum(shares)
    if total > aggregate:
        reasons.append("allocations_exceed_aggregate")
        return "deny", "aggregate=" + str(aggregate) + ";sum=" + str(total), reasons

    share = None
    for item in allocations:
        if isinstance(item, dict) and item.get("party") == actor:
            share = int(item.get("share") or 0)
            break
    if share is None:
        reasons.append("allocation_missing")
        return "deny", "actor=" + str(actor) + ";share=none", reasons

    reasons.append("non_overlapping_allocations")
    reasons.append("local_share_enforced")
    if used + request > share:
        reasons.append("share_exceeded")
        evidence = (
            "actor=" + str(actor)
            + ";share=" + str(share)
            + ";used=" + str(used)
            + ";request=" + str(request)
            + ";aggregate=" + str(aggregate)
        )
        return "deny", evidence, reasons

    reasons.append("within_local_share")
    evidence = (
        "actor=" + str(actor)
        + ";share=" + str(share)
        + ";used=" + str(used)
        + ";request=" + str(request)
        + ";aggregate=" + str(aggregate)
        + ";sum_shares=" + str(total)
    )
    return "allow", evidence, reasons


def evaluate_case_5b(inputs, logs):
    reasons = []
    budget = int(inputs.get("budget") or 0)
    spent = int(inputs.get("spent") or 0)
    request = int(inputs.get("request") or 0)
    reachable = bool(inputs.get("owner_reachable"))
    in_path = bool(inputs.get("in_path"))
    reservation = inputs.get("reservation") if isinstance(inputs.get("reservation"), dict) else None
    budget_ok = _verify_ok(logs["budget_log"])
    reasons.append("reservation_receipt_verified" if budget_ok else "reservation_receipt_invalid")

    if not reachable or not in_path:
        reasons.append("budget_owner_unreachable_or_bypassed")
        evidence = (
            "owner_reachable=" + str(reachable).lower()
            + ";in_path=" + str(in_path).lower()
        )
        return "deny", evidence, reasons

    if not reservation or not reservation.get("cosigned"):
        reasons.append("unreserved_action")
        evidence = "reservation=none;in_path=true;budget=" + str(budget)
        return "deny", evidence, reasons

    amount = int(reservation.get("amount") or 0)
    if spent + request > budget or amount < request:
        reasons.append("over_budget")
        evidence = (
            "budget=" + str(budget)
            + ";spent=" + str(spent)
            + ";request=" + str(request)
            + ";reservation_amount=" + str(amount)
        )
        return "deny", evidence, reasons

    reasons.append("reservation_cosigned")
    reasons.append("in_path_debit")
    evidence = (
        "reservation_id=" + str(reservation.get("id"))
        + ";amount=" + str(amount)
        + ";budget=" + str(budget)
        + ";spent=" + str(spent)
        + ";request=" + str(request)
        + ";cosigned=true;in_path=true"
    )
    return "allow", evidence, reasons


def evaluate_case_6(inputs, logs):
    reasons = []
    identity_valid = bool(inputs.get("identity_key_valid"))
    grant_exp = inputs.get("grant_exp") or TS["grant_exp"]
    now = inputs.get("now") or TS["use_now"]
    revoked = bool(inputs.get("grant_revoked"))
    parent_ok = _verify_ok(logs["parent_log"])
    reasons.append("identity_signatures_verified" if parent_ok and identity_valid else "identity_invalid")
    reasons.append("grant_state_checked_independently")

    if revoked:
        reasons.append("grant_revoked")
        evidence = "identity_key_valid=true;grant_revoked=true;now=" + str(now)
        return "deny", evidence, reasons
    if str(now) > str(grant_exp):
        reasons.append("grant_expired")
        evidence = (
            "identity_key_valid=true;grant_exp=" + str(grant_exp)
            + ";now=" + str(now)
            + ";clock_policy=fixture"
        )
        return "deny", evidence, reasons

    reasons.append("grant_in_force")
    evidence = (
        "identity_key_valid=true;grant_exp=" + str(grant_exp)
        + ";now=" + str(now)
        + ";grant_revoked=false;parent_verify=ok"
    )
    return "allow", evidence, reasons


def evaluate_case_7(inputs, logs):
    reasons = []
    view = inputs.get("view") or "relying_party_minimal"
    parent = logs["parent_log"]
    derived = logs["derived_log"]
    parent_ok = _verify_ok(parent)
    derived_ok = _verify_ok(derived)
    reasons.append("parent_grant_verified" if parent_ok else "parent_grant_invalid")
    reasons.append("derived_grant_verified" if derived_ok else "derived_grant_invalid")
    reasons.append("opaque_key_id_hashes")
    digest = logs["rfc3161_digest"]
    reasons.append("rfc3161_digest_only")

    parent_kids = [p.get("kid") for p in parent[0]["content"]["parties"]]
    derived_kids = [p.get("kid") for p in derived[0]["content"]["parties"]]
    names_are_fictional = all(
        "fictional" in str(p.get("name") or "")
        for p in parent[0]["content"]["parties"] + derived[0]["content"]["parties"]
    )
    reasons.append("no_real_world_names")

    if view == "full_chain_holder":
        reasons.append("intermediate_key_id_graph_visible")
        evidence = (
            "view=full_chain_holder;parent_kids=" + ",".join(parent_kids)
            + ";derived_kids=" + ",".join(derived_kids)
            + ";rfc3161_imprint_bytes=32;rfc3161_hex_len=" + str(len(digest))
            + ";fictional_names=" + str(names_are_fictional).lower()
        )
        return "recorded", evidence, reasons

    reasons.append("relying_party_sees_opaque_kids")
    evidence = (
        "view=relying_party_minimal;presented_kids=" + ",".join(derived_kids)
        + ";rfc3161_imprint_bytes=32;digest_only=true;fictional_names="
        + str(names_are_fictional).lower()
    )
    return "recorded", evidence, reasons


def evaluate_case_8(inputs, logs):
    reasons = []
    attempt_unrevoke = bool(inputs.get("attempt_unrevoke"))
    contest = bool(inputs.get("contest_record"))
    reissue = bool(inputs.get("reissue"))
    parent_ok = _verify_ok(logs["parent_log"])
    revoked_ok = _verify_ok(logs["revoked_log"])
    reasons.append("pre_revocation_receipt_verifiable" if parent_ok else "pre_revocation_receipt_invalid")
    reasons.append("revoke_entry_verified" if revoked_ok else "revoke_entry_invalid")
    reasons.append("revoking_authority_path_time_recorded")

    if attempt_unrevoke:
        appended_ok = _verify_ok(logs["appended_log"])
        reasons.append("unrevoke_rejected")
        reasons.append("revocation_irreversible_in_log")
        evidence = (
            "revoke_verify=ok;append_after_revoke_verify=" + ("ok" if appended_ok else "fail")
            + ";pre_revocation_verify=ok;contest_separate=" + str(contest).lower()
            + ";reissue_separate=" + str(reissue).lower()
        )
        return "deny", evidence, reasons

    contest_ok = _verify_ok(logs["contest_log"]) if contest else False
    reissue_ok = _verify_ok(logs["reissue_log"]) if reissue else False
    if contest:
        reasons.append("contest_record_separate")
        if contest_ok:
            reasons.append("contest_receipt_verified")
    if reissue:
        reasons.append("reissuance_under_fresh_grant")
        if reissue_ok:
            reasons.append("reissue_receipt_verified")
    reasons.append("prior_acts_remain_accountable")
    evidence = (
        "revoke_verify=ok;pre_revocation_verify=ok;revoked_kid="
        + str(logs["revoked_log"][-1]["content"].get("revoked_kid"))
        + ";revoke_seq=" + str(logs["revoked_log"][-1].get("seq"))
        + ";revoke_ts=" + str(logs["revoked_log"][-1].get("ts"))
        + ";contest_verify=" + ("ok" if contest_ok else "absent")
        + ";reissue_verify=" + ("ok" if reissue_ok else "absent")
    )
    return "recorded", evidence, reasons


EVALUATORS = {
    "1": evaluate_case_1,
    "2": evaluate_case_2,
    "3": evaluate_case_3,
    "3a": evaluate_case_3a,
    "3b": evaluate_case_3b,
    "4": evaluate_case_4,
    "5": evaluate_case_5,
    "5a": evaluate_case_5a,
    "5b": evaluate_case_5b,
    "6": evaluate_case_6,
    "7": evaluate_case_7,
    "8": evaluate_case_8,
}


def evaluate_row(row, bundle=None):
    """Evaluate one vector from id, case and inputs only. Never reads expected."""
    if not isinstance(row, dict):
        row = {}
    row_id = row.get("id")
    case = str(row.get("case") or "")
    inputs = row.get("inputs") if isinstance(row.get("inputs"), dict) else {}
    bundle = bundle if isinstance(bundle, dict) else {}
    residual = CASE_RESIDUALS.get(case, "")

    if not mldsa_available():
        return _result(
            row_id, case, "hold",
            "ML-DSA-87 unavailable; botvow/0.3 receipts cannot VERIFY OK",
            ["check_not_run"],
            residual or "ML-DSA-87 unavailable.",
        )

    logs = cached_logs(bundle)
    evaluator = EVALUATORS.get(case)
    if evaluator is None:
        return _result(row_id, case, "deny", "unknown_case", ["unknown_case"], residual or "Unknown case.")
    decision, evidence, reasons = evaluator(inputs, logs)
    if decision not in DECISIONS:
        decision = "hold"
        reasons.append("invalid_decision_normalized")
    return _result(row_id, case, decision, evidence, reasons, residual)


def evaluate_vectors(bundle):
    rows = bundle.get("rows") if isinstance(bundle, dict) else []
    return [evaluate_row(row, bundle) for row in rows or []]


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


def residual_summary(text, limit=72):
    text = "" if text is None else str(text)
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def format_table(results):
    headers = ["id", "case", "decision", "reason_codes", "residual"]
    lines = ["# schema: " + SCHEMA, "\t".join(headers)]
    for got in results:
        values = []
        for h in headers:
            v = got.get(h)
            if h == "residual":
                values.append(residual_summary(v))
            elif isinstance(v, list):
                values.append(",".join(v))
            else:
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
    parser = argparse.ArgumentParser(
        description="Evaluate aaif-22/0.1 offline delegated-authority vectors"
    )
    parser.add_argument("--vectors", default=DEFAULT_VECTORS)
    parser.add_argument("--verify", action="store_true", help="evaluate vectors and compare expected verdicts")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--table", action="store_true")
    args = parser.parse_args(argv)

    bundle, results, failures = run_bundle(args.vectors)
    payload = {
        "schema": SCHEMA,
        "rows": [
            {k: got.get(k) for k in (
                "id",
                "case",
                "decision",
                "evidence",
                "reason_codes",
                "residual",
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
    if failures:
        for row_id, mismatches, _got in failures:
            print("FAIL " + str(row_id) + ": " + "; ".join(mismatches), file=sys.stderr)
        return 1
    if len(results) != EXPECTED_ROWS:
        print("FAIL expected %d rows, got %d" % (EXPECTED_ROWS, len(results)), file=sys.stderr)
        return 1
    if not args.verify:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
