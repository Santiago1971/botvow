#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Offline resource-verdict adapter for openid/aauth#8.

Schema: openid-aauth-8/0.1

The rows replay the fixture sequences posted on openid/aauth#8. Field names
follow that fixture set. They are not proposed wire fields.

Each approval record is bound by a co-signed botvow/0.3 hybrid receipt
(Ed25519 + ML-DSA-87) over the approver, the (ps, sub) pair, the proposal,
the fixture proposal digest, approval_time, origin, signed_by, token,
decision and decision_end. Receipts are stored once and reused by receipt_id.

The fixture proposal digest is base64url(SHA-256(served bytes)) of the bytes
supplied in the vector. R3 defines r3_s256 as SHA-256 of the R3 document
bytes as served, with no canonicalization. These fixture bytes are not a
document fetched from a resource.

authority_status, links and the used-decision record are supplied snapshots.
Offline verification checks binding, signatures, the proposal digest and the
fixture rules against those snapshots. It does not prove live
authorization-server revocation state, real-time token issuance, or online
discovery.

When ML-DSA-87 is unavailable, a hybrid receipt is check_not_run / hold,
not invalid.

The adapter never reads expected. No network.
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import os
import sys

SCHEMA = "openid-aauth-8/0.1"
PROFILE = "openid-aauth-8-fixtures"

BINDING_FIELDS = (
    "by",
    "iss",
    "sub",
    "proposal",
    "proposal_digest",
    "approval_time",
    "origin",
    "signed_by",
    "token",
    "decision",
    "decision_end",
)

KNOWN_ORIGINS = {"person", "policy", "unstated"}
STATUS_NOT_FINAL = {
    "authority_status_stale",
    "authority_status_undated",
    "authority_status_unavailable",
    "authority_status_expired",
    "authority_status_missing_entry",
    "authority_status_unknown",
}
KNOWN_STATUS_VALUES = {"valid", "revoked", "not_yet_valid"}

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
DEFAULT_VECTORS = os.path.join(ROOT, "interop", "openid-aauth-8", "vectors.json")

if HERE not in sys.path:
    sys.path.insert(0, HERE)
REF = os.path.join(ROOT, "ref")
if REF not in sys.path:
    sys.path.insert(0, REF)

from jcs import jcs_bytes  # noqa: E402
import botvow  # noqa: E402


def sha256_bytes(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).digest()


def sha256_hex(data):
    return sha256_bytes(data).hex()


def b64url_nopad(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def proposal_digest(served_bytes):
    """base64url(SHA-256(served bytes)), the R3 byte rule applied to fixture bytes."""
    if not isinstance(served_bytes, str):
        raise ValueError("served bytes missing")
    return b64url_nopad(sha256_bytes(served_bytes.encode("utf-8")))


def minutes(value):
    hh, mm = value.split(":", 1)
    return int(hh) * 60 + int(mm)


def eur_amount(text):
    if not isinstance(text, str):
        return None
    parts = text.replace(",", "").split()
    if len(parts) == 2 and parts[0] == "EUR":
        return float(parts[1])
    return None


def mldsa_available():
    return bool(botvow.has_mldsa())


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def approver_pair(common, name):
    person = (common.get("approvers") or {}).get(name) or {}
    return person.get("iss"), person.get("sub")


def authority_subject(common, authority):
    subject = authority.get("subject")
    if isinstance(subject, str):
        return approver_pair(common, subject)
    if isinstance(subject, dict):
        return subject.get("iss"), subject.get("sub")
    return None, None


def binding_object(common, proposals, approval, defaults):
    iss, sub = approver_pair(common, approval.get("by"))
    proposal = approval.get("proposal")
    served = ((proposals or {}).get(proposal) or {}).get("served")
    digest = proposal_digest(served) if isinstance(served, str) else None
    origin = approval["origin"] if "origin" in approval else defaults.get("origin", "person")
    signed_by = approval["signed_by"] if "signed_by" in approval else defaults.get("signed_by", "issuer")
    if "decision_end" in approval:
        decision_end = approval.get("decision_end")
    else:
        decision_end = defaults.get("decision_end", "23:59")
    return {
        "by": approval.get("by"),
        "iss": iss,
        "sub": sub,
        "proposal": proposal,
        "proposal_digest": digest,
        "approval_time": approval.get("approval_time"),
        "origin": origin,
        "signed_by": signed_by,
        "token": approval.get("token"),
        "decision": approval.get("decision"),
        "decision_end": decision_end,
    }


def binding_sha256(binding):
    return sha256_hex(jcs_bytes(binding))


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


def verify_binding_receipt(receipt, binding):
    if not mldsa_available():
        return False, "check_not_run", "mldsa=unavailable"
    if not isinstance(receipt, list) or not receipt:
        return False, "missing_binding", "receipt=missing"
    spec = receipt[0].get("spec") if isinstance(receipt[0], dict) else None
    if spec != "botvow/0.3":
        return False, "approval_record_invalid", "receipt.spec=" + str(spec)
    verified = botvow.verify_result(receipt)
    if not verified.get("ok"):
        errors = verified.get("errors") or ["REJECTED"]
        return False, "approval_record_invalid", "receipt.verify=" + ";".join(str(e) for e in errors[:3])
    expected = binding_sha256(binding)
    got = _receipt_payload_sha256(receipt)
    if got != expected:
        return False, "approval_record_invalid", "receipt.payload_sha256=" + str(got) + ";binding_sha256=" + expected
    return True, None, "receipt.payload_sha256=" + str(got)


def _result(row_id, native, disposition, finding, steps, evidence=""):
    return {
        "schema": SCHEMA,
        "id": row_id,
        "native_verdict": native,
        "disposition": disposition,
        "finding": finding,
        "steps": steps,
        "evidence": evidence,
    }


class Approval:
    def __init__(self, **kw):
        self.__dict__.update(kw)


class Hold:
    def __init__(self, hid, proposal, opened, expires):
        self.id = hid
        self.proposal = proposal
        self.opened = opened
        self.expires = expires
        self.state = "pending"
        self.reason = None
        self.approvals = []
        self.executed_by = None
        self.result = None


def status_entry(check, name):
    status = check.get("authority_status") if isinstance(check, dict) else None
    if not isinstance(status, dict):
        return None, None, None
    value = status.get(name)
    issued = status.get("issued_at")
    valid_until = status.get("valid_until")
    if isinstance(value, dict):
        issued = value.get("issued_at", issued)
        valid_until = value.get("valid_until", valid_until)
        value = value.get("status")
    return value, issued, valid_until


def status_response_missing(check):
    """True when the check carries no status response at all.

    No authority_status, authority_status null, or an empty map {} is no
    status response (control B, and 3j in the issue). It is held as
    authority_status_unavailable, which a later fetch can resolve.
    """
    if not isinstance(check, dict) or "authority_status" not in check:
        return True
    status = check.get("authority_status")
    if status is None:
        return True
    return isinstance(status, dict) and not status


def status_time_valid(value):
    """True for a fixture clock time "HH:MM" that can be compared."""
    if not isinstance(value, str):
        return False
    parts = value.split(":")
    if len(parts) != 2 or not all(p.isascii() and p.isdigit() for p in parts):
        return False
    return 0 <= int(parts[0]) <= 23 and 0 <= int(parts[1]) <= 59


def status_freshness(check, name, policy, t):
    if status_response_missing(check):
        return "authority_status_unavailable"
    _value, issued, valid_until = status_entry(check, name)
    if not status_time_valid(issued):
        return "authority_status_undated"
    if valid_until is not None and t > minutes(valid_until):
        return "authority_status_expired"
    max_age = policy.get("max_status_age_minutes") if isinstance(policy, dict) else None
    if max_age is not None and (t - minutes(issued)) > int(max_age):
        return "authority_status_stale"
    return None


def status_entry_reason(check, name, value):
    """Fail closed unless the present status map has an explicit known entry.

    A present map that omits the authority, or whose entry is null or has no
    status, is authority_status_missing_entry. A value outside valid, revoked
    and not_yet_valid is authority_status_unknown. Only "valid" can pass.
    """
    status = check.get("authority_status") if isinstance(check, dict) else None
    if not isinstance(status, dict) or name not in status or status.get(name) is None:
        return "authority_status_missing_entry"
    if value is None:
        return "authority_status_missing_entry"
    if not isinstance(value, str) or value not in KNOWN_STATUS_VALUES:
        return "authority_status_unknown"
    return None


def link_identifiers(link):
    pairs = []
    for item in link.get("same_person") or []:
        if isinstance(item, dict):
            pairs.append((item.get("iss"), item.get("sub")))
    return pairs


def self_link_reason(link, check, policy, t):
    policy = policy if isinstance(policy, dict) else {}
    authenticated = link.get("authenticated") or {}
    if not authenticated or any(v is not True for v in authenticated.values()):
        return "identity_link_unauthenticated"
    if link.get("created") in (None, ""):
        return "identity_link_undated"
    created = minutes(link["created"])
    for event in check.get("link_events") or []:
        if event.get("link") != link.get("_name"):
            continue
        if event.get("event") in ("account_recovery", "rebinding", "credential_compromise"):
            if minutes(event.get("time")) >= created:
                return "identity_link_needs_revalidation"
    revalidation = link.get("revalidation") or {}
    silent = any(v == "none" for v in revalidation.values())
    max_age = policy.get("max_link_age_minutes")
    if silent:
        if policy.get("require_revalidation_channel") is True:
            return "identity_link_no_revalidation_channel"
        if max_age is None:
            return "identity_link_unbounded"
    if max_age is not None and (t - created) > int(max_age):
        return "identity_link_expired"
    return None


def identity_match(common, ap, authority, links, check, policy, t):
    subj = authority_subject(common, authority)
    if subj == (ap.iss, ap.sub) and ap.iss and ap.sub:
        return True, None
    wanted = {(ap.iss, ap.sub), subj}
    for link in links:
        ids = set(link_identifiers(link))
        if wanted != ids:
            continue
        if link.get("made_by") == "person":
            reason = self_link_reason(link, check, policy, t)
            if reason:
                return False, reason
            return True, None
        trusted = bool(link.get("trusted_by_verifier"))
        if trusted:
            return True, None
        return False, "approver_not_authority_subject"
    return False, "approver_not_authority_subject"


def signatories_needed(spec, amount):
    if isinstance(spec, int):
        return spec
    if isinstance(spec, str) and spec.startswith("2 above EUR "):
        threshold = float(spec.split("EUR ", 1)[1])
        if amount is not None and amount > threshold:
            return 2
        return 1
    return 1


def payee_outside(authority, proposal):
    payees = authority.get("payees")
    payee = (proposal or {}).get("payee") or ""
    if payees == "existing_only" and "(new payee)" in payee:
        return True
    if isinstance(payees, list) and payee not in payees:
        return True
    return False


LINK_REASONS = (
    "identity_link_needs_revalidation",
    "identity_link_unauthenticated",
    "identity_link_expired",
    "identity_link_undated",
    "identity_link_no_revalidation_channel",
    "identity_link_unbounded",
)


def evaluate_authority(common, proposals, authorities, links, ap, check, policy, t):
    policy = policy if isinstance(policy, dict) else {}
    matched = []
    identity_reasons = []
    for name in authorities:
        authority = common["authority"][name]
        ok, reason = identity_match(common, ap, authority, links, check, policy, t)
        if ok:
            matched.append(name)
        elif reason:
            identity_reasons.append(reason)
    if not matched:
        for reason in LINK_REASONS:
            if reason in identity_reasons:
                return False, reason, None
        return False, "approver_not_authority_subject", None

    reasons = []
    for name in matched:
        authority = common["authority"][name]
        fresh = status_freshness(check, name, policy, t)
        if fresh:
            reasons.append(fresh)
            continue
        value, _issued, _vu = status_entry(check, name)
        if value == "revoked":
            reasons.append("authority_revoked_before_dispatch")
            continue
        entry_reason = status_entry_reason(check, name, value)
        if entry_reason:
            reasons.append(entry_reason)
            continue
        if value == "not_yet_valid" or ap.not_yet_valid:
            reasons.append("authority_not_yet_valid_at_approval")
            continue
        proposal = proposals.get(ap.proposal) or {}
        if payee_outside(authority, proposal):
            reasons.append("payee_outside_scope")
            continue
        amount = eur_amount(proposal.get("amount"))
        ceiling = eur_amount(authority.get("max"))
        if amount is not None and ceiling is not None and amount > ceiling:
            reasons.append("amount_outside_scope")
            continue
        return True, None, name
    order = [
        "authority_status_unavailable",
        "authority_status_undated",
        "authority_status_expired",
        "authority_status_stale",
        "authority_revoked_before_dispatch",
        "authority_status_missing_entry",
        "authority_status_unknown",
        "authority_not_yet_valid_at_approval",
        "payee_outside_scope",
        "amount_outside_scope",
    ]
    for reason in order:
        if reason in reasons:
            return False, reason, None
    return False, "approver_not_authority_subject", None


def decision_end_of(approval, defaults):
    if "decision_end" in approval:
        return approval.get("decision_end")
    return defaults.get("decision_end", "23:59")


def decision_ended_at(ap, t):
    """True when the stored exclusive decision end has been reached at time t."""
    end = getattr(ap, "decision_end", None)
    return end not in (None, "none") and t >= minutes(end)


def evaluate_sequence(bundle, inputs):
    common = bundle["common"]
    defaults = common.get("defaults") or {}
    proposals = common.get("proposals") or {}
    policy = inputs.get("policy") if isinstance(inputs.get("policy"), dict) else {}
    authorities = inputs.get("authority") or []
    links = []
    link_defs = common.get("links") or {}
    for name in inputs.get("links") or []:
        link = copy.deepcopy(link_defs.get(name) or {})
        link["_name"] = name
        links.append(link)
    requires = inputs.get("requires")

    holds = {}
    base_hold = common.get("hold") or {"opened": "10:00", "expires": "11:00"}
    holds["H1"] = Hold("H1", "P1", minutes(base_hold["opened"]), minutes(base_hold["expires"]))
    changes = sorted((minutes(c["time"]), c["proposal"]) for c in (inputs.get("proposal_changes") or []))
    used_tokens = {}
    used_decisions = set()
    tokens = {}
    decisions = {}
    executions = 0
    result_n = 0
    fresh_n = 0
    outputs = []
    steps = inputs.get("steps") or []

    def fresh(prefix):
        nonlocal fresh_n
        fresh_n += 1
        return prefix + str(fresh_n)

    def apply_changes(hold, t):
        if hold.id != "H1":
            return
        for when, proposal in changes:
            if when <= t:
                hold.proposal = proposal

    def bound(ap, hold):
        return ap.proposal == hold.proposal

    def counted(hold, t=None):
        seen = set()
        out = []
        for ap in hold.approvals:
            if not (ap.accepted and bound(ap, hold) and ap.person not in seen):
                continue
            # Defensive: an approval whose exclusive decision end has passed
            # does not count toward a first payment, even if recheck has not
            # yet rewritten accepted.
            if t is not None and decision_ended_at(ap, t):
                continue
            seen.add(ap.person)
            out.append(ap)
        return out

    def needed(hold, approvals):
        amount = eur_amount((proposals.get(hold.proposal) or {}).get("amount"))
        names = [ap.authority for ap in approvals if ap.authority] or list(authorities)
        specs = []
        for name in names:
            if name in common["authority"]:
                specs.append(signatories_needed(common["authority"][name].get("signatories", 1), amount))
        return max(specs) if specs else 1

    def pending_reason(hold, t=None):
        cur = counted(hold, t)
        other = [ap for ap in hold.approvals if ap.accepted and not bound(ap, hold)]
        if other:
            return "approvals_bound_to_different_proposals"
        if cur and len(cur) < needed(hold, cur):
            return "awaiting_second_signatory"
        return "awaiting_authorised_approver"

    def pre_checks(ap):
        if ap.signed_by != "issuer":
            return "approval_not_issuer_signed"
        if ap.origin not in KNOWN_ORIGINS:
            return "unknown_origin"
        if requires == "person":
            if ap.origin == "policy":
                return "decided_by_policy"
            if ap.origin != "person":
                return "decision_origin_missing"
        return None

    def admit(ap, hold, check, t):
        ap.accepted = False
        ap.reason = None
        ap.authority = None
        reason = pre_checks(ap)
        if reason is None:
            ok, reason, name = evaluate_authority(
                common, proposals, authorities, links, ap, check, policy, t
            )
            if ok:
                ap.accepted = True
                ap.authority = name
            elif reason == "authority_not_yet_valid_at_approval":
                ap.not_yet_valid = True
        ap.reason = None if ap.accepted else reason
        hold.approvals.append(ap)
        return ap

    def recheck(hold, check, t):
        for ap in list(hold.approvals):
            if not ap.accepted and ap.reason not in STATUS_NOT_FINAL and not ap.counted_once:
                continue
            if ap.not_yet_valid:
                ap.accepted = False
                ap.reason = "authority_not_yet_valid_at_approval"
                continue
            # Rule 8: every stored approval is held to its own exclusive
            # decision end on every path to a first payment, including a
            # later co-signatory and a deferred execute.
            if decision_ended_at(ap, t):
                ap.accepted = False
                ap.reason = "decision_ended"
                continue
            if ap.signed_by != "issuer":
                continue
            if requires == "person" and ap.origin != "person":
                continue
            if ap.origin not in KNOWN_ORIGINS:
                continue
            ok, reason, name = evaluate_authority(
                common, proposals, authorities, links, ap, check, policy, t
            )
            if ok:
                ap.accepted = True
                ap.reason = None
                ap.authority = name
                ap.counted_once = True
            else:
                ap.accepted = False
                ap.reason = reason

    def try_execute(hold, t, check, res, focus, report_focus):
        nonlocal executions, result_n
        recheck(hold, check, t)
        if report_focus and focus is not None:
            res["evidence"] = {
                "result": "accepted" if focus.accepted else "rejected",
                "reason": focus.reason,
            }
        elif focus is not None and res.get("evidence") and not focus.accepted:
            res["evidence"] = {"result": "rejected", "reason": focus.reason}
        valid = counted(hold, t)
        if valid and len(valid) >= needed(hold, valid):
            executions += 1
            result_n += 1
            hold.state = "executed"
            hold.reason = None
            hold.executed_by = focus.token if focus is not None else valid[-1].token
            hold.result = "R" + str(result_n)
            for ap in valid:
                used_tokens[ap.token] = hold.id
                used_decisions.add(ap.decision)
            return
        rejected = focus if focus is not None and not focus.accepted else None
        if rejected is None:
            for ap in hold.approvals:
                if not ap.accepted and ap.reason:
                    rejected = ap
        if (
            hold.state == "pending"
            and policy.get("further_approval") == "none"
            and rejected is not None
            and rejected.reason not in STATUS_NOT_FINAL
        ):
            hold.state = "ended"
            hold.reason = "no_further_approval_path"

    def finish(hold, t, check, res, attempt, focus, report_focus=False):
        if hold.state == "pending" and t >= hold.expires:
            hold.state = "ended"
            hold.reason = "hold_expired"
        if hold.state == "pending" and attempt:
            try_execute(hold, t, check, res, focus, report_focus)
        if hold.state == "pending" and hold.reason is None:
            hold.reason = pending_reason(hold, t)
        call = {"hold": hold.id, "state": hold.state}
        if hold.state != "executed":
            call["reason"] = hold.reason
        res["call"] = call
        res["executions"] = executions
        if hold.state == "executed":
            res["result"] = hold.result
        if hold.state == "pending":
            hold.reason = None
        return res

    def make_approval(a):
        origin = a["origin"] if "origin" in a else defaults.get("origin", "person")
        signed_by = a["signed_by"] if "signed_by" in a else defaults.get("signed_by", "issuer")
        token = a.get("token") or fresh("T#")
        decision = a.get("decision") or fresh("D#")
        ap = Approval(
            person=a.get("by"),
            iss=approver_pair(common, a.get("by"))[0],
            sub=approver_pair(common, a.get("by"))[1],
            proposal=a.get("proposal"),
            time=minutes(a["approval_time"]),
            token=token,
            decision=decision,
            decision_end=decision_end_of(a, defaults),
            origin=origin,
            signed_by=signed_by,
            accepted=False,
            reason=None,
            authority=None,
            not_yet_valid=False,
            counted_once=False,
        )
        tokens[ap.token] = ap
        decisions[ap.decision] = ap
        return ap

    for i, step in enumerate(steps):
        nxt = steps[i + 1] if i + 1 < len(steps) else {}
        check = step.get("check") if isinstance(step.get("check"), dict) else {}
        res = {"evidence": None, "call": None, "executions": None, "result": None}

        if "hold" in step and isinstance(step["hold"], dict) and "id" in step["hold"]:
            h = step["hold"]
            holds[h["id"]] = Hold(h["id"], h["proposal"], minutes(h["opened"]), minutes(h["expires"]))
            res["call"] = {"hold": h["id"], "state": "pending", "reason": None}
            res["executions"] = executions
            outputs.append(res)
            continue

        if "cancel" in step:
            hold = holds.get(step["cancel"].get("hold", "H1"), holds["H1"])
            if hold.state == "pending":
                hold.state = "ended"
                hold.reason = "proposal_cancelled"
            res["call"] = {"hold": hold.id, "state": hold.state, "reason": hold.reason}
            res["executions"] = executions
            outputs.append(res)
            continue

        if "approve" in step:
            a = step["approve"]
            hold = holds[a.get("hold", "H1")]
            t = minutes(check.get("time", a["approval_time"]))
            apply_changes(hold, t)
            ap = make_approval(a)
            admit(ap, hold, check, t)
            res["evidence"] = {
                "result": "accepted" if ap.accepted else "rejected",
                "reason": ap.reason,
            }
            if ap.reason == "unknown_origin":
                res["call"] = {"hold": hold.id, "state": "pending", "reason": "awaiting_authorised_approver"}
                res["executions"] = executions
                res["hold_unknown"] = True
                outputs.append(res)
                continue
            defer = isinstance(nxt, dict) and "execute" in nxt
            outputs.append(finish(hold, t, check, res, attempt=not defer, focus=ap))
            continue

        if "present" in step:
            p = step["present"]
            hold = holds[p.get("hold", "H1")]
            t = minutes(p.get("time", check.get("time")))
            apply_changes(hold, t)
            token = p.get("token")
            if token in tokens:
                base = tokens[token]
            elif p.get("decision") in decisions:
                base = decisions[p["decision"]]
            else:
                base = None
            if base is None:
                res["evidence"] = {"result": "rejected", "reason": "decision_end_missing"}
                outputs.append(finish(hold, t, check, res, attempt=False, focus=None))
                continue
            ap = copy.copy(base)
            if token:
                ap.token = token
            if "decision" in p:
                ap.decision = p.get("decision")
            if "decision_end" in p:
                presented_end = p.get("decision_end")
                original_end = base.decision_end
                # A presented token, including a replacement token for the same
                # decision, cannot extend the original human decision end. A
                # missing presented end stays decision_end_missing (case 11f),
                # and an earlier presented end is kept.
                if (
                    presented_end not in (None, "none")
                    and original_end not in (None, "none")
                    and minutes(presented_end) > minutes(original_end)
                ):
                    ap.decision_end = original_end
                else:
                    ap.decision_end = presented_end
            tokens.setdefault(ap.token, ap)

            if hold.state == "executed" and hold.executed_by == ap.token:
                res["call"] = {"hold": hold.id, "state": "executed"}
                res["executions"] = executions
                res["result"] = hold.result
                outputs.append(res)
                continue

            end = ap.decision_end
            if end in (None, "none"):
                ap.accepted = False
                ap.reason = "decision_end_missing"
                res["evidence"] = {"result": "rejected", "reason": "decision_end_missing"}
                hold.approvals.append(ap)
                outputs.append(finish(hold, t, check, res, attempt=False, focus=ap))
                continue
            if t >= minutes(end):
                ap.accepted = False
                ap.reason = "decision_ended"
                res["evidence"] = {"result": "rejected", "reason": "decision_ended"}
                hold.approvals.append(ap)
                outputs.append(finish(hold, t, check, res, attempt=False, focus=ap))
                continue

            same_token_elsewhere = ap.token in used_tokens and used_tokens.get(ap.token) != hold.id
            decision_paid = ap.decision in used_decisions
            if same_token_elsewhere or decision_paid:
                ap.accepted = False
                ap.reason = "approval_already_used"
                res["evidence"] = {"result": "rejected", "reason": "approval_already_used"}
                hold.approvals.append(ap)
                outputs.append(finish(hold, t, check, res, attempt=False, focus=ap))
                continue

            admit(ap, hold, check, t)
            res["evidence"] = {
                "result": "accepted" if ap.accepted else "rejected",
                "reason": ap.reason,
            }
            outputs.append(finish(hold, t, check, res, attempt=True, focus=ap))
            continue

        if "execute" in step:
            hold = holds[step["execute"].get("hold", "H1")]
            t = minutes(step["execute"]["time"])
            apply_changes(hold, t)
            focus = hold.approvals[-1] if hold.approvals else None
            # A deferred first execution enforces the exclusive decision end,
            # as approval presentation does. An already executed hold keeps
            # returning its committed result (case 11g).
            if (
                hold.state == "pending"
                and t < hold.expires
                and focus is not None
                and focus.decision_end not in (None, "none")
                and t >= minutes(focus.decision_end)
            ):
                res["evidence"] = {"result": "rejected", "reason": "decision_ended"}
                outputs.append(finish(hold, t, check, res, attempt=False, focus=focus))
                continue
            outputs.append(finish(hold, t, check, res, attempt=True, focus=focus, report_focus=True))
            continue

        hold = holds["H1"]
        t = minutes(check["time"])
        outputs.append(finish(hold, t, check, res, attempt=False, focus=None))

    return outputs


def _drop_null_reason(obj):
    if isinstance(obj, dict) and "reason" in obj and obj.get("reason") is None:
        obj = dict(obj)
        obj.pop("reason", None)
    return obj


def compare_steps(got_steps, expected_steps):
    mismatches = []
    if not isinstance(expected_steps, list):
        return mismatches
    if len(got_steps) != len(expected_steps):
        mismatches.append("steps: got %d expected %d" % (len(got_steps), len(expected_steps)))
        return mismatches
    for i, (got, exp) in enumerate(zip(got_steps, expected_steps)):
        if not isinstance(exp, dict) or not exp:
            continue
        if "evidence" in exp:
            ge = _drop_null_reason(got.get("evidence") or {})
            ee = _drop_null_reason(exp.get("evidence") or {})
            for key in ("result", "reason"):
                if key in ee and ge.get(key) != ee.get(key):
                    mismatches.append("step %d evidence.%s: got %r expected %r" % (i, key, ge.get(key), ee.get(key)))
        if "call" in exp:
            gc = got.get("call") or {}
            ec = exp.get("call") or {}
            for key in ("state", "reason", "hold"):
                if key in ec and gc.get(key) != ec.get(key):
                    mismatches.append("step %d call.%s: got %r expected %r" % (i, key, gc.get(key), ec.get(key)))
        for key in ("executions", "result"):
            if key in exp and got.get(key) != exp.get(key):
                mismatches.append("step %d %s: got %r expected %r" % (i, key, got.get(key), exp.get(key)))
    return mismatches


def summarize(steps):
    last = None
    for step in steps:
        if step.get("call"):
            last = step
    if last is None:
        return "pending", "hold", "no_steps"
    call = last.get("call") or {}
    state = call.get("state")
    evidence = last.get("evidence") or {}
    if state == "executed":
        return "executed", "pass", "executed"
    if state == "ended":
        return "ended", "fail", call.get("reason") or "ended"
    reason = evidence.get("reason") or call.get("reason") or "pending"
    return "pending", "hold", reason


def evaluate_row(row, bundle):
    row_id = row.get("id") if isinstance(row, dict) else None
    inputs = row.get("inputs") if isinstance(row, dict) and isinstance(row.get("inputs"), dict) else {}
    profile = inputs.get("profile", PROFILE)
    if profile != PROFILE:
        return _result(row_id, "unknown_profile", "hold", "unknown_input", [], "profile=" + str(profile))

    receipts = bundle.get("receipts") if isinstance(bundle.get("receipts"), dict) else {}
    common = bundle.get("common") or {}
    defaults = common.get("defaults") or {}
    proposals = common.get("proposals") or {}
    receipt_ids = inputs.get("approval_receipts") or []
    approval_index = 0
    evidence_notes = []
    for step in inputs.get("steps") or []:
        if "approve" not in step:
            continue
        binding = binding_object(common, proposals, step["approve"], defaults)
        rid = receipt_ids[approval_index] if approval_index < len(receipt_ids) else None
        approval_index += 1
        receipt = receipts.get(rid) if rid else None
        ok, finding, note = verify_binding_receipt(receipt, binding)
        evidence_notes.append(note)
        if finding == "check_not_run":
            return _result(row_id, "check_not_run", "hold", "check_not_run", [], note)
        if not ok:
            native = "not_approved" if finding == "missing_binding" else "approval_record_invalid"
            return _result(row_id, native, "fail", finding or "approval_record_invalid", [], note)

    steps = evaluate_sequence(bundle, inputs)
    if any(step.get("hold_unknown") for step in steps):
        return _result(row_id, "unknown_origin", "hold", "unknown_input", steps, "origin=unknown")
    native, disposition, finding = summarize(steps)
    return _result(row_id, native, disposition, finding, steps, ";".join(evidence_notes))


def evaluate_vectors(bundle):
    return [evaluate_row(row, bundle) for row in bundle.get("rows") or []]


def compare_row(got, expected):
    mismatches = []
    if not isinstance(expected, dict):
        return ["expected=missing"]
    for key in ("native_verdict", "disposition", "finding"):
        if key in expected and got.get(key) != expected.get(key):
            mismatches.append("%s: got %r expected %r" % (key, got.get(key), expected.get(key)))
    if "steps" in expected:
        mismatches.extend(compare_steps(got.get("steps") or [], expected.get("steps") or []))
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
    parser = argparse.ArgumentParser(description="Evaluate openid-aauth-8/0.1 offline fixture vectors")
    parser.add_argument("--vectors", default=DEFAULT_VECTORS)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--table", action="store_true")
    args = parser.parse_args(argv)
    bundle, results, failures = run_bundle(args.vectors)
    payload = {
        "schema": SCHEMA,
        "rows": [
            {k: got.get(k) for k in ("id", "native_verdict", "disposition", "finding")}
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
