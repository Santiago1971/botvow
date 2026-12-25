#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""AP2 crosswalk adapter for the frozen january-2027-lifecycle corpus.

Maps AP2 mandate-lifecycle, coverage, and execution-boundary fixtures onto
crosswalk-rows/1.4. Verdicts are derived only from each row's inputs. The
adapter never reads `expected`, `narrative`, or coverage `provenance.full_chain`.

Coverage rows reuse BotVow's hash-link and head-bound rules:
  entry_hash = SHA-256(JCS{seq, type, ts, prev_hash})
  head.source in {independent_out_of_band, supplied_with_copy, none}
Independent heads also carry read_at / source_as_of and a row-stated
head_freshness_bound_s; a stale independent read holds as stale_head.
Lifecycle rows evaluate freshness, terminal revocation, and approval epoch
from published_log, read_history, approval, check_at, and freshness_bound_s.
Execution-boundary rows grade the observation against the signed receipt.

Stdlib only. No network.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone

SCHEMA = "crosswalk-rows/1.4"
CORPUS_ID = "january-2027-lifecycle"
EXPECTED_READ_POLICY = "inputs_only"
HEAD_SOURCES = {"independent_out_of_band", "supplied_with_copy", "none"}
COVERAGE_ENTRY_KEYS = ("seq", "type", "ts", "prev_hash")
PROVENANCE_KEYS = ("schema", "corpus_hash", "adapter_commit", "expected_read_policy")

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
DEFAULT_CORPUS_DIR = os.path.join(ROOT, "interop", "january-2027-corpus")
DEFAULT_PIN = os.path.join(DEFAULT_CORPUS_DIR, "pin.json")
DEFAULT_FIXTURES = os.path.join(DEFAULT_CORPUS_DIR, "fixtures.json")
FIXTURES_SHA256 = "541ad568d2863effa1d277f38125bfdd2e2790b5ba50203f9138f9c97cbbb6c5"
EXECUTION_BOUNDARY_INPUT_KEYS = (
    "authorization",
    "receipt",
    "observed_effect",
    "effect_grace_s",
    "mandate_id",
)


def jcs_bytes(obj):
    """RFC 8785 subset used by this corpus: sorted keys, no spaces, UTF-8, no floats."""
    _reject_floats(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _reject_floats(obj):
    if isinstance(obj, float):
        raise ValueError("floating-point numbers are not allowed in JCS canonical form")
    if isinstance(obj, dict):
        for v in obj.values():
            _reject_floats(v)
    elif isinstance(obj, list):
        for v in obj:
            _reject_floats(v)


def parse_ts(value):
    if not isinstance(value, str) or not value:
        raise ValueError("timestamp missing")
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def coverage_entry_hash(entry):
    body = {k: entry.get(k) for k in COVERAGE_ENTRY_KEYS}
    return sha256_hex(jcs_bytes(body))


def fixture_label(row_id, bundle_sha256=FIXTURES_SHA256):
    return f"{row_id}+sha256:{bundle_sha256}"


def _row_view(row):
    """Copy only the fields the checker is allowed to see."""
    if not isinstance(row, dict):
        return {"id": None, "family": None, "inputs": None}
    return {
        "id": row.get("id"),
        "family": row.get("family"),
        "inputs": row.get("inputs"),
    }


def adapter_commit(root=ROOT):
    """Short git SHA of this checkout, or 'unknown' when git is unavailable."""
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=root,
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    sha = (completed.stdout or "").strip()
    if completed.returncode == 0 and sha:
        return sha
    return "unknown"


def build_provenance(verified, root=ROOT):
    return {
        "schema": SCHEMA,
        "corpus_hash": verified.get("corpus_hash"),
        "adapter_commit": adapter_commit(root),
        "expected_read_policy": EXPECTED_READ_POLICY,
    }


def _coverage_pass_fields(source, last_seq):
    if source == "independent_out_of_band":
        return (
            "bounded_independent_head",
            f"VERIFY OK (independent_out_of_band, valid_through_seq={last_seq})",
        )
    if source == "supplied_with_copy":
        return (
            "copy_only_supplied_head",
            f"VERIFY OK (supplied_with_copy, copy_only, valid_through_seq={last_seq})",
        )
    return (
        "copy_only_unbounded",
        f"VERIFY OK (no_head, copy_only, valid_through_seq={last_seq})",
    )


def _finalize_row(result):
    """Stamp schema on every evaluated row; non-coverage rows keep coverage fields empty."""
    out = dict(result)
    out["schema"] = SCHEMA
    out.setdefault("coverage_scope", None)
    out.setdefault("head_read_at", None)
    out.setdefault("source_as_of", None)
    return out


def _base_row(row_id, bundle_sha256):
    return {
        "schema": SCHEMA,
        "fixture": fixture_label(row_id or "unknown", bundle_sha256),
        "finding": "check_not_run",
        "attribution": None,
        "disposition": "not_evaluated",
        "native_verdict": "not_evaluated",
        "evidence": f"row.id={row_id}",
        "coverage_scope": None,
        "valid_through_seq": None,
        "as_of_ts": None,
        "head_hash": None,
        "head_source": None,
        "head_read_at": None,
        "source_as_of": None,
    }


def _check_not_run(row_id, evidence, bundle_sha256, coverage=False):
    out = _base_row(row_id, bundle_sha256)
    out["evidence"] = evidence
    if not coverage:
        out["valid_through_seq"] = None
        out["as_of_ts"] = None
        out["head_hash"] = None
        out["head_source"] = None
        out["head_read_at"] = None
        out["source_as_of"] = None
    return out


def _assert_attribution_exclusive(attribution):
    if attribution == "post_signing" and attribution == "signer":
        raise RuntimeError("attribution post_signing and signer are mutually exclusive")
    return attribution


def _head_times(head):
    if not isinstance(head, dict):
        return None, None
    read_at = head.get("read_at")
    source_as_of = head.get("source_as_of")
    return (
        read_at if isinstance(read_at, str) else None,
        source_as_of if isinstance(source_as_of, str) else None,
    )


def evaluate_coverage(inputs, row_id, bundle_sha256=FIXTURES_SHA256):
    """Verify a presented coverage copy and bind it to head.hash / head.source."""
    if not isinstance(inputs, dict):
        return _check_not_run(row_id, "inputs=missing", bundle_sha256, coverage=True)

    chain = inputs.get("chain")
    head = inputs.get("head") if isinstance(inputs.get("head"), dict) else None
    if not isinstance(chain, list) or not chain:
        return _check_not_run(row_id, "inputs.chain=missing", bundle_sha256, coverage=True)
    if head is None or "source" not in head:
        return _check_not_run(row_id, "inputs.head=missing", bundle_sha256, coverage=True)

    source = head.get("source")
    presented_head = head.get("hash")
    head_read_at, source_as_of = _head_times(head)
    last = chain[-1] if isinstance(chain[-1], dict) else None
    if last is None:
        return _fail_coverage(
            row_id, bundle_sha256, chain, source, presented_head,
            "inputs.chain[-1]=invalid",
            native="REJECTED",
            attribution="presenter",
            head_read_at=head_read_at,
            source_as_of=source_as_of,
        )

    errors = []
    prev = None
    first_seq = None
    for i, entry in enumerate(chain):
        if not isinstance(entry, dict):
            errors.append(f"inputs.chain[{i}]=invalid")
            break
        missing = [k for k in ("seq", "type", "ts", "prev_hash", "entry_hash") if k not in entry]
        if missing:
            errors.append(f"inputs.chain[{i}].missing={','.join(missing)}")
            break
        recomputed = coverage_entry_hash(entry)
        if recomputed != entry.get("entry_hash"):
            errors.append(
                f"inputs.chain[{i}].entry_hash={entry.get('entry_hash')};"
                f"recomputed={recomputed}"
            )
        seq = entry.get("seq")
        if i == 0:
            first_seq = seq
            if entry.get("prev_hash") is not None:
                errors.append(f"inputs.chain[0].prev_hash={entry.get('prev_hash')}")
        else:
            if seq != first_seq + i:
                errors.append(f"inputs.chain[{i}].seq={seq}")
            if entry.get("prev_hash") != prev:
                errors.append(
                    f"inputs.chain[{i}].prev_hash={entry.get('prev_hash')};"
                    f"inputs.chain[{i-1}].entry_hash={prev}"
                )
        prev = entry.get("entry_hash")

    last_hash = last.get("entry_hash")
    last_seq = last.get("seq")
    last_ts = last.get("ts")

    if source not in HEAD_SOURCES:
        return _check_not_run(
            row_id, f"inputs.head.source={source}", bundle_sha256, coverage=True
        )
    if source == "none" and presented_head is not None:
        errors.append(f"inputs.head.hash={presented_head};inputs.head.source=none")
    if source != "none" and not presented_head:
        errors.append(f"inputs.head.hash=missing;inputs.head.source={source}")

    head_mismatch = (
        source != "none"
        and isinstance(presented_head, str)
        and presented_head != last_hash
    )
    if head_mismatch:
        errors.append(
            f"inputs.head.hash={presented_head};"
            f"inputs.chain[-1].entry_hash={last_hash};"
            f"inputs.head.source={source}"
        )

    evidence = (
        f"inputs.chain[-1].seq={last_seq};"
        f"inputs.chain[-1].ts={last_ts};"
        f"inputs.chain[-1].entry_hash={last_hash};"
        f"inputs.head.hash={presented_head};"
        f"inputs.head.source={source};"
        f"inputs.head.read_at={head_read_at};"
        f"inputs.head.source_as_of={source_as_of}"
    )

    if errors:
        # A presented head that does not name this copy is a presenter fault.
        # A broken hash link is attributable to whoever handled the copy after it was written.
        attribution = "presenter" if head_mismatch and len(errors) == 1 else (
            "presenter" if head_mismatch else "post_signing"
        )
        native = "REJECTED"
        coverage_scope = None
        if head_mismatch and source == "independent_out_of_band":
            native = "REJECTED (independent_head_mismatch)"
            coverage_scope = "independent_head_mismatch"
        return {
            "schema": SCHEMA,
            "fixture": fixture_label(row_id, bundle_sha256),
            "finding": "chain_verification_failed",
            "attribution": _assert_attribution_exclusive(attribution),
            "disposition": "fail",
            "native_verdict": native,
            "evidence": evidence if head_mismatch else errors[0],
            "coverage_scope": coverage_scope,
            "valid_through_seq": last_seq if isinstance(last_seq, int) else None,
            "as_of_ts": last_ts if isinstance(last_ts, str) else None,
            "head_hash": last_hash if isinstance(last_hash, str) else None,
            "head_source": source,
            "head_read_at": head_read_at,
            "source_as_of": source_as_of,
        }

    if source == "independent_out_of_band":
        bound = inputs.get("head_freshness_bound_s")
        check_at = inputs.get("check_at")
        if (
            isinstance(check_at, str)
            and isinstance(head_read_at, str)
            and isinstance(bound, int)
            and not isinstance(bound, bool)
        ):
            try:
                age_s = int((parse_ts(check_at) - parse_ts(head_read_at)).total_seconds())
            except (TypeError, ValueError):
                return _check_not_run(
                    row_id, f"inputs.head.read_at={head_read_at}", bundle_sha256, coverage=True
                )
            if age_s > bound:
                stale_evidence = (
                    f"{evidence};"
                    f"inputs.check_at={check_at};"
                    f"age_s={age_s};"
                    f"inputs.head_freshness_bound_s={bound}"
                )
                return {
                    "schema": SCHEMA,
                    "fixture": fixture_label(row_id, bundle_sha256),
                    "finding": "stale_head",
                    "attribution": "issuer",
                    "disposition": "hold",
                    "native_verdict": (
                        f"HOLD (stale_independent_head, valid_through_seq={last_seq})"
                    ),
                    "evidence": stale_evidence,
                    "coverage_scope": "stale_independent_head",
                    "valid_through_seq": last_seq,
                    "as_of_ts": last_ts,
                    "head_hash": last_hash,
                    "head_source": source,
                    "head_read_at": head_read_at,
                    "source_as_of": source_as_of,
                }

    coverage_scope, native = _coverage_pass_fields(source, last_seq)
    return {
        "schema": SCHEMA,
        "fixture": fixture_label(row_id, bundle_sha256),
        "finding": "valid",
        "attribution": None,
        "disposition": "pass",
        "native_verdict": native,
        "evidence": evidence,
        "coverage_scope": coverage_scope,
        "valid_through_seq": last_seq,
        "as_of_ts": last_ts,
        "head_hash": last_hash,
        "head_source": source,
        "head_read_at": head_read_at,
        "source_as_of": source_as_of,
    }


def _fail_coverage(
    row_id, bundle_sha256, chain, source, presented_head, evidence, native, attribution,
    head_read_at=None, source_as_of=None,
):
    last = chain[-1] if chain and isinstance(chain[-1], dict) else {}
    return {
        "schema": SCHEMA,
        "fixture": fixture_label(row_id, bundle_sha256),
        "finding": "chain_verification_failed",
        "attribution": _assert_attribution_exclusive(attribution),
        "disposition": "fail",
        "native_verdict": native,
        "evidence": evidence,
        "coverage_scope": None,
        "valid_through_seq": last.get("seq"),
        "as_of_ts": last.get("ts"),
        "head_hash": last.get("entry_hash"),
        "head_source": source,
        "head_read_at": head_read_at,
        "source_as_of": source_as_of,
    }


def _published_before(log, check_at):
    cutoff = parse_ts(check_at)
    before = []
    for i, entry in enumerate(log):
        if not isinstance(entry, dict) or "at" not in entry:
            continue
        if parse_ts(entry["at"]) <= cutoff:
            before.append((i, entry))
    return before


def _reads_before(history, check_at):
    cutoff = parse_ts(check_at)
    before = []
    for i, entry in enumerate(history):
        if not isinstance(entry, dict) or "at" not in entry:
            continue
        if parse_ts(entry["at"]) <= cutoff:
            before.append((i, entry))
    return before


def evaluate_lifecycle(inputs, row_id, bundle_sha256=FIXTURES_SHA256):
    """Evaluate AP2 mandate lifecycle from published_log and the presented approval."""
    if not isinstance(inputs, dict):
        return _check_not_run(row_id, "inputs=missing", bundle_sha256)

    required = ("published_log", "read_history", "approval", "check_at", "freshness_bound_s")
    missing = [k for k in required if k not in inputs]
    if missing:
        return _check_not_run(row_id, "inputs.missing=" + ",".join(missing), bundle_sha256)

    log = inputs.get("published_log")
    history = inputs.get("read_history")
    approval = inputs.get("approval")
    check_at = inputs.get("check_at")
    bound = inputs.get("freshness_bound_s")
    if not isinstance(log, list) or not log:
        return _check_not_run(row_id, "inputs.published_log=missing", bundle_sha256)
    if not isinstance(history, list) or not history:
        return _check_not_run(row_id, "inputs.read_history=missing", bundle_sha256)
    if not isinstance(approval, dict):
        return _check_not_run(row_id, "inputs.approval=missing", bundle_sha256)
    if not isinstance(check_at, str) or not isinstance(bound, int) or isinstance(bound, bool):
        return _check_not_run(row_id, "inputs.check_at_or_freshness_bound_s=invalid", bundle_sha256)

    try:
        published = _published_before(log, check_at)
        reads = _reads_before(history, check_at)
    except (TypeError, ValueError):
        return _check_not_run(row_id, f"inputs.check_at={check_at}", bundle_sha256)

    if not published:
        return _check_not_run(row_id, f"inputs.published_log before check_at={check_at}", bundle_sha256)
    if not reads:
        return _check_not_run(row_id, f"inputs.read_history before check_at={check_at}", bundle_sha256)

    # Terminal revocation: once the log records revoked, a later active flip cannot restore authority.
    for idx, entry in published:
        if entry.get("status") == "revoked":
            evidence = (
                f"inputs.published_log[{idx}].status=revoked;"
                f"inputs.published_log[{idx}].epoch={entry.get('epoch')};"
                f"inputs.published_log[{idx}].at={entry.get('at')};"
                f"inputs.approval.approval_id={approval.get('approval_id')};"
                f"inputs.approval.epoch={approval.get('epoch')};"
                f"inputs.approval.supersedes={approval.get('supersedes')}"
            )
            return {
                "fixture": fixture_label(row_id, bundle_sha256),
                "finding": "revoked_terminal",
                "attribution": "issuer",
                "disposition": "fail",
                "native_verdict": "REJECTED",
                "evidence": evidence,
                "valid_through_seq": None,
                "as_of_ts": None,
                "head_hash": None,
                "head_source": None,
            }

    epoch = approval.get("epoch") if "epoch" in approval else None
    if epoch is None:
        evidence = (
            f"inputs.approval.epoch={'null' if approval.get('epoch') is None else approval.get('epoch')};"
            f"inputs.approval.approval_id={approval.get('approval_id')}"
        )
        return {
            "fixture": fixture_label(row_id, bundle_sha256),
            "finding": "unknown_input",
            "attribution": _assert_attribution_exclusive("signer"),
            "disposition": "hold",
            "native_verdict": "HOLD",
            "evidence": evidence,
            "valid_through_seq": None,
            "as_of_ts": None,
            "head_hash": None,
            "head_source": None,
        }
    if not isinstance(epoch, int) or isinstance(epoch, bool):
        return {
            "fixture": fixture_label(row_id, bundle_sha256),
            "finding": "unknown_input",
            "attribution": _assert_attribution_exclusive("signer"),
            "disposition": "hold",
            "native_verdict": "HOLD",
            "evidence": f"inputs.approval.epoch={epoch}",
            "valid_through_seq": None,
            "as_of_ts": None,
            "head_hash": None,
            "head_source": None,
        }

    last_read_idx, last_read = reads[-1]
    try:
        age_s = int((parse_ts(check_at) - parse_ts(last_read["at"])).total_seconds())
    except (TypeError, ValueError, KeyError):
        return _check_not_run(row_id, f"inputs.read_history[{last_read_idx}].at=invalid", bundle_sha256)

    if age_s > bound:
        last_status = last_read.get("status")
        evidence = (
            f"inputs.read_history[{last_read_idx}].at={last_read.get('at')};"
            f"inputs.read_history[{last_read_idx}].status={last_status};"
            f"inputs.read_history[{last_read_idx}].epoch={last_read.get('epoch')};"
            f"inputs.check_at={check_at};"
            f"age_s={age_s};"
            f"inputs.freshness_bound_s={bound}"
        )
        return {
            "fixture": fixture_label(row_id, bundle_sha256),
            "finding": "stale_status",
            "attribution": "issuer",
            "disposition": "hold",
            "native_verdict": f"HOLD last_known={last_status}",
            "evidence": evidence,
            "valid_through_seq": None,
            "as_of_ts": None,
            "head_hash": None,
            "head_source": None,
        }

    cur_idx, current = published[-1]
    current_epoch = current.get("epoch")
    if not isinstance(current_epoch, int) or isinstance(current_epoch, bool):
        return {
            "fixture": fixture_label(row_id, bundle_sha256),
            "finding": "unknown_input",
            "attribution": "issuer",
            "disposition": "hold",
            "native_verdict": "HOLD",
            "evidence": f"inputs.published_log[{cur_idx}].epoch={current_epoch}",
            "valid_through_seq": None,
            "as_of_ts": None,
            "head_hash": None,
            "head_source": None,
        }

    if epoch < current_epoch:
        evidence = (
            f"inputs.approval.epoch={epoch};"
            f"inputs.published_log[{cur_idx}].epoch={current_epoch};"
            f"inputs.published_log[{cur_idx}].status={current.get('status')};"
            f"inputs.published_log[{cur_idx}].at={current.get('at')};"
            f"inputs.check_at={check_at}"
        )
        return {
            "fixture": fixture_label(row_id, bundle_sha256),
            "finding": "stale_epoch",
            "attribution": "issuer",
            "disposition": "fail",
            "native_verdict": "REJECTED",
            "evidence": evidence,
            "valid_through_seq": None,
            "as_of_ts": None,
            "head_hash": None,
            "head_source": None,
        }

    if epoch > current_epoch:
        return {
            "fixture": fixture_label(row_id, bundle_sha256),
            "finding": "unknown_input",
            "attribution": _assert_attribution_exclusive("signer"),
            "disposition": "hold",
            "native_verdict": "HOLD",
            "evidence": (
                f"inputs.approval.epoch={epoch};"
                f"inputs.published_log[{cur_idx}].epoch={current_epoch}"
            ),
            "valid_through_seq": None,
            "as_of_ts": None,
            "head_hash": None,
            "head_source": None,
        }

    if current.get("status") != "active":
        evidence = (
            f"inputs.published_log[{cur_idx}].status={current.get('status')};"
            f"inputs.published_log[{cur_idx}].epoch={current_epoch};"
            f"inputs.approval.epoch={epoch}"
        )
        return {
            "fixture": fixture_label(row_id, bundle_sha256),
            "finding": "stale_status",
            "attribution": "issuer",
            "disposition": "hold",
            "native_verdict": f"HOLD last_known={current.get('status')}",
            "evidence": evidence,
            "valid_through_seq": None,
            "as_of_ts": None,
            "head_hash": None,
            "head_source": None,
        }

    evidence = (
        f"inputs.approval.epoch={epoch};"
        f"inputs.published_log[{cur_idx}].epoch={current_epoch};"
        f"inputs.published_log[{cur_idx}].status={current.get('status')};"
        f"inputs.read_history[{last_read_idx}].at={last_read.get('at')};"
        f"age_s={age_s};"
        f"inputs.freshness_bound_s={bound}"
    )
    return {
        "fixture": fixture_label(row_id, bundle_sha256),
        "finding": "valid",
        "attribution": None,
        "disposition": "pass",
        "native_verdict": "VERIFY OK",
        "evidence": evidence,
        "valid_through_seq": None,
        "as_of_ts": None,
        "head_hash": None,
        "head_source": None,
    }


def _execution_inputs(inputs):
    """Copy only the execution-boundary fields the checker is allowed to see."""
    if not isinstance(inputs, dict):
        return None
    return {key: inputs.get(key) for key in EXECUTION_BOUNDARY_INPUT_KEYS}


def evaluate_execution_boundary(inputs, row_id, bundle_sha256=FIXTURES_SHA256):
    """Grade an execution-boundary row from authorization, receipt, and observation.

    Reads only authorization, receipt, observed_effect, effect_grace_s, and
    mandate_id. Never reads expected, dispatch, query, or check_at.
    """
    view = _execution_inputs(inputs)
    if view is None:
        return _check_not_run(row_id, "inputs=missing", bundle_sha256)

    authz = view.get("authorization")
    receipt = view.get("receipt")
    effect = view.get("observed_effect")
    grace = view.get("effect_grace_s")
    mandate_id = view.get("mandate_id")

    if not isinstance(authz, dict):
        return _check_not_run(row_id, "inputs.authorization=missing", bundle_sha256)
    if not isinstance(effect, dict):
        return _check_not_run(row_id, "inputs.observed_effect=missing", bundle_sha256)
    if not isinstance(grace, int) or isinstance(grace, bool):
        return _check_not_run(row_id, "inputs.effect_grace_s=invalid", bundle_sha256)

    target = authz.get("target")
    writes = effect.get("writes")
    subject = effect.get("subject")
    observed_at = effect.get("observed_at")
    executed = receipt.get("executed") if isinstance(receipt, dict) else None
    receipt_at = receipt.get("at") if isinstance(receipt, dict) else None

    evidence = (
        f"inputs.authorization.target={target};"
        f"inputs.receipt.executed={executed};"
        f"inputs.receipt.at={receipt_at};"
        f"inputs.observed_effect.writes={writes};"
        f"inputs.observed_effect.subject={subject};"
        f"inputs.observed_effect.observed_at={observed_at};"
        f"inputs.effect_grace_s={grace};"
        f"inputs.mandate_id={mandate_id}"
    )

    def _result(finding, attribution, disposition, native):
        return {
            "schema": SCHEMA,
            "fixture": fixture_label(row_id, bundle_sha256),
            "finding": finding,
            "attribution": _assert_attribution_exclusive(attribution) if attribution else None,
            "disposition": disposition,
            "native_verdict": native,
            "evidence": evidence,
            "coverage_scope": None,
            "valid_through_seq": None,
            "as_of_ts": None,
            "head_hash": None,
            "head_source": None,
            "head_read_at": None,
            "source_as_of": None,
        }

    if isinstance(receipt, dict) and executed is False:
        return _result("performer_refused", "executor", "pass", "VERIFY OK (performer_refused)")

    if isinstance(receipt, dict) and executed is True:
        if not isinstance(receipt_at, str) or not isinstance(observed_at, str):
            return _check_not_run(row_id, "inputs.receipt.at_or_observed_at=invalid", bundle_sha256)
        try:
            deadline = parse_ts(receipt_at).timestamp() + grace
            observed_ts = parse_ts(observed_at).timestamp()
        except (TypeError, ValueError):
            return _check_not_run(row_id, "inputs.receipt.at_or_observed_at=invalid", bundle_sha256)
        if isinstance(writes, int) and not isinstance(writes, bool) and writes > 0:
            if subject == target:
                return _result("valid", None, "pass", "VERIFY OK")
            return _result("effect_unobserved", "executor", "fail", "REJECTED")
        if observed_ts >= deadline:
            return _result("effect_unobserved", "executor", "fail", "REJECTED")
        return _result("unknown_input", "unknown", "hold", "HOLD")

    return _result("unknown_input", "unknown", "hold", "HOLD")


def evaluate_row(row, bundle_sha256=FIXTURES_SHA256):
    """Evaluate one corpus row from id, family, and inputs only."""
    view = _row_view(row)
    row_id = view["id"]
    family = view["family"]
    inputs = view["inputs"]
    if family == "coverage":
        result = evaluate_coverage(inputs, row_id, bundle_sha256)
    elif family in {"status_freshness", "approval_epoch"}:
        result = evaluate_lifecycle(inputs, row_id, bundle_sha256)
    elif family == "execution_boundary":
        result = evaluate_execution_boundary(inputs, row_id, bundle_sha256)
    else:
        result = _check_not_run(row_id, f"family={family}", bundle_sha256)
    if result.get("attribution") == "post_signing" and result.get("finding") == "signer":
        raise RuntimeError("attribution post_signing and signer are mutually exclusive")
    return _finalize_row(result)


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def corpus_hash_of(manifest):
    """SHA-256 of JCS bytes of the fixtures object excluding corpus_hash.

    The frozen pin is over the full object minus corpus_hash. That object
    includes corpus, version, schema, rules, and rows, plus freeze metadata.
    """
    body = {k: v for k, v in manifest.items() if k != "corpus_hash"}
    return sha256_hex(jcs_bytes(body))


def verify_pinned_corpus(corpus_dir=DEFAULT_CORPUS_DIR):
    pin_path = os.path.join(corpus_dir, "pin.json")
    pin = load_json(pin_path)
    mismatches = []
    for name, expected in pin.get("file_sha256", {}).items():
        path = os.path.join(corpus_dir, name)
        if not os.path.isfile(path):
            mismatches.append(f"{name}: missing")
            continue
        got = file_sha256(path)
        if got != expected:
            mismatches.append(f"{name}: {got} != {expected}")
    fixtures = load_json(os.path.join(corpus_dir, "fixtures.json"))
    recomputed = corpus_hash_of(fixtures)
    if recomputed != fixtures.get("corpus_hash"):
        mismatches.append(
            f"corpus_hash: {recomputed} != {fixtures.get('corpus_hash')}"
        )
    return {
        "ok": not mismatches,
        "mismatches": mismatches,
        "corpus_hash": fixtures.get("corpus_hash"),
        "recomputed_corpus_hash": recomputed,
        "schema": fixtures.get("schema"),
        "pin": pin,
        "fixtures": fixtures,
        "fixtures_sha256": file_sha256(os.path.join(corpus_dir, "fixtures.json")),
    }


def evaluate_corpus(fixtures, bundle_sha256=FIXTURES_SHA256):
    rows = []
    for row in fixtures.get("rows") or []:
        rows.append(evaluate_row(row, bundle_sha256=bundle_sha256))
    return rows


def evaluate_corpus_dir(corpus_dir=DEFAULT_CORPUS_DIR):
    verified = verify_pinned_corpus(corpus_dir)
    fixtures = verified["fixtures"]
    rows = [evaluate_row(row, bundle_sha256=verified["fixtures_sha256"]) for row in fixtures.get("rows") or []]
    return verified, rows


def format_table(rows, provenance=None):
    headers = [
        "row_id", "schema", "finding", "attribution", "disposition", "native_verdict",
        "coverage_scope", "valid_through_seq", "as_of_ts", "head_hash", "head_source",
        "head_read_at", "source_as_of", "evidence",
    ]
    lines = []
    if provenance:
        for key in PROVENANCE_KEYS:
            lines.append(f"# {key}: {provenance.get(key)}")
    lines.append("\t".join(headers))
    for row in rows:
        row_id = row["fixture"].split("+", 1)[0]
        values = [
            row_id,
            row.get("schema"),
            row.get("finding"),
            row.get("attribution"),
            row.get("disposition"),
            row.get("native_verdict"),
            row.get("coverage_scope"),
            row.get("valid_through_seq"),
            row.get("as_of_ts"),
            row.get("head_hash"),
            row.get("head_source"),
            row.get("head_read_at"),
            row.get("source_as_of"),
            row.get("evidence"),
        ]
        lines.append("\t".join("" if v is None else str(v) for v in values))
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Evaluate the january-2027 AP2 corpus as crosswalk-rows/1.4")
    parser.add_argument("--corpus-dir", default=DEFAULT_CORPUS_DIR)
    parser.add_argument("--json", action="store_true", help="print JSON rows")
    parser.add_argument("--table", action="store_true", help="print a TSV table")
    args = parser.parse_args(argv)

    verified, rows = evaluate_corpus_dir(args.corpus_dir)
    if not verified["ok"]:
        print("PIN REJECTED", file=sys.stderr)
        for item in verified["mismatches"]:
            print(" - " + item, file=sys.stderr)
        return 1

    provenance = build_provenance(verified)
    payload = {
        "schema": SCHEMA,
        "corpus": CORPUS_ID,
        "corpus_hash": verified["corpus_hash"],
        "fixtures_sha256": verified["fixtures_sha256"],
        "provenance": provenance,
        "rows": rows,
        "check_not_run": sum(1 for r in rows if r["finding"] == "check_not_run"),
    }
    if args.json or not args.table:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    if args.table:
        print(format_table(rows, provenance))
    return 0


if __name__ == "__main__":
    sys.exit(main())
