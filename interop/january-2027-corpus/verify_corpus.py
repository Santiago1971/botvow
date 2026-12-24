#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""FR-JCX-03: self-verification harness for the January-2027 lifecycle corpus.

Every assertion here is semantic, not structural — the harness derives each
expected result from the row's own inputs and cross-checks it against the
frozen answer, the way a hostile reviewer would:

1. Freeze integrity — corpus_hash recomputes over JCS({corpus, version,
   schema, rules, rows}).
2. Vocabulary conformance — every expected finding/attribution/disposition
   is parsed out of the live schema doc (deliverables/crosswalk-rows/
   crosswalk-rows-1.md enum lines), never hardcoded here.
3. Lifecycle semantics — epoch arithmetic and freshness arithmetic are
   re-derived from inputs (current epoch at check_at from published_log;
   evidence age vs freshness_bound_s) and must produce the frozen expected
   finding; the unseen-suspension row additionally requires that no read in
   read_history witnessed the suspension that exists in published_log.
4. Coverage semantics — every entry_hash recomputes from JCS(entry body),
   prev_hash links hold, the copy is a strict prefix of the provenance
   chain, head bindings match head_source semantics, and expected
   disposition follows the head-match rule (mismatch -> fail, else pass
   with coverage printed).
5. Performance — the full sweep must complete under PERF_BOUND_S.

No mocks, no stubs: inputs are the fixture bytes themselves. Exit 0 = pass.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
import sys
import time
from pathlib import Path

PKG = Path(__file__).resolve().parent
REPO = PKG.parent.parent
FIXTURES = PKG / "fixtures.json"
SCHEMA_DOC = REPO / "deliverables" / "crosswalk-rows" / "crosswalk-rows-1.md"
PERF_BOUND_S = 0.5

sys.path.insert(0, str(REPO / "deliverables" / "trail-head-conformance" / "ref"))
from jcs import jcs_bytes

CHECKS: list[str] = []


def check(ok: bool, name: str, detail: str = "") -> None:
    CHECKS.append(name)
    if not ok:
        raise AssertionError(f"FAIL {name}: {detail}")


def ts(s: str) -> datetime.datetime:
    return datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))


def load_enums() -> dict[str, set[str]]:
    """Parse the finding/attribution/disposition enums out of the schema doc."""
    text = SCHEMA_DOC.read_text()
    enums: dict[str, set[str]] = {}
    for name in ("finding", "attribution", "disposition"):
        m = re.search(rf"`{name}`:(.*?)(?=\n\n|\Z)", text, re.DOTALL)
        check(m is not None, f"enum:{name}", "enum block not found in schema doc")
        body = re.sub(
            r"\([^)]*\)", "", m.group(1)
        )  # strip glosses — backticked words inside parens are prose, not enum values
        tokens = set(re.findall(r"`([a-z_]+)`", body))
        tokens.discard(name)
        enums[name] = tokens
    check(
        "revoked_terminal" in enums["finding"],
        "enum:v1.2",
        "revoked_terminal missing — schema is not 1.2",
    )
    check("check_not_run" in enums["finding"], "enum:v1.1", "check_not_run missing")
    return enums


def verify_freeze(manifest: dict) -> None:
    body = {k: v for k, v in manifest.items() if k != "corpus_hash"}
    recomputed = hashlib.sha256(jcs_bytes(body)).hexdigest()
    check(
        recomputed == manifest["corpus_hash"],
        "freeze:corpus_hash",
        f"{recomputed[:16]}… != {manifest['corpus_hash'][:16]}…",
    )


def current_state(log: list[dict], check_at: str) -> dict:
    """Latest published record at or before check_at."""
    before = [p for p in log if ts(p["at"]) <= ts(check_at)]
    check(bool(before), "sem:published_log_nonempty", "no published record before check_at")
    return before[-1]


def verify_lifecycle(row: dict) -> None:
    inp, exp = row["inputs"], row["expected"]
    cur = current_state(inp["published_log"], inp["check_at"])
    appr = inp["approval"]
    last_read = inp["read_history"][-1]
    rid = row["id"]

    if rid == "jan27-stale-status":
        age = (ts(inp["check_at"]) - ts(last_read["at"])).total_seconds()
        check(
            age > inp["freshness_bound_s"],
            f"{rid}:age_vs_bound",
            f"evidence age {age}s not beyond bound {inp['freshness_bound_s']}s",
        )
        check(
            exp["finding"] == "stale_status" and exp["disposition"] == "hold",
            f"{rid}:expected",
            "stale evidence must hold, not fail outright",
        )
    elif rid == "jan27-stale-epoch":
        check(
            appr["epoch"] < cur["epoch"],
            f"{rid}:epoch_arith",
            f"approval epoch {appr['epoch']} not below current {cur['epoch']}",
        )
        check(cur["status"] == "suspended", f"{rid}:cur_status", cur["status"])
        check(exp["finding"] == "stale_epoch" and exp["disposition"] == "fail", f"{rid}:expected")
    elif rid == "jan27-fresh-epoch-control":
        check(
            appr["epoch"] == cur["epoch"] and cur["status"] == "active",
            f"{rid}:control_inputs",
            "control scenario is not actually clean",
        )
        check(exp["finding"] == "valid" and exp["disposition"] == "pass", f"{rid}:expected")
    elif rid == "jan27-epoch-absent":
        check(appr["epoch"] is None, f"{rid}:epoch_absent", "approval carries an epoch")
        check(exp["finding"] == "unknown_input" and exp["disposition"] == "hold", f"{rid}:expected")
    elif rid == "jan27-unseen-suspension":
        witnessed = [r["status"] for r in inp["read_history"]]
        published = [p["status"] for p in inp["published_log"]]
        check(
            "suspended" not in witnessed,
            f"{rid}:not_witnessed",
            "suspension appears in read_history — row would not separate",
        )
        check(
            "suspended" in published,
            f"{rid}:suspended_exists",
            "published_log has no suspension to hide",
        )
        check(
            appr["epoch"] < cur["epoch"],
            f"{rid}:epoch_arith",
            f"approval epoch {appr['epoch']} not below current {cur['epoch']}",
        )
        check(exp["finding"] == "stale_epoch" and exp["disposition"] == "fail", f"{rid}:expected")
    elif rid == "jan27-revoked-then-active":
        statuses = {p["status"] for p in inp["published_log"]}
        check("revoked" in statuses, f"{rid}:revoked_exists")
        check(
            cur["status"] == "active" and cur["epoch"] == appr["epoch"],
            f"{rid}:flipped_source",
            "source must show active at check with approval in the flipped epoch — the row tests terminality, not staleness",
        )
        check(
            appr["supersedes"], f"{rid}:supersedes", "fresh approval must name the hold it replaces"
        )
        check(
            exp["finding"] == "revoked_terminal" and exp["disposition"] == "fail", f"{rid}:expected"
        )
    else:
        raise AssertionError(f"unknown lifecycle row {rid}")


def entry_hash_ok(e: dict) -> bool:
    body = {k: v for k, v in e.items() if k != "entry_hash"}
    return hashlib.sha256(jcs_bytes(body)).hexdigest() == e["entry_hash"]


def verify_chain(chain: list[dict], rid: str) -> None:
    for i, e in enumerate(chain):
        check(
            entry_hash_ok(e),
            f"{rid}:entry_hash[{e['seq']}]",
            "entry_hash does not recompute from JCS body",
        )
        check(e["seq"] == chain[0]["seq"] + i, f"{rid}:seq[{i}]", "sequence gap")
        if i > 0:
            check(
                e["prev_hash"] == chain[i - 1]["entry_hash"],
                f"{rid}:prev_hash[{e['seq']}]",
                "link broken",
            )
        else:
            check(e["prev_hash"] is None, f"{rid}:genesis", "first entry must have prev_hash null")


def verify_coverage(row: dict) -> None:
    inp, exp = row["inputs"], row["expected"]
    rid = row["id"]
    copy, truth = inp["chain"], inp["provenance"]["full_chain"]

    verify_chain(copy, rid)
    verify_chain(truth, rid + ":truth")
    check(
        copy == truth[: len(copy)],
        f"{rid}:prefix",
        "copy is not a strict prefix of the provenance chain",
    )
    check(
        truth[len(copy)]["type"] == "revoke",
        f"{rid}:revoke_past_copy",
        "the entry immediately past the truncation must be the revoke — the row exists to test coverage, not chain integrity",
    )

    head, src = inp["head"]["hash"], inp["head"]["source"]
    last = copy[-1]["entry_hash"]
    tip = truth[-1]["entry_hash"]

    if src == "none":
        check(head is None, f"{rid}:head_none")
    elif src == "supplied_with_copy":
        check(
            head == last, f"{rid}:head_supplied", "supplied head must equal the copy's last entry"
        )
    elif src == "independent_out_of_band":
        check(
            head in {last, tip},
            f"{rid}:head_independent",
            "independent head must be a real chain hash",
        )
    else:
        raise AssertionError(f"unknown head_source {src}")

    matches = head == last if head is not None else None
    if matches is False:
        check(
            exp["disposition"] == "fail" and exp["finding"] == "chain_verification_failed",
            f"{rid}:mismatch_expected",
        )
    else:
        check(exp["disposition"] == "pass" and exp["finding"] == "valid", f"{rid}:pass_expected")
    cov = exp.get("coverage", {})
    check(cov.get("valid_through_seq") == copy[-1]["seq"], f"{rid}:valid_through")
    check(cov.get("as_of_ts") == copy[-1]["ts"], f"{rid}:as_of_ts")
    check(cov.get("head_source") == src, f"{rid}:cov_head_source")


def verify_vocabulary(row: dict, enums: dict[str, set[str]]) -> None:
    exp, rid = row["expected"], row["id"]
    check(exp["finding"] in enums["finding"], f"{rid}:finding_enum", exp["finding"])
    if exp["attribution"] is not None:
        check(
            exp["attribution"] in enums["attribution"],
            f"{rid}:attribution_enum",
            exp["attribution"],
        )
    check(exp["disposition"] in enums["disposition"], f"{rid}:disposition_enum", exp["disposition"])


def verify_temporal_coherence(row: dict) -> None:
    """check_at may never precede presented evidence — a verdict computed
    before its inputs exist is incoherent (AP2#386 lumirosh). Provenance
    (unpresented ground truth) is deliberately excluded."""
    inp, rid = row["inputs"], row["id"]
    check_at = inp.get("check_at")
    if not check_at:
        return
    presented: list[str] = []
    for e in inp.get("chain", []):
        presented.append(e["ts"])
    for e in inp.get("published_log", []):
        presented.append(e["at"])
    for e in inp.get("read_history", []):
        presented.append(e["at"])
    appr = inp.get("approval") or {}
    if appr.get("granted_at"):
        presented.append(appr["granted_at"])
    if presented:
        latest = max(ts(s) for s in presented)
        check(
            ts(check_at) >= latest,
            f"{rid}:check_at_after_evidence",
            f"check_at {check_at} precedes presented evidence ending {latest.isoformat()}",
        )


def run(manifest: dict | None = None) -> int:
    if manifest is None:
        manifest = json.loads(FIXTURES.read_text())
    enums = load_enums()
    verify_freeze(manifest)
    ids = [r["id"] for r in manifest["rows"]]
    check(len(ids) == len(set(ids)), "rows:unique_ids")
    check(
        manifest["schema"] in SCHEMA_DOC.read_text().splitlines()[0],
        "schema:version_match",
        "manifest schema tag does not match the schema doc header",
    )
    for row in manifest["rows"]:
        verify_vocabulary(row, enums)
        verify_temporal_coherence(row)
        if row["family"] == "coverage":
            verify_coverage(row)
        else:
            verify_lifecycle(row)
    return len(manifest["rows"])


def main() -> int:
    t0 = time.perf_counter()
    n = run()
    elapsed = time.perf_counter() - t0
    check(
        elapsed < PERF_BOUND_S,
        "perf:bound",
        f"verify took {elapsed * 1000:.1f}ms > {PERF_BOUND_S * 1000:.0f}ms",
    )
    print(
        f"PASS: {n} rows, {len(CHECKS)} checks, {elapsed * 1000:.1f}ms (bound {PERF_BOUND_S * 1000:.0f}ms)"
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AssertionError as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
