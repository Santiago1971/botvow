#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Run the 38 conformance vectors through every BotVow verifier on this machine.

Stdlib only. Offline. Prints a Markdown table and, with --json PATH, writes a
machine-readable result. Exit 0 only when every available verifier matches
every expected VALID/REJECTED outcome and the available verifiers agree on
the primary BV-* code.

  python3 tools/interop_matrix.py
  python3 tools/interop_matrix.py --require-all --json interop-matrix.json
  python3 tools/interop_matrix.py --require-all --json /tmp/fresh.json --check-snapshot docs/interop-matrix.json
"""
from __future__ import annotations

import argparse
import datetime
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
MANIFEST = os.path.join(ROOT, "conformance", "manifest.json")
KIT = os.path.join(ROOT, "conformance")
PY_TOOL = os.path.join(ROOT, "tools", "botvow.py")
NODE_CLI = os.path.join(ROOT, "js", "cli.mjs")
NODE_LIB = os.path.join(ROOT, "js", "botvow.mjs")
NODE_ERRORS = os.path.join(ROOT, "js", "errors.mjs")
GO_DIR = os.path.join(ROOT, "go", "botvow")
RUST_DIR = os.path.join(ROOT, "rust", "botvow")
WASM_ENGINE = os.path.join(ROOT, "docs", "verify", "wasm-engine.mjs")
WASM_GLUE = os.path.join(ROOT, "docs", "verify", "wasm", "botvow.js")
WASM_BIN = os.path.join(ROOT, "docs", "verify", "wasm", "botvow_bg.wasm")
ERRORS_PY = os.path.join(ROOT, "tools", "botvow", "errors.py")

VECTOR_COUNT = 38
SKIPPED = "SKIPPED (toolchain not found)"
VERIFIER_ORDER = ("python", "node", "go", "rust", "wasm")
CODE_RE = re.compile(r"\[(BV-[A-Z0-9-]+)\]")
VALID_TOKENS = {"VALID", "VERIFY OK", "MANDATE OK"}


def load_errors_module():
    spec = importlib.util.spec_from_file_location("botvow_errors", ERRORS_PY)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load tools/botvow/errors.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ERRORS = load_errors_module()


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def expect_outcome(vector):
    return "VALID" if vector.get("expect") == "pass" else "REJECTED"


def vector_paths(vector):
    files = vector.get("files") or [vector.get("file")]
    return [os.path.join(KIT, name) for name in files]


def first_code_from_text(text):
    match = CODE_RE.search(text or "")
    return match.group(1) if match else None


def classify_errors(errors):
    if not errors:
        return None
    return ERRORS.primary_code([str(item) for item in errors])


def parse_json_payload(text):
    blob = (text or "").strip()
    if not blob:
        return None
    try:
        return json.loads(blob)
    except json.JSONDecodeError:
        start = blob.find("{")
        end = blob.rfind("}")
        if start >= 0 and end > start:
            try:
                return json.loads(blob[start : end + 1])
            except json.JSONDecodeError:
                return None
        return None


def outcome_from_payload(payload, stdout, returncode):
    if isinstance(payload, dict):
        if "ok" in payload:
            return "VALID" if payload.get("ok") else "REJECTED"
        status = payload.get("result") or payload.get("status")
        if isinstance(status, str) and status.upper() in VALID_TOKENS:
            return "VALID"
        if isinstance(status, str) and status.upper() == "REJECTED":
            return "REJECTED"
    for line in (stdout or "").splitlines():
        token = line.strip()
        if token in VALID_TOKENS:
            return "VALID"
        if token == "REJECTED":
            return "REJECTED"
    if returncode == 0:
        return "VALID"
    return "REJECTED"


def code_from_payload(payload, stdout, outcome, errors=None):
    if outcome == "VALID":
        return None
    if isinstance(payload, dict):
        code = payload.get("code")
        if isinstance(code, str) and code.startswith("BV-"):
            return code
        payload_errors = payload.get("errors")
        if payload_errors:
            classified = classify_errors(payload_errors)
            if classified:
                return classified
    if errors:
        classified = classify_errors(errors)
        if classified:
            return classified
    found = first_code_from_text(stdout)
    if found:
        return found
    return classify_errors([(stdout or "").strip()] if stdout else None) or "BV-REJECTED"


def run_cmd(cmd, cwd=None, timeout=120):
    return subprocess.run(
        cmd,
        cwd=cwd or ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def which(name):
    return shutil.which(name)


class Toolchain:
    def __init__(self, selected):
        self.tmpdir = tempfile.mkdtemp(prefix="botvow-interop-")
        self.python = (
            sys.executable if "python" in selected and os.path.isfile(PY_TOOL) else None
        )
        self.node = (
            which("node") if "node" in selected and os.path.isfile(NODE_CLI) else None
        )
        self.go_bin = self._find_go() if "go" in selected else None
        self.rust_bin = self._find_rust() if "rust" in selected else None
        self.wasm = self._find_wasm() if "wasm" in selected else None

    def close(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def available(self, name):
        return {
            "python": bool(self.python),
            "node": bool(self.node),
            "go": bool(self.go_bin),
            "rust": bool(self.rust_bin),
            "wasm": bool(self.wasm),
        }[name]

    def _find_go(self):
        for candidate in (
            os.environ.get("BOTVOW_GO_VERIFY"),
            os.path.join(GO_DIR, "botvow-verify"),
            os.path.join(ROOT, "botvow-verify"),
            which("botvow-verify"),
        ):
            if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
        go = which("go")
        if not go or not os.path.isdir(GO_DIR):
            return None
        out = os.path.join(self.tmpdir, "botvow-verify-go")
        proc = run_cmd([go, "build", "-o", out, "./cmd/botvow-verify"], cwd=GO_DIR, timeout=180)
        if proc.returncode != 0 or not os.path.isfile(out):
            sys.stderr.write((proc.stdout or "") + (proc.stderr or ""))
            raise RuntimeError("go build ./cmd/botvow-verify failed")
        return out

    def _find_rust(self):
        for candidate in (
            os.environ.get("BOTVOW_RUST_VERIFY"),
            os.path.join(RUST_DIR, "target", "release", "botvow-verify"),
            os.path.join(RUST_DIR, "target", "debug", "botvow-verify"),
        ):
            if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
        cargo = which("cargo")
        if not cargo or not os.path.isdir(RUST_DIR):
            return None
        proc = run_cmd(
            [cargo, "build", "--release", "--quiet", "--bin", "botvow-verify"],
            cwd=RUST_DIR,
            timeout=600,
        )
        built = os.path.join(RUST_DIR, "target", "release", "botvow-verify")
        if proc.returncode != 0 or not os.path.isfile(built):
            sys.stderr.write((proc.stdout or "") + (proc.stderr or ""))
            raise RuntimeError("cargo build of rust/botvow botvow-verify failed")
        return built

    def _find_wasm(self):
        node = which("node")
        if not node:
            return None
        if not (
            os.path.isfile(WASM_ENGINE)
            and os.path.isfile(WASM_GLUE)
            and os.path.isfile(WASM_BIN)
        ):
            return None
        return node


NODE_HELPER = r"""
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const lib = await import(pathToFileURL(process.argv[1]).href);
const errors = await import(pathToFileURL(process.argv[2]).href);
const job = JSON.parse(readFileSync(process.argv[3], "utf8"));
const logs = job.paths.map((path) => JSON.parse(readFileSync(path, "utf8")));
let result;
if (job.category === "check-mandate") {
  result = logs.length === 1 ? lib.checkMandate(logs[0]) : lib.checkMandate(logs[0], logs[1]);
} else {
  result = lib.verifyReceipt(logs[0], job.head ? { expectedHead: job.head } : {});
}
const coded = errors.attachCodes(result);
process.stdout.write(JSON.stringify({
  ok: Boolean(coded.ok),
  errors: coded.errors || [],
  code: coded.ok ? null : (coded.code || null),
  codes: coded.ok ? [] : (coded.codes || []),
}));
"""


WASM_HELPER = r"""
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const engineMod = await import(pathToFileURL(process.argv[1]).href);
const errors = await import(pathToFileURL(process.argv[2]).href);
const glueUrl = pathToFileURL(process.argv[3]).href;
const wasmBytes = readFileSync(process.argv[4]);
const jobs = JSON.parse(readFileSync(process.argv[5], "utf8"));
const engine = await engineMod.loadWasmEngine({ glueUrl, wasmBytes });
const out = [];
for (const job of jobs) {
  const blobs = job.paths.map((path) => readFileSync(path, "utf8"));
  let result;
  if (job.category === "check-mandate") {
    result = engine.checkMandate(blobs[0], blobs[1] || "");
  } else {
    result = engine.verify(blobs[0], undefined, job.head);
  }
  const coded = errors.attachCodes(result);
  out.push({
    id: job.id,
    ok: Boolean(coded.ok),
    errors: coded.errors || [],
    code: coded.ok ? null : (coded.code || null),
    codes: coded.ok ? [] : (coded.codes || []),
  });
}
process.stdout.write(JSON.stringify(out));
"""


def run_python(chain, vector):
    paths = vector_paths(vector)
    if vector["category"] == "check-mandate":
        cmd = [chain.python, PY_TOOL, "check-mandate", *paths]
        proc = run_cmd(cmd)
        stdout = (proc.stdout or "") + (proc.stderr or "")
        outcome = outcome_from_payload(None, proc.stdout, proc.returncode)
        code = None if outcome == "VALID" else (
            first_code_from_text(stdout) or classify_errors(stdout.splitlines()) or "BV-REJECTED"
        )
        return outcome, code, stdout
    cmd = [chain.python, PY_TOOL, "verify", paths[0], "--json"]
    if vector.get("head"):
        cmd.extend(["--head", vector["head"]])
    proc = run_cmd(cmd)
    payload = parse_json_payload(proc.stdout)
    outcome = outcome_from_payload(payload, proc.stdout, proc.returncode)
    code = code_from_payload(payload, (proc.stdout or "") + (proc.stderr or ""), outcome)
    return outcome, code, proc.stdout


def run_node(chain, vector):
    paths = vector_paths(vector)
    use_cli = vector["category"] == "verify" and not vector.get("head")
    if use_cli:
        proc = run_cmd([chain.node, NODE_CLI, "verify", paths[0], "--json"])
        payload = parse_json_payload(proc.stdout)
        outcome = outcome_from_payload(payload, proc.stdout, proc.returncode)
        code = code_from_payload(payload, (proc.stdout or "") + (proc.stderr or ""), outcome)
        return outcome, code, proc.stdout
    job_path = os.path.join(chain.tmpdir, "node-job.json")
    with open(job_path, "w", encoding="utf-8") as fh:
        json.dump(
            {
                "category": vector["category"],
                "paths": paths,
                "head": vector.get("head"),
            },
            fh,
        )
    proc = run_cmd(
        [chain.node, "--input-type=module", "-e", NODE_HELPER, NODE_LIB, NODE_ERRORS, job_path]
    )
    if proc.returncode != 0 and not (proc.stdout or "").strip():
        raise RuntimeError((proc.stderr or proc.stdout or "node helper failed").strip())
    payload = parse_json_payload(proc.stdout)
    outcome = outcome_from_payload(payload, proc.stdout, 0 if payload and payload.get("ok") else 1)
    code = code_from_payload(payload, proc.stdout, outcome)
    return outcome, code, proc.stdout


def run_cli_json(binary, vector):
    paths = vector_paths(vector)
    if vector["category"] == "check-mandate":
        cmd = [binary, "check-mandate", "--json", *paths]
    else:
        cmd = [binary, "verify", "--json", paths[0]]
        if vector.get("head"):
            cmd.extend(["--head", vector["head"]])
    proc = run_cmd(cmd)
    payload = parse_json_payload(proc.stdout)
    outcome = outcome_from_payload(payload, proc.stdout, proc.returncode)
    code = code_from_payload(payload, (proc.stdout or "") + (proc.stderr or ""), outcome)
    return outcome, code, proc.stdout


def run_wasm_all(chain, vectors):
    jobs = []
    for vector in vectors:
        jobs.append(
            {
                "id": vector["id"],
                "category": vector["category"],
                "paths": vector_paths(vector),
                "head": vector.get("head"),
            }
        )
    jobs_path = os.path.join(chain.tmpdir, "wasm-jobs.json")
    with open(jobs_path, "w", encoding="utf-8") as fh:
        json.dump(jobs, fh)
    proc = run_cmd(
        [
            chain.wasm,
            "--input-type=module",
            "-e",
            WASM_HELPER,
            WASM_ENGINE,
            NODE_ERRORS,
            WASM_GLUE,
            WASM_BIN,
            jobs_path,
        ],
        timeout=180,
    )
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout or "wasm runner failed").strip())
    rows = json.loads(proc.stdout)
    by_id = {}
    for row in rows:
        outcome = "VALID" if row.get("ok") else "REJECTED"
        code = None if outcome == "VALID" else (row.get("code") or classify_errors(row.get("errors")))
        by_id[row["id"]] = (outcome, code)
    return by_id


def cell(outcome, code, match):
    if outcome is None:
        return SKIPPED
    label = outcome if not code else f"{outcome} {code}"
    if not match:
        return "MISMATCH " + label
    return label


def markdown_table(vectors, names, results, skipped, totals):
    header = ["vector", "expect", *names]
    lines = [
        "| " + " | ".join(header) + " |",
        "| " + " | ".join("---" for _ in header) + " |",
    ]
    for vector in vectors:
        row = [vector["id"], expect_outcome(vector)]
        for name in names:
            if name in skipped:
                row.append(SKIPPED)
                continue
            item = results[vector["id"]][name]
            row.append(cell(item["outcome"], item["code"], item["match"]))
        lines.append("| " + " | ".join(row) + " |")
    total_row = ["totals", f"{len(vectors)} vectors"]
    for name in names:
        if name in skipped:
            total_row.append(SKIPPED)
        else:
            total_row.append(totals[name])
    lines.append("| " + " | ".join(total_row) + " |")
    return "\n".join(lines) + "\n"


VOLATILE_JSON_FIELDS = ("commit", "date")


def snapshot_commit():
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if proc.returncode != 0:
        return ""
    return (proc.stdout or "").strip()


def snapshot_date():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")


def outcomes_view(payload):
    """Return the comparable outcomes and BV-* codes, ignoring commit/date."""
    rows = []
    for row in payload.get("rows") or []:
        results = {}
        for name, item in (row.get("results") or {}).items():
            results[name] = {
                "outcome": item.get("outcome"),
                "code": item.get("code"),
            }
        rows.append(
            {
                "id": row.get("id"),
                "expect": row.get("expect"),
                "results": results,
            }
        )
    return {
        "ok": payload.get("ok"),
        "vector_count": payload.get("vector_count"),
        "available": payload.get("available"),
        "skipped": payload.get("skipped"),
        "totals": payload.get("totals"),
        "rows": rows,
    }


def compare_snapshots(committed, fresh):
    left = outcomes_view(committed)
    right = outcomes_view(fresh)
    if left == right:
        return []
    diffs = []
    if left.get("vector_count") != right.get("vector_count"):
        diffs.append(
            "vector_count: committed %r regenerated %r"
            % (left.get("vector_count"), right.get("vector_count"))
        )
    if left.get("totals") != right.get("totals"):
        diffs.append(
            "totals: committed %r regenerated %r" % (left.get("totals"), right.get("totals"))
        )
    left_rows = {row["id"]: row for row in left.get("rows") or []}
    right_rows = {row["id"]: row for row in right.get("rows") or []}
    for vid in sorted(set(left_rows) | set(right_rows)):
        if vid not in left_rows:
            diffs.append("%s: missing from committed snapshot" % vid)
            continue
        if vid not in right_rows:
            diffs.append("%s: missing from regenerated result" % vid)
            continue
        if left_rows[vid] != right_rows[vid]:
            diffs.append(
                "%s: committed %r regenerated %r"
                % (vid, left_rows[vid], right_rows[vid])
            )
    if not diffs:
        diffs.append("outcomes or codes differ")
    return diffs


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Compare BotVow verifiers on the 38 conformance vectors."
    )
    parser.add_argument(
        "--require-all",
        action="store_true",
        help="fail if Python, Node, Go, Rust or WASM is missing",
    )
    parser.add_argument("--json", dest="json_path", help="write the machine-readable result")
    parser.add_argument(
        "--check-snapshot",
        dest="check_snapshot",
        help="fail if PATH outcomes/codes differ from this run (ignores commit and date)",
    )
    parser.add_argument(
        "--only",
        action="append",
        choices=VERIFIER_ORDER,
        help="run only this verifier (repeatable)",
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv if argv is not None else sys.argv[1:])
    manifest = load_json(MANIFEST)
    vectors = manifest["vectors"]
    if len(vectors) != VECTOR_COUNT:
        sys.stderr.write(f"expected {VECTOR_COUNT} vectors, found {len(vectors)}\n")
        return 1

    selected = tuple(args.only) if args.only else VERIFIER_ORDER
    chain = Toolchain(selected)
    try:
        skipped = []
        available = []
        for name in VERIFIER_ORDER:
            if name not in selected:
                continue
            if chain.available(name):
                available.append(name)
            else:
                skipped.append(name)
                sys.stderr.write(f"{name}: {SKIPPED}\n")

        if args.require_all:
            missing = [name for name in VERIFIER_ORDER if name not in available]
            if missing:
                sys.stderr.write(
                    "require-all: missing " + ", ".join(missing) + "\n"
                )
                return 1

        if not available:
            sys.stderr.write("no BotVow verifier is available\n")
            return 1

        results = {vector["id"]: {} for vector in vectors}
        wasm_rows = None
        if "wasm" in available:
            wasm_rows = run_wasm_all(chain, vectors)

        mismatches = 0
        disagreements = 0
        for vector in vectors:
            expect = expect_outcome(vector)
            codes = []
            for name in available:
                if name == "python":
                    outcome, code, _ = run_python(chain, vector)
                elif name == "node":
                    outcome, code, _ = run_node(chain, vector)
                elif name == "go":
                    outcome, code, _ = run_cli_json(chain.go_bin, vector)
                elif name == "rust":
                    outcome, code, _ = run_cli_json(chain.rust_bin, vector)
                else:
                    outcome, code = wasm_rows[vector["id"]]
                match = outcome == expect
                if not match:
                    mismatches += 1
                results[vector["id"]][name] = {
                    "outcome": outcome,
                    "code": code,
                    "match": match,
                    "expect": expect,
                }
                codes.append(code)
            if len(set(codes)) > 1:
                disagreements += 1
                for name in available:
                    results[vector["id"]][name]["agree"] = False
            else:
                for name in available:
                    results[vector["id"]][name]["agree"] = True

        totals = {}
        verifier_report = {}
        for name in VERIFIER_ORDER:
            if name not in selected:
                continue
            if name in skipped:
                verifier_report[name] = {
                    "status": "skipped",
                    "reason": SKIPPED,
                    "matched": 0,
                    "total": 0,
                }
                continue
            matched = sum(
                1 for vector in vectors if results[vector["id"]][name]["match"]
            )
            totals[name] = f"{matched}/{len(vectors)}"
            verifier_report[name] = {
                "status": "ran",
                "matched": matched,
                "total": len(vectors),
            }

        names = [name for name in VERIFIER_ORDER if name in selected]
        table = markdown_table(vectors, names, results, skipped, totals)
        sys.stdout.write(table)

        ok = mismatches == 0 and disagreements == 0
        payload = {
            "commit": snapshot_commit(),
            "date": snapshot_date(),
            "ok": ok,
            "manifest": "conformance/manifest.json",
            "vector_count": len(vectors),
            "require_all": bool(args.require_all),
            "available": available,
            "skipped": skipped,
            "code_agreement": disagreements == 0,
            "mismatches": mismatches,
            "disagreements": disagreements,
            "verifiers": verifier_report,
            "totals": totals,
            "rows": [
                {
                    "id": vector["id"],
                    "category": vector["category"],
                    "spec": vector.get("spec"),
                    "expect": expect_outcome(vector),
                    "agree": all(
                        results[vector["id"]][name].get("agree", True)
                        for name in available
                    ),
                    "results": results[vector["id"]],
                }
                for vector in vectors
            ],
        }
        if args.json_path:
            with open(args.json_path, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)
                fh.write("\n")
        snapshot_diffs = []
        if args.check_snapshot:
            try:
                committed = load_json(args.check_snapshot)
            except (OSError, json.JSONDecodeError) as exc:
                sys.stderr.write("cannot read snapshot %s: %s\n" % (args.check_snapshot, exc))
                return 1
            snapshot_diffs = compare_snapshots(committed, payload)
            if snapshot_diffs:
                sys.stderr.write(
                    "snapshot %s outcomes/codes differ from this run:\n" % args.check_snapshot
                )
                for line in snapshot_diffs:
                    sys.stderr.write("  " + line + "\n")
        if mismatches:
            sys.stderr.write(f"{mismatches} outcome mismatch(es)\n")
        if disagreements:
            sys.stderr.write(f"{disagreements} BV-* code disagreement(s)\n")
        if snapshot_diffs:
            return 1
        return 0 if ok else 1
    finally:
        chain.close()


if __name__ == "__main__":
    sys.exit(main())
