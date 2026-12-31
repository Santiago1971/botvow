#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Compare a verifier with docs/challenge/expect.json.

Reads the 38 published vectors in conformance/manifest.json. Does not write
conformance/. Exit 0 only when every vector id maps to the committed
VALID or REJECTED result.

Default: run the Python reference verifier (needs ML-DSA-87).
Independent verifier:
  python3 docs/challenge/check.py --verifier 'COMMAND'
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MANIFEST = os.path.join(ROOT, "conformance", "manifest.json")
EXPECT = os.path.join(HERE, "expect.json")
TOOL = os.path.join(ROOT, "tools", "botvow.py")
KIT = os.path.join(ROOT, "conformance")
VECTOR_COUNT = 38
ALLOWED = {"VALID", "REJECTED"}
VALID_LINES = {"VALID", "VERIFY OK", "MANDATE OK"}
REJECTED_LINES = {"REJECTED"}

PLUGIN_HELP = """Plug in an independent verifier:
  python3 docs/challenge/check.py --verifier 'COMMAND'

COMMAND is invoked once per vector, from the repository root:
  COMMAND verify FILE [--head HEX]
  COMMAND check-mandate FILE [FILE...]

Expected output (first non-empty stdout line, or a JSON object):
  VALID       or VERIFY OK or MANDATE OK
  REJECTED
JSON form: {"result":"VALID"} or {"result":"REJECTED"}
  ("status" is accepted as an alias of "result").

A missing COMMAND, a COMMAND that cannot be started, bad JSON, or a
mismatch prints the vector id and the expected vs got values."""


class CheckError(Exception):
    """Actionable challenge-check failure."""


def load_json(path):
    if not os.path.isfile(path):
        raise CheckError(f"missing file: {path}")
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except json.JSONDecodeError as exc:
        raise CheckError(f"bad JSON in {path}: {exc}") from None
    except OSError as exc:
        raise CheckError(f"cannot read {path}: {exc}") from None


def vector_paths(vector):
    files = vector.get("files") or [vector.get("file")]
    if not files or not files[0]:
        raise CheckError(f"{vector.get('id', '?')}: manifest entry has no file")
    paths = []
    for name in files:
        path = os.path.join(KIT, name)
        if not os.path.isfile(path):
            raise CheckError(f"{vector.get('id', '?')}: missing vector file {path}")
        paths.append(path)
    return paths


def verifier_argv(vector, command):
    paths = vector_paths(vector)
    if vector.get("category") == "check-mandate":
        return [*command, "check-mandate", *paths]
    argv = [*command, "verify", paths[0]]
    if vector.get("head"):
        argv.extend(["--head", vector["head"]])
    return argv


def parse_verifier_output(vector_id, stdout, stderr, returncode):
    text = stdout if stdout.strip() else stderr
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        raise CheckError(
            f"{vector_id}: verifier printed no result (exit {returncode}). "
            "Expected VALID or REJECTED. " + PLUGIN_HELP
        )
    first = lines[0]
    if first[:1] in "{[":
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise CheckError(
                f"{vector_id}: bad JSON from verifier ({exc}). "
                'Print VALID or REJECTED, or JSON such as {"result":"VALID"}.'
            ) from None
        if not isinstance(payload, dict):
            raise CheckError(
                f"{vector_id}: bad JSON from verifier: expected an object with "
                '"result" or "status", got ' + type(payload).__name__
            )
        value = payload.get("result", payload.get("status"))
        if value in ("VERIFY OK", "MANDATE OK", "OK", True):
            return "VALID"
        if value in ("REJECTED", False):
            return "REJECTED"
        if value in ALLOWED:
            return value
        raise CheckError(
            f"{vector_id}: bad JSON from verifier: result/status must be "
            f"VALID or REJECTED, got {value!r}"
        )
    if first in VALID_LINES or first.startswith("VERIFY OK") or first.startswith("MANDATE OK"):
        return "VALID"
    if first in REJECTED_LINES or first.startswith("REJECTED"):
        return "REJECTED"
    raise CheckError(
        f"{vector_id}: unexpected verifier output {first!r}. "
        "Expected first line VALID or REJECTED (VERIFY OK / MANDATE OK count as VALID)."
    )


def run_command(vector, command):
    argv = verifier_argv(vector, command)
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, cwd=ROOT)
    except FileNotFoundError:
        raise CheckError(
            f"verifier command not found: {command[0]}\n" + PLUGIN_HELP
        ) from None
    except OSError as exc:
        raise CheckError(f"cannot start verifier {command[0]}: {exc}") from None
    try:
        return parse_verifier_output(vector["id"], proc.stdout, proc.stderr, proc.returncode)
    except CheckError:
        detail = (proc.stderr or proc.stdout or "").strip()
        if proc.returncode not in (0, 1) and detail:
            raise CheckError(
                f"{vector['id']}: verifier exited {proc.returncode}: {detail.splitlines()[0]}"
            ) from None
        raise


def resolve_command(raw):
    if raw is None:
        return None
    if not str(raw).strip():
        raise CheckError("missing verifier command.\n" + PLUGIN_HELP)
    command = shlex.split(raw)
    if not command:
        raise CheckError("missing verifier command.\n" + PLUGIN_HELP)
    exe = command[0]
    if os.path.sep in exe or (os.path.altsep and os.path.altsep in exe):
        if not os.path.isfile(exe) and not os.path.isfile(os.path.join(ROOT, exe)):
            raise CheckError(f"verifier command not found: {exe}\n" + PLUGIN_HELP)
    elif shutil.which(exe) is None and not os.path.isfile(os.path.join(ROOT, exe)):
        raise CheckError(f"verifier command not found: {exe}\n" + PLUGIN_HELP)
    return command


def require_reference_runtime():
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    try:
        import botvow as bv  # noqa: E402
    except ImportError as exc:
        raise CheckError(
            "the reference check needs the Python package cryptography. "
            "Install it with: pip install cryptography    or: pip install botvow\n"
            + PLUGIN_HELP
        ) from exc
    if not bv.has_mldsa():
        raise CheckError(
            "ML-DSA-87 is required to run the reference verifier over the 38 hybrid vectors. "
            "This Python does not provide it (need cryptography>=48). "
            "Install: pip install 'cryptography>=48'    or: pip install 'botvow[pq]'\n"
            + PLUGIN_HELP
        )


def load_manifest_vectors():
    manifest = load_json(MANIFEST)
    if not isinstance(manifest, dict) or not isinstance(manifest.get("vectors"), list):
        raise CheckError(f"bad JSON in {MANIFEST}: expected an object with a vectors array")
    vectors = manifest["vectors"]
    if len(vectors) != VECTOR_COUNT:
        raise CheckError(f"expected {VECTOR_COUNT} vectors, got {len(vectors)}")
    ids = [vector.get("id") for vector in vectors]
    if any(not vid for vid in ids):
        raise CheckError(f"{MANIFEST}: every vector needs an id")
    if len(set(ids)) != len(ids):
        raise CheckError(f"{MANIFEST}: duplicate vector id")
    return vectors


def _reference_reasons(vector):
    """Return verifier reason strings for one vector. Read-only. Do not print them."""
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    import botvow as bv  # noqa: E402
    from botvow.errors import allowlisted_code, classify  # noqa: E402

    paths = vector_paths(vector)
    receipts = []
    for path in paths:
        with open(path, encoding="utf-8") as fh:
            receipts.append(json.load(fh))
    if vector.get("category") == "check-mandate":
        reasons = bv.check_mandate(receipts if len(receipts) > 1 else receipts[0])
    else:
        reasons = bv.verify(receipts[0], vector.get("head"))
    return reasons, classify, allowlisted_code


def print_reference_rejections(vectors, generated):
    """Print vector id, allowlisted code and a static hint. Never print receipt fields."""
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    from botvow.errors import public_summary  # noqa: E402

    rejected = [vector for vector in vectors if generated.get(vector["id"]) == "REJECTED"]
    if not rejected:
        return
    print("REJECTED vectors (reference verifier):")
    for vector in rejected:
        reasons, classify, allowlisted_code = _reference_reasons(vector)
        vector_id = str(vector["id"])
        if not reasons:
            print(f"- {vector_id}: REJECTED with no reason string")
            continue
        code = allowlisted_code(classify(reasons[0]))
        print(f"- {vector_id} {public_summary(code)}")


def generated_expect(command, explain=False):
    vectors = load_manifest_vectors()
    out = {}
    for vector in vectors:
        out[vector["id"]] = run_command(vector, command)
    if explain:
        print_reference_rejections(vectors, out)
    return out


def compare_expect(committed, generated):
    if not isinstance(committed, dict):
        raise CheckError(f"bad JSON in {EXPECT}: expected an object mapping vector id to VALID or REJECTED")
    allowed = ALLOWED
    bad = [vid for vid, value in committed.items() if value not in allowed]
    if bad:
        raise CheckError("invalid expect values: " + ", ".join(bad))
    mismatches = []
    ids = sorted(set(committed) | set(generated))
    for vid in ids:
        expected = committed.get(vid)
        got = generated.get(vid)
        if expected != got:
            mismatches.append(f"- {vid}: expected {expected!r} got {got!r}")
    if mismatches:
        print("EXPECT MISMATCH")
        print("\n".join(mismatches))
        return 1
    if len(committed) != VECTOR_COUNT:
        raise CheckError(f"expected {VECTOR_COUNT} ids, got {len(committed)}")
    print("EXPECT OK", len(committed))
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        description="Compare a BotVow verifier with docs/challenge/expect.json.",
        epilog=PLUGIN_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--verifier",
        nargs="?",
        const="",
        metavar="COMMAND",
        help="independent verifier command; omit to use the Python reference verifier",
    )
    parser.add_argument(
        "--write",
        action="store_true",
        help="rewrite docs/challenge/expect.json from the selected verifier",
    )
    return parser


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        command = resolve_command(args.verifier)
        if command is None:
            require_reference_runtime()
            command = [sys.executable, TOOL]
        explain = command == [sys.executable, TOOL]
        generated = generated_expect(command, explain=explain)
        if args.write:
            with open(EXPECT, "w", encoding="utf-8") as fh:
                json.dump(generated, fh, indent=2, sort_keys=True)
                fh.write("\n")
            print("WROTE", EXPECT, len(generated))
            return 0
        committed = load_json(EXPECT)
        return compare_expect(committed, generated)
    except CheckError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except SystemExit:
        raise


if __name__ == "__main__":
    sys.exit(main())
