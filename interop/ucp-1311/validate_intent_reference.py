#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0
#
# Checks a Checkout/Order pair against the open Working Draft shape in
# Universal-Commerce-Protocol/ucp#1312. Schema copies under ucp-1312/ are
# unmodified files from that pull request, Copyright 2026 UCP Authors,
# Apache License 2.0. See ucp-1312/pin.json.

"""Stdlib-only intent_reference shape and Checkout-to-Order echo checker."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PIN_DIR = os.path.join(HERE, "ucp-1312")
PIN_PATH = os.path.join(PIN_DIR, "pin.json")
SCHEMA_PATH = os.path.join(PIN_DIR, "payment_intent_reference.json")
REVERSE_PATH = os.path.join(PIN_DIR, "reverse_domain_name.json")
CHECKOUT_EXAMPLE = os.path.join(HERE, "checkout.example.json")
ORDER_EXAMPLE = os.path.join(HERE, "order.example.json")
VECTORS_PATH = os.path.join(HERE, "intent-reference-shape-vectors.json")


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def jcs_bytes(obj):
    """RFC 8785 JCS for the JSON types used in these payloads."""
    return _jcs(obj).encode("utf-8")


def _jcs(obj):
    if obj is None:
        return "null"
    if obj is True:
        return "true"
    if obj is False:
        return "false"
    if isinstance(obj, str):
        return json.dumps(obj, ensure_ascii=False)
    if isinstance(obj, int) and not isinstance(obj, bool):
        if not -(2**53 - 1) <= obj <= 2**53 - 1:
            raise ValueError("integer outside JCS profile")
        return str(obj)
    if isinstance(obj, float):
        raise TypeError("float values are not used in these intent_reference checks")
    if isinstance(obj, list):
        return "[" + ",".join(_jcs(item) for item in obj) + "]"
    if isinstance(obj, dict):
        keys = sorted(obj.keys(), key=lambda key: key.encode("utf-16-be"))
        parts = [
            json.dumps(key, ensure_ascii=False) + ":" + _jcs(obj[key]) for key in keys
        ]
        return "{" + ",".join(parts) + "}"
    raise TypeError("unsupported JSON type: %s" % type(obj).__name__)


def load_pinned_rules():
    pin = load_json(PIN_PATH)
    files = {entry["path"]: entry for entry in pin["files"]}
    for name, path in (
        ("payment_intent_reference.json", SCHEMA_PATH),
        ("reverse_domain_name.json", REVERSE_PATH),
    ):
        expected = files[name]["sha256"]
        got = sha256_file(path)
        if got != expected:
            raise ValueError("%s sha256 %s != pinned %s" % (name, got, expected))
    schema = load_json(SCHEMA_PATH)
    reverse = load_json(REVERSE_PATH)
    intent = schema["$defs"]["intent_reference"]
    value = intent["properties"]["value"]
    return {
        "capability": schema["name"],
        "required": list(intent["required"]),
        "scheme_pattern": re.compile(reverse["pattern"]),
        "value_type": value["type"],
        "value_min": value["minLength"],
        "value_max": value["maxLength"],
        "value_pattern": re.compile(value["pattern"]),
        "head_sha": pin["head_sha"],
    }


RULES = None


def rules():
    global RULES
    if RULES is None:
        RULES = load_pinned_rules()
    return RULES


def check_intent_reference(obj, where):
    """Return None if absent or valid; otherwise a reason string."""
    if "intent_reference" not in obj:
        return None
    ref = obj["intent_reference"]
    prefix = where + "_intent_reference_invalid"
    if not isinstance(ref, dict):
        return prefix
    spec = rules()
    for field in spec["required"]:
        if field not in ref:
            return prefix
    scheme = ref["scheme"]
    value = ref["value"]
    if not isinstance(scheme, str) or spec["scheme_pattern"].fullmatch(scheme) is None:
        return prefix
    if not isinstance(value, str):
        return prefix
    if not (spec["value_min"] <= len(value) <= spec["value_max"]):
        return prefix
    if spec["value_pattern"].fullmatch(value) is None:
        return prefix
    return None


def check_pair(checkout, order):
    if not isinstance(checkout, dict):
        return {"ok": False, "reason": "checkout_not_object"}
    if not isinstance(order, dict):
        return {"ok": False, "reason": "order_not_object"}
    checkout_err = check_intent_reference(checkout, "checkout")
    if checkout_err:
        return {"ok": False, "reason": checkout_err}
    order_err = check_intent_reference(order, "order")
    if order_err:
        return {"ok": False, "reason": order_err}
    checkout_has = "intent_reference" in checkout
    order_has = "intent_reference" in order
    if checkout_has and not order_has:
        return {"ok": False, "reason": "intent_reference_missing_on_order"}
    if order_has and not checkout_has:
        return {"ok": False, "reason": "intent_reference_added_on_order"}
    if checkout_has and order_has:
        if jcs_bytes(checkout["intent_reference"]) != jcs_bytes(order["intent_reference"]):
            return {"ok": False, "reason": "intent_reference_mismatch"}
    return {"ok": True, "reason": None}


def run_vectors(path=VECTORS_PATH):
    bundle = load_json(path)
    failed = []
    for row in bundle["rows"]:
        got = check_pair(row["checkout"], row["order"])
        expected = row["expected"]
        if got["ok"] != expected["ok"] or got["reason"] != expected["reason"]:
            failed.append((row["id"], expected, got))
    return bundle, failed


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Check a Checkout/Order pair against the ucp#1312 intent_reference shape."
    )
    parser.add_argument("checkout", nargs="?", help="Checkout JSON path")
    parser.add_argument("order", nargs="?", help="Order JSON path")
    parser.add_argument("--json", action="store_true", help="print a JSON result")
    args = parser.parse_args(argv)

    spec = rules()
    if args.checkout or args.order:
        if not args.checkout or not args.order:
            parser.error("pass both checkout and order paths, or neither")
        result = check_pair(load_json(args.checkout), load_json(args.order))
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        elif result["ok"]:
            print("INTENT_REFERENCE OK")
        else:
            print("REJECTED", result["reason"])
        return 0 if result["ok"] else 1

    example = check_pair(load_json(CHECKOUT_EXAMPLE), load_json(ORDER_EXAMPLE))
    bundle, failed = run_vectors()
    passed = len(bundle["rows"]) - len(failed)
    summary = {
        "ok": example["ok"] and not failed,
        "head_sha": spec["head_sha"],
        "capability": spec["capability"],
        "example": example,
        "vectors_passed": passed,
        "vectors_count": len(bundle["rows"]),
        "failed": [
            {"id": row_id, "expected": expected, "got": got}
            for row_id, expected, got in failed
        ],
    }
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        if example["ok"]:
            print("example: INTENT_REFERENCE OK")
        else:
            print("example: REJECTED", example["reason"])
        print("vectors: %d/%d" % (passed, len(bundle["rows"])))
        for row_id, expected, got in failed:
            print("FAIL", row_id, "expected", expected, "got", got)
        if summary["ok"]:
            print("INTENT_REFERENCE OK")
        else:
            print("REJECTED")
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
