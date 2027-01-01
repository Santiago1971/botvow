# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""ucp#1312 intent_reference shape and Checkout-to-Order echo checks."""
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
KIT = os.path.join(ROOT, "interop", "ucp-1311")
sys.path.insert(0, KIT)

import validate_intent_reference as vir  # noqa: E402

VALIDATOR = os.path.join(KIT, "validate_intent_reference.py")
README_PATH = os.path.join(KIT, "README.md")
VECTORS_PATH = os.path.join(KIT, "intent-reference-shape-vectors.json")
PIN_PATH = os.path.join(KIT, "ucp-1312", "pin.json")


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


class IntentReferenceShapeTests(unittest.TestCase):
    def test_pinned_schema_matches_working_draft_head(self):
        pin = load_json(PIN_PATH)
        self.assertEqual(pin["head_sha"], "e0cf169da48294fa799fbdc3f822be916be0a3a2")
        self.assertEqual(pin["license"], "Apache-2.0")
        rules = vir.load_pinned_rules()
        self.assertEqual(rules["capability"], "dev.ucp.common.payment.intent_reference")
        self.assertEqual(rules["required"], ["scheme", "value"])
        self.assertEqual(rules["value_min"], 1)
        self.assertEqual(rules["value_max"], 512)
        schema = load_json(os.path.join(KIT, "ucp-1312", "payment_intent_reference.json"))
        self.assertNotIn("additionalProperties", schema["$defs"]["intent_reference"])
        checkout_prop = schema["$defs"]["dev.ucp.shopping.checkout"]["allOf"][1]["properties"]
        self.assertEqual(
            checkout_prop["intent_reference"]["ucp_request"],
            {"create": "optional", "update": "optional", "complete": "optional"},
        )

    def test_example_pair_matches(self):
        checkout = load_json(os.path.join(KIT, "checkout.example.json"))
        order = load_json(os.path.join(KIT, "order.example.json"))
        self.assertEqual(
            checkout["intent_reference"]["scheme"], "com.example.authorization.sha256"
        )
        self.assertEqual(checkout["intent_reference"], order["intent_reference"])
        self.assertEqual(vir.check_pair(checkout, order), {"ok": True, "reason": None})
        self.assertEqual(
            vir.jcs_bytes(checkout["intent_reference"]),
            vir.jcs_bytes(order["intent_reference"]),
        )

    def test_vectors_match_expected(self):
        bundle, failed = vir.run_vectors(VECTORS_PATH)
        self.assertEqual(bundle["head_sha"], "e0cf169da48294fa799fbdc3f822be916be0a3a2")
        self.assertGreaterEqual(len(bundle["rows"]), 10)
        ids = [row["id"] for row in bundle["rows"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(failed, [])

    def test_jcs_ignores_key_order(self):
        left = {"value": "abc", "scheme": "com.example.authorization.sha256"}
        right = {"scheme": "com.example.authorization.sha256", "value": "abc"}
        self.assertEqual(vir.jcs_bytes(left), vir.jcs_bytes(right))
        self.assertEqual(
            vir.jcs_bytes(right),
            b'{"scheme":"com.example.authorization.sha256","value":"abc"}',
        )

    def test_cli_default_and_pair(self):
        default = subprocess.run(
            [sys.executable, VALIDATOR],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(default.returncode, 0, default.stdout + default.stderr)
        self.assertIn("INTENT_REFERENCE OK", default.stdout)
        pair = subprocess.run(
            [
                sys.executable,
                VALIDATOR,
                os.path.join(KIT, "checkout.example.json"),
                os.path.join(KIT, "order.example.json"),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(pair.returncode, 0, pair.stdout + pair.stderr)
        self.assertIn("INTENT_REFERENCE OK", pair.stdout)

    def test_readme_marks_the_run_command(self):
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("open Working Draft", text)
        self.assertIn("shape may change", text)
        self.assertIn("<!-- doc-test -->", text)
        self.assertIn("python3 interop/ucp-1311/validate_intent_reference.py", text)
        self.assertIn("e0cf169da48294fa799fbdc3f822be916be0a3a2", text)


if __name__ == "__main__":
    unittest.main()
