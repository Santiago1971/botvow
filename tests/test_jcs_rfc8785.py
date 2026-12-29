# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""RFC 8785 JCS edge cases for tools/botvow.py canon(). Shared vectors: tests/jcs_vectors.json."""
import hashlib
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow

VECTORS = os.path.join(HERE, "jcs_vectors.json")


def load_kit():
    with open(VECTORS, encoding="utf-8") as fh:
        return json.load(fh)


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


class JcsRfc8785Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kit = load_kit()

    def test_valid_vectors_match_canonical_bytes_and_sha256(self):
        self.assertGreaterEqual(len(self.kit["valid"]), 20)
        for vec in self.kit["valid"]:
            with self.subTest(vec["id"]):
                value = json.loads(vec["json"])
                raw = botvow.canon(value)
                self.assertEqual(raw.decode("utf-8"), vec["canonical"])
                self.assertEqual(sha256_hex(raw), vec["sha256"])

    def test_utf16_order_differs_from_code_point_order(self):
        value = json.loads('{"\\uE000":1,"\\uD83D\\uDE00":2}')
        code_point = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        canonical = botvow.canon(value).decode("utf-8")
        self.assertNotEqual(canonical, code_point)
        self.assertTrue(canonical.startswith('{"😀"'))

    def test_reject_floats_nan_and_infinity(self):
        for vec in self.kit["reject"]:
            with self.subTest(vec["id"]):
                raw = vec["json"]
                try:
                    value = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                self.assertTrue(
                    botvow.has_float(value) or (isinstance(value, float) and (value != value or abs(value) == float("inf"))),
                    f"{vec['id']} should be rejected as a non-integer or non-finite number",
                )
                if isinstance(value, float) and (value != value or abs(value) == float("inf")):
                    with self.assertRaises(ValueError):
                        botvow.canon(value)

    def test_duplicate_keys_keep_last_value(self):
        value = json.loads('{"a":1,"a":2}')
        self.assertEqual(value, {"a": 2})
        self.assertEqual(botvow.canon(value), b'{"a":2}')


if __name__ == "__main__":
    unittest.main()
