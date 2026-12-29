# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Adversarial inputs must be rejected cleanly, never crash the verifier."""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow  # noqa: E402

VALID = os.path.join(ROOT, "examples", "bot2bot-log.json")


def reject_cleanly(case, raw=None, value=None):
    if raw is not None:
        parsed, errors = botvow.parse_receipt_json(raw)
        if errors:
            case.assertTrue(errors)
            case.assertIsNone(parsed)
            return errors
        value = parsed
    try:
        errs = botvow.verify_log(value)
    except Exception as exc:  # pragma: no cover - the suite exists to catch this
        case.fail(f"verifier crashed on adversarial input: {type(exc).__name__}: {exc}")
    case.assertIsInstance(errs, list)
    case.assertTrue(errs, "adversarial input must be rejected")
    return errs


class AdversarialVerifyTests(unittest.TestCase):
    def test_valid_receipt_still_verifies(self):
        with open(VALID, encoding="utf-8") as fh:
            log = json.load(fh)
        self.assertEqual(botvow.verify_log(log), [])

    def test_malformed_and_truncated_json(self):
        for raw in (b"", b"{", b"[", b'{"a":', b"[] trailing", "not json"):
            reject_cleanly(self, raw=raw)

    def test_empty_and_wrong_root_types(self):
        for value in (None, 1, "x", {}, [], [None], [1.5], [{}]):
            reject_cleanly(self, value=value)

    def test_deep_nesting(self):
        raw = ("[" * 1500) + "0" + ("]" * 1500)
        reject_cleanly(self, raw=raw)

    def test_truncated_and_corrupt_signatures_and_keys(self):
        with open(VALID, encoding="utf-8") as fh:
            log = json.load(fh)
        log[0]["signatures"][0]["sig"] = log[0]["signatures"][0]["sig"][:8]
        reject_cleanly(self, value=log)
        with open(VALID, encoding="utf-8") as fh:
            log = json.load(fh)
        log[0]["content"]["parties"][0]["pubkey"] = "@@@@"
        reject_cleanly(self, value=log)
        with open(VALID, encoding="utf-8") as fh:
            log = json.load(fh)
        log[0]["content"]["parties"][0]["pubkey"] = "YQ"
        reject_cleanly(self, value=log)

    def test_algorithm_and_format_confusion(self):
        cases = [
            [{"spec": "botvow/9.9", "content": {}}],
            [{"spec": "botvow/0.3", "content": {"parties": [{"kid": "ed25519:00", "name": "A", "pubkey": "YQ"}]}}],
            [{"spec": "botvow/0.1", "content": {"parties": [{"kid": "bv2:00", "name": "A", "pubkey": "YQ", "pq_pubkey": "YQ"}]}}],
            [{"spec": "botvow/0.2", "content": {"parties": [{"kid": "x", "name": "A", "pubkey": "YQ"}]}}],
        ]
        for value in cases:
            reject_cleanly(self, value=value)

    def test_broken_previous_head_and_missing_fields(self):
        with open(VALID, encoding="utf-8") as fh:
            log = json.load(fh)
        log[1]["prev_hash"] = "11" * 32
        reject_cleanly(self, value=log)
        with open(VALID, encoding="utf-8") as fh:
            log = json.load(fh)
        del log[0]["entry_hash"]
        reject_cleanly(self, value=log)
        reject_cleanly(self, value=[{"spec": "botvow/0.1", "seq": 1}])
        reject_cleanly(self, value=[])

    def test_invalid_utf8_surrogates_floats_duplicates(self):
        reject_cleanly(self, raw=b"\xff\xfe{")
        reject_cleanly(self, raw='["\\uD800"]')
        reject_cleanly(self, raw="[1.25]")
        reject_cleanly(self, raw="[NaN]")
        reject_cleanly(self, raw="[Infinity]")
        parsed, errors = botvow.parse_receipt_json('{"a":1,"a":2}')
        self.assertEqual(errors, [])
        reject_cleanly(self, value=parsed)

    def test_control_characters_and_oversized_input(self):
        reject_cleanly(self, raw='["\\u0000"]')
        reject_cleanly(self, raw=("[" + ("0," * 2000) + "0]"))

    def test_inspect_does_not_crash_on_malformed_receipt(self):
        path = os.path.join(HERE, "_tmp_adversarial.json")
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write('[{"spec":"botvow/0.1","content":null}]')
            report = botvow.inspect_receipt(path)
            self.assertEqual(report["status"], "REJECTED")
        finally:
            if os.path.exists(path):
                os.remove(path)


if __name__ == "__main__":
    unittest.main()
