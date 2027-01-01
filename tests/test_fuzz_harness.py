# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Stdlib mutation fuzzer over the conformance vectors. Fixed seed. Never crash."""
from __future__ import annotations

import json
import os
import random
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow  # noqa: E402

SEED = 20270101
ITERATIONS = 240
MAX_INPUT = 1 << 20
MANIFEST = os.path.join(ROOT, "conformance", "manifest.json")


def load_vectors():
    with open(MANIFEST, encoding="utf-8") as fh:
        manifest = json.load(fh)
    vectors = manifest["vectors"]
    if len(vectors) != 38:
        raise AssertionError(f"expected 38 vectors, got {len(vectors)}")
    blobs = []
    for vec in vectors:
        names = vec.get("files") or [vec["file"]]
        files = []
        for name in names:
            path = os.path.join(ROOT, "conformance", name)
            with open(path, "rb") as fh:
                files.append(fh.read())
        blobs.append((vec, files))
    return blobs


def mutate(rng, data):
    if not data:
        return bytes([rng.randrange(256)])
    buf = bytearray(data)
    op = rng.randrange(7)
    if op == 0:
        idx = rng.randrange(len(buf))
        buf[idx] ^= 1 << rng.randrange(8)
    elif op == 1:
        idx = rng.randrange(len(buf))
        buf[idx] = rng.randrange(256)
    elif op == 2 and len(buf) > 1:
        cut = rng.randrange(1, len(buf))
        buf = buf[:cut]
    elif op == 3:
        idx = rng.randrange(len(buf) + 1)
        buf[idx:idx] = bytes([rng.randrange(256) for _ in range(rng.randrange(1, 8))])
    elif op == 4 and len(buf) > 1:
        start = rng.randrange(len(buf))
        end = rng.randrange(start + 1, len(buf) + 1)
        del buf[start:end]
    elif op == 5:
        buf.extend(rng.choice([b"\x00", b"{", b"}", b"[", b"]", b",", b'"', b"\\"]))
    else:
        rng.shuffle(buf)
    if len(buf) > MAX_INPUT:
        buf = buf[:MAX_INPUT]
    return bytes(buf)


def exercise(raw):
    parsed, errors = botvow.parse_receipt_json(raw)
    if errors:
        if parsed is not None:
            raise AssertionError("parse errors must not return a value")
        return
    try:
        verify_errors = botvow.verify_log(parsed)
    except Exception as exc:  # pragma: no cover - the harness exists to catch this
        raise AssertionError(f"verify_log crashed: {type(exc).__name__}: {exc}") from exc
    if not isinstance(verify_errors, list):
        raise AssertionError("verify_log must return a list of errors")
    try:
        mandate_errors = botvow.check_mandate(parsed)
    except Exception as exc:  # pragma: no cover
        raise AssertionError(f"check_mandate crashed: {type(exc).__name__}: {exc}") from exc
    if not isinstance(mandate_errors, list):
        raise AssertionError("check_mandate must return a list of errors")


class FuzzHarnessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = load_vectors()

    def test_valid_vectors_stay_valid(self):
        for vec, files in self.vectors:
            if vec["expect"] != "pass":
                continue
            if vec.get("spec") in ("botvow/0.2", "botvow/0.3") and not botvow.has_mldsa():
                continue
            if vec["category"] == "verify":
                parsed, errors = botvow.parse_receipt_json(files[0])
                self.assertEqual(errors, [], vec["id"])
                self.assertEqual(botvow.verify_log(parsed), [], vec["id"])
            elif vec["category"] == "check-mandate":
                logs = []
                for raw in files:
                    parsed, errors = botvow.parse_receipt_json(raw)
                    self.assertEqual(errors, [], vec["id"])
                    logs.append(parsed)
                self.assertEqual(botvow.check_mandate(logs), [], vec["id"])

    def test_mutated_vectors_do_not_crash(self):
        rng = random.Random(SEED)
        corpus = [raw for _vec, files in self.vectors for raw in files]
        self.assertGreaterEqual(len(corpus), 38)
        for raw in corpus:
            exercise(raw)
        for _ in range(ITERATIONS):
            exercise(mutate(rng, rng.choice(corpus)))
        for hostile in (b"", b"{", b"[", b"[]", b"not json", b"\xff\xfe", b'{"a":1,"a":2}'):
            exercise(hostile)


if __name__ == "__main__":
    unittest.main()
