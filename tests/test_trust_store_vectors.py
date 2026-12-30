# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Shared trust-store lifecycle vectors. Receipts and stores contain no private keys."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
VECTORS = os.path.join(HERE, "trust_store_vectors.json")
CLI = [sys.executable, os.path.join(ROOT, "tools", "botvow.py")]
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow  # noqa: E402
import botvow_trust  # noqa: E402


def load_vectors():
    with open(VECTORS, encoding="utf-8") as fh:
        return json.load(fh)


def run_cli(*args):
    return subprocess.run(CLI + list(args), cwd=ROOT, capture_output=True, text=True)


class TrustStoreVectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = load_vectors()
        dumped = json.dumps(cls.vectors)
        if "privkey" in dumped or "pq_privkey" in dumped:
            raise AssertionError("trust_store_vectors.json must not contain private keys")

    def test_shared_vectors_match_python_library_and_cli(self):
        for case in self.vectors["cases"]:
            with self.subTest(case=case["id"]):
                receipt = self.vectors["receipts"][case["receipt"]]
                crypto = botvow.verify_result(receipt)
                self.assertTrue(crypto["ok"], crypto)
                with tempfile.TemporaryDirectory(prefix="botvow-tsv-") as tmp:
                    receipt_path = os.path.join(tmp, "receipt.json")
                    store_path = os.path.join(tmp, "trust.json")
                    with open(receipt_path, "w", encoding="utf-8") as fh:
                        json.dump(receipt, fh)
                    with open(store_path, "w", encoding="utf-8") as fh:
                        json.dump(case["trust_store"], fh)
                    store = botvow_trust.load_trust_store(store_path)
                    result = botvow_trust.apply_trust_store(crypto, receipt, store)
                    proc = run_cli("verify", receipt_path, "--trusted-keys", store_path, "--json")
                    payload = json.loads(proc.stdout)
                    chain = run_cli("chain", receipt_path, "--trusted-keys", store_path, "--json")
                    chain_payload = json.loads(chain.stdout)
                    inspect = run_cli("inspect", receipt_path, "--trusted-keys", store_path, "--json")
                    inspect_payload = json.loads(inspect.stdout)
                    if case["expect"] == "pass":
                        self.assertTrue(result["ok"], result)
                        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                        self.assertTrue(payload["ok"])
                        self.assertEqual(chain.returncode, 0, chain.stdout + chain.stderr)
                        self.assertTrue(chain_payload["ok"])
                        self.assertEqual(inspect.returncode, 0, inspect.stdout + inspect.stderr)
                    else:
                        self.assertFalse(result["ok"], result)
                        self.assertEqual(result.get("error"), case["error"])
                        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                        self.assertFalse(payload["ok"])
                        self.assertEqual(payload.get("error"), case["error"])
                        self.assertEqual(payload.get("reason"), case["error"])
                        self.assertEqual(chain.returncode, 1, chain.stdout + chain.stderr)
                        self.assertEqual(chain_payload.get("error"), case["error"])
                        self.assertEqual(inspect.returncode, 1, inspect.stdout + inspect.stderr)
                        self.assertEqual(inspect_payload.get("error"), case["error"])

    def test_unparseable_lifecycle_timestamp_fails_on_load(self):
        with tempfile.TemporaryDirectory(prefix="botvow-tsv-bad-") as tmp:
            path = os.path.join(tmp, "bad.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"trusted_keys": [{"fingerprint": "sha256:" + ("ab" * 32), "not_before": "not-a-timestamp"}]}, fh)
            with self.assertRaises(ValueError):
                botvow_trust.load_trust_store(path)
            receipt = self.vectors["receipts"]["inside_window"]
            receipt_path = os.path.join(tmp, "receipt.json")
            with open(receipt_path, "w", encoding="utf-8") as fh:
                json.dump(receipt, fh)
            proc = run_cli("verify", receipt_path, "--trusted-keys", path, "--json")
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("ISO-8601", proc.stderr + proc.stdout)

    def test_export_honours_lifecycle_policy(self):
        case = next(item for item in self.vectors["cases"] if item["id"] == "before_not_before")
        receipt = self.vectors["receipts"][case["receipt"]]
        with tempfile.TemporaryDirectory(prefix="botvow-tsv-export-") as tmp:
            receipt_path = os.path.join(tmp, "receipt.json")
            store_path = os.path.join(tmp, "trust.json")
            with open(receipt_path, "w", encoding="utf-8") as fh:
                json.dump(receipt, fh)
            with open(store_path, "w", encoding="utf-8") as fh:
                json.dump(case["trust_store"], fh)
            proc = run_cli("export", receipt_path, "--format", "jsonl", "--trusted-keys", store_path)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("key_not_yet_valid", proc.stderr + proc.stdout)


if __name__ == "__main__":
    unittest.main()
