# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Additive --trusted-keys policy and profile keygen. Keys stay in temporary directories."""
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
CLI = [sys.executable, os.path.join(ROOT, "tools", "botvow.py")]
sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow  # noqa: E402
import botvow_trust  # noqa: E402


def run(*args, cwd=None):
    return subprocess.run(CLI + list(args), cwd=cwd or ROOT, capture_output=True, text=True)


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


class ProfileKeygenTests(unittest.TestCase):
    def test_profile_auto_writes_private_and_public_files_without_printing_secrets(self):
        with tempfile.TemporaryDirectory(prefix="botvow-keygen-") as tmp:
            proc = run("keygen", "--profile", "auto", "--out", tmp, "--name", "pin-bot", "--json")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertIn(payload["profile"], ("ed25519", "pq"))
            self.assertTrue(payload["fingerprint"].startswith("sha256:"))
            self.assertEqual(len(payload["fingerprint"]), 7 + 64)
            self.assertTrue(os.path.isfile(payload["private_key_path"]))
            self.assertTrue(os.path.isfile(payload["public_key_path"]))
            self.assertEqual(_mode(payload["private_key_path"]), 0o600)
            with open(payload["private_key_path"], encoding="utf-8") as fh:
                priv = json.load(fh)
            with open(payload["public_key_path"], encoding="utf-8") as fh:
                pub = json.load(fh)
            self.assertIn("privkey", priv)
            self.assertNotIn("privkey", pub)
            self.assertNotIn("pq_privkey", pub)
            self.assertEqual(pub["fingerprint"], payload["fingerprint"])
            self.assertNotIn(priv["privkey"], proc.stdout)
            self.assertNotIn("privkey", proc.stdout)

    def test_profile_ed25519_works_and_legacy_keygen_still_writes_key_json(self):
        with tempfile.TemporaryDirectory(prefix="botvow-keygen-ed-") as tmp:
            proc = run("keygen", "--profile", "ed25519", "--out", tmp, "--name", "classic")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("profile ed25519", proc.stdout)
            self.assertIn("fingerprint sha256:", proc.stdout)
            self.assertNotIn("privkey", proc.stdout)
            legacy = os.path.join(tmp, "legacy.key.json")
            old = run("keygen", "--name", "Legacy Bot (fictional)", "--out", legacy)
            self.assertEqual(old.returncode, 0, old.stdout + old.stderr)
            self.assertTrue(os.path.isfile(legacy))
            self.assertTrue(os.path.isfile(os.path.join(tmp, "legacy.pub.json")))


class TrustedKeysTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="botvow-trust-")
        self.addCleanup(self.tmp.cleanup)
        self.dir = self.tmp.name
        self.a = os.path.join(self.dir, "a.key.json")
        self.b = os.path.join(self.dir, "b.key.json")
        self.assertEqual(run("keygen", "--name", "Trust Bot A (fictional)", "--out", self.a).returncode, 0)
        self.assertEqual(run("keygen", "--name", "Trust Bot B (fictional)", "--out", self.b).returncode, 0)
        self.receipt = os.path.join(self.dir, "receipt.json")
        created = run(
            "create", "--key", self.a, "--key", self.b,
            "--payload-sha256", "ab" * 32,
            "--summary", "Trust Bot A delivered a fictional payload to Trust Bot B.",
            "--out", self.receipt,
        )
        self.assertEqual(created.returncode, 0, created.stdout + created.stderr)
        self.pub_a = os.path.join(self.dir, "a.pub.json")
        self.pub_b = os.path.join(self.dir, "b.pub.json")
        with open(self.pub_a, encoding="utf-8") as fh:
            self.fp_a = json.load(fh)["fingerprint"]
        with open(self.pub_b, encoding="utf-8") as fh:
            self.fp_b = json.load(fh)["fingerprint"]

    def _store(self, name, payload):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        return path

    def test_fingerprint_helper_matches_public_key_file(self):
        rec = botvow.load_json(self.a)
        fp = botvow.party_fingerprint(rec)
        self.assertEqual(fp, self.fp_a)
        self.assertEqual(fp, botvow_trust.public_key_fingerprint(botvow.ub64u(rec["pubkey"])))

    def test_verify_passes_when_both_signers_are_pinned(self):
        store = self._store("trusted.json", {"trusted_keys": [self.fp_a, self.fp_b]})
        proc = run("verify", self.receipt, "--trusted-keys", store)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("VERIFY OK", proc.stdout)

    def test_verify_fails_untrusted_key_when_a_signer_is_missing(self):
        store = self._store("partial.json", [self.fp_a])
        proc = run("verify", self.receipt, "--trusted-keys", store, "--json")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"], "untrusted_key")
        self.assertEqual(payload["reason"], "untrusted_key")
        self.assertTrue(any("untrusted_key" in err for err in payload["errors"]))
        human = run("verify", self.receipt, "--trusted-keys", store)
        self.assertEqual(human.returncode, 1)
        self.assertIn("untrusted_key", human.stdout)

    def test_json_array_of_fingerprints_is_accepted(self):
        store = self._store("array.json", [self.fp_a, self.fp_b])
        proc = run("verify", self.receipt, "--trusted-keys", store)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_directory_of_pub_files_and_keys_array_are_accepted(self):
        keys_dir = os.path.join(self.dir, "pubs")
        os.makedirs(keys_dir)
        for src, name in ((self.pub_a, "a.pub.json"), (self.pub_b, "b.pub.json")):
            with open(src, encoding="utf-8") as fh, open(os.path.join(keys_dir, name), "w", encoding="utf-8") as out:
                out.write(fh.read())
        proc = run("verify", self.receipt, "--trusted-keys", keys_dir)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        with open(self.pub_a, encoding="utf-8") as fh_a, open(self.pub_b, encoding="utf-8") as fh_b:
            store = self._store("keys.json", {"keys": [json.load(fh_a), json.load(fh_b)]})
        proc = run("chain", self.receipt, "--trusted-keys", store)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("CHAIN OK", proc.stdout)

    def test_inspect_and_export_honour_trusted_keys(self):
        store = self._store("only-a.json", {"trusted_keys": [self.fp_a]})
        inspect_ok = run("inspect", self.receipt, "--trusted-keys", self._store("both.json", [self.fp_a, self.fp_b]), "--json")
        self.assertEqual(inspect_ok.returncode, 0, inspect_ok.stdout + inspect_ok.stderr)
        inspect_bad = run("inspect", self.receipt, "--trusted-keys", store, "--json")
        self.assertEqual(inspect_bad.returncode, 1, inspect_bad.stdout + inspect_bad.stderr)
        report = json.loads(inspect_bad.stdout)
        self.assertEqual(report["error"], "untrusted_key")
        exported = run("export", self.receipt, "--format", "jsonl", "--trusted-keys", store)
        self.assertEqual(exported.returncode, 1)
        self.assertIn("untrusted_key", exported.stderr + exported.stdout)

    def test_cryptographic_failure_is_not_reported_as_untrusted_key(self):
        tampered = os.path.join(self.dir, "tampered.json")
        log = botvow.load_json(self.receipt)
        log[2]["content"]["summary"] = log[2]["content"]["summary"] + " (tampered)"
        botvow.write_json(tampered, log)
        store = self._store("both-fp.json", [self.fp_a, self.fp_b])
        proc = run("verify", tampered, "--trusted-keys", store, "--json")
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
        self.assertFalse(payload["ok"])
        self.assertNotEqual(payload.get("error"), "untrusted_key")


if __name__ == "__main__":
    unittest.main()
