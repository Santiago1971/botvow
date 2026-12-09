# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""The committed-key scan fails on a real violation and accepts the repository as it is."""
import json, os, subprocess, sys, tempfile, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
import scan_private_keys as scan

ROOT = os.path.abspath(os.path.join(HERE, ".."))

def write(dirpath, name, text):
    path = os.path.join(dirpath, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path

class ScanPrivateKeysTests(unittest.TestCase):
    def test_repository_has_no_committed_private_key(self):
        self.assertEqual(scan.scan(ROOT), [])

    def test_demo_keys_are_documented_and_not_a_path_whitelist(self):
        doc = scan.__doc__
        self.assertIn("demo_key", doc)
        self.assertIn("demo_hybrid", doc)
        self.assertIn("no path whitelist", doc)
        self.assertIn("examples/", doc)
        self.assertIn("tests/", doc)
        self.assertNotIn("examples", scan.SKIP_DIR_NAMES)
        self.assertNotIn("tests", scan.SKIP_DIR_NAMES)
        self.assertNotIn("docs", scan.SKIP_DIR_NAMES)

    def test_key_json_filename_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "stolen.key.json", "{}\n")
            found = scan.scan(tmp)
            self.assertTrue(any("stolen.key.json" in item and "*.key.json" in item for item in found), found)

    def test_botvow_key_field_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "party.json", json.dumps({
                "spec": "botvow/0.2-key",
                "kid": "bv2:demo",
                "privkey": "not-a-real-private-key",
                "pq_privkey": "not-a-real-private-key",
            }))
            found = scan.scan(tmp)
            self.assertTrue(any("party.json" in item and "privkey" in item for item in found), found)
            self.assertNotIn("not-a-real-private-key", "\n".join(found))

    def test_nested_pq_privkey_in_a_txt_json_document_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "notes.txt", json.dumps({"receipt": [{"content": {"pq_privkey": "not-a-real-private-key"}}]}))
            found = scan.scan(tmp)
            self.assertTrue(any("notes.txt" in item and "pq_privkey" in item for item in found), found)

    def test_pem_banner_fails(self):
        banner = "-----BEGIN " + "PRIVATE KEY" + "-----"
        closing = "-----END " + "PRIVATE KEY" + "-----"
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "leak.pem", banner + "\nnot-a-real-key\n" + closing + "\n")
            found = scan.scan(tmp)
            self.assertTrue(any("leak.pem" in item and "PEM" in item for item in found), found)

    def test_the_word_privkey_in_prose_or_a_json_string_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "note.md", "Do not pass a privkey or pq_privkey in chat.\n")
            write(tmp, "receipt.json", json.dumps({
                "content": {"summary": "the word privkey is only text", "my_privkey_note": "still a different field"},
                "pubkey": "not-a-private-key",
            }))
            self.assertEqual(scan.scan(tmp), [])

    def test_cli_exits_nonzero_on_a_violation(self):
        script = os.path.join(ROOT, "tools", "scan_private_keys.py")
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "a.key.json", "{}\n")
            proc = subprocess.run([sys.executable, script, tmp], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("a.key.json", proc.stderr)
            clean = subprocess.run([sys.executable, script, ROOT], capture_output=True, text=True)
            self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)

if __name__ == "__main__":
    unittest.main()
