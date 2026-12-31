# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Every reachable Python verifier rejection maps to a documented BV- code."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))

import botvow as bv  # noqa: E402
from botvow.errors import CODES, classify, format_error, public_summary  # noqa: E402

MANIFEST = os.path.join(ROOT, "conformance", "manifest.json")
EXPECT = os.path.join(ROOT, "docs", "challenge", "expect.json")
ERRORS_MD = os.path.join(ROOT, "docs", "errors.md")
CLI = [sys.executable, os.path.join(ROOT, "tools", "botvow.py")]

# Sample reasons that stand for each documented path. The original text is
# what verify() / check_mandate() / loaders still return.
PATH_SAMPLES = (
    ("empty input", "BV-JSON"),
    ("malformed JSON (invalid UTF-8)", "BV-JSON"),
    ("malformed JSON (Expecting value: line 1 column 1 (char 0))", "BV-JSON"),
    ("/tmp/x.json: not found", "BV-FILE"),
    ("/tmp/x.json: cannot read ([Errno 13] Permission denied)", "BV-FILE"),
    ("verify needs a receipt file, a list of files, or a directory", "BV-FILE"),
    ("--head applies to a single receipt file", "BV-CLI"),
    (bv.CRYPTOGRAPHY_MISSING or "BotVow needs the Python package 'cryptography'.", "BV-CRYPTO"),
    (bv.MLDSA_MISSING, "BV-CRYPTO"),
    ("empty log", "BV-EMPTY"),
    ("no receipt", "BV-EMPTY"),
    ("entries must be JSON objects", "BV-EMPTY"),
    ("malformed receipt (nesting too deep)", "BV-MALFORMED"),
    ("receipt contains a private key field (privkey); refuse to treat this as a BotVow receipt", "BV-PRIVKEY"),
    ("private key in receipt", "BV-PRIVKEY"),
    ("entry 0 is not a valid genesis", "BV-GENESIS"),
    ("genesis: invalid party key", "BV-GENESIS"),
    ("genesis: needs at least two parties", "BV-GENESIS"),
    ("entry 1 (proposal): fields differ from the BotVow rules (extra: ['x'], missing: [])", "BV-FIELDS"),
    ("entry 1 (proposal): content must be an object", "BV-FIELDS"),
    ("entry 1 (proposal): signatures must be a list", "BV-FIELDS"),
    ("entry 1 (proposal): unknown spec 'botvow/9.9'", "BV-SPEC"),
    ("downgrade: botvow/0.2 keys (pq_pubkey) in a receipt labelled botvow/0.1; refused", "BV-SPEC"),
    ("entry 1 (proposal): spec 'botvow/0.1' in a botvow/0.2 receipt (mixed or downgraded versions are not allowed)", "BV-SPEC"),
    ("entry 1 (proposal): entry type not allowed by the BotVow rules", "BV-TYPE"),
    ("entry 1 (proposal): seq 9 != position 1 (deleted/reordered entry)", "BV-SEQ"),
    ("entry 1 (proposal): chain_id mismatch (splice?)", "BV-CHAIN-ID"),
    ("entry 2 (agreement): prev_hash does not match hash of entry 1 (broken chain)", "BV-CHAIN-HASH"),
    ("entry 2 (agreement): entry_hash does not match content (entry was modified)", "BV-ENTRY-HASH"),
    ("entry 1 (proposal): ts must be RFC 3339 UTC (…Z)", "BV-TS"),
    ("entry 1 (proposal): floating-point numbers are not allowed (canonical form)", "BV-CANON"),
    ("entry 1 (proposal): content cannot be canonicalised", "BV-CANON"),
    ("entry 2 (agreement): own rules or exceptions are not allowed (['own_rules']) - every party follows the same BotVow rules", "BV-RULES"),
    ("entry 2 (agreement): INVALID signature by ed25519:abcd", "BV-SIG-ED25519"),
    ("entry 2 (agreement): INVALID Ed25519 signature by bv2:abcd", "BV-SIG-ED25519"),
    ("entry 2 (agreement): INVALID ML-DSA-87 signature by bv2:abcd", "BV-SIG-MLDSA"),
    ("entry 1 (proposal): signature by unknown key or algorithm ed25519:ffff", "BV-SIG-UNKNOWN"),
    ("entry 1 (proposal): unknown algorithm 'rsa' (botvow/0.2 allows only Ed25519 + ML-DSA-87)", "BV-SIG-UNKNOWN"),
    ("entry 1 (proposal): signature by unknown key bv2:ffff", "BV-SIG-UNKNOWN"),
    ("entry 3 (seal): needs signatures of ALL parties", "BV-SIG"),
    ("entry 2 (agreement): author did not sign", "BV-SIG"),
    ("entry 2 (agreement): bv2:abcd gave only half of the hybrid signature (missing: ML-DSA-87)", "BV-SIG"),
    ("entry 2 (agreement): duplicate Ed25519 signature by bv2:abcd", "BV-SIG"),
    ("entry 2 (agreement): signature fields differ from the rules", "BV-SIG"),
    ("last entry is not a seal (log may be truncated)", "BV-SEAL"),
    ("log has no seal", "BV-SEAL"),
    ("seal entry count does not match", "BV-SEAL"),
    ("entry 4 (proposal): nothing may follow a seal", "BV-SEAL"),
    ("entry 4 (proposal): only a revoke entry may follow a seal", "BV-SEAL"),
    ("head hash differs from the published head (truncation or fork)", "BV-HEAD"),
    ("entry 2 (agreement): summary without consent of both parties", "BV-SUMMARY"),
    ("entry 2 (agreement): summary does not match summary_sha256", "BV-SUMMARY"),
    ("entry 2 (agreement): refs must be an array", "BV-REFS"),
    ("entry 2 (agreement): refs[0] needs type and sha256", "BV-REFS"),
    ("entry 4 (revoke): signed by revoked key bv2:abcd", "BV-REVOKE"),
    ("entry 4 (revoke): author must be the revoked key", "BV-REVOKE"),
    ("entry 4 (revoke): a revoke entry is signed only by the revoked key", "BV-REVOKE"),
    ("untrusted_key: signer ed25519:abcd is not in the trust store", "BV-TRUST-UNKNOWN-KEY"),
    ("key_not_yet_valid: signer ed25519:abcd at 2026-01-01T00:00:00Z", "BV-TRUST-NOT-YET-VALID"),
    ("key_expired: signer ed25519:abcd at 2026-01-01T00:00:00Z", "BV-TRUST-EXPIRED"),
    ("key_revoked: signer ed25519:abcd at 2026-01-01T00:00:00Z", "BV-TRUST-REVOKED"),
    ("trusted-keys path not found: /tmp/missing.json", "BV-TRUST-STORE"),
    ("trust store not_before is not a parseable ISO-8601 UTC timestamp: soon", "BV-TRUST-STORE"),
    ("amount_minor 6000 is greater than max_amount_minor 5000", "BV-MANDATE-OVER-LIMIT"),
    ("currency 'USD' does not match mandate currency 'EUR'", "BV-MANDATE-CURRENCY"),
    ("merchant 'other.example' is not in merchant_allowlist", "BV-MANDATE-MERCHANT"),
    ("mcc '5411' is not in mcc_allowlist", "BV-MANDATE-MCC"),
    ("purchased_at 2027-01-01T00:00:00Z is after expires 2026-12-31T23:59:59Z", "BV-MANDATE-WINDOW"),
    ("mandate shop-1 is cancelled", "BV-MANDATE-CANCELLED"),
    ("amount_minor must be an integer (floats are rejected)", "BV-MANDATE-FLOAT"),
    ("purchase_mandate: merchant_allowlist must not contain a wildcard", "BV-MANDATE-WILDCARD"),
    ("no purchase mandate", "BV-MANDATE-MISSING"),
    ("no purchase result to check", "BV-MANDATE-MISSING"),
    ("missing ref payment.receipt", "BV-MANDATE-REF"),
    ("purchase_mandate: payment secrets are not allowed (['pan'])", "BV-MANDATE-SECRET"),
    ("max_purchases 1 exceeded (2 purchases)", "BV-MANDATE-COUNT"),
    ("purchase_mandate: profile must be 'botvow-purchase-mandate/0.1'", "BV-MANDATE-SHAPE"),
    ("purchase_result must be an object", "BV-MANDATE-SHAPE"),
)


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


class ErrorCodeTests(unittest.TestCase):
    def test_every_code_has_docs_section(self):
        docs = read(ERRORS_MD)
        for code in CODES:
            self.assertIn(f"## {code}", docs, code)
            self.assertIn(f"#{code.lower()}", format_error("x") if classify("x") == code else f"docs/errors.md#{code.lower()}")
            self.assertTrue(CODES[code]["meaning"].strip(), code)
            self.assertTrue(CODES[code]["hint"].strip(), code)

    def test_public_summary_has_no_receipt_fields(self):
        text = public_summary("BV-CHAIN-HASH")
        self.assertIn("[BV-CHAIN-HASH]", text)
        self.assertIn("Hint:", text)
        self.assertNotIn("ed25519:", text)
        self.assertNotIn("privkey", text)

    def test_docs_sections_match_code_table(self):
        docs = read(ERRORS_MD)
        headings = re.findall(r"^## (BV-[A-Z0-9-]+)\s*$", docs, re.M)
        self.assertEqual(sorted(headings), sorted(CODES))

    def test_path_samples_map_to_documented_codes(self):
        for message, expected in PATH_SAMPLES:
            got = classify(message)
            self.assertEqual(got, expected, message)
            self.assertIn(got, CODES)
            line = format_error(message)
            self.assertIn(message, line)
            self.assertIn(f"[{got}]", line)
            self.assertIn("Hint:", line)
            self.assertIn(f"docs/errors.md#{got.lower()}", line)

    def test_live_parse_and_verify_paths(self):
        value, errors = bv.parse_receipt_json(b"")
        self.assertIsNone(value)
        self.assertEqual(classify(errors[0]), "BV-JSON")
        _, errors = bv.parse_receipt_json("{not json")
        self.assertEqual(classify(errors[0]), "BV-JSON")
        _, errors = bv.parse_receipt_json(b"\xff\xfe")
        self.assertEqual(classify(errors[0]), "BV-JSON")
        self.assertEqual(classify(bv.verify([])[0]), "BV-EMPTY")
        self.assertEqual(classify(bv.verify({"no": "log"})[0]), "BV-EMPTY")
        log, _ = bv.build_bot2bot()
        tampered = json.loads(json.dumps(log))
        tampered[3]["content"]["valid_until"] = "2099-01-01"
        errs = bv.verify(tampered)
        self.assertTrue(errs)
        self.assertEqual(classify(errs[0]), "BV-ENTRY-HASH")
        priv = json.loads(json.dumps(log))
        priv[0]["content"]["parties"][0]["privkey"] = "not-a-real-key"
        self.assertEqual(classify(bv.verify(priv)[0]), "BV-PRIVKEY")

    def test_conformance_rejected_vectors_get_a_code(self):
        if not bv.has_mldsa():
            self.skipTest("ML-DSA-87 required for the 38 hybrid vectors")
        manifest = load_json(MANIFEST)
        expect = load_json(EXPECT)
        self.assertEqual(len(manifest["vectors"]), 38)
        rejected = 0
        for vector in manifest["vectors"]:
            files = vector.get("files") or [vector["file"]]
            logs = [load_json(os.path.join(ROOT, "conformance", name)) for name in files]
            if vector["category"] == "check-mandate":
                errors = bv.check_mandate(logs if len(logs) > 1 else logs[0])
                outcome = "VALID" if not errors else "REJECTED"
            else:
                errors = bv.verify(logs[0], vector.get("head"))
                outcome = "VALID" if not errors else "REJECTED"
            self.assertEqual(outcome, expect[vector["id"]], vector["id"])
            if outcome != "REJECTED":
                self.assertEqual(errors, [])
                continue
            rejected += 1
            self.assertTrue(errors, vector["id"])
            for err in errors:
                code = classify(err)
                self.assertIn(code, CODES, f"{vector['id']}: {err}")
                self.assertNotEqual(code, "BV-REJECTED", f"{vector['id']}: {err}")
        self.assertGreaterEqual(rejected, 20)

    def test_cli_and_json_keep_original_text_and_add_code(self):
        path = os.path.join(ROOT, "conformance", "vectors", "v01-tampered-prev-hash.json")
        proc = subprocess.run(CLI + ["verify", path], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertTrue(proc.stdout.startswith("REJECTED"))
        self.assertIn("prev_hash does not match", proc.stdout)
        self.assertIn("[BV-CHAIN-HASH]", proc.stdout)
        self.assertIn("Hint:", proc.stdout)
        self.assertIn("docs/errors.md#bv-chain-hash", proc.stdout)
        js = subprocess.run(CLI + ["verify", path, "--json"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(js.returncode, 1, js.stdout + js.stderr)
        payload = json.loads(js.stdout)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["code"], "BV-CHAIN-HASH")
        self.assertTrue(any("prev_hash does not match" in err for err in payload["errors"]))
        self.assertIn("head", payload)
        missing = subprocess.run(
            CLI + ["verify", os.path.join(ROOT, "no-such-receipt.json")],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(missing.returncode, 1)
        self.assertIn("not found", missing.stderr)
        self.assertIn("[BV-FILE]", missing.stderr)
        with tempfile.TemporaryDirectory(prefix="botvow-badjson-") as tmp:
            bad = os.path.join(tmp, "bad.json")
            with open(bad, "w", encoding="utf-8") as fh:
                fh.write("{not json")
            bad_proc = subprocess.run(CLI + ["verify", bad], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(bad_proc.returncode, 1)
        self.assertIn("malformed JSON", bad_proc.stderr)
        self.assertIn("[BV-JSON]", bad_proc.stderr)

    def test_mcp_verify_vow_prints_code(self):
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        import mcp_server

        path = os.path.join(ROOT, "conformance", "vectors", "v01-invalid-signature.json")
        result = mcp_server.call_verify_vow({"receipt_path": path})
        text = result["content"][0]["text"]
        self.assertIn("REJECTED", text)
        self.assertIn("INVALID signature", text)
        self.assertIn("[BV-SIG-ED25519]", text)
        self.assertEqual(result["structuredContent"]["code"], "BV-SIG-ED25519")
        self.assertTrue(result["structuredContent"]["errors"])

    def test_readme_and_dev_page_link_errors_doc(self):
        readme = read(os.path.join(ROOT, "README.md"))
        heading = readme.index("## Quickstart (60 seconds)")
        trouble = readme.index("## Troubleshooting")
        challenge = readme.index("## External verifier challenge")
        self.assertLess(heading, trouble)
        self.assertLess(trouble, challenge)
        self.assertIn("docs/errors.md", readme[trouble:challenge])
        html = read(os.path.join(ROOT, "docs", "dev", "index.html"))
        strings = read(os.path.join(ROOT, "docs", "js", "strings.js"))
        self.assertIn("docs/errors.md", html)
        self.assertIn('data-i18n="dev.errors.link"', html)
        self.assertEqual(strings.count("'dev.errors.link'"), 3)
        self.assertEqual(strings.count("'dev.errors.p'"), 3)

    def test_challenge_check_prints_codes_for_rejected_vectors(self):
        if not bv.has_mldsa():
            self.skipTest("ML-DSA-87 required for the 38 hybrid vectors")
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "docs", "challenge", "check.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("EXPECT OK 38", proc.stdout)
        self.assertIn("[BV-CHAIN-HASH]", proc.stdout)
        self.assertIn("v01-tampered-prev-hash", proc.stdout)
        self.assertIn("[BV-MANDATE-OVER-LIMIT]", proc.stdout)
        self.assertNotIn("ed25519:", proc.stdout)
        self.assertNotIn("bv2:", proc.stdout)
        self.assertNotIn("INVALID signature", proc.stdout)

    def test_valid_receipt_json_has_no_error_code(self):
        path = os.path.join(ROOT, "conformance", "vectors", "v01-valid-sealed.json")
        proc = subprocess.run(CLI + ["verify", path, "--json"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertIsNone(payload.get("code"))
        self.assertEqual(payload.get("codes"), [])


if __name__ == "__main__":
    unittest.main()
