# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Offline RFC 3161 sidecar tests. Ephemeral CA and TSA keys stay in a temp dir."""
import copy, json, os, shutil, subprocess, sys, tempfile, threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import botvow as bv

OPENSSL = shutil.which("openssl")

def _run(args, cwd=None):
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    proc = subprocess.run(args, cwd=cwd, capture_output=True, env=env)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).decode("utf-8", "replace")
        raise RuntimeError(f"{' '.join(args)} failed: {detail}")
    return proc

def make_tsa(directory, cn_ca, cn_tsa):
    """Create an ephemeral CA and a TSA certificate with extendedKeyUsage timeStamping."""
    os.makedirs(directory, exist_ok=True)
    ca_key = os.path.join(directory, "ca.key")
    ca_pem = os.path.join(directory, "ca.pem")
    tsa_key = os.path.join(directory, "tsa.key")
    tsa_csr = os.path.join(directory, "tsa.csr")
    tsa_crt = os.path.join(directory, "tsa.crt")
    ext = os.path.join(directory, "tsa.ext")
    serial = os.path.join(directory, "tsa_serial")
    cnf = os.path.join(directory, "tsa.cnf")
    _run([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-keyout", ca_key, "-out", ca_pem,
          "-days", "2", "-nodes", "-subj", f"/CN={cn_ca}"])
    _run([OPENSSL, "req", "-newkey", "rsa:2048", "-keyout", tsa_key, "-out", tsa_csr,
          "-nodes", "-subj", f"/CN={cn_tsa}"])
    with open(ext, "w", encoding="utf-8") as fh:
        fh.write("basicConstraints = CA:FALSE\n")
        fh.write("keyUsage = critical, digitalSignature\n")
        fh.write("extendedKeyUsage = critical, timeStamping\n")
    _run([OPENSSL, "x509", "-req", "-in", tsa_csr, "-CA", ca_pem, "-CAkey", ca_key,
          "-CAcreateserial", "-out", tsa_crt, "-days", "2", "-extfile", ext])
    with open(serial, "w", encoding="utf-8") as fh:
        fh.write("01\n")
    with open(cnf, "w", encoding="utf-8") as fh:
        fh.write("[tsa]\ndefault_tsa = tsa_config1\n\n[tsa_config1]\n")
        fh.write(f"dir = {directory}\n")
        fh.write("serial = $dir/tsa_serial\n")
        fh.write("crypto_device = builtin\n")
        fh.write("signer_cert = $dir/tsa.crt\n")
        fh.write("certs = $dir/ca.pem\n")
        fh.write("signer_key = $dir/tsa.key\n")
        fh.write("signer_digest = sha256\n")
        fh.write("default_policy = 1.2.3.4.1\n")
        fh.write("other_policies = 1.2.3.4.5.6\n")
        fh.write("digests = sha256\n")
        fh.write("accuracy = secs:1\n")
        fh.write("clock_precision_digits = 0\n")
        fh.write("ordering = yes\n")
        fh.write("tsa_name = yes\n")
        fh.write("ess_cert_id_chain = no\n")
        fh.write("ess_cert_id_alg = sha256\n")
    return {"ca_pem": ca_pem, "cnf": cnf, "dir": directory}

def issue_tsr(tsa, tsq_path, tsr_path):
    _run([OPENSSL, "ts", "-reply", "-config", tsa["cnf"], "-queryfile", tsq_path, "-out", tsr_path])

class LocalTSA:
    def __init__(self, tsa):
        self.tsa = tsa
        self.httpd = None
        self.thread = None
        self.last_content_type = None
        self.last_body = b""

    def start(self):
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                owner.last_content_type = self.headers.get("Content-Type")
                owner.last_body = body
                tsq = os.path.join(owner.tsa["dir"], "posted.tsq")
                tsr = os.path.join(owner.tsa["dir"], "posted.tsr")
                with open(tsq, "wb") as fh:
                    fh.write(body)
                issue_tsr(owner.tsa, tsq, tsr)
                with open(tsr, "rb") as fh:
                    reply = fh.read()
                self.send_response(200)
                self.send_header("Content-Type", "application/timestamp-reply")
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

        self.httpd = HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.httpd.server_address
        return f"http://{host}:{port}/tsr"

    def stop(self):
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
        if self.thread:
            self.thread.join(timeout=5)

@unittest.skipUnless(OPENSSL, "openssl is required for RFC 3161 tests")
class Rfc3161TimestampTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="botvow-rfc3161-")
        self.addCleanup(self.tmp.cleanup)
        self.dir = self.tmp.name
        self.tsa = make_tsa(os.path.join(self.dir, "tsa"), "BotVow Test CA", "BotVow Test TSA")
        self.other = make_tsa(os.path.join(self.dir, "other"), "Other Test CA", "Other Test TSA")
        self.log, _ = bv.build_bot2bot()
        self.receipt = os.path.join(self.dir, "receipt.json")
        with open(self.receipt, "w", encoding="utf-8") as fh:
            json.dump(self.log, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        self.summary = self.log[3]["content"]["summary"]

    def _issue_for(self, target, tsr_name):
        digest = bv.timestamp_digest_hex(self.log, target)
        tsq = os.path.join(self.dir, tsr_name + ".tsq")
        tsr = os.path.join(self.dir, tsr_name)
        bv.write_timestamp_query(digest, tsq)
        issue_tsr(self.tsa, tsq, tsr)
        return digest, tsq, tsr

    def test_digest_receipt_ignores_pretty_printing(self):
        compact = bv.timestamp_digest_hex(self.log, "receipt")
        reparsed = json.loads(json.dumps(self.log, indent=4))
        self.assertEqual(bv.timestamp_digest_hex(reparsed, "receipt"), compact)
        self.assertEqual(compact, bv.sha256_hex(bv.canon(self.log)))

    def test_digest_log_head_is_last_entry_hash(self):
        self.assertEqual(bv.timestamp_digest_hex(self.log, "log-head"), self.log[-1]["entry_hash"])
        self.assertEqual(bv.default_timestamp_target(self.log), "log-head")

    def test_valid_timestamp_over_canonical_receipt(self):
        digest, _, tsr = self._issue_for("receipt", "receipt.tsr")
        rc = bv.main(["verify-timestamp", self.receipt, "--tsr", tsr, "--ca-file", self.tsa["ca_pem"],
                      "--target", "receipt"])
        self.assertEqual(rc, 0)
        parsed = bv.parse_timestamp_reply(tsr)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["status"], "Granted")
        self.assertRegex(parsed["gen_time"], r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")
        self.assertEqual(digest, bv.sha256_hex(bv.canon(self.log)))

    def test_valid_timestamp_over_log_head(self):
        digest, _, tsr = self._issue_for("log-head", "head.tsr")
        rc = bv.main(["verify-timestamp", self.receipt, "--tsr", tsr, "--ca-file", self.tsa["ca_pem"],
                      "--target", "log-head", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(digest, self.log[-1]["entry_hash"])
        self.assertEqual(bv.verify(self.log), [])

    def test_tampered_receipt_fails(self):
        _, _, tsr = self._issue_for("receipt", "receipt.tsr")
        tampered = copy.deepcopy(self.log)
        tampered[3]["content"]["valid_until"] = "2099-01-01"
        bad = os.path.join(self.dir, "tampered.json")
        with open(bad, "w", encoding="utf-8") as fh:
            json.dump(tampered, fh)
        rc = bv.main(["verify-timestamp", bad, "--tsr", tsr, "--ca-file", self.tsa["ca_pem"],
                      "--target", "receipt"])
        self.assertEqual(rc, 1)

    def test_wrong_ca_fails(self):
        _, _, tsr = self._issue_for("log-head", "head.tsr")
        rc = bv.main(["verify-timestamp", self.receipt, "--tsr", tsr, "--ca-file", self.other["ca_pem"],
                      "--target", "log-head"])
        self.assertEqual(rc, 1)

    def test_corrupted_token_fails(self):
        _, _, tsr = self._issue_for("receipt", "receipt.tsr")
        with open(tsr, "rb") as fh:
            raw = bytearray(fh.read())
        raw = raw[: max(8, len(raw) // 3)]
        raw[-1] ^= 0xFF
        bad = os.path.join(self.dir, "corrupt.tsr")
        with open(bad, "wb") as fh:
            fh.write(raw)
        rc = bv.main(["verify-timestamp", self.receipt, "--tsr", bad, "--ca-file", self.tsa["ca_pem"],
                      "--target", "receipt"])
        self.assertEqual(rc, 1)

    def test_query_only_writes_digest_and_not_receipt_plaintext(self):
        tsq = os.path.join(self.dir, "query.tsq")
        rc = bv.main(["timestamp", self.receipt, "--query-only", "--out", tsq, "--target", "receipt"])
        self.assertEqual(rc, 0)
        digest = bv.timestamp_digest_hex(self.log, "receipt")
        self.assertEqual(bv.openssl_query_digest(tsq), digest)
        with open(tsq, "rb") as fh:
            blob = fh.read()
        self.assertIn(bytes.fromhex(digest), blob)
        self.assertNotIn(self.summary.encode("utf-8"), blob)
        self.assertNotIn(b"Restaurant Demo Bot", blob)
        self.assertNotIn(b"olive oil", blob)
        self.assertGreater(len(blob), 32)

    def test_timestamp_posts_only_the_query_to_user_tsa(self):
        server = LocalTSA(self.tsa)
        url = server.start()
        self.addCleanup(server.stop)
        tsr = os.path.join(self.dir, "from-tsa.tsr")
        meta = os.path.join(self.dir, "from-tsa.tsr.json")
        rc = bv.main(["timestamp", self.receipt, "--tsa-url", url, "--out", tsr,
                      "--meta-out", meta, "--target", "log-head"])
        self.assertEqual(rc, 0)
        self.assertEqual(server.last_content_type, "application/timestamp-query")
        self.assertNotIn(self.summary.encode("utf-8"), server.last_body)
        self.assertIn(bytes.fromhex(self.log[-1]["entry_hash"]), server.last_body)
        with open(meta, encoding="utf-8") as fh:
            sidecar = json.load(fh)
        self.assertEqual(sidecar["schema"], "botvow-rfc3161/0.1")
        self.assertEqual(sidecar["target"], "log-head")
        self.assertEqual(sidecar["sha256"], self.log[-1]["entry_hash"])
        self.assertEqual(sidecar["hash_alg"], "sha256")
        rc = bv.main(["verify-timestamp", self.receipt, "--tsr", tsr, "--ca-file", self.tsa["ca_pem"]])
        self.assertEqual(rc, 0)

    def test_missing_tsa_url_without_query_only_fails(self):
        rc = bv.main(["timestamp", self.receipt, "--out", os.path.join(self.dir, "x.tsr")])
        self.assertEqual(rc, 1)

if __name__ == "__main__":
    unittest.main()
