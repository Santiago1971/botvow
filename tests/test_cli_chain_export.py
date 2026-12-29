# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""CLI: botvow chain and botvow export."""
import csv
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
CLI = [sys.executable, os.path.join(ROOT, "tools", "botvow.py")]
V01 = os.path.join(ROOT, "examples", "bot2bot-log.json")
V01_BAD = os.path.join(ROOT, "examples", "bot2bot-log-tampered.json")

sys.path.insert(0, os.path.join(ROOT, "tools"))
import botvow  # noqa: E402
from mcp_middleware import BotVowMCP  # noqa: E402


def run(*args, cwd=None):
    return subprocess.run(CLI + list(args), cwd=cwd or ROOT, capture_output=True, text=True)


def _write_receipt(path, log):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(log, fh, indent=2)
        fh.write("\n")


class ChainExportFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="botvow-chain-")
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))

    def _mcp_chain(self, n=2, profile="ed25519"):
        out = os.path.join(self.tmp, "receipt.json")
        vow = BotVowMCP(out_path=out, profile=profile)
        for i in range(n):
            vow.call("search_catalog", {"q": f"item-{i}"}, lambda args, i=i: {"hits": i + 1})
        paths = [out]
        for i in range(2, n + 1):
            paths.append(os.path.join(self.tmp, f"receipt-{i}.json"))
        return paths, vow

    def _sealed(self, summary, ts=None, refs=None, spec_name="botvow/0.1"):
        a = os.path.join(self.tmp, "a.key.json")
        b = os.path.join(self.tmp, "b.key.json")
        if not os.path.isfile(a):
            botvow.keygen("Chain Demo Bot A (fictional)", a)
            botvow.keygen("Chain Demo Bot B (fictional)", b)
        rec_a = botvow.load_party_file(a, need_private=True)
        rec_b = botvow.load_party_file(b, need_private=True)
        kwargs = {
            "payload_sha256": botvow.sha256_hex(summary.encode("utf-8")),
            "summary_text": summary,
            "purpose": "delivery",
            "spec_name": spec_name,
        }
        if ts:
            kwargs["ts"] = ts
        if refs:
            kwargs["refs"] = refs
        receipt, status = botvow.create_vow([rec_a, rec_b], **kwargs)
        self.assertTrue(status.get("complete"), status)
        self.assertEqual(botvow.verify(receipt), [])
        return receipt


class ChainCliTests(ChainExportFixture):
    def test_valid_single_file_chain(self):
        proc = run("chain", V01)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("CHAIN OK", proc.stdout)
        self.assertIn("botvow/0.1", proc.stdout)
        self.assertIn("receipts 1", proc.stdout)

    def test_valid_multi_file_chain(self):
        paths, _vow = self._mcp_chain(2)
        proc = run("chain", *paths)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("CHAIN OK", proc.stdout)
        self.assertIn("receipts 2", proc.stdout)

        bundle = os.path.join(self.tmp, "bundle")
        nested = os.path.join(bundle, "nested")
        os.makedirs(nested)
        shutil.copy(paths[0], os.path.join(bundle, "one.botvow.json"))
        shutil.copy(paths[1], os.path.join(nested, "two.botvow.json"))
        with open(os.path.join(bundle, "notes.json"), "w", encoding="utf-8") as fh:
            fh.write('{"not": "a receipt"}\n')
        proc = run("chain", bundle)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("CHAIN OK", proc.stdout)

    def test_missing_link_fails(self):
        paths, _vow = self._mcp_chain(2)
        proc = run("chain", paths[1], "--json")
        self.assertNotEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertFalse(report["ok"])
        self.assertEqual(report["status"], "CHAIN FAILED")
        self.assertTrue(any("missing link" in err for err in report["errors"]), report["errors"])

    def test_tampered_receipt_in_the_middle_fails(self):
        paths, _vow = self._mcp_chain(3)
        log = botvow.load_json(paths[1])
        agreement = next(entry for entry in log if entry.get("type") == "agreement")
        agreement["content"]["summary"] = agreement["content"]["summary"] + "x"
        _write_receipt(paths[1], log)
        proc = run("chain", *paths, "--json")
        self.assertNotEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertFalse(report["ok"])
        self.assertTrue(report["errors"])

    def test_fork_and_duplicate_fail(self):
        first = self._sealed("First fictional delivery.")
        head = first[-1]["entry_hash"]
        left = self._sealed(f"Left branch. previous head {head}.")
        right = self._sealed(f"Right branch. previous head {head}.")
        p1 = os.path.join(self.tmp, "root.json")
        p2 = os.path.join(self.tmp, "left.json")
        p3 = os.path.join(self.tmp, "right.json")
        _write_receipt(p1, first)
        _write_receipt(p2, left)
        _write_receipt(p3, right)
        proc = run("chain", p1, p2, p3, "--json")
        self.assertNotEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertFalse(report["ok"])
        self.assertTrue(any("fork" in err for err in report["errors"]), report["errors"])

        dup = os.path.join(self.tmp, "root-copy.json")
        shutil.copy(p1, dup)
        proc = run("chain", p1, dup, "--json")
        self.assertNotEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertFalse(report["ok"])
        self.assertTrue(any("duplicate" in err for err in report["errors"]), report["errors"])

    def test_temporal_order_violation_fails(self):
        first = self._sealed("First fictional delivery.", ts="2026-12-29T12:00:00Z")
        head = first[-1]["entry_hash"]
        later = self._sealed(
            f"Backdated fictional delivery. previous head {head}.",
            ts="2026-12-28T12:00:00Z",
        )
        p1 = os.path.join(self.tmp, "first.json")
        p2 = os.path.join(self.tmp, "later.json")
        _write_receipt(p1, first)
        _write_receipt(p2, later)
        proc = run("chain", p1, p2, "--json")
        self.assertNotEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertFalse(report["ok"])
        self.assertTrue(any("timestamp" in err for err in report["errors"]), report["errors"])

        future = self._sealed("Genesis claimed in the future.", ts="2099-01-01T00:00:00Z")
        path = os.path.join(self.tmp, "future.json")
        _write_receipt(path, future)
        proc = run("chain", path, "--json")
        self.assertNotEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertTrue(any("timestamp" in err for err in report["errors"]), report["errors"])

    def test_json_schema(self):
        proc = run("chain", V01, "--json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        for key in ("ok", "count", "roots", "heads", "receipts", "errors"):
            self.assertIn(key, report)
        self.assertTrue(report["ok"])
        self.assertEqual(report["count"], 1)
        self.assertEqual(len(report["heads"][0]), 64)
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["receipts"][0]["spec"], "botvow/0.1")

    def test_malformed_named_file_fails(self):
        path = os.path.join(self.tmp, "bad.json")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("{not json")
        proc = run("chain", path)
        self.assertNotEqual(proc.returncode, 0)
        self.assertTrue("malformed" in (proc.stdout + proc.stderr).lower())


class ExportCliTests(ChainExportFixture):
    def test_jsonl_csv_otel_and_output(self):
        paths, _vow = self._mcp_chain(2)
        jsonl = run("export", *paths, "--format", "jsonl")
        self.assertEqual(jsonl.returncode, 0, jsonl.stdout + jsonl.stderr)
        lines = [line for line in jsonl.stdout.splitlines() if line.strip()]
        self.assertEqual(len(lines), 2)
        row = json.loads(lines[0])
        for key in ("file", "receipt_id", "spec", "entries", "head", "previous_head", "status"):
            self.assertIn(key, row)
        self.assertEqual(row["status"], "VERIFY OK")
        self.assertNotIn("privkey", jsonl.stdout)
        self.assertNotIn("pq_privkey", jsonl.stdout)

        csv_proc = run("export", *paths, "--format", "csv")
        self.assertEqual(csv_proc.returncode, 0, csv_proc.stdout + csv_proc.stderr)
        reader = csv.DictReader(io.StringIO(csv_proc.stdout))
        rows = list(reader)
        self.assertEqual(len(rows), 2)
        self.assertIn("head", reader.fieldnames)
        self.assertNotIn("privkey", csv_proc.stdout)

        otel = run("export", *paths, "--format", "otel")
        self.assertEqual(otel.returncode, 0, otel.stdout + otel.stderr)
        payload = json.loads(otel.stdout)
        spans = payload["resourceSpans"][0]["scopeSpans"][0]["spans"]
        self.assertEqual(len(spans), 2)
        span = spans[0]
        self.assertEqual(len(span["traceId"]), 32)
        self.assertEqual(len(span["spanId"]), 16)
        self.assertTrue(span["startTimeUnixNano"].isdigit())
        keys = {item["key"] for item in span["attributes"]}
        self.assertIn("botvow.head", keys)
        self.assertIn("botvow.spec", keys)
        self.assertNotIn("privkey", otel.stdout)

        out = os.path.join(self.tmp, "out.jsonl")
        written = run("export", paths[0], "--format", "jsonl", "--output", out)
        self.assertEqual(written.returncode, 0, written.stdout + written.stderr)
        self.assertEqual(written.stdout, "")
        with open(out, encoding="utf-8") as fh:
            saved = fh.read()
        self.assertTrue(saved.strip())
        self.assertNotIn("privkey", saved)

    def test_default_verify_rejects_tampered_and_writes_nothing(self):
        out = os.path.join(self.tmp, "should-not-exist.jsonl")
        proc = run("export", V01_BAD, "--format", "jsonl", "--output", out)
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(os.path.exists(out))
        self.assertEqual(proc.stdout, "")
        self.assertIn("refused", proc.stderr.lower())

        proc = run("export", V01_BAD, "--format", "jsonl")
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "")

    def test_no_verify_exports_tampered_receipt(self):
        proc = run("export", V01_BAD, "--format", "jsonl", "--no-verify")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        row = json.loads(proc.stdout.splitlines()[0])
        self.assertIsNone(row["verified"])
        self.assertEqual(row["status"], "NOT CHECKED")
        self.assertNotIn("privkey", proc.stdout)

    def test_export_never_emits_private_key_fields(self):
        paths, vow = self._mcp_chain(1)
        blob = ""
        for fmt in ("jsonl", "csv", "otel"):
            proc = run("export", paths[0], "--format", fmt)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            blob += proc.stdout
        self.assertNotIn("privkey", blob)
        self.assertNotIn("pq_privkey", blob)
        key_dir = getattr(vow, "_generated_dir", None)
        if key_dir and os.path.isdir(key_dir):
            for name in os.listdir(key_dir):
                if name.endswith(".key.json"):
                    rec = botvow.load_json(os.path.join(key_dir, name))
                    secret = rec.get("privkey")
                    if secret:
                        self.assertNotIn(secret, blob)


if __name__ == "__main__":
    unittest.main()
