# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""langchain-hitl-42463/0.1 offline approval-binding vectors."""
import copy
import hashlib
import json
import shutil
import subprocess
import tempfile
import os
import sys
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.join(ROOT, "ref"))

import langchain_hitl_adapter as hitl
from jcs import jcs_bytes
import botvow

VECTORS_PATH = os.path.join(ROOT, "interop", "langchain-hitl-42463", "vectors.json")
README_PATH = os.path.join(ROOT, "interop", "langchain-hitl-42463", "README.md")
SCHEMA = "langchain-hitl-42463/0.1"
ROW_IDS = (
    "hitl-positive-unused",
    "hitl-altered-args-digest",
    "hitl-tool-name-mismatch",
    "hitl-unknown-digest-scheme",
    "hitl-replayed-approval-id",
    "hitl-claimed-then-unknown-spent",
    "hitl-key-order-equivalent",
    "hitl-number-100-vs-100.0",
    "hitl-edit-binds-edited-action",
    "hitl-edit-then-args-changed",
    "hitl-tampered-stored-digest",
    "hitl-digest-mismatch-not-already-consumed",
    "hitl-unknown-downstream-checked-and-absent",
    "hitl-unknown-downstream-checked-and-present",
    "hitl-unknown-downstream-could-not-check",
    "hitl-retry-or-release-of-spent-refused",
    "hitl-fresh-approval-after-unknown",
    "hitl-missing-binding",
    "hitl-handler-bound-match",
    "hitl-handler-registry-remap-staging-to-prod",
    "hitl-handler-rewritten-in-stored-record",
    "hitl-handler-multi-server-name-collision",
    "hitl-handler-omitted-at-execution",
    "hitl-domain-jcs-utf8-equivalent",
    "hitl-domain-cross-protocol-replay",
    "hitl-domain-untagged-jcs-replay",
    "hitl-money-minor-unit-string-match",
    "hitl-money-minor-unit-string-vs-number",
    "hitl-money-minor-unit-rounding-drift",
    "hitl-recipient-swap-amount-fixed",
)
ORIGINAL_ROW_IDS = ROW_IDS[:18]
OTHER_PROTOCOL_TAG = b"other-protocol/action-digest/v1\x00"
EARLY_ROWS_WITHOUT_PQ = {
    "hitl-unknown-digest-scheme",
    "hitl-tampered-stored-digest",
    "hitl-missing-binding",
}


class ForbiddenExpected(dict):
    """Dict that fails if the adapter reads expected."""

    def __getitem__(self, key):
        if key == "expected":
            raise AssertionError("adapter read forbidden field expected")
        return super().__getitem__(key)

    def get(self, key, default=None):
        if key == "expected":
            raise AssertionError("adapter read forbidden field expected")
        return super().get(key, default)


def load_bundle():
    with open(VECTORS_PATH, encoding="utf-8") as fh:
        return json.load(fh)


class VectorFileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = load_bundle()

    def test_schema_and_digest_profile(self):
        self.assertEqual(self.bundle["schema"], SCHEMA)
        self.assertEqual(self.bundle["digest_alg"], "sha256")
        self.assertEqual(self.bundle["canon"], "jcs-rfc8785")
        self.assertNotEqual(self.bundle["canon"], "hitl-json-v1")

    def test_thirty_rows_in_stated_order(self):
        ids = [row["id"] for row in self.bundle["rows"]]
        self.assertEqual(tuple(ids), ROW_IDS)
        self.assertEqual(len(ids), 30)
        self.assertEqual(tuple(ids[:18]), ORIGINAL_ROW_IDS)
        self.assertEqual(hitl.EXPECTED_ROWS, 30)

    def test_receipts_are_shared_and_hold_no_private_keys(self):
        blob = json.dumps(self.bundle)
        self.assertNotIn("privkey", blob)
        self.assertNotIn("pq_privkey", blob)
        receipts = self.bundle["receipts"]
        self.assertGreaterEqual(len(receipts), 1)
        used = {row["inputs"]["receipt_id"] for row in self.bundle["rows"]}
        self.assertTrue(used.issubset(set(receipts)))
        self.assertLess(len(receipts), len(self.bundle["rows"]))
        for receipt_id, receipt in receipts.items():
            self.assertEqual(receipt[0]["spec"], "botvow/0.3", receipt_id)
            self.assertEqual(receipt[0]["type"], "genesis", receipt_id)

    def test_readme_states_offline_claim_limit(self):
        with open(README_PATH, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("claim_ledger", text)
        self.assertIn("does **not** prove an atomic claim", text)
        self.assertIn("jcs-rfc8785", text)
        self.assertIn("hitl-json-v1", text)
        self.assertIn("check_not_run", text)
        self.assertIn("jcs-rfc8785-domain-v1", text)
        self.assertIn("resolved_handler", text)
        self.assertIn("langchain-hitl-42463/action-digest/v1", text)
        self.assertIn("integer minor-unit strings", text)
        self.assertIn("hitl-money-minor-unit-string-vs-number", text)
        self.assertIn("hitl-recipient-swap-amount-fixed", text)


class DigestTests(unittest.TestCase):
    def test_action_digest_is_sha256_of_jcs_tool_and_args(self):
        tool = "transfer"
        args = {"amount": 20, "recipient": "vendor"}
        expected = hitl.sha256_hex(jcs_bytes({"tool": tool, "args": args}))
        self.assertEqual(hitl.action_digest(tool, args), expected)

    def test_key_order_does_not_change_digest(self):
        a = hitl.action_digest("transfer", {"amount": 20, "recipient": "vendor"})
        b = hitl.action_digest("transfer", {"recipient": "vendor", "amount": 20})
        self.assertEqual(a, b)

    def test_integer_100_and_float_100_0_share_rfc8785_digest(self):
        a = hitl.action_digest("transfer", {"amount": 100, "recipient": "vendor"})
        b = hitl.action_digest("transfer", {"amount": 100.0, "recipient": "vendor"})
        self.assertEqual(a, b)
        self.assertEqual(jcs_bytes({"n": 100}), jcs_bytes({"n": 100.0}))


class RowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = load_bundle()
        cls.rows = {row["id"]: row for row in cls.bundle["rows"]}
        cls.receipts = cls.bundle["receipts"]
        cls.results = {
            row_id: hitl.evaluate_row(row, receipts=cls.receipts)
            for row_id, row in cls.rows.items()
        }

    def test_every_row_matches_expected(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        for row_id, row in self.rows.items():
            got = self.results[row_id]
            exp = row["expected"]
            self.assertEqual(got["schema"], SCHEMA, row_id)
            self.assertEqual(hitl.compare_row(got, exp), [], row_id)
            self.assertFalse(got["auto_retry"], row_id)

    def test_positive_unused_allows(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        got = self.results["hitl-positive-unused"]
        self.assertEqual(got["native_verdict"], "allow")
        self.assertEqual(got["disposition"], "pass")
        self.assertEqual(got["finding"], "valid")
        self.assertFalse(got["approval_spent"])
        self.assertFalse(got["re_review"])

    def test_unknown_scheme_names_hitl_json_v1(self):
        row = self.rows["hitl-unknown-digest-scheme"]
        self.assertEqual(row["inputs"]["approval"]["canon"], "hitl-json-v1")
        got = self.results["hitl-unknown-digest-scheme"]
        self.assertEqual(got["native_verdict"], "unknown_digest_scheme")
        self.assertEqual(got["finding"], "unknown_input")
        self.assertEqual(got["disposition"], "hold")

    def test_unknown_timeout_prints_basis(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        got = self.results["hitl-claimed-then-unknown-spent"]
        self.assertEqual(got["native_verdict"], "unknown")
        self.assertEqual(got["finding"], "claimed_then_unknown_spent")
        self.assertTrue(got["approval_spent"])
        self.assertEqual(got["claimed_at"], "2026-12-25T10:00:00Z")
        self.assertEqual(got["checked_at"], "2026-12-25T10:01:00Z")
        self.assertEqual(got["outcome_timeout_s"], 30)
        self.assertIn("claimed_at=2026-12-25T10:00:00Z", got["evidence"])
        self.assertIn("checked_at=2026-12-25T10:01:00Z", got["evidence"])
        self.assertIn("outcome_timeout_s=30", got["evidence"])

    def test_digest_mismatch_while_claimed_is_not_already_consumed(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        row = self.rows["hitl-digest-mismatch-not-already-consumed"]
        self.assertEqual(row["inputs"]["claim_ledger"]["hitl-a-01"]["status"], "claimed")
        got = self.results["hitl-digest-mismatch-not-already-consumed"]
        self.assertEqual(got["finding"], "approval_mismatch")
        self.assertNotEqual(got["finding"], "replayed_approval_id")
        self.assertTrue(got["re_review"])
        self.assertFalse(got["approval_spent"])

    def test_downstream_checks_stay_unknown_and_spent(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        mapping = {
            "hitl-unknown-downstream-checked-and-absent": "checked-and-absent",
            "hitl-unknown-downstream-checked-and-present": "checked-and-present",
            "hitl-unknown-downstream-could-not-check": "could-not-check",
        }
        for row_id, check in mapping.items():
            got = self.results[row_id]
            self.assertEqual(got["native_verdict"], "unknown", row_id)
            self.assertEqual(got["finding"], "claimed_then_unknown_spent", row_id)
            self.assertTrue(got["approval_spent"], row_id)
            self.assertFalse(got["auto_retry"], row_id)
            self.assertEqual(got["downstream_check"], check, row_id)

    def test_fresh_approval_after_unknown_is_unused(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        row = self.rows["hitl-fresh-approval-after-unknown"]
        ledger = row["inputs"]["claim_ledger"]
        self.assertEqual(ledger["hitl-a-01"]["status"], "dispatched")
        self.assertEqual(ledger["hitl-a-fresh"]["status"], "unused")
        self.assertEqual(row["inputs"]["approval"]["approval_id"], "hitl-a-fresh")
        got = self.results["hitl-fresh-approval-after-unknown"]
        self.assertEqual(got["finding"], "valid")
        self.assertFalse(got["approval_spent"])

    def test_receipts_bind_approval_fields(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        row = self.rows["hitl-positive-unused"]
        approval = row["inputs"]["approval"]
        receipt = self.receipts[row["inputs"]["receipt_id"]]
        verified = botvow.verify_result(receipt)
        self.assertTrue(verified["ok"], verified.get("errors"))
        self.assertEqual(verified["spec"], "botvow/0.3")
        payload = None
        for entry in receipt:
            digest = (entry.get("content") or {}).get("payload_sha256")
            if digest:
                payload = digest
        self.assertEqual(payload, hitl.binding_sha256(approval))
        for field in hitl.BINDING_FIELDS:
            self.assertIn(field, approval)


class IsolationTests(unittest.TestCase):
    def test_adapter_never_reads_expected(self):
        bundle = load_bundle()
        for row in bundle["rows"]:
            wrapped = ForbiddenExpected(copy.deepcopy(row))
            got = hitl.evaluate_row(wrapped, receipts=bundle["receipts"])
            self.assertEqual(got["id"], row["id"])

    def test_poisoned_expected_does_not_change_verdict(self):
        bundle = load_bundle()
        for row in bundle["rows"]:
            clean = hitl.evaluate_row(row, receipts=bundle["receipts"])
            poisoned = copy.deepcopy(row)
            poisoned["expected"] = {
                "native_verdict": "allow",
                "disposition": "pass",
                "finding": "valid",
                "approval_spent": False,
                "auto_retry": True,
                "re_review": False,
            }
            self.assertEqual(
                hitl.evaluate_row(poisoned, receipts=bundle["receipts"]),
                clean,
                row["id"],
            )


class MldsaUnavailableTests(unittest.TestCase):
    def test_hybrid_receipt_is_hold_not_invalid_without_mldsa(self):
        bundle = load_bundle()
        row = next(r for r in bundle["rows"] if r["id"] == "hitl-positive-unused")
        with patch.object(hitl, "mldsa_available", return_value=False):
            got = hitl.evaluate_row(row, receipts=bundle["receipts"])
        self.assertEqual(got["finding"], "check_not_run")
        self.assertEqual(got["disposition"], "hold")
        self.assertEqual(got["native_verdict"], "check_not_run")
        self.assertNotEqual(got["finding"], "tampered_approval_record")
        self.assertNotEqual(got["native_verdict"], "approval_record_invalid")

    def test_early_rows_still_grade_without_mldsa(self):
        bundle = load_bundle()
        receipts = bundle["receipts"]
        with patch.object(hitl, "mldsa_available", return_value=False):
            for row in bundle["rows"]:
                if row["id"] not in EARLY_ROWS_WITHOUT_PQ:
                    continue
                got = hitl.evaluate_row(row, receipts=receipts)
                self.assertEqual(hitl.compare_row(got, row["expected"]), [], row["id"])


class CliTests(unittest.TestCase):
    def test_cli_table_exits_zero_when_mldsa_available(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        from io import StringIO
        buf = StringIO()
        with patch("sys.stdout", buf):
            rc = hitl.main(["--table"])
        self.assertEqual(rc, 0)
        table = buf.getvalue()
        self.assertIn("# schema: langchain-hitl-42463/0.1", table)
        self.assertIn("# passed: 30/30", table)
        self.assertIn("hitl-claimed-then-unknown-spent", table)
        self.assertIn("claimed_at", table.splitlines()[1])
        for row_id in ROW_IDS:
            self.assertIn(row_id, table)


class HandlerBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = load_bundle()
        cls.rows = {row["id"]: row for row in cls.bundle["rows"]}
        cls.receipts = cls.bundle["receipts"]

    def evaluate(self, row_id):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        return hitl.evaluate_row(self.rows[row_id], receipts=self.receipts)

    def test_original_rows_keep_legacy_profile(self):
        for row_id in ORIGINAL_ROW_IDS:
            approval = self.rows[row_id]["inputs"]["approval"]
            self.assertNotEqual(approval["canon"], hitl.CANON_DOMAIN, row_id)
            self.assertNotIn("resolved_handler", approval, row_id)
            self.assertNotIn("resolved_handler", hitl.binding_object(approval), row_id)

    def test_domain_binding_covers_resolved_handler(self):
        approval = self.rows["hitl-handler-bound-match"]["inputs"]["approval"]
        binding = hitl.binding_object(approval)
        self.assertEqual(binding["resolved_handler"], approval["resolved_handler"])
        moved = copy.deepcopy(approval)
        moved["resolved_handler"] = "mcp://prod.example/tools/transfer#write"
        self.assertNotEqual(hitl.binding_sha256(moved), hitl.binding_sha256(approval))
        if botvow.has_mldsa():
            receipt = self.receipts[self.rows["hitl-handler-bound-match"]["inputs"]["receipt_id"]]
            payload = hitl._receipt_payload_sha256(receipt)
            self.assertEqual(payload, hitl.binding_sha256(approval))

    def test_bound_handler_match_allows(self):
        got = self.evaluate("hitl-handler-bound-match")
        self.assertEqual(got["native_verdict"], "allow")
        self.assertIn("approval.resolved_handler=mcp://staging.example/tools/transfer#read-only", got["evidence"])

    def test_registry_remap_staging_to_production_is_mismatch(self):
        row = self.rows["hitl-handler-registry-remap-staging-to-prod"]
        approval = row["inputs"]["approval"]
        pending = row["inputs"]["pending_call"]
        self.assertEqual(pending["tool"], approval["tool"])
        self.assertEqual(pending["args"], approval["args"])
        self.assertNotEqual(pending["resolved_handler"], approval["resolved_handler"])
        got = self.evaluate(row["id"])
        self.assertEqual(got["native_verdict"], "approval_mismatch")
        self.assertTrue(got["re_review"])
        self.assertFalse(got["approval_spent"])

    def test_multi_server_name_collision_is_mismatch(self):
        row = self.rows["hitl-handler-multi-server-name-collision"]
        self.assertEqual(row["inputs"]["approval"]["resolved_handler"], "mcp://server-a.example/tools/transfer")
        self.assertEqual(row["inputs"]["pending_call"]["resolved_handler"], "mcp://server-b.example/tools/transfer")
        got = self.evaluate(row["id"])
        self.assertEqual(got["finding"], "approval_mismatch")

    def test_handler_omitted_at_execution_is_mismatch(self):
        row = self.rows["hitl-handler-omitted-at-execution"]
        self.assertNotIn("resolved_handler", row["inputs"]["pending_call"])
        got = self.evaluate(row["id"])
        self.assertEqual(got["finding"], "approval_mismatch")

    def test_handler_rewritten_in_stored_record_is_invalid(self):
        row = self.rows["hitl-handler-rewritten-in-stored-record"]
        approval = row["inputs"]["approval"]
        self.assertEqual(approval["resolved_handler"], "mcp://prod.example/tools/transfer#write")
        self.assertEqual(
            approval["action_digest"],
            hitl.action_digest_domain(approval["tool"], approval["args"], approval["resolved_handler"]),
        )
        got = self.evaluate(row["id"])
        self.assertEqual(got["native_verdict"], "approval_record_invalid")
        self.assertIn("binding_sha256=", got["evidence"])

    def test_domain_profile_without_stored_handler_is_missing_binding(self):
        row = copy.deepcopy(self.rows["hitl-handler-bound-match"])
        del row["inputs"]["approval"]["resolved_handler"]
        got = hitl.evaluate_row(row, receipts=self.receipts)
        self.assertEqual(got["finding"], "missing_binding")
        self.assertIn("resolved_handler", got["evidence"])


NODE_DOMAIN_DIGEST = r"""
import { createHash } from "node:crypto";
let input = "";
process.stdin.on("data", (c) => (input += c));
process.stdin.on("end", () => {
  const { tag, obj } = JSON.parse(input);
  const cmp = (a, b) => {
    const x = [], y = [];
    for (let i = 0; i < a.length; i++) x.push(a.charCodeAt(i));
    for (let i = 0; i < b.length; i++) y.push(b.charCodeAt(i));
    for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i] - y[i];
    return x.length - y.length;
  };
  const jcs = (v) => {
    if (v === null || typeof v !== "object") return JSON.stringify(v);
    if (Array.isArray(v)) return "[" + v.map(jcs).join(",") + "]";
    return "{" + Object.keys(v).sort(cmp).map((k) => JSON.stringify(k) + ":" + jcs(v[k])).join(",") + "}";
  };
  const bytes = Buffer.concat([Buffer.from(tag, "ascii"), Buffer.from([0]), Buffer.from(jcs(obj), "utf8")]);
  process.stdout.write(JSON.stringify({ jcs: jcs(obj), hex: bytes.toString("hex"), sha256: createHash("sha256").update(bytes).digest("hex") }));
});
"""

GO_DOMAIN_DIGEST = r"""
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"unicode/utf16"
)

func cmpUTF16(a, b string) int {
	x := utf16.Encode([]rune(a))
	y := utf16.Encode([]rune(b))
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] != y[i] {
			if x[i] < y[i] {
				return -1
			}
			return 1
		}
	}
	return len(x) - len(y)
}

func encodeString(s string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return string(bytes.TrimRight(buf.Bytes(), "\n"))
}

func jcs(v interface{}) string {
	switch t := v.(type) {
	case nil:
		return "null"
	case bool:
		if t {
			return "true"
		}
		return "false"
	case float64:
		b, _ := json.Marshal(t)
		return string(b)
	case string:
		return encodeString(t)
	case []interface{}:
		parts := make([]string, len(t))
		for i, item := range t {
			parts[i] = jcs(item)
		}
		return "[" + join(parts) + "]"
	case map[string]interface{}:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return cmpUTF16(keys[i], keys[j]) < 0 })
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = encodeString(k) + ":" + jcs(t[k])
		}
		return "{" + join(parts) + "}"
	}
	panic("unsupported")
}

func join(parts []string) string {
	var buf bytes.Buffer
	for i, p := range parts {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.WriteString(p)
	}
	return buf.String()
}

func main() {
	raw, _ := io.ReadAll(os.Stdin)
	var in struct {
		Tag string      `json:"tag"`
		Obj interface{} `json:"obj"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	_ = dec.Decode(&in)
	var obj interface{}
	dec2 := json.NewDecoder(bytes.NewReader(raw))
	_ = dec2.Decode(&obj)
	obj = obj.(map[string]interface{})["obj"]
	canonical := jcs(obj)
	data := append([]byte(in.Tag), 0)
	data = append(data, []byte(canonical)...)
	sum := sha256.Sum256(data)
	out, _ := json.Marshal(map[string]string{"jcs": canonical, "hex": hex.EncodeToString(data), "sha256": hex.EncodeToString(sum[:])})
	os.Stdout.Write(out)
	fmt.Fprint(os.Stdout, "")
}
"""


class DomainSeparationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = load_bundle()
        cls.rows = {row["id"]: row for row in cls.bundle["rows"]}
        cls.receipts = cls.bundle["receipts"]
        pending = cls.rows["hitl-domain-jcs-utf8-equivalent"]["inputs"]["pending_call"]
        cls.tool = pending["tool"]
        cls.args = pending["args"]
        cls.handler = pending["resolved_handler"]
        cls.obj = hitl.domain_action_object(cls.tool, cls.args, cls.handler)

    def test_domain_tag_matches_core_kid_tag_layout(self):
        self.assertEqual(hitl.DOMAIN_TAG, b"langchain-hitl-42463/action-digest/v1\x00")
        self.assertTrue(botvow.KID_V2_TAG.endswith(b"\x00"))
        data = hitl.domain_separated_bytes(self.tool, self.args, self.handler)
        self.assertTrue(data.startswith(hitl.DOMAIN_TAG))
        self.assertEqual(data[len(hitl.DOMAIN_TAG):], jcs_bytes(self.obj))
        self.assertEqual(
            hitl.action_digest_domain(self.tool, self.args, self.handler),
            hashlib.sha256(hitl.DOMAIN_TAG + jcs_bytes(self.obj)).hexdigest(),
        )

    def test_domain_positive_row_covers_reorder_number_and_utf8(self):
        row = self.rows["hitl-domain-jcs-utf8-equivalent"]
        approval = row["inputs"]["approval"]
        pending = row["inputs"]["pending_call"]
        self.assertEqual(approval["canon"], hitl.CANON_DOMAIN)
        self.assertNotEqual(list(approval["args"]), list(pending["args"]))
        self.assertIsInstance(approval["args"]["amount"], int)
        self.assertIsInstance(pending["args"]["amount"], float)
        self.assertFalse(jcs_bytes(self.obj).isascii())
        self.assertEqual(approval["action_digest"], pending["action_digest"])
        if botvow.has_mldsa():
            got = hitl.evaluate_row(row, receipts=self.receipts)
            self.assertEqual(got["native_verdict"], "allow")

    def test_cross_protocol_and_untagged_digests_differ(self):
        good = hitl.action_digest_domain(self.tool, self.args, self.handler)
        cross = hashlib.sha256(hitl.domain_separated_bytes(self.tool, self.args, self.handler, OTHER_PROTOCOL_TAG)).hexdigest()
        bare = hashlib.sha256(jcs_bytes(self.obj)).hexdigest()
        self.assertEqual(self.rows["hitl-domain-cross-protocol-replay"]["inputs"]["pending_call"]["action_digest"], cross)
        self.assertEqual(self.rows["hitl-domain-untagged-jcs-replay"]["inputs"]["pending_call"]["action_digest"], bare)
        self.assertEqual(len({good, cross, bare}), 3)
        if botvow.has_mldsa():
            for row_id in ("hitl-domain-cross-protocol-replay", "hitl-domain-untagged-jcs-replay"):
                got = hitl.evaluate_row(self.rows[row_id], receipts=self.receipts)
                self.assertEqual(got["native_verdict"], "approval_mismatch", row_id)
                self.assertIn("presented_action_digest=", got["evidence"])

    def _payload(self):
        return json.dumps({"tag": hitl.DOMAIN_TAG[:-1].decode("ascii"), "obj": self.obj}, ensure_ascii=False)

    def _expected(self):
        data = hitl.domain_separated_bytes(self.tool, self.args, self.handler)
        return {"jcs": jcs_bytes(self.obj).decode("utf-8"), "hex": data.hex(),
                "sha256": hitl.action_digest_domain(self.tool, self.args, self.handler)}

    def test_node_reproduces_domain_tagged_bytes(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node unavailable")
        proc = subprocess.run([node, "--input-type=module", "-e", NODE_DOMAIN_DIGEST],
                              input=self._payload(), capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout), self._expected())

    def test_go_reproduces_domain_tagged_bytes(self):
        go = shutil.which("go")
        if not go:
            self.skipTest("go unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "main.go"), "w", encoding="utf-8") as fh:
                fh.write(GO_DOMAIN_DIGEST)
            with open(os.path.join(tmp, "go.mod"), "w", encoding="utf-8") as fh:
                fh.write("module hitldomain\n\ngo 1.21\n")
            env = dict(os.environ, GOFLAGS="-mod=mod", GOPROXY="off")
            proc = subprocess.run([go, "run", "."], cwd=tmp, input=self._payload(), capture_output=True,
                                  text=True, encoding="utf-8", timeout=180, env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout), self._expected())


MONEY_ROW_IDS = ROW_IDS[26:]
HANDLER_REMAP_ROW_IDS = (
    "hitl-handler-registry-remap-staging-to-prod",
    "hitl-handler-multi-server-name-collision",
    "hitl-handler-omitted-at-execution",
)


class MinorUnitMoneyTests(unittest.TestCase):
    """Monetary amounts bound as integer minor-unit strings (canon jcs-rfc8785-domain-v1)."""

    @classmethod
    def setUpClass(cls):
        cls.bundle = load_bundle()
        cls.rows = {row["id"]: row for row in cls.bundle["rows"]}
        cls.receipts = cls.bundle["receipts"]
        cls.results = {
            row["id"]: hitl.evaluate_row(row, receipts=cls.receipts)
            for row in cls.bundle["rows"]
        }

    def evaluate(self, row_id):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        return self.results[row_id]

    def test_money_rows_use_domain_profile_and_explicit_handler(self):
        for row_id in MONEY_ROW_IDS:
            row = self.rows[row_id]
            approval = row["inputs"]["approval"]
            pending = row["inputs"]["pending_call"]
            self.assertEqual(approval["canon"], hitl.CANON_DOMAIN, row_id)
            self.assertEqual(approval["resolved_handler"], pending["resolved_handler"], row_id)
            self.assertEqual(approval["args"]["amount_minor"], "10000", row_id)
            self.assertIsInstance(approval["args"]["amount_minor"], str, row_id)
            self.assertEqual(approval["args"]["currency"], "USD", row_id)
            self.assertEqual(row["inputs"]["receipt_id"], "rcpt-money-minor-units", row_id)
            self.assertEqual(
                approval["action_digest"],
                hitl.action_digest_domain(approval["tool"], approval["args"], approval["resolved_handler"]),
                row_id,
            )
        if botvow.has_mldsa():
            approval = self.rows[MONEY_ROW_IDS[0]]["inputs"]["approval"]
            receipt = self.receipts["rcpt-money-minor-units"]
            self.assertEqual(hitl._receipt_payload_sha256(receipt), hitl.binding_sha256(approval))

    def test_minor_unit_string_match_allows(self):
        row = self.rows["hitl-money-minor-unit-string-match"]
        pending_amount = row["inputs"]["pending_call"]["args"]["amount_minor"]
        self.assertEqual(pending_amount, "10000")
        self.assertIsInstance(pending_amount, str)
        got = self.evaluate(row["id"])
        self.assertEqual(got["native_verdict"], "allow")
        self.assertEqual(got["disposition"], "pass")
        self.assertFalse(got["approval_spent"])

    def test_string_vs_numeric_amount_is_mismatch_and_unspent(self):
        row = self.rows["hitl-money-minor-unit-string-vs-number"]
        pending_amount = row["inputs"]["pending_call"]["args"]["amount_minor"]
        self.assertEqual(pending_amount, 10000)
        self.assertIsInstance(pending_amount, int)
        self.assertNotIsInstance(pending_amount, bool)
        got = self.evaluate(row["id"])
        self.assertEqual(got["native_verdict"], "approval_mismatch")
        self.assertEqual(got["disposition"], "hold")
        self.assertTrue(got["re_review"])
        self.assertFalse(got["approval_spent"])
        self.assertIn("ledger.status=unused", got["evidence"])

    def test_one_minor_unit_drift_is_mismatch_and_unspent(self):
        row = self.rows["hitl-money-minor-unit-rounding-drift"]
        pending_amount = row["inputs"]["pending_call"]["args"]["amount_minor"]
        self.assertEqual(pending_amount, "10001")
        self.assertIsInstance(pending_amount, str)
        got = self.evaluate(row["id"])
        self.assertEqual(got["native_verdict"], "approval_mismatch")
        self.assertEqual(got["disposition"], "hold")
        self.assertTrue(got["re_review"])
        self.assertFalse(got["approval_spent"])
        self.assertIn("ledger.status=unused", got["evidence"])

    def test_recipient_swap_with_amount_fixed_is_mismatch_and_unspent(self):
        row = self.rows["hitl-recipient-swap-amount-fixed"]
        approval_args = row["inputs"]["approval"]["args"]
        pending_args = row["inputs"]["pending_call"]["args"]
        self.assertEqual(pending_args["amount_minor"], approval_args["amount_minor"])
        self.assertEqual(type(pending_args["amount_minor"]), type(approval_args["amount_minor"]))
        self.assertEqual(pending_args["amount_minor"], "10000")
        self.assertIsInstance(pending_args["amount_minor"], str)
        self.assertEqual(approval_args["recipient"], "vendor")
        self.assertEqual(pending_args["recipient"], "attacker")
        self.assertNotEqual(pending_args["recipient"], approval_args["recipient"])
        self.assertEqual(pending_args["currency"], approval_args["currency"])
        approval_digest = hitl.action_digest_domain(
            row["inputs"]["approval"]["tool"],
            approval_args,
            row["inputs"]["approval"]["resolved_handler"],
        )
        pending_digest = hitl.action_digest_domain(
            row["inputs"]["pending_call"]["tool"],
            pending_args,
            row["inputs"]["pending_call"]["resolved_handler"],
        )
        self.assertEqual(row["inputs"]["approval"]["action_digest"], approval_digest)
        self.assertNotEqual(pending_digest, approval_digest)
        got = self.evaluate(row["id"])
        self.assertEqual(got["native_verdict"], "approval_mismatch")
        self.assertEqual(got["disposition"], "hold")
        self.assertTrue(got["re_review"])
        self.assertFalse(got["approval_spent"])
        self.assertIn("ledger.status=unused", got["evidence"])

    def test_other_amount_drift_forms_are_not_forgiven(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        base = self.rows["hitl-money-minor-unit-string-match"]
        for value in ("100.00", "10000.0", "010000", 10000.0):
            row = copy.deepcopy(base)
            row["inputs"]["pending_call"]["args"]["amount_minor"] = value
            got = hitl.evaluate_row(row, receipts=self.receipts)
            self.assertEqual(got["native_verdict"], "approval_mismatch", repr(value))
            self.assertFalse(got["approval_spent"], repr(value))

    def test_counts_100_vs_100_0_stay_equal_under_rfc8785(self):
        # The number rows test RFC 8785 number canonicalization for counts / generic JSON numbers.
        self.assertEqual(jcs_bytes({"amount": 100}), jcs_bytes({"amount": 100.0}))
        self.assertNotEqual(jcs_bytes({"amount_minor": "10000"}), jcs_bytes({"amount_minor": 10000}))
        for row_id in ("hitl-number-100-vs-100.0", "hitl-domain-jcs-utf8-equivalent"):
            self.assertEqual(self.rows[row_id]["expected"]["native_verdict"], "allow", row_id)

    def test_every_mismatch_refusal_keeps_approval_unspent(self):
        if not botvow.has_mldsa():
            self.skipTest("ML-DSA-87 unavailable")
        mismatch_ids = [
            row_id for row_id, got in self.results.items()
            if got["native_verdict"] == "approval_mismatch"
        ]
        for row_id in HANDLER_REMAP_ROW_IDS + MONEY_ROW_IDS[1:]:
            self.assertIn(row_id, mismatch_ids)
        self.assertGreaterEqual(len(mismatch_ids), 11)
        for row_id in mismatch_ids:
            got = self.results[row_id]
            self.assertEqual(got["disposition"], "hold", row_id)
            self.assertTrue(got["re_review"], row_id)
            self.assertIs(got["approval_spent"], False, row_id)
            self.assertIs(self.rows[row_id]["expected"]["approval_spent"], False, row_id)

    def test_handler_remap_refusals_keep_approval_unspent(self):
        for row_id in HANDLER_REMAP_ROW_IDS:
            got = self.evaluate(row_id)
            self.assertEqual(got["native_verdict"], "approval_mismatch", row_id)
            self.assertIs(got["approval_spent"], False, row_id)

    def test_unknown_digest_scheme_holds_unspent(self):
        got = self.results["hitl-unknown-digest-scheme"]
        self.assertEqual(self.rows["hitl-unknown-digest-scheme"]["inputs"]["approval"]["canon"], "hitl-json-v1")
        self.assertEqual(got["native_verdict"], "unknown_digest_scheme")
        self.assertEqual(got["disposition"], "hold")
        self.assertIs(got["approval_spent"], False)


if __name__ == "__main__":
    unittest.main()
