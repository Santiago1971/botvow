// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package botvow

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestAuditSingleValidReceipt(t *testing.T) {
	path := filepath.Join("..", "..", "examples", "bot2bot-log.json")
	report, err := VerifyChainFiles([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	if !report.OK {
		t.Fatalf("expected CHAIN OK: %v", report.Errors)
	}
	if report.Count != 1 {
		t.Fatalf("count %d", report.Count)
	}
}

func TestInspectValidAndTampered(t *testing.T) {
	okPath := filepath.Join("..", "..", "examples", "bot2bot-log.json")
	report, err := InspectFile(okPath)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Valid || report.Status != "VERIFY OK" {
		t.Fatalf("inspect valid: %+v", report)
	}
	if report.Entries != 5 {
		t.Fatalf("entries %d", report.Entries)
	}
	badPath := filepath.Join("..", "..", "examples", "bot2bot-log-tampered.json")
	bad, err := InspectFile(badPath)
	if err != nil {
		t.Fatal(err)
	}
	if bad.Valid || bad.Status != "REJECTED" {
		t.Fatalf("inspect tampered: %+v", bad)
	}
}

func TestAuditMissingLinkAndTamper(t *testing.T) {
	dir := t.TempDir()
	payload := sha256Hex([]byte("chain payload"))
	a, err := GenerateKeyPair01("Chain Bot A (fictional)")
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateKeyPair01("Chain Bot B (fictional)")
	if err != nil {
		t.Fatal(err)
	}
	first, err := Seal([]*KeyPair{a, b}, ReceiptOptions{
		PayloadSHA256: payload,
		Summary:       "First fictional delivery.",
		Timestamp:     "2026-12-29T12:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	head := first[len(first)-1]["entry_hash"].(string)
	second, err := Seal([]*KeyPair{a, b}, ReceiptOptions{
		PayloadSHA256: payload,
		Summary:       "Second fictional delivery. previous head " + head + ".",
		Timestamp:     "2026-12-29T12:01:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	p1 := filepath.Join(dir, "one.json")
	p2 := filepath.Join(dir, "two.json")
	write := func(path string, receipt []map[string]any) {
		raw, _ := json.MarshalIndent(receipt, "", "  ")
		if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(p1, first)
	write(p2, second)
	ok, err := VerifyChainFiles([]string{p1, p2})
	if err != nil {
		t.Fatal(err)
	}
	if !ok.OK {
		t.Fatalf("linked chain failed: %v", ok.Errors)
	}
	missing, err := VerifyChainFiles([]string{p2})
	if err != nil {
		t.Fatal(err)
	}
	if missing.OK {
		t.Fatal("missing parent should fail")
	}

	second[2]["content"].(map[string]any)["summary"] = "tampered"
	write(p2, second)
	tampered, err := VerifyChainFiles([]string{p1, p2})
	if err != nil {
		t.Fatal(err)
	}
	if tampered.OK {
		t.Fatal("tampered receipt should fail chain audit")
	}
}
