// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package botvow

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClassifySampleReasons(t *testing.T) {
	samples := []struct {
		reason string
		code   string
	}{
		{"entry 2 (agreement): prev_hash does not match hash of entry 1 (broken chain)", "BV-CHAIN-HASH"},
		{"entry 2 (agreement): entry_hash does not match content (entry was modified)", "BV-ENTRY-HASH"},
		{"amount_minor 6000 is greater than max_amount_minor 5000", "BV-MANDATE-OVER-LIMIT"},
		{"malformed JSON", "BV-JSON"},
		{"empty log", "BV-EMPTY"},
		{"receipt 1: empty log", "BV-EMPTY"},
		{"untrusted_key", "BV-TRUST-UNKNOWN-KEY"},
	}
	for _, sample := range samples {
		if got := Classify(sample.reason); got != sample.code {
			t.Fatalf("Classify(%q)=%s want %s", sample.reason, got, sample.code)
		}
		line := FormatError(sample.reason)
		if !strings.Contains(line, sample.reason) {
			t.Fatalf("formatted line lost original reason: %s", line)
		}
		if !strings.Contains(line, "["+sample.code+"]") {
			t.Fatalf("formatted line missing code: %s", line)
		}
		if !strings.Contains(line, "Hint:") {
			t.Fatalf("formatted line missing hint: %s", line)
		}
		if !strings.Contains(line, "https://github.com/Santiago1971/botvow/blob/main/docs/errors.md#") {
			t.Fatalf("formatted line missing absolute docs link: %s", line)
		}
	}
}

func TestErrorCodesMatchEmbeddedTable(t *testing.T) {
	raw, err := os.ReadFile("errors.json")
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Codes map[string]any `json:"codes"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	got := ErrorCodes()
	if len(got) != len(table.Codes) {
		t.Fatalf("ErrorCodes %d want %d", len(got), len(table.Codes))
	}
	for _, code := range got {
		if _, ok := table.Codes[code]; !ok {
			t.Fatalf("unexpected code %s", code)
		}
	}
}

func TestRejectedVectorsHavePrimaryCodes(t *testing.T) {
	root := filepath.Join("..", "..", "conformance")
	raw, err := os.ReadFile(filepath.Join(root, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var man manifest
	if err := json.Unmarshal(raw, &man); err != nil {
		t.Fatal(err)
	}
	if len(man.Vectors) != 38 {
		t.Fatalf("expected 38 vectors, got %d", len(man.Vectors))
	}
	rejected := 0
	for _, vec := range man.Vectors {
		ok, errors := runVector(t, root, vec)
		expectPass := vec.Expect == "pass"
		if ok != expectPass {
			t.Fatalf("%s outcome mismatch: got ok=%v expect=%s errors=%v", vec.ID, ok, vec.Expect, errors)
		}
		if expectPass {
			continue
		}
		rejected++
		code := PrimaryCode(errors)
		if code == "" || code == "BV-REJECTED" {
			t.Fatalf("%s primary code %q errors=%v", vec.ID, code, errors)
		}
		if !strings.Contains(FormatError(errors[0]), errors[0]) {
			t.Fatalf("%s formatted error lost original reason", vec.ID)
		}
	}
	if rejected < 20 {
		t.Fatalf("expected many rejected vectors, got %d", rejected)
	}
}
