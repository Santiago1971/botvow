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

type trustVectorFile struct {
	Receipts map[string]json.RawMessage `json:"receipts"`
	Cases    []trustVectorCase          `json:"cases"`
}

type trustVectorCase struct {
	ID         string          `json:"id"`
	Receipt    string          `json:"receipt"`
	TrustStore json.RawMessage `json:"trust_store"`
	Expect     string          `json:"expect"`
	Error      string          `json:"error"`
}

func TestTrustStoreVectorsParity(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "trust_store_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "privkey") || strings.Contains(string(raw), "pq_privkey") {
		t.Fatal("trust_store_vectors.json must not contain private keys")
	}
	var vectors trustVectorFile
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Cases) < 9 {
		t.Fatalf("expected at least 9 cases, got %d", len(vectors.Cases))
	}
	for _, testCase := range vectors.Cases {
		receipt, ok := vectors.Receipts[testCase.Receipt]
		if !ok {
			t.Fatalf("missing receipt %s", testCase.Receipt)
		}
		dir := t.TempDir()
		storePath := filepath.Join(dir, "trust.json")
		if err := os.WriteFile(storePath, testCase.TrustStore, 0o644); err != nil {
			t.Fatal(err)
		}
		store, err := LoadTrustStore(storePath)
		if err != nil {
			t.Fatalf("%s load: %v", testCase.ID, err)
		}
		result, err := VerifyWithTrustStore(receipt, store)
		if err != nil {
			t.Fatalf("%s verify: %v", testCase.ID, err)
		}
		receiptPath := filepath.Join(dir, "receipt.json")
		if err := os.WriteFile(receiptPath, receipt, 0o644); err != nil {
			t.Fatal(err)
		}
		report := AuditChainWithTrustStore([]string{receiptPath}, nil, store)
		if testCase.Expect == "pass" {
			if !result.OK {
				t.Fatalf("%s expected pass, errors %v", testCase.ID, result.Errors)
			}
			if !report.OK {
				t.Fatalf("%s chain expected pass, errors %v", testCase.ID, report.Errors)
			}
			continue
		}
		if result.OK {
			t.Fatalf("%s expected fail %s", testCase.ID, testCase.Error)
		}
		if got := ReceiptTrustError(result.Errors); got != testCase.Error {
			t.Fatalf("%s error %q want %q (%v)", testCase.ID, got, testCase.Error, result.Errors)
		}
		if report.OK || report.Error != testCase.Error {
			t.Fatalf("%s chain error %q want %q (%v)", testCase.ID, report.Error, testCase.Error, report.Errors)
		}
	}
}

func TestTrustStoreUnparseableTimestampFailsOnLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.json")
	body := []byte(`{"trusted_keys":[{"fingerprint":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","revoked_at":"not-a-timestamp"}]}`)
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTrustStore(path); err == nil {
		t.Fatal("expected unparseable revoked_at to fail on load")
	}
}
