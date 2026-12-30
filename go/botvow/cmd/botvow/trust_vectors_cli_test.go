// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCLITrustStoreVectorsJSON(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "tests", "trust_store_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Receipts map[string]json.RawMessage `json:"receipts"`
		Cases    []struct {
			ID         string          `json:"id"`
			Receipt    string          `json:"receipt"`
			TrustStore json.RawMessage `json:"trust_store"`
			Expect     string          `json:"expect"`
			Error      string          `json:"error"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, testCase := range vectors.Cases {
		receiptPath := filepath.Join(dir, testCase.ID+".json")
		storePath := filepath.Join(dir, testCase.ID+".trust.json")
		if err := os.WriteFile(receiptPath, vectors.Receipts[testCase.Receipt], 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(storePath, testCase.TrustStore, 0o644); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := capture(t, []string{"verify", receiptPath, "--trusted-keys", storePath, "--json"})
		var payload map[string]any
		if err := json.Unmarshal([]byte(out), &payload); err != nil {
			t.Fatalf("%s json: %v stdout=%s stderr=%s", testCase.ID, err, out, errOut)
		}
		if testCase.Expect == "pass" {
			if code != 0 || payload["ok"] != true {
				t.Fatalf("%s expected pass, code=%d payload=%v stderr=%s", testCase.ID, code, payload, errOut)
			}
			continue
		}
		if code == 0 || payload["ok"] != false || payload["error"] != testCase.Error {
			t.Fatalf("%s expected %s, code=%d payload=%v stderr=%s", testCase.ID, testCase.Error, code, payload, errOut)
		}
		chainCode, chainOut, chainErr := capture(t, []string{"chain", receiptPath, "--trusted-keys", storePath, "--json"})
		var chainPayload map[string]any
		if err := json.Unmarshal([]byte(chainOut), &chainPayload); err != nil {
			t.Fatalf("%s chain json: %v stdout=%s stderr=%s", testCase.ID, err, chainOut, chainErr)
		}
		if chainCode == 0 || chainPayload["error"] != testCase.Error {
			t.Fatalf("%s chain expected %s, code=%d payload=%v", testCase.ID, testCase.Error, chainCode, chainPayload)
		}
	}
}
