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

func TestPublicKeyFingerprintEd25519(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	fp, err := PublicKeyFingerprint(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(fp, "sha256:") || len(fp) != 7+64 {
		t.Fatalf("fingerprint %q", fp)
	}
}

func TestTrustStoreDirectoryAndUntrustedKey(t *testing.T) {
	dir := t.TempDir()
	a, err := GenerateKeyPair01("Trust Bot A (fictional)")
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateKeyPair01("Trust Bot B (fictional)")
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := Seal([]*KeyPair{a, b}, ReceiptOptions{
		PayloadSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Summary:       "Trust Bot A delivered a fictional payload to Trust Bot B.",
		Spec:          "botvow/0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := WriteKeyFiles(a, filepath.Join(dir, "a.key.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteKeyFiles(b, filepath.Join(dir, "b.key.json")); err != nil {
		t.Fatal(err)
	}
	store, err := LoadTrustStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := VerifyWithTrustStore(raw, store)
	if err != nil {
		t.Fatal(err)
	}
	if !ok.OK {
		t.Fatalf("expected trusted verify, errors %v", ok.Errors)
	}

	other := t.TempDir()
	c, err := GenerateKeyPair01("Other Bot (fictional)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := WriteKeyFiles(c, filepath.Join(other, "c.key.json")); err != nil {
		t.Fatal(err)
	}
	untrusted, err := LoadTrustStore(other)
	if err != nil {
		t.Fatal(err)
	}
	bad, err := VerifyWithTrustStore(raw, untrusted)
	if err != nil {
		t.Fatal(err)
	}
	if bad.OK {
		t.Fatal("expected untrusted_key failure")
	}
	if !ReceiptHasUntrustedKey(bad.Errors) {
		t.Fatalf("errors %v", bad.Errors)
	}

	receiptPath := filepath.Join(dir, "receipt.json")
	if err := os.WriteFile(receiptPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	report := AuditChainWithTrustStore([]string{receiptPath}, nil, untrusted)
	if report.OK || report.Error != UntrustedKey {
		t.Fatalf("chain report %+v", report)
	}
}
