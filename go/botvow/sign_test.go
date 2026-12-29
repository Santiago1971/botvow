// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package botvow

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSealV01AndV03Verify(t *testing.T) {
	payload := sha256Hex([]byte("fictional payload"))
	a01, err := GenerateKeyPair01("Go Demo Bot A (fictional)")
	if err != nil {
		t.Fatal(err)
	}
	b01, err := GenerateKeyPair01("Go Demo Bot B (fictional)")
	if err != nil {
		t.Fatal(err)
	}
	receipt01, err := Seal([]*KeyPair{a01, b01}, ReceiptOptions{
		PayloadSHA256: payload,
		Summary:       "Go Demo Bot A delivered a fictional payload to Go Demo Bot B.",
		Spec:          specV1,
		Timestamp:     "2026-12-29T12:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	raw01, _ := json.Marshal(receipt01)
	got, err := VerifyChain(raw01)
	if err != nil {
		t.Fatal(err)
	}
	if !got.OK {
		t.Fatalf("botvow/0.1 receipt rejected: %v", got.Errors)
	}

	a03, err := GenerateKeyPair03("Go Hybrid Bot A (fictional)")
	if err != nil {
		t.Fatal(err)
	}
	b03, err := GenerateKeyPair03("Go Hybrid Bot B (fictional)")
	if err != nil {
		t.Fatal(err)
	}
	receipt03, err := CreateSealedReceipt([]*KeyPair{a03, b03}, ReceiptOptions{
		PayloadSHA256: payload,
		Summary:       "Go Hybrid Bot A delivered a fictional payload to Go Hybrid Bot B.",
		Spec:          specV3,
		Timestamp:     "2026-12-29T12:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	raw03, _ := json.Marshal(receipt03)
	got, err = VerifyChain(raw03)
	if err != nil {
		t.Fatal(err)
	}
	if !got.OK {
		t.Fatalf("botvow/0.3 receipt rejected: %v", got.Errors)
	}

	tampered := append([]byte(nil), raw03...)
	for i := range tampered {
		if tampered[i] == 'G' {
			tampered[i] = 'H'
			break
		}
	}
	bad, err := VerifyChain(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if bad.OK {
		t.Fatal("tampered botvow/0.3 receipt verified")
	}
}

func TestWriteAndLoadKeyFiles(t *testing.T) {
	dir := t.TempDir()
	k, err := GenerateParty("Keyfile Demo Bot (fictional)", true, "agent", "bot")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "demo.key.json")
	if _, err := WriteKeyFiles(k, path); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadKeyFile(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Kid != k.Kid {
		t.Fatalf("kid mismatch")
	}
	pub, err := LoadKeyFile(filepath.Join(dir, "demo.pub.json"), false)
	if err != nil {
		t.Fatal(err)
	}
	if pub.Kid != k.Kid {
		t.Fatalf("pub kid mismatch")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}
