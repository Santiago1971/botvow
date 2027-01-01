// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package botvow

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

type jcsKit struct {
	Valid  []jcsVector `json:"valid"`
	Reject []jcsVector `json:"reject"`
}

type jcsVector struct {
	ID        string `json:"id"`
	JSON      string `json:"json"`
	Canonical string `json:"canonical"`
	SHA256    string `json:"sha256"`
	Reason    string `json:"reason"`
}

func loadJCSKit(t *testing.T) jcsKit {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "jcs_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var kit jcsKit
	if err := json.Unmarshal(raw, &kit); err != nil {
		t.Fatal(err)
	}
	return kit
}

func TestJCSVectors(t *testing.T) {
	kit := loadJCSKit(t)
	if len(kit.Valid) < 20 {
		t.Fatalf("expected at least 20 valid JCS vectors, got %d", len(kit.Valid))
	}
	for _, vec := range kit.Valid {
		vec := vec
		t.Run(vec.ID, func(t *testing.T) {
			value, err := parseJSON([]byte(vec.JSON))
			if err != nil {
				t.Fatal(err)
			}
			got := canon(value)
			if string(got) != vec.Canonical {
				t.Fatalf("canonical mismatch:\n got %s\nwant %s", got, vec.Canonical)
			}
			sum := sha256.Sum256(got)
			if hex.EncodeToString(sum[:]) != vec.SHA256 {
				t.Fatalf("sha256 mismatch: got %s want %s", hex.EncodeToString(sum[:]), vec.SHA256)
			}
		})
	}
}

func TestJCSRejectFloatsNanInfinity(t *testing.T) {
	kit := loadJCSKit(t)
	for _, vec := range kit.Reject {
		vec := vec
		t.Run(vec.ID, func(t *testing.T) {
			value, err := parseJSON([]byte(vec.JSON))
			if vec.Reason == "nan" || vec.Reason == "infinity" {
				if err == nil {
					t.Fatalf("expected parse rejection for %s", vec.JSON)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !hasFloat(value) {
				t.Fatalf("expected float rejection for %s", vec.JSON)
			}
		})
	}
}

func TestParseJSONRejectsTrailingAfterNull(t *testing.T) {
	if _, err := parseJSON([]byte("null")); err != nil {
		t.Fatal(err)
	}
	if _, err := parseJSON([]byte("null ]")); err == nil {
		t.Fatal("expected trailing JSON data after null")
	}
}

func TestJCSDuplicateKeysKeepLast(t *testing.T) {
	value, err := parseJSON([]byte(`{"a":1,"a":2}`))
	if err != nil {
		t.Fatal(err)
	}
	obj := asObj(value)
	n, ok := asInt64(obj["a"])
	if !ok || n != 2 {
		t.Fatalf("duplicate key kept %#v", obj["a"])
	}
	if string(canon(value)) != `{"a":2}` {
		t.Fatalf("canonical duplicate form %s", canon(value))
	}
}

func TestJCSPrintHashes(t *testing.T) {
	if os.Getenv("BOTVOW_JCS_DUMP") != "1" {
		t.Skip("hash dump only")
	}
	kit := loadJCSKit(t)
	for _, vec := range kit.Valid {
		value, err := parseJSON([]byte(vec.JSON))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(canon(value))
		fmt.Printf("JCS %s %s\n", vec.ID, hex.EncodeToString(sum[:]))
	}
}
