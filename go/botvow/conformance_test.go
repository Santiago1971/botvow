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

type manifest struct {
	Vectors []vector `json:"vectors"`
}

type vector struct {
	ID                 string   `json:"id"`
	File               string   `json:"file"`
	Spec               string   `json:"spec"`
	Category           string   `json:"category"`
	Expect             string   `json:"expect"`
	Reason             string   `json:"reason"`
	Head               string   `json:"head"`
	PythonContains     string   `json:"python_contains"`
	ExpectRevocation   bool     `json:"expect_revocation"`
	ExpectCoverage     bool     `json:"expect_coverage"`
	ValidThroughSeq    int64    `json:"valid_through_seq"`
	AsOfTS             string   `json:"as_of_ts"`
	HeadHash           string   `json:"head_hash"`
	ExpectNoRevocation bool     `json:"expect_no_revocation"`
	Files              []string `json:"files"`
}

func TestConformanceKit(t *testing.T) {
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
	verifyN, mandateN := 0, 0
	for _, vec := range man.Vectors {
		vec := vec
		t.Run(vec.ID, func(t *testing.T) {
			ok, errors := runVector(t, root, vec)
			expectPass := vec.Expect == "pass"
			if ok != expectPass {
				t.Fatalf("outcome mismatch: got ok=%v expect=%s errors=%v", ok, vec.Expect, errors)
			}
			if !expectPass && vec.PythonContains != "" {
				joined := strings.Join(errors, "\n")
				if !strings.Contains(joined, vec.PythonContains) {
					t.Fatalf("missing reason %q in %v (category %s)", vec.PythonContains, errors, vec.Reason)
				}
			}
		})
		if vec.Category == "verify" {
			verifyN++
		} else if vec.Category == "check-mandate" {
			mandateN++
		}
	}
	if verifyN != 28 || mandateN != 10 {
		t.Fatalf("expected 28 verify + 10 check-mandate, got %d + %d", verifyN, mandateN)
	}
}

func runVector(t *testing.T, root string, vec vector) (bool, []string) {
	t.Helper()
	files := vec.Files
	if len(files) == 0 {
		files = []string{vec.File}
	}
	var blobs [][]byte
	for _, name := range files {
		data, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		blobs = append(blobs, data)
	}
	if vec.Category == "check-mandate" {
		var result []byte
		if len(blobs) > 1 {
			result = blobs[1]
		}
		checked, err := CheckMandate(blobs[0], result)
		if err != nil {
			t.Fatal(err)
		}
		return checked.OK, checked.Errors
	}
	verified, err := VerifyChainHead(blobs[0], vec.Head)
	if err != nil {
		t.Fatal(err)
	}
	if verified.OK && vec.ExpectRevocation && len(verified.Revocations) == 0 {
		t.Fatal("expected a revocation report")
	}
	if verified.OK && vec.ExpectCoverage {
		if verified.ValidThroughSeq != vec.ValidThroughSeq {
			t.Fatalf("coverage seq: got %d want %d", verified.ValidThroughSeq, vec.ValidThroughSeq)
		}
		if verified.AsOfTS != vec.AsOfTS {
			t.Fatalf("coverage ts: got %q want %q", verified.AsOfTS, vec.AsOfTS)
		}
		if verified.HeadHash != vec.HeadHash {
			t.Fatalf("coverage head: got %q want %q", verified.HeadHash, vec.HeadHash)
		}
		if vec.ExpectNoRevocation && len(verified.Revocations) != 0 {
			t.Fatalf("expected no revocation in the truncated copy, got %v", verified.Revocations)
		}
	}
	return verified.OK, verified.Errors
}

func TestValidReceiptAPI(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "conformance", "vectors", "v01-valid-sealed.json"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyChain(data)
	if err != nil {
		t.Fatal(err)
	}
	if !got.OK {
		t.Fatalf("valid receipt rejected: %v", got.Errors)
	}
	if got.Spec != "botvow/0.1" || len(got.Head) != 64 {
		t.Fatalf("unexpected result: %+v", got)
	}
	if got.HeadHash != got.Head || got.AsOfTS == "" {
		t.Fatalf("missing coverage bound: %+v", got)
	}
}
