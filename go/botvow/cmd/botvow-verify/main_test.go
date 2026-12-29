// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func capture(t *testing.T, args []string) (int, string, string) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = wOut, wErr
	code := run(args)
	_ = wOut.Close()
	_ = wErr.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	outBytes, _ := io.ReadAll(rOut)
	errBytes, _ := io.ReadAll(rErr)
	return code, string(outBytes), string(errBytes)
}

func fixture(t *testing.T, parts ...string) string {
	t.Helper()
	path := filepath.Join(append([]string{"..", "..", "..", ".."}, parts...)...)
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestVerifySingleFileStillWorks(t *testing.T) {
	code, out, errOut := capture(t, []string{"verify", fixture(t, "conformance", "vectors", "v01-valid-sealed.json")})
	if code != 0 {
		t.Fatalf("exit %d stderr %s stdout %s", code, errOut, out)
	}
	if !strings.Contains(out, "VERIFY OK") {
		t.Fatalf("stdout %s", out)
	}
}

func TestVerifyBatchDirectoryAndJSON(t *testing.T) {
	dir := t.TempDir()
	valid, err := os.ReadFile(fixture(t, "conformance", "vectors", "v01-valid-sealed.json"))
	if err != nil {
		t.Fatal(err)
	}
	tampered, err := os.ReadFile(fixture(t, "conformance", "vectors", "v01-tampered-content.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b-valid.json"), valid, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a-tampered.json"), tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "skip.txt"), []byte("no"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, out, _ := capture(t, []string{"verify", dir})
	if code != 1 {
		t.Fatalf("mixed batch exit %d stdout %s", code, out)
	}
	if !strings.Contains(out, "BATCH 2 files: 1 valid, 1 rejected") {
		t.Fatalf("summary %s", out)
	}
	aIdx := strings.Index(out, "a-tampered.json")
	bIdx := strings.Index(out, "b-valid.json")
	if aIdx < 0 || bIdx < 0 || aIdx > bIdx {
		t.Fatalf("expected sorted file order, got %s", out)
	}

	code, out, _ = capture(t, []string{"verify", "--json", dir})
	if code != 1 {
		t.Fatalf("json mixed exit %d", code)
	}
	var report batchReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("json: %v\n%s", err, out)
	}
	if report.Total != 2 || report.Valid != 1 || report.Rejected != 1 {
		t.Fatalf("report %+v", report)
	}
	if report.ElapsedMs < 0 {
		t.Fatal("elapsed_ms")
	}
	if len(report.Results) != 2 || report.Results[0].File > report.Results[1].File {
		t.Fatalf("sorted results %+v", report.Results)
	}
	if report.Results[0].OK || len(report.Results[0].Errors) == 0 {
		t.Fatalf("tampered row %+v", report.Results[0])
	}
}

func TestVerifyBatchMultiFileAllValid(t *testing.T) {
	a := fixture(t, "conformance", "vectors", "v01-valid-sealed.json")
	b := fixture(t, "conformance", "vectors", "v03-valid-sealed-refs.json")
	code, out, _ := capture(t, []string{"verify", "--json", b, a})
	if code != 0 {
		t.Fatalf("exit %d %s", code, out)
	}
	var report batchReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if report.Total != 2 || report.Valid != 2 || report.Rejected != 0 {
		t.Fatalf("%+v", report)
	}
}

func TestVerifyBatchEmptyAndMissing(t *testing.T) {
	empty := t.TempDir()
	code, out, _ := capture(t, []string{"verify", "--json", empty})
	if code != 1 {
		t.Fatalf("empty dir exit %d %s", code, out)
	}
	code, _, errOut := capture(t, []string{"verify", filepath.Join(empty, "missing.json")})
	if code != 1 {
		t.Fatalf("missing file exit %d stderr %s", code, errOut)
	}
	code, out, _ = capture(t, []string{"verify", "--json", filepath.Join(empty, "missing.json"), fixture(t, "conformance", "vectors", "v01-valid-sealed.json")})
	if code != 1 {
		t.Fatalf("missing in batch exit %d %s", code, out)
	}
	var report batchReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if report.Rejected < 1 {
		t.Fatalf("%+v", report)
	}
}

func TestVerifyNoArgs(t *testing.T) {
	code, _, _ := capture(t, []string{"verify"})
	if code != 2 {
		t.Fatalf("exit %d", code)
	}
}
