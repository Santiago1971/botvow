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

func TestVersionCLI(t *testing.T) {
	for _, args := range [][]string{{"--version"}, {"-version"}, {"version"}} {
		code, out, errOut := capture(t, args)
		if code != 0 {
			t.Fatalf("%v: exit %d stderr %s", args, code, errOut)
		}
		if strings.TrimSpace(out) != version {
			t.Fatalf("%v: got %q want %q", args, out, version)
		}
		if errOut != "" {
			t.Fatalf("%v: unexpected stderr %q", args, errOut)
		}
	}
}

func TestVerifyInspectChainCLI(t *testing.T) {
	ok := fixture(t, "examples", "bot2bot-log.json")
	code, out, errOut := capture(t, []string{"verify", ok})
	if code != 0 || !strings.Contains(out, "VERIFY OK") {
		t.Fatalf("verify: %d %s %s", code, out, errOut)
	}
	code, out, errOut = capture(t, []string{"inspect", ok, "--json"})
	if code != 0 {
		t.Fatalf("inspect: %d %s %s", code, out, errOut)
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if report["status"] != "VERIFY OK" {
		t.Fatalf("inspect status %v", report["status"])
	}
	code, out, errOut = capture(t, []string{"chain", ok})
	if code != 0 || !strings.Contains(out, "CHAIN OK") {
		t.Fatalf("chain: %d %s %s", code, out, errOut)
	}

	bad := fixture(t, "examples", "bot2bot-log-tampered.json")
	code, out, _ = capture(t, []string{"verify", bad})
	if code == 0 || !strings.Contains(out, "REJECTED") {
		t.Fatalf("tampered verify: %d %s", code, out)
	}
	code, out, _ = capture(t, []string{"chain", bad, "--json"})
	if code == 0 {
		t.Fatalf("tampered chain should fail: %s", out)
	}
}

func TestCreateVerifyRoundTrip(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.key.json")
	b := filepath.Join(dir, "b.key.json")
	if code, _, errOut := capture(t, []string{"keygen", "--name", "CLI Bot A (fictional)", "--out", a}); code != 0 {
		t.Fatal(errOut)
	}
	if code, _, errOut := capture(t, []string{"keygen", "--name", "CLI Bot B (fictional)", "--out", b}); code != 0 {
		t.Fatal(errOut)
	}
	receipt := filepath.Join(dir, "receipt.json")
	sum := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	code, out, errOut := capture(t, []string{
		"create", "--key", a, "--key", b,
		"--payload-sha256", sum,
		"--summary", "CLI Bot A delivered a fictional payload to CLI Bot B.",
		"--spec", "botvow/0.1",
		"--out", receipt,
	})
	if code != 0 {
		t.Fatalf("create: %d %s %s", code, out, errOut)
	}
	code, out, errOut = capture(t, []string{"verify", receipt})
	if code != 0 || !strings.Contains(out, "VERIFY OK") {
		t.Fatalf("verify created: %d %s %s", code, out, errOut)
	}
}
