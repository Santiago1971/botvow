// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestTrustedKeysCLI(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.key.json")
	b := filepath.Join(dir, "b.key.json")
	if code, _, errOut := capture(t, []string{"keygen", "--name", "Go Trust A (fictional)", "--out", a}); code != 0 {
		t.Fatal(errOut)
	}
	if code, _, errOut := capture(t, []string{"keygen", "--name", "Go Trust B (fictional)", "--out", b}); code != 0 {
		t.Fatal(errOut)
	}
	receipt := filepath.Join(dir, "receipt.json")
	sum := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if code, out, errOut := capture(t, []string{
		"create", "--key", a, "--key", b,
		"--payload-sha256", sum,
		"--summary", "Go Trust A delivered a fictional payload to Go Trust B.",
		"--spec", "botvow/0.1",
		"--out", receipt,
	}); code != 0 {
		t.Fatalf("create: %d %s %s", code, out, errOut)
	}

	code, out, errOut := capture(t, []string{"verify", receipt, "--trusted-keys", dir})
	if code != 0 || !strings.Contains(out, "VERIFY OK") {
		t.Fatalf("trusted verify: %d %s %s", code, out, errOut)
	}

	other := t.TempDir()
	if code, _, errOut := capture(t, []string{"keygen", "--name", "Other (fictional)", "--out", filepath.Join(other, "c.key.json")}); code != 0 {
		t.Fatal(errOut)
	}
	code, out, errOut = capture(t, []string{"verify", receipt, "--trusted-keys", other, "--json"})
	if code == 0 {
		t.Fatalf("untrusted verify should fail: %s %s", out, errOut)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatal(err, out)
	}
	if payload["error"] != "untrusted_key" {
		t.Fatalf("json error %v", payload)
	}
}

func TestPythonKeygenFingerprintTrustedInGo(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	root, err := filepath.Abs(filepath.Join("..", "..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	cli := filepath.Join(root, "tools", "botvow.py")
	if _, err := os.Stat(cli); err != nil {
		t.Skip("python CLI not available")
	}
	dir := t.TempDir()
	runPy := func(args ...string) (string, error) {
		cmd := exec.Command(python, append([]string{cli}, args...)...)
		cmd.Dir = root
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := runPy("keygen", "--profile", "ed25519", "--out", dir, "--name", "py-a", "--json"); err != nil {
		t.Fatal(out, err)
	}
	if out, err := runPy("keygen", "--profile", "ed25519", "--out", dir, "--name", "py-b", "--json"); err != nil {
		t.Fatal(out, err)
	}
	receipt := filepath.Join(dir, "receipt.json")
	if out, err := runPy(
		"create",
		"--key", filepath.Join(dir, "py-a.key.json"),
		"--key", filepath.Join(dir, "py-b.key.json"),
		"--payload-sha256", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"--summary", "Python Bot A delivered a fictional payload to Python Bot B.",
		"--out", receipt,
	); err != nil {
		t.Fatal(out, err)
	}
	code, out, errOut := capture(t, []string{"verify", receipt, "--trusted-keys", dir})
	if code != 0 || !strings.Contains(out, "VERIFY OK") {
		t.Fatalf("go verify of python receipt: %d %s %s", code, out, errOut)
	}

	empty := t.TempDir()
	store := filepath.Join(empty, "trusted.json")
	if err := os.WriteFile(store, []byte(`{"trusted_keys":["sha256:0000000000000000000000000000000000000000000000000000000000000000"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ = capture(t, []string{"verify", receipt, "--trusted-keys", store, "--json"})
	if code == 0 {
		t.Fatalf("expected untrusted_key, got %s", out)
	}
	if !strings.Contains(out, "untrusted_key") {
		t.Fatalf("missing untrusted_key: %s", out)
	}
}
