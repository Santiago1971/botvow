// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package botvow

import (
	"encoding/hex"
	"testing"
)

func TestSHAKEKnownAnswers(t *testing.T) {
	// NIST SHAKE256("", 32) and SHAKE128("", 16).
	got256 := hex.EncodeToString(shake256(32, nil))
	want256 := "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
	if got256 != want256 {
		t.Fatalf("SHAKE256 empty: got %s want %s", got256, want256)
	}
	h := newSHAKE128()
	out := make([]byte, 16)
	h.Read(out)
	got128 := hex.EncodeToString(out)
	want128 := "7f9c2ba4e88f827d616045507605853e"
	if got128 != want128 {
		t.Fatalf("SHAKE128 empty: got %s want %s", got128, want128)
	}
	// Multi-block absorb/squeeze, including a non-aligned tail.
	msg := []byte("botvow-shake-word-path-0123456789")
	a := shake256(200, msg)
	h2 := newSHAKE256()
	h2.Write(msg[:7])
	h2.Write(msg[7:])
	b := make([]byte, 200)
	h2.Read(b)
	if hex.EncodeToString(a) != hex.EncodeToString(b) {
		t.Fatal("chunked SHAKE256 write/read diverged")
	}
}
