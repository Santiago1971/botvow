// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package botvow

import (
	"bytes"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func pythonModuleAvailable(python, module string) bool {
	script := "import importlib, sys\n" +
		"try:\n" +
		"    importlib.import_module(sys.argv[1])\n" +
		"except Exception:\n" +
		"    raise SystemExit(1)\n"
	return exec.Command(python, "-c", script, module).Run() == nil
}

func pythonCryptographyMLDSA(python string) bool {
	return pythonModuleAvailable(python, "cryptography.hazmat.primitives.asymmetric.mldsa")
}

func pythonMLDSA87Available(python string) bool {
	return pythonCryptographyMLDSA(python) || pythonModuleAvailable(python, "pqcrypto.sign.ml_dsa_87")
}

func TestMLDSA87KeyGenMatchesPythonSeed(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	pk, err := mldsa87PublicFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	if len(pk) != mldsa87PubLen {
		t.Fatalf("public key length %d", len(pk))
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	if !pythonCryptographyMLDSA(python) {
		t.Skip("python3 cryptography has no ML-DSA-87 support")
	}
	script := `
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey
import sys
seed = bytes.fromhex(sys.argv[1])
pk = MLDSA87PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()
sys.stdout.buffer.write(pk)
`
	cmd := exec.Command(python, "-c", script, hex.EncodeToString(seed))
	cmd.Dir = filepath.Join("..", "..")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("python ML-DSA keygen failed: %v (%s)", err, out)
	}
	if !bytes.Equal(pk, out) {
		t.Fatalf("Go ML-DSA-87 public key does not match Python for the same seed (go %d bytes, python %d bytes)", len(pk), len(out))
	}
}

func TestMLDSA87SignVerifyRoundTrip(t *testing.T) {
	seed := bytes.Repeat([]byte{0x42}, 32)
	pk, err := mldsa87PublicFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("botvow mldsa-87 interop")
	ctx := []byte("botvow/0.3")
	rnd := bytes.Repeat([]byte{0x11}, 32)
	sig, err := mldsa87SignSeed(seed, msg, ctx, rnd)
	if err != nil {
		t.Fatal(err)
	}
	if !mldsa87Verify(pk, sig, msg, ctx) {
		t.Fatal("Go signature did not verify")
	}
	if mldsa87Verify(pk, sig, msg, []byte("botvow/0.2")) {
		t.Fatal("signature verified under the wrong context")
	}
}

func TestMLDSA87SignPythonVerify(t *testing.T) {
	seed := bytes.Repeat([]byte{0x07}, 32)
	pk, err := mldsa87PublicFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("cross-runtime mldsa")
	ctx := []byte("botvow/0.3")
	sig, err := mldsa87SignSeed(seed, msg, ctx, bytes.Repeat([]byte{0x22}, 32))
	if err != nil {
		t.Fatal(err)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	if !pythonMLDSA87Available(python) {
		t.Skip("python3 has no ML-DSA-87 support (cryptography.hazmat.primitives.asymmetric.mldsa or pqcrypto.sign.ml_dsa_87)")
	}
	if !pythonCryptographyMLDSA(python) {
		t.Skip("python3 cryptography has no ML-DSA-87 support")
	}
	dir := t.TempDir()
	pkPath := filepath.Join(dir, "pk.bin")
	sigPath := filepath.Join(dir, "sig.bin")
	msgPath := filepath.Join(dir, "msg.bin")
	if err := os.WriteFile(pkPath, pk, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sigPath, sig, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(msgPath, msg, 0o600); err != nil {
		t.Fatal(err)
	}
	script := `
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey
import sys
pk = open(sys.argv[1], "rb").read()
sig = open(sys.argv[2], "rb").read()
msg = open(sys.argv[3], "rb").read()
MLDSA87PublicKey.from_public_bytes(pk).verify(sig, msg, b"botvow/0.3")
print("PYTHON MLDSA OK")
`
	cmd := exec.Command(python, "-c", script, pkPath, sigPath, msgPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("python verify failed: %v (%s)", err, out)
	}
}
