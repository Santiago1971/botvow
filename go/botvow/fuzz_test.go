// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package botvow

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

const fuzzMaxInput = 1 << 20

func addSeedFile(f *testing.F, rel string) {
	f.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", rel))
	if err != nil {
		f.Fatalf("seed %s: %v", rel, err)
	}
	f.Add(raw)
}

func conformanceRoot() string {
	return filepath.Join("..", "..", "conformance")
}

func loadManifest(tb testing.TB) manifest {
	tb.Helper()
	raw, err := os.ReadFile(filepath.Join(conformanceRoot(), "manifest.json"))
	if err != nil {
		tb.Fatal(err)
	}
	var man manifest
	if err := json.Unmarshal(raw, &man); err != nil {
		tb.Fatal(err)
	}
	if len(man.Vectors) != 38 {
		tb.Fatalf("expected 38 vectors, got %d", len(man.Vectors))
	}
	return man
}

func vectorFiles(vec vector) []string {
	if len(vec.Files) > 0 {
		return vec.Files
	}
	return []string{vec.File}
}

func readVectorFile(tb testing.TB, name string) []byte {
	tb.Helper()
	raw, err := os.ReadFile(filepath.Join(conformanceRoot(), name))
	if err != nil {
		tb.Fatal(err)
	}
	return raw
}

func addConformanceSeeds(f *testing.F) {
	f.Helper()
	man := loadManifest(f)
	seen := map[string]struct{}{}
	for _, vec := range man.Vectors {
		for _, name := range vectorFiles(vec) {
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			f.Add(readVectorFile(f, name))
		}
	}
}

func validVerifyDigests(tb testing.TB) map[[32]byte]string {
	tb.Helper()
	out := map[[32]byte]string{}
	for _, vec := range loadManifest(tb).Vectors {
		if vec.Category != "verify" || vec.Expect != "pass" {
			continue
		}
		raw := readVectorFile(tb, vec.File)
		out[sha256.Sum256(raw)] = vec.ID
	}
	if len(out) == 0 {
		tb.Fatal("no valid verify vectors in the conformance manifest")
	}
	return out
}

func hostileSeeds() [][]byte {
	return [][]byte{
		[]byte(""),
		[]byte(" "),
		[]byte("{"),
		[]byte("["),
		[]byte("[]"),
		[]byte("[null]"),
		[]byte("[1.5]"),
		[]byte(`{"a":1}`),
		[]byte(`[{"spec":"botvow/0.1"}]`),
		[]byte(`[{"spec":"botvow/0.1","content":null}]`),
		[]byte(`[{"spec":"botvow/0.2"}]`),
		[]byte(`[{"spec":"botvow/0.3"}]`),
		[]byte(`[{"spec":"botvow/9.9"}]`),
		[]byte(`[{"spec":"botvow/0.1","signatures":[{"alg":"Ed25519","sig":"@@@"}]}]`),
		[]byte(`[{"spec":"botvow/0.3","content":{"parties":[{"kid":"x","pubkey":"YQ"}]}}]`),
		[]byte("{\"a\":1} trailing"),
		[]byte{0xff, 0xfe, 0x00, 0x7b},
		[]byte(`{"n":NaN}`),
		[]byte(`{"n":Infinity}`),
		[]byte(`{"a":1,"a":2}`),
		[]byte(`["\uD800"]`),
		[]byte("[" + string(repeatByte('[', 200)) + "0" + string(repeatByte(']', 200)) + "]"),
		[]byte(`[{"spec":"botvow/0.1","seq":0,"prev_hash":"00","type":"genesis"}]`),
		[]byte(`[{"privkey":"AAAA"}]`),
	}
}

func FuzzVerify(f *testing.F) {
	for _, seed := range hostileSeeds() {
		f.Add(seed)
	}
	addSeedFile(f, "examples/bot2bot-log.json")
	addSeedFile(f, "examples/bot2bot-log-tampered.json")
	addConformanceSeeds(f)
	valid := validVerifyDigests(f)

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > fuzzMaxInput {
			return
		}
		defer func() {
			if rec := recover(); rec != nil {
				t.Fatalf("VerifyChain panicked: %v", rec)
			}
		}()
		res, err := VerifyChain(data)
		if id, ok := valid[sha256.Sum256(data)]; ok {
			if err != nil {
				t.Fatalf("valid vector %s failed to parse: %v", id, err)
			}
			if res == nil || !res.OK {
				t.Fatalf("valid vector %s must stay valid: %+v", id, res)
			}
		}
		if err != nil {
			return
		}
		if res == nil {
			t.Fatal("VerifyChain returned a nil result without error")
		}
		if res.OK && len(res.Errors) != 0 {
			t.Fatalf("ok result still has errors: %v", res.Errors)
		}
		if !res.OK && res.Errors == nil {
			t.Fatal("rejected result must carry a structured error list")
		}
	})
}

func FuzzParseReceipt(f *testing.F) {
	for _, seed := range hostileSeeds() {
		f.Add(seed)
	}
	addSeedFile(f, "examples/bot2bot-log.json")
	addConformanceSeeds(f)
	valid := validVerifyDigests(f)

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > fuzzMaxInput {
			return
		}
		defer func() {
			if rec := recover(); rec != nil {
				t.Fatalf("parseJSON panicked: %v", rec)
			}
		}()
		value, err := parseJSON(data)
		if id, ok := valid[sha256.Sum256(data)]; ok {
			if err != nil {
				t.Fatalf("valid vector %s failed to parse: %v", id, err)
			}
			if value == nil {
				t.Fatalf("valid vector %s parsed to nil", id)
			}
		}
		if err != nil {
			return
		}
		if value == nil && string(bytes.TrimSpace(data)) != "null" {
			t.Fatal("parseJSON returned a nil value without error")
		}
	})
}

func fuzzCanonicalJSON(f *testing.F) {
	seeds := [][]byte{
		[]byte(""),
		[]byte("null"),
		[]byte("true"),
		[]byte("0"),
		[]byte("1.5"),
		[]byte(`"ok"`),
		[]byte(`{"b":1,"a":2}`),
		[]byte(`[1,2,3]`),
		[]byte("{"),
		[]byte(`{"a":1} trailing`),
		[]byte{0xff, 0xfe},
		[]byte(`{"n":NaN}`),
		[]byte(`{"n":Infinity}`),
		[]byte(`{"a":1,"a":2}`),
		[]byte(`"\uD800"`),
		[]byte(`"\u0001"`),
		[]byte("[" + string(repeatByte('[', 200)) + "0" + string(repeatByte(']', 200)) + "]"),
		[]byte(`{"emoji":"\uD83D\uDE00","bmp":"\uE000"}`),
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	addSeedFile(f, "examples/bot2bot-log.json")
	addConformanceSeeds(f)
	valid := validVerifyDigests(f)

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > fuzzMaxInput {
			return
		}
		defer func() {
			if rec := recover(); rec != nil {
				t.Fatalf("CanonicalizeJSON panicked: %v", rec)
			}
		}()
		out, err := CanonicalizeJSON(data)
		if id, ok := valid[sha256.Sum256(data)]; ok {
			if err != nil {
				t.Fatalf("valid vector %s failed to canonicalize: %v", id, err)
			}
			if len(out) == 0 {
				t.Fatalf("valid vector %s produced empty canonical bytes", id)
			}
			again, err2 := CanonicalizeJSON(out)
			if err2 != nil {
				t.Fatalf("valid vector %s canonical form failed to reparse: %v", id, err2)
			}
			if !bytes.Equal(out, again) {
				t.Fatalf("valid vector %s canonical form is not stable", id)
			}
		}
		if err != nil {
			return
		}
		if out == nil {
			t.Fatal("canonical bytes missing after a successful parse")
		}
	})
}

func FuzzCanonicalJSON(f *testing.F) {
	fuzzCanonicalJSON(f)
}

func FuzzCanonicalize(f *testing.F) {
	fuzzCanonicalJSON(f)
}

func repeatByte(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func TestFuzzSeedsDoNotPanic(t *testing.T) {
	corpus := hostileSeeds()
	valid, err := os.ReadFile(filepath.Join("..", "..", "examples", "bot2bot-log.json"))
	if err != nil {
		t.Fatal(err)
	}
	corpus = append(corpus, valid)

	man := loadManifest(t)
	validDigests := validVerifyDigests(t)
	for _, vec := range man.Vectors {
		files := vectorFiles(vec)
		blobs := make([][]byte, 0, len(files))
		for _, name := range files {
			raw := readVectorFile(t, name)
			corpus = append(corpus, raw)
			blobs = append(blobs, raw)
		}
		if vec.Category == "check-mandate" {
			var result []byte
			if len(blobs) > 1 {
				result = blobs[1]
			}
			checked, err := CheckMandate(blobs[0], result)
			if err != nil {
				t.Fatalf("%s: CheckMandate parse error: %v", vec.ID, err)
			}
			if checked.OK != (vec.Expect == "pass") {
				t.Fatalf("%s: mandate outcome changed: ok=%v expect=%s errors=%v", vec.ID, checked.OK, vec.Expect, checked.Errors)
			}
			continue
		}
		verified, err := VerifyChainHead(blobs[0], vec.Head)
		if err != nil {
			t.Fatalf("%s: VerifyChain parse error: %v", vec.ID, err)
		}
		if verified.OK != (vec.Expect == "pass") {
			t.Fatalf("%s: verify outcome changed: ok=%v expect=%s errors=%v", vec.ID, verified.OK, vec.Expect, verified.Errors)
		}
	}

	for i, data := range corpus {
		func() {
			defer func() {
				if rec := recover(); rec != nil {
					t.Fatalf("seed %d panicked: %v", i, rec)
				}
			}()
			_, _ = parseJSON(data)
			_, _ = CanonicalizeJSON(data)
			res, err := VerifyChain(data)
			if id, ok := validDigests[sha256.Sum256(data)]; ok {
				if err != nil || res == nil || !res.OK {
					t.Fatalf("valid vector %s must stay valid", id)
				}
			}
		}()
	}
}
