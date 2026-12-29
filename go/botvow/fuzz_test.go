// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package botvow

import (
	"os"
	"path/filepath"
	"testing"
)

func addSeedFile(f *testing.F, rel string) {
	f.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", rel))
	if err != nil {
		f.Fatalf("seed %s: %v", rel, err)
	}
	f.Add(raw)
}

func FuzzVerify(f *testing.F) {
	seeds := [][]byte{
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
	for _, seed := range seeds {
		f.Add(seed)
	}
	addSeedFile(f, "examples/bot2bot-log.json")
	addSeedFile(f, "examples/bot2bot-log-tampered.json")
	addSeedFile(f, "conformance/vectors/v01-valid-sealed.json")
	addSeedFile(f, "conformance/vectors/v02-valid-sealed.json")
	addSeedFile(f, "conformance/vectors/v03-valid-sealed-refs.json")
	addSeedFile(f, "conformance/vectors/v03-tampered-content.json")

	f.Fuzz(func(t *testing.T, data []byte) {
		defer func() {
			if rec := recover(); rec != nil {
				t.Fatalf("VerifyChain panicked: %v", rec)
			}
		}()
		res, err := VerifyChain(data)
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

func FuzzCanonicalize(f *testing.F) {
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

	f.Fuzz(func(t *testing.T, data []byte) {
		defer func() {
			if rec := recover(); rec != nil {
				t.Fatalf("CanonicalizeJSON panicked: %v", rec)
			}
		}()
		out, err := CanonicalizeJSON(data)
		if err != nil {
			return
		}
		if out == nil {
			t.Fatal("canonical bytes missing after a successful parse")
		}
	})
}

func repeatByte(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func TestFuzzSeedsDoNotPanic(t *testing.T) {
	corpus := [][]byte{
		[]byte(""),
		[]byte("[]"),
		[]byte("[null]"),
		[]byte(`[{"spec":"botvow/0.3"}]`),
		[]byte("{\"a\":1} trailing"),
		[]byte{0xff, 0xfe, 0x00},
	}
	valid, err := os.ReadFile(filepath.Join("..", "..", "examples", "bot2bot-log.json"))
	if err != nil {
		t.Fatal(err)
	}
	corpus = append(corpus, valid)
	for i, data := range corpus {
		func() {
			defer func() {
				if rec := recover(); rec != nil {
					t.Fatalf("seed %d panicked: %v", i, rec)
				}
			}()
			_, _ = VerifyChain(data)
			_, _ = CanonicalizeJSON(data)
		}()
	}
}
