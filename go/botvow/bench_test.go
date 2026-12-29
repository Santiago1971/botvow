// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package botvow

import (
	"os"
	"path/filepath"
	"testing"
)

func loadBenchReceipt(b *testing.B, parts ...string) []byte {
	b.Helper()
	path := filepath.Join(append([]string{"..", ".."}, parts...)...)
	data, err := os.ReadFile(path)
	if err != nil {
		b.Fatal(err)
	}
	res, err := VerifyChain(data)
	if err != nil || !res.OK {
		b.Fatalf("%s: %v %v", path, err, res)
	}
	return data
}

func benchVerify(b *testing.B, data []byte) {
	b.Helper()
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := VerifyChain(data)
		if err != nil || !res.OK {
			b.Fatal("verify failed")
		}
	}
}

func benchVerifyParallel(b *testing.B, data []byte) {
	b.Helper()
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			res, err := VerifyChain(data)
			if err != nil || !res.OK {
				b.Fatal("verify failed")
			}
		}
	})
}

func BenchmarkVerifyV01(b *testing.B) {
	benchVerify(b, loadBenchReceipt(b, "conformance", "vectors", "v01-valid-sealed.json"))
}

func BenchmarkVerifyV01Parallel(b *testing.B) {
	benchVerifyParallel(b, loadBenchReceipt(b, "conformance", "vectors", "v01-valid-sealed.json"))
}

func BenchmarkVerifyV03(b *testing.B) {
	benchVerify(b, loadBenchReceipt(b, "conformance", "vectors", "v03-valid-sealed-refs.json"))
}

func BenchmarkVerifyV03Parallel(b *testing.B) {
	benchVerifyParallel(b, loadBenchReceipt(b, "conformance", "vectors", "v03-valid-sealed-refs.json"))
}

func BenchmarkVerifyV03Chained(b *testing.B) {
	benchVerify(b, loadBenchReceipt(b, "docs", "verify", "examples", "mcp-tool-receipt.json"))
}

func BenchmarkVerifyV03ChainedParallel(b *testing.B) {
	benchVerifyParallel(b, loadBenchReceipt(b, "docs", "verify", "examples", "mcp-tool-receipt.json"))
}
