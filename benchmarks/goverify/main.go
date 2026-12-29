// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

// Measure Go offline verification. This program does not create receipts.
// The Go module in go/botvow is a verifier: Ed25519 and ML-DSA-87 verify,
// botvow/0.1, botvow/0.2 and botvow/0.3 receipt verify. No signing API.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"time"

	botvow "github.com/Santiago1971/botvow/go/botvow"
)

type metric struct {
	Iterations int     `json:"iterations"`
	OpsPerSec  float64 `json:"ops_per_sec"`
	P50Us      float64 `json:"p50_us"`
	P95Us      float64 `json:"p95_us"`
	MeanUs     float64 `json:"mean_us"`
}

type report struct {
	Language string            `json:"language"`
	Mode     string            `json:"mode"`
	Supports map[string]bool   `json:"supports"`
	Metrics  map[string]metric `json:"metrics"`
	Sizes    map[string]int    `json:"sizes_bytes"`
}

func percentile(sorted []float64, pct float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 {
		return sorted[0]
	}
	rank := float64(len(sorted)-1) * (pct / 100.0)
	low := int(rank)
	high := low + 1
	if high >= len(sorted) {
		high = len(sorted) - 1
	}
	frac := rank - float64(low)
	return sorted[low] + (sorted[high]-sorted[low])*frac
}

func measure(fn func(), warmup, iterations int) metric {
	for i := 0; i < warmup; i++ {
		fn()
	}
	samples := make([]float64, 0, iterations)
	started := time.Now()
	for i := 0; i < iterations; i++ {
		t0 := time.Now()
		fn()
		samples = append(samples, float64(time.Since(t0).Nanoseconds())/1000.0)
	}
	elapsed := time.Since(started).Seconds()
	sort.Float64s(samples)
	sum := 0.0
	for _, v := range samples {
		sum += v
	}
	ops := 0.0
	if elapsed > 0 {
		ops = float64(iterations) / elapsed
	}
	return metric{
		Iterations: iterations,
		OpsPerSec:  ops,
		P50Us:      percentile(samples, 50),
		P95Us:      percentile(samples, 95),
		MeanUs:     sum / float64(len(samples)),
	}
}

func readReceipt(path string) []byte {
	data, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	verified, err := botvow.VerifyChain(data)
	if err != nil {
		panic(err)
	}
	if !verified.OK {
		panic(fmt.Sprintf("%s: REJECTED: %v", path, verified.Errors))
	}
	return data
}

func main() {
	quick := flag.Bool("quick", false, "short smoke run")
	v01 := flag.String("v01", "", "botvow/0.1 receipt path")
	v03 := flag.String("v03", "", "botvow/0.3 receipt path")
	chain := flag.String("chain", "", "chained botvow/0.3 receipt path")
	flag.Parse()
	if *v01 == "" || *v03 == "" {
		fmt.Fprintln(os.Stderr, "need --v01 and --v03 receipt paths")
		os.Exit(2)
	}
	warmup := 3
	nCrypto := 80
	nReceipt := 25
	nHybrid := 12
	if *quick {
		warmup = 1
		nCrypto = 8
		nReceipt = 3
		nHybrid = 2
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	msg := []byte("botvow-benchmark-message")
	sig := ed25519.Sign(priv, msg)

	rec01 := readReceipt(*v01)
	rec03 := readReceipt(*v03)
	out := report{
		Language: "go",
		Mode:     "in_process",
		Supports: map[string]bool{
			"ed25519_sign":             true, // Go standard library primitive, not a BotVow receipt signer
			"ed25519_verify":           true,
			"mldsa87_sign":             false,
			"mldsa87_verify":           true, // exercised inside botvow/0.3 VerifyChain
			"receipt_v01_create":       false,
			"receipt_v01_verify":       true,
			"receipt_v03_create":       false,
			"receipt_v03_verify":       true,
			"receipt_v03_chain_verify": true,
		},
		Metrics: map[string]metric{},
		Sizes:   map[string]int{},
	}
	out.Metrics["ed25519_sign"] = measure(func() { ed25519.Sign(priv, msg) }, warmup, nCrypto)
	out.Metrics["ed25519_verify"] = measure(func() {
		if !ed25519.Verify(pub, msg, sig) {
			panic("ed25519 verify failed")
		}
	}, warmup, nCrypto)
	out.Metrics["receipt_v01_verify"] = measure(func() {
		verified, err := botvow.VerifyChain(rec01)
		if err != nil || !verified.OK {
			panic("v01 verify failed")
		}
	}, warmup, nReceipt)
	out.Metrics["receipt_v03_verify"] = measure(func() {
		verified, err := botvow.VerifyChain(rec03)
		if err != nil || !verified.OK {
			panic("v03 verify failed")
		}
	}, warmup, nHybrid)
	out.Sizes["sealed_v01"] = len(rec01)
	out.Sizes["sealed_v03"] = len(rec03)
	if *chain != "" {
		chained := readReceipt(*chain)
		out.Sizes["chained_v03_receipt"] = len(chained)
		out.Metrics["receipt_v03_chain_verify"] = measure(func() {
			verified, err := botvow.VerifyChain(chained)
			if err != nil || !verified.OK {
				panic("chained v03 verify failed")
			}
		}, warmup, nHybrid)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		panic(err)
	}
}
