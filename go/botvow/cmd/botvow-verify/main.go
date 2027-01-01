// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

// Command botvow-verify checks a BotVow receipt or a purchase mandate offline.
//
//	go run ./cmd/botvow-verify verify receipt.json
//	go run ./cmd/botvow-verify verify receipt.json --head HEX
//	go run ./cmd/botvow-verify verify receipts/ --json
//	go run ./cmd/botvow-verify verify a.json b.json
//	go run ./cmd/botvow-verify check-mandate mandate.json result.json
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	botvow "github.com/Santiago1971/botvow/go/botvow"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: botvow-verify verify <chain.json> [--head HEX]")
		fmt.Fprintln(os.Stderr, "       botvow-verify verify <dir-or-files...> [--json]")
		fmt.Fprintln(os.Stderr, "       botvow-verify check-mandate <mandate.json> [result.json]")
		return 2
	}
	switch args[0] {
	case "verify":
		return cmdVerify(args[1:])
	case "check-mandate":
		return cmdCheckMandate(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", args[0])
		return 2
	}
}

type fileResult struct {
	File   string   `json:"file"`
	OK     bool     `json:"ok"`
	Errors []string `json:"errors"`
	Head   string   `json:"head,omitempty"`
	Spec   string   `json:"spec,omitempty"`
}

type batchReport struct {
	Total     int          `json:"total"`
	Valid     int          `json:"valid"`
	Rejected  int          `json:"rejected"`
	ElapsedMs float64      `json:"elapsed_ms"`
	Results   []fileResult `json:"results"`
}

func cmdVerify(args []string) int {
	jsonOut := false
	head := ""
	var paths []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--json":
			jsonOut = true
		case "--head":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "usage: botvow-verify verify <chain.json> [--head HEX]")
				return 2
			}
			head = args[i+1]
			i++
		default:
			if strings.HasPrefix(args[i], "-") {
				fmt.Fprintf(os.Stderr, "unknown flag %q\n", args[i])
				return 2
			}
			paths = append(paths, args[i])
		}
	}
	if len(paths) == 0 {
		fmt.Fprintln(os.Stderr, "usage: botvow-verify verify <chain.json> [--head HEX]")
		return 2
	}
	batch := len(paths) > 1
	if !batch {
		info, err := os.Stat(paths[0])
		if err == nil && info.IsDir() {
			batch = true
		}
	}
	if batch {
		if head != "" {
			fmt.Fprintln(os.Stderr, "error: --head applies to a single receipt file")
			return 1
		}
		return cmdVerifyBatch(paths, jsonOut)
	}
	return cmdVerifyOne(paths[0], head, jsonOut)
}

func cmdVerifyOne(path, head string, jsonOut bool) int {
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	result, err := botvow.VerifyChainHead(data, head)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if jsonOut {
		payload := map[string]any{
			"ok":                result.OK,
			"errors":            result.Errors,
			"code":              result.Code,
			"codes":             result.Codes,
			"head":              result.Head,
			"head_hash":         result.HeadHash,
			"valid_through_seq": result.ValidThroughSeq,
			"as_of_ts":          result.AsOfTS,
			"spec":              result.Spec,
		}
		if result.OK {
			payload["code"] = nil
			payload["codes"] = []string{}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(payload)
		if !result.OK {
			return 1
		}
		return 0
	}
	if !result.OK {
		fmt.Println("REJECTED")
		for _, e := range result.Errors {
			fmt.Println(" - " + botvow.FormatError(e))
		}
		return 1
	}
	fmt.Println("VERIFY OK")
	if result.Head != "" {
		fmt.Println("head " + result.Head)
	}
	if result.HeadHash != "" && result.AsOfTS != "" {
		short := result.HeadHash
		if len(short) > 8 {
			short = short[:8]
		}
		fmt.Printf("valid through seq %d (as of %s, head %s)\n", result.ValidThroughSeq, result.AsOfTS, short)
	}
	for _, rev := range result.Revocations {
		fmt.Printf("revocation seq %d kid %s\n", rev.Seq, rev.Kid)
	}
	return 0
}

func collectJSON(inputs []string) ([]string, []fileResult) {
	var paths []string
	var problems []fileResult
	for _, item := range inputs {
		info, err := os.Stat(item)
		if err != nil {
			problems = append(problems, fileResult{File: item, Errors: []string{item + ": not found"}})
			continue
		}
		if info.IsDir() {
			entries, err := os.ReadDir(item)
			if err != nil {
				problems = append(problems, fileResult{File: item, Errors: []string{err.Error()}})
				continue
			}
			var found []string
			for _, ent := range entries {
				if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
					continue
				}
				found = append(found, filepath.Join(item, ent.Name()))
			}
			sort.Strings(found)
			if len(found) == 0 {
				problems = append(problems, fileResult{File: item, Errors: []string{item + ": no .json receipts"}})
			}
			paths = append(paths, found...)
			continue
		}
		paths = append(paths, item)
	}
	sort.Strings(paths)
	return paths, problems
}

func verifyPath(path string) fileResult {
	data, err := os.ReadFile(path)
	if err != nil {
		return fileResult{File: path, Errors: []string{err.Error()}}
	}
	result, err := botvow.VerifyChain(data)
	if err != nil {
		return fileResult{File: path, Errors: []string{err.Error()}}
	}
	row := fileResult{File: path, OK: result.OK, Errors: result.Errors, Head: result.Head, Spec: result.Spec}
	if row.Errors == nil {
		row.Errors = []string{}
	}
	return row
}

func cmdVerifyBatch(inputs []string, jsonOut bool) int {
	started := time.Now()
	paths, problems := collectJSON(inputs)
	results := make([]fileResult, 0, len(paths)+len(problems))
	for _, path := range paths {
		results = append(results, verifyPath(path))
	}
	results = append(results, problems...)
	sort.Slice(results, func(i, j int) bool { return results[i].File < results[j].File })
	valid := 0
	for _, row := range results {
		if row.OK {
			valid++
		}
	}
	report := batchReport{
		Total:     len(results),
		Valid:     valid,
		Rejected:  len(results) - valid,
		ElapsedMs: float64(time.Since(started).Microseconds()) / 1000.0,
		Results:   results,
	}
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
	} else {
		fmt.Printf("BATCH %d files: %d valid, %d rejected (%.3f ms)\n", report.Total, report.Valid, report.Rejected, report.ElapsedMs)
		for _, row := range results {
			if row.OK {
				fmt.Printf("VERIFY OK  %s\n", row.File)
				continue
			}
			fmt.Printf("REJECTED   %s\n", row.File)
			for _, e := range row.Errors {
				fmt.Println(" - " + botvow.FormatError(e))
			}
		}
	}
	if report.Total == 0 || report.Rejected > 0 {
		return 1
	}
	return 0
}

func cmdCheckMandate(args []string) int {
	jsonOut := false
	var paths []string
	for _, arg := range args {
		if arg == "--json" {
			jsonOut = true
			continue
		}
		if strings.HasPrefix(arg, "-") {
			fmt.Fprintf(os.Stderr, "unknown flag %q\n", arg)
			return 2
		}
		paths = append(paths, arg)
	}
	if len(paths) < 1 || len(paths) > 2 {
		fmt.Fprintln(os.Stderr, "usage: botvow-verify check-mandate <mandate.json> [result.json]")
		return 2
	}
	mandate, err := os.ReadFile(paths[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	var result []byte
	if len(paths) == 2 {
		result, err = os.ReadFile(paths[1])
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
	}
	checked, err := botvow.CheckMandate(mandate, result)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if jsonOut {
		payload := map[string]any{
			"ok":     checked.OK,
			"errors": checked.Errors,
			"code":   checked.Code,
			"codes":  checked.Codes,
		}
		if checked.OK {
			payload["code"] = nil
			payload["codes"] = []string{}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(payload)
		if !checked.OK {
			return 1
		}
		return 0
	}
	if !checked.OK {
		fmt.Println("REJECTED")
		for _, e := range checked.Errors {
			fmt.Println(" - " + botvow.FormatError(e))
		}
		return 1
	}
	fmt.Println("MANDATE OK")
	return 0
}
