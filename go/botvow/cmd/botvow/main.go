// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

// Command botvow is a static, CGO-free BotVow CLI: sign, verify, inspect and audit chains.
//
//	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=dev" ./cmd/botvow
//	./botvow --version
//	./botvow verify receipt.json
//	./botvow chain receipts/ --json
//	./botvow inspect receipt.json --json
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	botvow "github.com/Santiago1971/botvow/go/botvow"
)

// version is overridden at link time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: botvow verify <files...> [--json] [--trusted-keys PATH]")
		fmt.Fprintln(os.Stderr, "       botvow chain <files_or_dirs...> [--json] [--trusted-keys PATH]")
		fmt.Fprintln(os.Stderr, "       botvow inspect <file> [--json] [--trusted-keys PATH]")
		fmt.Fprintln(os.Stderr, "       botvow keygen --name NAME --out FILE [--pq]")
		fmt.Fprintln(os.Stderr, "       botvow create --key A.key.json --key B.key.json --payload-sha256 HEX --summary TEXT --out FILE [--spec botvow/0.1|botvow/0.3]")
		fmt.Fprintln(os.Stderr, "       botvow --version")
		return 2
	}
	switch args[0] {
	case "--version", "-version", "version":
		fmt.Println(version)
		return 0
	case "verify":
		return cmdVerify(args[1:])
	case "chain":
		return cmdChain(args[1:])
	case "inspect":
		return cmdInspect(args[1:])
	case "keygen":
		return cmdKeygen(args[1:])
	case "create":
		return cmdCreate(args[1:])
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
	Error  string   `json:"error,omitempty"`
	Reason string   `json:"reason,omitempty"`
}

type batchReport struct {
	Total     int          `json:"total"`
	Valid     int          `json:"valid"`
	Rejected  int          `json:"rejected"`
	ElapsedMs float64      `json:"elapsed_ms"`
	Results   []fileResult `json:"results"`
}

func parseTrustedKeys(args []string) (rest []string, store *botvow.TrustStore, jsonOut bool, err error) {
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--json":
			jsonOut = true
		case "--trusted-keys":
			if i+1 >= len(args) {
				return nil, nil, false, fmt.Errorf("usage: --trusted-keys PATH")
			}
			store, err = botvow.LoadTrustStore(args[i+1])
			if err != nil {
				return nil, nil, false, err
			}
			i++
		default:
			if strings.HasPrefix(args[i], "-") {
				return nil, nil, false, fmt.Errorf("unknown flag %q", args[i])
			}
			rest = append(rest, args[i])
		}
	}
	return rest, store, jsonOut, nil
}

func cmdVerify(args []string) int {
	paths, store, jsonOut, err := parseTrustedKeys(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 2
	}
	if len(paths) == 0 {
		fmt.Fprintln(os.Stderr, "usage: botvow verify <files...> [--json] [--trusted-keys PATH]")
		return 2
	}
	batch := len(paths) > 1
	if !batch {
		info, statErr := os.Stat(paths[0])
		if statErr == nil && info.IsDir() {
			batch = true
		}
	}
	if batch {
		return cmdVerifyBatch(paths, jsonOut, store)
	}
	return cmdVerifyOne(paths[0], jsonOut, store)
}

func cmdVerifyOne(path string, jsonOut bool, store *botvow.TrustStore) int {
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	result, err := botvow.VerifyWithOptions(data, botvow.VerifyOptions{TrustStore: store})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	trustError := botvow.ReceiptTrustError(result.Errors)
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
		if trustError != "" {
			payload["error"] = trustError
			payload["reason"] = trustError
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
		if trustError != "" {
			fmt.Println(trustError)
		}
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

func verifyPath(path string, store *botvow.TrustStore) fileResult {
	data, err := os.ReadFile(path)
	if err != nil {
		return fileResult{File: path, Errors: []string{err.Error()}}
	}
	result, err := botvow.VerifyWithOptions(data, botvow.VerifyOptions{TrustStore: store})
	if err != nil {
		return fileResult{File: path, Errors: []string{err.Error()}}
	}
	row := fileResult{File: path, OK: result.OK, Errors: result.Errors, Head: result.Head, Spec: result.Spec}
	if row.Errors == nil {
		row.Errors = []string{}
	}
	if code := botvow.ReceiptTrustError(result.Errors); code != "" {
		row.Error = code
		row.Reason = code
	}
	return row
}

func cmdVerifyBatch(inputs []string, jsonOut bool, store *botvow.TrustStore) int {
	started := time.Now()
	paths, problems := collectJSON(inputs)
	results := make([]fileResult, 0, len(paths)+len(problems))
	for _, path := range paths {
		results = append(results, verifyPath(path, store))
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

func cmdChain(args []string) int {
	paths, store, jsonOut, err := parseTrustedKeys(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 2
	}
	if len(paths) == 0 {
		fmt.Fprintln(os.Stderr, "error: chain needs a receipt file, a list of files, or a directory")
		return 1
	}
	collected, skipped, problems := botvow.CollectReceiptPaths(paths)
	report := botvow.AuditChainWithTrustStore(collected, problems, store)
	if !jsonOut {
		for _, path := range skipped {
			fmt.Fprintf(os.Stderr, "skipped %s (not a BotVow receipt)\n", path)
		}
		fmt.Println(report.Status)
		fmt.Printf("receipts %d\n", report.Count)
		if len(report.Formats) > 0 {
			fmt.Println("formats " + strings.Join(report.Formats, ", "))
		}
		for _, head := range report.Roots {
			fmt.Println("root " + head)
		}
		for _, head := range report.Heads {
			fmt.Println("head " + head)
		}
		for _, row := range report.Receipts {
			link := "-"
			if row.PreviousHead != nil {
				link = *row.PreviousHead
			}
			fmt.Printf("  %s  %s  entries=%d  head=%s  previous_head=%s\n", row.File, row.Spec, row.Entries, row.Head, link)
		}
		for _, err := range report.Errors {
			fmt.Println(" - " + botvow.FormatError(err))
		}
	} else {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	}
	if report.OK {
		return 0
	}
	if code := botvow.ReceiptTrustError(report.Errors); code != "" && !jsonOut {
		fmt.Println(code)
	}
	return 1
}

func cmdInspect(args []string) int {
	paths, store, jsonOut, err := parseTrustedKeys(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 2
	}
	if len(paths) != 1 {
		fmt.Fprintln(os.Stderr, "usage: botvow inspect <file> [--json] [--trusted-keys PATH]")
		return 2
	}
	path := paths[0]
	if _, err := os.Stat(path); err != nil {
		fmt.Fprintf(os.Stderr, "error: %s: not found\n", path)
		return 1
	}
	var report *botvow.InspectReport
	if store != nil {
		report, err = botvow.InspectFileWithTrustStore(path, store)
	} else {
		report, err = botvow.InspectFile(path)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %s: malformed JSON (%v)\n", path, err)
		return 1
	}
	trustError := ""
	if store != nil {
		trustError = botvow.ReceiptTrustError(report.Errors)
	}
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
		if trustError != "" {
			return 1
		}
		return 0
	}
	fmt.Printf("file %s\n", report.File)
	fmt.Printf("spec %v\n", report.Spec)
	fmt.Printf("entries %d\n", report.Entries)
	fmt.Printf("head %v\n", report.Head)
	if report.PreviousHead != nil {
		fmt.Printf("previous_head %v\n", report.PreviousHead)
	}
	fmt.Println("parties:")
	for _, party := range report.Parties {
		line := fmt.Sprintf("  %v  %v  kind=%s", party.Kid, party.Name, party.Kind)
		if party.Ed25519 != nil {
			line += fmt.Sprintf("  ed25519=%v", party.Ed25519)
		}
		if party.MLDSA87 != nil {
			line += fmt.Sprintf("  mldsa87=%v", party.MLDSA87)
		}
		if party.Fingerprint != "" {
			line += "  fingerprint=" + party.Fingerprint
		}
		fmt.Println(line)
	}
	fmt.Printf("genesis_ts %v\n", report.Timestamps["genesis"])
	fmt.Printf("seal_ts %v\n", report.Timestamps["seal"])
	if entries, ok := report.Timestamps["entries"].([]any); ok {
		for _, item := range entries {
			row, _ := item.(map[string]any)
			fmt.Printf("  seq %v %v %v\n", row["seq"], row["type"], row["ts"])
		}
	}
	if report.Tool != nil {
		fmt.Printf("tool %v\n", report.Tool)
	}
	if report.PayloadSHA256 != nil {
		fmt.Printf("payload_sha256 %v\n", report.PayloadSHA256)
	}
	for _, item := range report.Summaries {
		row, _ := item.(map[string]any)
		fmt.Printf("summary seq %v: %v\n", row["seq"], row["summary"])
	}
	tsr, _ := report.Anchors["tsr"].(map[string]any)
	meta, _ := report.Anchors["meta"].(map[string]any)
	if tsr != nil && tsr["present"] == true {
		fmt.Printf("rfc3161_tsr present %v\n", tsr["path"])
	} else {
		fmt.Println("rfc3161_tsr absent")
	}
	if meta != nil && meta["present"] == true {
		fmt.Printf("rfc3161_meta present %v\n", meta["path"])
	} else {
		fmt.Println("rfc3161_meta absent")
	}
	fmt.Println(report.Status)
	fmt.Printf("valid %v\n", report.Valid)
	for _, err := range report.Errors {
		fmt.Println(" - " + botvow.FormatError(err))
	}
	if trustError != "" {
		fmt.Println(trustError)
		return 1
	}
	return 0
}

func cmdKeygen(args []string) int {
	name := ""
	out := ""
	pq := false
	kind := "bot"
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--name":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "usage: botvow keygen --name NAME --out FILE [--pq]")
				return 2
			}
			name = args[i+1]
			i++
		case "--out":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "usage: botvow keygen --name NAME --out FILE [--pq]")
				return 2
			}
			out = args[i+1]
			i++
		case "--pq":
			pq = true
		case "--kind":
			if i+1 >= len(args) {
				return 2
			}
			kind = args[i+1]
			i++
		default:
			fmt.Fprintf(os.Stderr, "unknown flag %q\n", args[i])
			return 2
		}
	}
	if name == "" || out == "" {
		fmt.Fprintln(os.Stderr, "usage: botvow keygen --name NAME --out FILE [--pq]")
		return 2
	}
	k, err := botvow.GenerateParty(name, pq, kind, "bot")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if _, err := botvow.WriteKeyFiles(k, out); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Println("wrote " + out)
	return 0
}

func cmdCreate(args []string) int {
	var keys []string
	payload := ""
	payloadFile := ""
	summary := ""
	out := ""
	spec := ""
	purpose := "delivery"
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--key":
			if i+1 >= len(args) {
				return 2
			}
			keys = append(keys, args[i+1])
			i++
		case "--payload-sha256":
			if i+1 >= len(args) {
				return 2
			}
			payload = args[i+1]
			i++
		case "--payload":
			if i+1 >= len(args) {
				return 2
			}
			payloadFile = args[i+1]
			i++
		case "--summary":
			if i+1 >= len(args) {
				return 2
			}
			summary = args[i+1]
			i++
		case "--out":
			if i+1 >= len(args) {
				return 2
			}
			out = args[i+1]
			i++
		case "--spec":
			if i+1 >= len(args) {
				return 2
			}
			spec = args[i+1]
			i++
		case "--purpose":
			if i+1 >= len(args) {
				return 2
			}
			purpose = args[i+1]
			i++
		default:
			fmt.Fprintf(os.Stderr, "unknown flag %q\n", args[i])
			return 2
		}
	}
	if len(keys) < 2 || summary == "" || out == "" || (payload == "" && payloadFile == "") {
		fmt.Fprintln(os.Stderr, "usage: botvow create --key A.key.json --key B.key.json --payload-sha256 HEX --summary TEXT --out FILE [--spec botvow/0.1|botvow/0.3]")
		return 2
	}
	if payload == "" {
		raw, err := os.ReadFile(payloadFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		sum := sha256.Sum256(raw)
		payload = hex.EncodeToString(sum[:])
	}
	var parties []*botvow.KeyPair
	for _, path := range keys {
		k, err := botvow.LoadKeyFile(path, true)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		parties = append(parties, k)
	}
	receipt, err := botvow.CreateSealedReceipt(parties, botvow.ReceiptOptions{
		PayloadSHA256: payload,
		Summary:       summary,
		Purpose:       purpose,
		Spec:          spec,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if err := botvow.WriteReceipt(out, receipt); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Printf("receipt written to %s (%d entries).\n", out, len(receipt))
	fmt.Println("VERIFY OK")
	fmt.Println("head " + receipt[len(receipt)-1]["entry_hash"].(string))
	return 0
}
