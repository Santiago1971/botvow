// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package botvow

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var previousHeadSummary = regexp.MustCompile(`previous head ([0-9a-f]{64})`)

// ChainReceipt is one receipt in an AuditChain report.
type ChainReceipt struct {
	File         string   `json:"file"`
	Spec         string   `json:"spec"`
	Entries      int      `json:"entries"`
	Head         string   `json:"head"`
	PreviousHead *string  `json:"previous_head"`
	TSStart      *string  `json:"ts_start"`
	TSEnd        *string  `json:"ts_end"`
	OK           bool     `json:"ok"`
	Errors       []string `json:"errors"`
}

// ChainReport is the outcome of AuditChain / VerifyChainFiles.
type ChainReport struct {
	OK       bool           `json:"ok"`
	Status   string         `json:"status"`
	Count    int            `json:"count"`
	Roots    []string       `json:"roots"`
	Heads    []string       `json:"heads"`
	Formats  []string       `json:"formats"`
	Receipts []ChainReceipt `json:"receipts"`
	Errors   []string       `json:"errors"`
	Skipped  []string       `json:"-"`
	Error    string         `json:"error,omitempty"`
	Reason   string         `json:"reason,omitempty"`
}

// InspectParty is one genesis party in an inspect report.
type InspectParty struct {
	Kid         any    `json:"kid"`
	Name        any    `json:"name"`
	Kind        string `json:"kind"`
	Ed25519     any    `json:"ed25519"`
	MLDSA87     any    `json:"mldsa87"`
	PQAlg       string `json:"pq_alg,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

// InspectReport is the read-only summary printed by `botvow inspect`.
type InspectReport struct {
	File          string         `json:"file"`
	Spec          any            `json:"spec"`
	Entries       int            `json:"entries"`
	Head          any            `json:"head"`
	PreviousHead  any            `json:"previous_head"`
	Parties       []InspectParty `json:"parties"`
	Timestamps    map[string]any `json:"timestamps"`
	Summaries     []any          `json:"summaries"`
	Tool          any            `json:"tool"`
	PayloadSHA256 any            `json:"payload_sha256"`
	Anchors       map[string]any `json:"anchors"`
	Valid         bool           `json:"valid"`
	Status        string         `json:"status"`
	Errors        []string       `json:"errors"`
	Error         string         `json:"error,omitempty"`
	Reason        string         `json:"reason,omitempty"`
}

func looksLikeReceipt(v any) bool {
	list := asList(v)
	if len(list) == 0 {
		return false
	}
	first := asObj(list[0])
	if first == nil {
		return false
	}
	if spec, ok := first["spec"].(string); ok && strings.HasPrefix(spec, "botvow/") {
		return true
	}
	_, hasChain := first["chain_id"]
	_, hasSeq := first["seq"]
	_, hasHash := first["entry_hash"]
	return hasChain && hasSeq && hasHash
}

func isReceiptFilename(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasSuffix(lower, ".key.json") || strings.HasSuffix(lower, ".pub.json") {
		return false
	}
	return strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".botvow.json")
}

func stringPtr(s string) *string {
	if s == "" {
		return nil
	}
	cp := s
	return &cp
}

func previousHeadRef(log []any) string {
	for _, raw := range log {
		entry := asObj(raw)
		if entry == nil {
			continue
		}
		content := asObj(entry["content"])
		if content == nil {
			continue
		}
		for _, item := range asList(content["refs"]) {
			ref := asObj(item)
			if ref == nil {
				continue
			}
			if ref["type"] == "botvow.previous_head" {
				if sha, ok := ref["sha256"].(string); ok {
					return sha
				}
			}
		}
	}
	return ""
}

func previousHeadOf(log []any) string {
	if found := previousHeadRef(log); found != "" {
		return found
	}
	for _, raw := range log {
		entry := asObj(raw)
		if entry == nil {
			continue
		}
		content := asObj(entry["content"])
		if content == nil {
			continue
		}
		summary, _ := content["summary"].(string)
		if m := previousHeadSummary.FindStringSubmatch(summary); len(m) == 2 {
			return m[1]
		}
	}
	return ""
}

func receiptBounds(log []any) (string, string) {
	var stamps []string
	for _, raw := range log {
		entry := asObj(raw)
		if entry == nil {
			continue
		}
		if ts, ok := entry["ts"].(string); ok {
			stamps = append(stamps, ts)
		}
	}
	if len(stamps) == 0 {
		return "", ""
	}
	return stamps[0], stamps[len(stamps)-1]
}

func entryChainErrors(log []any, path string) []string {
	var errors []string
	if len(log) == 0 {
		return []string{path + ": empty or unreadable receipt"}
	}
	seenSeq := map[string]int{}
	seenHash := map[string]int{}
	var prev map[string]any
	prevTS := ""
	for i, raw := range log {
		tag := fmt.Sprintf("%s: entry %d", path, i)
		entry := asObj(raw)
		if entry == nil {
			errors = append(errors, tag+" is not an object")
			prev = nil
			continue
		}
		seqKey := fmt.Sprint(entry["seq"])
		if prevIdx, ok := seenSeq[seqKey]; ok {
			errors = append(errors, fmt.Sprintf("%s: duplicate seq %v (also entry %d)", tag, entry["seq"], prevIdx))
		} else {
			seenSeq[seqKey] = i
		}
		if seq, ok := asInt64(entry["seq"]); !ok || seq != int64(i) {
			errors = append(errors, fmt.Sprintf("%s: seq %v != position %d (gap or reorder)", tag, entry["seq"], i))
		}
		if entryHash, ok := entry["entry_hash"].(string); ok {
			if _, exists := seenHash[entryHash]; exists {
				errors = append(errors, fmt.Sprintf("%s: duplicate entry_hash %s", tag, entryHash))
			} else {
				seenHash[entryHash] = i
			}
		}
		if i == 0 {
			if entry["prev_hash"] != genesisPrev {
				errors = append(errors, tag+": genesis prev_hash is not the zero hash")
			}
		} else if prev != nil && entry["prev_hash"] != prev["entry_hash"] {
			errors = append(errors, fmt.Sprintf("%s: prev_hash does not match entry %d (broken chain)", tag, i-1))
		}
		ts, _ := entry["ts"].(string)
		if ts != "" && prevTS != "" && ts < prevTS {
			errors = append(errors, fmt.Sprintf("%s: timestamp %s is before previous timestamp %s", tag, ts, prevTS))
		}
		if ts != "" {
			prevTS = ts
		}
		prev = entry
	}
	var hashes []string
	for _, raw := range log {
		entry := asObj(raw)
		if entry == nil {
			continue
		}
		seq, ok := asInt64(entry["seq"])
		if ok && seq == 0 {
			continue
		}
		if prevHash, ok := entry["prev_hash"].(string); ok {
			hashes = append(hashes, prevHash)
		}
	}
	if len(hashes) != len(uniqueStrings(hashes)) {
		errors = append(errors, path+": two entries share the same prev_hash (fork inside the receipt)")
	}
	return errors
}

type loadedReceipt struct {
	ChainReceipt
	log []any
}

func loadChainReceipt(path string) loadedReceipt {
	return loadChainReceiptWithStore(path, nil)
}

func loadChainReceiptWithStore(path string, store *TrustStore) loadedReceipt {
	row := loadedReceipt{ChainReceipt: ChainReceipt{File: path, Errors: []string{}}}
	raw, err := os.ReadFile(path)
	if err != nil {
		row.Errors = []string{err.Error()}
		return row
	}
	parsed, err := parseJSON(raw)
	if err != nil {
		row.Errors = []string{err.Error()}
		return row
	}
	row.log = asList(parsed)
	result, err := VerifyWithOptions(raw, VerifyOptions{TrustStore: store})
	if err != nil {
		row.Errors = []string{err.Error()}
		return row
	}
	row.OK = result.OK
	row.Errors = append([]string{}, result.Errors...)
	row.Spec = result.Spec
	row.Head = result.Head
	if row.Head == "" {
		row.Head = result.HeadHash
	}
	if len(row.log) > 0 {
		row.Entries = len(row.log)
		if last := asObj(row.log[len(row.log)-1]); last != nil {
			if head, ok := last["entry_hash"].(string); ok && row.Head == "" {
				row.Head = head
			}
		}
		if first := asObj(row.log[0]); first != nil && row.Spec == "" {
			if spec, ok := first["spec"].(string); ok {
				row.Spec = spec
			}
		}
		start, end := receiptBounds(row.log)
		row.TSStart = stringPtr(start)
		row.TSEnd = stringPtr(end)
		row.PreviousHead = stringPtr(previousHeadOf(row.log))
		row.Errors = append(row.Errors, entryChainErrors(row.log, path)...)
	}
	if len(row.Errors) > 0 {
		row.OK = false
	}
	if row.Errors == nil {
		row.Errors = []string{}
	}
	return row
}

// CollectReceiptPaths discovers receipt files. Directories are walked recursively.
func CollectReceiptPaths(inputs []string) (paths, skipped, problems []string) {
	seen := map[string]struct{}{}
	addFile := func(path string, named bool) {
		real, err := filepath.Abs(path)
		if err != nil {
			real = path
		}
		if _, ok := seen[real]; ok {
			return
		}
		seen[real] = struct{}{}
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			problems = append(problems, path+": not found")
			return
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: malformed receipt (%v)", path, err))
			return
		}
		parsed, err := parseJSON(raw)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: malformed receipt (%v)", path, err))
			return
		}
		if looksLikeReceipt(parsed) {
			paths = append(paths, path)
			return
		}
		if named {
			problems = append(problems, path+": not a BotVow receipt")
		} else {
			skipped = append(skipped, path)
		}
	}

	for _, item := range inputs {
		info, err := os.Stat(item)
		if err != nil {
			problems = append(problems, item+": not found")
			continue
		}
		if info.IsDir() {
			foundAny := false
			_ = filepath.Walk(item, func(path string, fi os.FileInfo, err error) error {
				if err != nil {
					return nil
				}
				if fi.IsDir() {
					if path != item && strings.HasPrefix(fi.Name(), ".") {
						return filepath.SkipDir
					}
					return nil
				}
				if !isReceiptFilename(fi.Name()) {
					return nil
				}
				foundAny = true
				addFile(path, false)
				return nil
			})
			if !foundAny {
				problems = append(problems, item+": no .json or .botvow.json files")
			}
			continue
		}
		addFile(item, true)
	}
	return paths, skipped, problems
}

func uniqKeep(items []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, item := range items {
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	if out == nil {
		return []string{}
	}
	return out
}

// AuditChain verifies receipts and checks previous_head linkage, forks, duplicates and time order.
func AuditChain(paths []string, problems []string) *ChainReport {
	return auditChain(paths, problems, nil)
}

func auditChain(paths []string, problems []string, store *TrustStore) *ChainReport {
	errors := append([]string{}, problems...)
	var loaded []loadedReceipt
	for _, path := range paths {
		loaded = append(loaded, loadChainReceiptWithStore(path, store))
	}
	for _, row := range loaded {
		if row.OK {
			continue
		}
		for _, err := range row.Errors {
			if strings.HasPrefix(err, row.File) {
				errors = append(errors, err)
			} else {
				errors = append(errors, row.File+": "+err)
			}
		}
	}

	byHead := map[string][]loadedReceipt{}
	for _, row := range loaded {
		if row.Head == "" {
			continue
		}
		byHead[row.Head] = append(byHead[row.Head], row)
	}
	headsSorted := make([]string, 0, len(byHead))
	for head := range byHead {
		headsSorted = append(headsSorted, head)
	}
	sort.Strings(headsSorted)
	for _, head := range headsSorted {
		group := byHead[head]
		if len(group) > 1 {
			files := make([]string, len(group))
			for i, item := range group {
				files[i] = item.File
			}
			errors = append(errors, "duplicate receipt head "+head+": "+strings.Join(files, ", "))
		}
	}

	children := map[string][]loadedReceipt{}
	var roots, heads []string
	for _, row := range loaded {
		if row.Head != "" {
			heads = append(heads, row.Head)
		}
		parent := ""
		if row.PreviousHead != nil {
			parent = *row.PreviousHead
		}
		if parent == "" {
			if row.Head != "" {
				roots = append(roots, row.Head)
			}
			continue
		}
		children[parent] = append(children[parent], row)
		if _, ok := byHead[parent]; !ok {
			errors = append(errors, fmt.Sprintf("%s: missing link, previous_head %s is not among the given receipts", row.File, parent))
		}
	}

	parents := make([]string, 0, len(children))
	for parent := range children {
		parents = append(parents, parent)
	}
	sort.Strings(parents)
	for _, parent := range parents {
		group := children[parent]
		if len(group) > 1 {
			files := make([]string, len(group))
			for i, item := range group {
				files[i] = item.File
			}
			errors = append(errors, fmt.Sprintf("fork: %d receipts claim previous_head %s: %s", len(group), parent, strings.Join(files, ", ")))
		}
	}
	for _, parent := range parents {
		group := children[parent]
		parentsRows := byHead[parent]
		if len(parentsRows) == 0 {
			continue
		}
		parentRow := parentsRows[0]
		parentEnd := ""
		if parentRow.TSEnd != nil {
			parentEnd = *parentRow.TSEnd
		}
		for _, child := range group {
			childStart := ""
			if child.TSStart != nil {
				childStart = *child.TSStart
			}
			if parentEnd != "" && childStart != "" && childStart < parentEnd {
				errors = append(errors, fmt.Sprintf("%s: timestamp %s is before parent %s timestamp %s", child.File, childStart, parentRow.File, parentEnd))
			}
		}
	}

	formatSet := map[string]struct{}{}
	var formats []string
	public := make([]ChainReceipt, 0, len(loaded))
	for _, row := range loaded {
		if row.Spec != "" {
			if _, ok := formatSet[row.Spec]; !ok {
				formatSet[row.Spec] = struct{}{}
				formats = append(formats, row.Spec)
			}
		}
		item := row.ChainReceipt
		if item.Errors == nil {
			item.Errors = []string{}
		}
		public = append(public, item)
	}
	sort.Strings(formats)
	if formats == nil {
		formats = []string{}
	}

	ok := len(errors) == 0 && len(loaded) > 0
	if len(loaded) == 0 && len(errors) == 0 {
		errors = append(errors, "no receipt files to audit")
		ok = false
	}
	if errors == nil {
		errors = []string{}
	}
	status := "CHAIN FAILED"
	if ok {
		status = "CHAIN OK"
	}
	report := &ChainReport{
		OK:       ok,
		Status:   status,
		Count:    len(loaded),
		Roots:    uniqKeep(roots),
		Heads:    uniqKeep(heads),
		Formats:  formats,
		Receipts: public,
		Errors:   errors,
	}
	if ReceiptHasUntrustedKey(errors) {
		report.Error = UntrustedKey
		report.Reason = UntrustedKey
	}
	return report
}

// VerifyChainFiles audits one or more receipt files or directories.
func VerifyChainFiles(inputs []string) (*ChainReport, error) {
	if len(inputs) == 0 {
		return &ChainReport{OK: false, Status: "CHAIN FAILED", Errors: []string{"no receipt files to audit"}, Roots: []string{}, Heads: []string{}, Formats: []string{}, Receipts: []ChainReceipt{}}, nil
	}
	paths, skipped, problems := CollectReceiptPaths(inputs)
	report := AuditChain(paths, problems)
	report.Skipped = skipped
	return report, nil
}

// VerifyChainFilesWithTrustStore audits receipts and rejects untrusted signers.
func VerifyChainFilesWithTrustStore(inputs []string, store *TrustStore) (*ChainReport, error) {
	if len(inputs) == 0 {
		return &ChainReport{OK: false, Status: "CHAIN FAILED", Errors: []string{"no receipt files to audit"}, Roots: []string{}, Heads: []string{}, Formats: []string{}, Receipts: []ChainReceipt{}}, nil
	}
	paths, skipped, problems := CollectReceiptPaths(inputs)
	report := AuditChainWithTrustStore(paths, problems, store)
	report.Skipped = skipped
	return report, nil
}

func pubkeyFingerprint(b64 string) any {
	raw, err := ub64u(b64)
	if err != nil {
		return nil
	}
	sum := sha256Hex(raw)
	if len(sum) < 16 {
		return nil
	}
	return sum[:16]
}

func sidecarStatus(path string) map[string]any {
	stem := strings.TrimSuffix(path, filepath.Ext(path))
	tsrCandidates := []string{path + ".tsr", stem + ".tsr"}
	metaCandidates := []string{path + ".tsr.json", stem + ".tsr.json"}
	find := func(cands []string) (bool, any) {
		for _, cand := range cands {
			if info, err := os.Stat(cand); err == nil && !info.IsDir() {
				return true, cand
			}
		}
		return false, nil
	}
	tsrPresent, tsrPath := find(tsrCandidates)
	metaPresent, metaPath := find(metaCandidates)
	return map[string]any{
		"tsr":  map[string]any{"present": tsrPresent, "path": tsrPath},
		"meta": map[string]any{"present": metaPresent, "path": metaPath},
	}
}

// InspectFile returns a read-only receipt summary. A readable JSON file is enough to inspect.
func InspectFile(path string) (*InspectReport, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	parsed, err := parseJSON(raw)
	if err != nil {
		return nil, err
	}
	return inspectValue(path, parsed, raw, nil), nil
}

// InspectFileWithTrustStore inspects a receipt and marks untrusted signers.
func InspectFileWithTrustStore(path string, store *TrustStore) (*InspectReport, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	parsed, err := parseJSON(raw)
	if err != nil {
		return nil, err
	}
	return inspectValue(path, parsed, raw, store), nil
}

func inspectValue(path string, parsed any, raw []byte, store *TrustStore) *InspectReport {
	report := &InspectReport{
		File:       path,
		Parties:    []InspectParty{},
		Summaries:  []any{},
		Errors:     []string{},
		Timestamps: map[string]any{"genesis": nil, "seal": nil, "entries": []any{}},
		Anchors:    sidecarStatus(path),
	}
	log := asList(parsed)
	var result *VerifyResult
	if log == nil {
		report.Errors = []string{"receipt must be a JSON array of entries"}
		report.Status = "REJECTED"
		return report
	}
	verified, err := VerifyWithOptions(raw, VerifyOptions{TrustStore: store})
	if err != nil {
		report.Errors = []string{err.Error()}
		report.Status = "REJECTED"
		return report
	}
	result = verified
	report.Entries = len(log)
	report.Valid = result.OK
	report.Errors = append([]string{}, result.Errors...)
	if report.Valid {
		report.Status = "VERIFY OK"
	} else {
		report.Status = "REJECTED"
	}
	if ReceiptHasUntrustedKey(report.Errors) {
		report.Error = UntrustedKey
		report.Reason = UntrustedKey
	}
	if result.Spec != "" {
		report.Spec = result.Spec
	}
	if result.Head != "" {
		report.Head = result.Head
	} else if result.HeadHash != "" {
		report.Head = result.HeadHash
	}
	if len(log) > 0 {
		if first := asObj(log[0]); first != nil {
			if spec, ok := first["spec"].(string); ok && report.Spec == nil {
				report.Spec = spec
			}
			content := asObj(first["content"])
			if content != nil {
				for _, item := range asList(content["parties"]) {
					party := asObj(item)
					if party == nil {
						continue
					}
					kind := "bot"
					if k, ok := party["kind"].(string); ok && k != "" {
						kind = k
					}
					row := InspectParty{Kid: party["kid"], Name: party["name"], Kind: kind}
					var edRaw, pqRaw []byte
					if pub, ok := party["pubkey"].(string); ok {
						row.Ed25519 = pubkeyFingerprint(pub)
						edRaw, _ = ub64u(pub)
					}
					if pq, ok := party["pq_pubkey"].(string); ok {
						row.MLDSA87 = pubkeyFingerprint(pq)
						pqRaw, _ = ub64u(pq)
						if alg, ok := party["pq_alg"].(string); ok && alg != "" {
							row.PQAlg = alg
						} else {
							row.PQAlg = pqAlg
						}
					}
					if len(edRaw) > 0 {
						if fp, err := PublicKeyFingerprint(edRaw, pqRaw); err == nil {
							row.Fingerprint = fp
						}
					}
					report.Parties = append(report.Parties, row)
				}
			}
		}
		if last := asObj(log[len(log)-1]); last != nil {
			if head, ok := last["entry_hash"].(string); ok && report.Head == nil {
				report.Head = head
			}
		}
	}
	if prev := previousHeadRef(log); prev != "" {
		report.PreviousHead = prev
	}
	var entries []any
	var genesis, seal any
	var payload any
	var tool any
	for _, rawEntry := range log {
		entry := asObj(rawEntry)
		if entry == nil {
			continue
		}
		entries = append(entries, map[string]any{"seq": entry["seq"], "type": entry["type"], "ts": entry["ts"]})
		if entry["type"] == "genesis" && genesis == nil {
			genesis = entry["ts"]
		}
		if entry["type"] == "seal" {
			seal = entry["ts"]
		}
		content := asObj(entry["content"])
		if content == nil {
			continue
		}
		if summary, ok := content["summary"].(string); ok {
			report.Summaries = append(report.Summaries, map[string]any{"seq": entry["seq"], "type": entry["type"], "summary": summary})
		}
		if payload == nil {
			if p, ok := content["payload_sha256"].(string); ok {
				payload = p
			}
		}
		for _, item := range asList(content["refs"]) {
			ref := asObj(item)
			if ref != nil && ref["type"] == "mcp.tool_call" {
				if id, ok := ref["id"].(string); ok {
					tool = id
				}
			}
		}
	}
	report.Timestamps = map[string]any{"genesis": genesis, "seal": seal, "entries": entries}
	report.PayloadSHA256 = payload
	report.Tool = tool
	if report.Errors == nil {
		report.Errors = []string{}
	}
	return report
}

// InspectJSON is InspectFile for an already loaded document.
func InspectJSON(path string, raw []byte) (*InspectReport, error) {
	parsed, err := parseJSON(raw)
	if err != nil {
		return nil, err
	}
	return inspectValue(path, parsed, raw, nil), nil
}
