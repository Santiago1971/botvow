// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package botvow

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	UntrustedKey   = "untrusted_key"
	KeyNotYetValid = "key_not_yet_valid"
	KeyExpired     = "key_expired"
	KeyRevoked     = "key_revoked"
)

var iso8601UTC = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$`)

// TrustEntry is one pinned key or fingerprint with optional lifecycle metadata.
type TrustEntry struct {
	fingerprints map[string]struct{}
	prefixes     map[string]struct{}
	keys         map[string]struct{}
	label        string
	notBefore    *time.Time
	notAfter     *time.Time
	revokedAt    *time.Time
	revoked      bool
}

// TrustStore is an additive verification policy: after a receipt is
// cryptographically valid, every genesis party must match a pinned key.
type TrustStore struct {
	entries      []*TrustEntry
	fingerprints map[string]struct{}
	prefixes     map[string]struct{}
	keys         map[string]struct{}
}

// VerifyOptions selects optional verification policy. A nil TrustStore keeps
// the existing cryptographic check unchanged.
type VerifyOptions struct {
	TrustStore   *TrustStore
	ExpectedHead string
}

func newTrustEntry() *TrustEntry {
	return &TrustEntry{
		fingerprints: map[string]struct{}{},
		prefixes:     map[string]struct{}{},
		keys:         map[string]struct{}{},
	}
}

func newTrustStore() *TrustStore {
	return &TrustStore{
		fingerprints: map[string]struct{}{},
		prefixes:     map[string]struct{}{},
		keys:         map[string]struct{}{},
	}
}

func decodeKeyBytes(value string) []byte {
	text := strings.TrimSpace(value)
	if text == "" {
		return nil
	}
	if raw, err := hex.DecodeString(text); err == nil && len(raw) > 0 && len(text)%2 == 0 {
		return raw
	}
	if raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(text, "=")); err == nil && len(raw) > 0 {
		return raw
	}
	if raw, err := base64.URLEncoding.DecodeString(padB64(text)); err == nil && len(raw) > 0 {
		return raw
	}
	if raw, err := base64.StdEncoding.DecodeString(padB64(text)); err == nil && len(raw) > 0 {
		return raw
	}
	if raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(text, "=")); err == nil && len(raw) > 0 {
		return raw
	}
	return nil
}

func padB64(text string) string {
	if m := len(text) % 4; m != 0 {
		return text + strings.Repeat("=", 4-m)
	}
	return text
}

// PublicKeyFingerprint returns the canonical sha256:<hex> fingerprint of the
// normalised public key material. Hybrid parties hash Ed25519 || ML-DSA-87.
func PublicKeyFingerprint(edRaw, pqRaw []byte) (string, error) {
	if len(edRaw) == 0 {
		return "", fmt.Errorf("public key fingerprint needs Ed25519 public key bytes")
	}
	material := append([]byte{}, edRaw...)
	if len(pqRaw) > 0 {
		material = append(material, pqRaw...)
	}
	sum := sha256.Sum256(material)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func fingerprintHex(value string) string {
	text := strings.ToLower(strings.TrimSpace(value))
	return strings.TrimPrefix(text, "sha256:")
}

func parseISO8601UTC(value, field string) (time.Time, error) {
	text := strings.TrimSpace(value)
	if text == "" || !iso8601UTC.MatchString(text) {
		return time.Time{}, fmt.Errorf("trust store %s is not a parseable ISO-8601 UTC timestamp: %s", field, value)
	}
	parsed, err := time.Parse(time.RFC3339Nano, text)
	if err != nil {
		parsed, err = time.Parse(time.RFC3339, text)
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("trust store %s is not a parseable ISO-8601 UTC timestamp: %s", field, value)
	}
	return parsed.UTC(), nil
}

func parseReceiptTS(value string) *time.Time {
	parsed, err := parseISO8601UTC(value, "ts")
	if err != nil {
		return nil
	}
	return &parsed
}

func (e *TrustEntry) addFingerprint(value string) {
	text := fingerprintHex(value)
	if text == "" {
		return
	}
	if _, err := hex.DecodeString(text); err != nil {
		return
	}
	switch len(text) {
	case 64:
		e.fingerprints[text] = struct{}{}
	case 16:
		e.prefixes[text] = struct{}{}
	}
}

func (e *TrustEntry) addKeyBytes(raw []byte) {
	if len(raw) == 0 {
		return
	}
	e.keys[string(raw)] = struct{}{}
	digest := sha256Hex(raw)
	e.fingerprints[digest] = struct{}{}
	e.prefixes[digest[:16]] = struct{}{}
}

func partyEd25519(party map[string]any) []byte {
	for _, field := range []string{"pubkey", "ed25519_public_key", "public_key", "ed25519"} {
		if text, ok := party[field].(string); ok {
			if raw := decodeKeyBytes(text); len(raw) == 32 {
				return raw
			}
		}
	}
	return nil
}

func partyMLDSA87(party map[string]any) []byte {
	for _, field := range []string{"pq_pubkey", "mldsa87_public_key", "pq_public_key"} {
		if text, ok := party[field].(string); ok {
			if raw := decodeKeyBytes(text); len(raw) == 2592 {
				return raw
			}
		}
	}
	return nil
}

func (e *TrustEntry) addParty(party map[string]any) {
	if party == nil {
		return
	}
	ed := partyEd25519(party)
	pq := partyMLDSA87(party)
	if len(ed) > 0 {
		e.addKeyBytes(ed)
	}
	if len(pq) > 0 {
		e.addKeyBytes(pq)
	}
	if len(ed) > 0 {
		if fp, err := PublicKeyFingerprint(ed, pq); err == nil {
			e.addFingerprint(fp)
		}
	}
	if fp, ok := party["fingerprint"].(string); ok {
		e.addFingerprint(fp)
	}
}

func (e *TrustEntry) matchesParty(party map[string]any) bool {
	if e == nil || party == nil {
		return false
	}
	ed := partyEd25519(party)
	pq := partyMLDSA87(party)
	var keys [][]byte
	var fps []string
	if len(ed) > 0 {
		keys = append(keys, ed)
		fps = append(fps, sha256Hex(ed))
		if fp, err := PublicKeyFingerprint(ed, pq); err == nil {
			fps = append(fps, fingerprintHex(fp))
		}
	}
	if len(pq) > 0 {
		keys = append(keys, pq)
		fps = append(fps, sha256Hex(pq))
	}
	if fp, ok := party["fingerprint"].(string); ok {
		fps = append(fps, fingerprintHex(fp))
	}
	for _, key := range keys {
		if _, ok := e.keys[string(key)]; ok {
			return true
		}
	}
	for _, digest := range fps {
		digest = strings.ToLower(digest)
		if _, ok := e.fingerprints[digest]; ok {
			return true
		}
		if len(digest) >= 16 {
			if _, ok := e.prefixes[digest[:16]]; ok {
				return true
			}
		}
	}
	return false
}

func (e *TrustEntry) policyError(receiptTS *time.Time) string {
	if e == nil || receiptTS == nil {
		return ""
	}
	if e.revoked && e.revokedAt == nil {
		return KeyRevoked
	}
	if e.revokedAt != nil && !receiptTS.Before(*e.revokedAt) {
		return KeyRevoked
	}
	if e.notBefore != nil && receiptTS.Before(*e.notBefore) {
		return KeyNotYetValid
	}
	if e.notAfter != nil && receiptTS.After(*e.notAfter) {
		return KeyExpired
	}
	return ""
}

func (s *TrustStore) addEntry(entry *TrustEntry) {
	if s == nil || entry == nil {
		return
	}
	s.entries = append(s.entries, entry)
	for fp := range entry.fingerprints {
		s.fingerprints[fp] = struct{}{}
	}
	for prefix := range entry.prefixes {
		s.prefixes[prefix] = struct{}{}
	}
	for key := range entry.keys {
		s.keys[key] = struct{}{}
	}
}

func (s *TrustStore) matchingEntries(party map[string]any) []*TrustEntry {
	var matches []*TrustEntry
	if s == nil {
		return matches
	}
	for _, entry := range s.entries {
		if entry.matchesParty(party) {
			matches = append(matches, entry)
		}
	}
	return matches
}

func (s *TrustStore) MatchesParty(party map[string]any) bool {
	return len(s.matchingEntries(party)) > 0
}

func applyLifecycle(entry *TrustEntry, source map[string]any) error {
	if source == nil {
		return nil
	}
	if raw, ok := source["label"]; ok && raw != nil {
		text, isString := raw.(string)
		if !isString {
			return fmt.Errorf("trust store label must be a string")
		}
		entry.label = text
	}
	for _, field := range []string{"not_before", "not_after", "revoked_at"} {
		raw, ok := source[field]
		if !ok || raw == nil {
			continue
		}
		text, isString := raw.(string)
		if !isString {
			return fmt.Errorf("trust store %s is not a parseable ISO-8601 UTC timestamp", field)
		}
		parsed, err := parseISO8601UTC(text, field)
		if err != nil {
			return err
		}
		switch field {
		case "not_before":
			entry.notBefore = &parsed
		case "not_after":
			entry.notAfter = &parsed
		case "revoked_at":
			entry.revokedAt = &parsed
		}
	}
	if raw, ok := source["revoked"]; ok && raw != nil {
		flag, isBool := raw.(bool)
		if !isBool {
			return fmt.Errorf("trust store revoked must be a boolean")
		}
		entry.revoked = flag
	}
	return nil
}

func ingestEntry(store *TrustStore, entry any) error {
	switch v := entry.(type) {
	case string:
		text := strings.TrimSpace(v)
		item := newTrustEntry()
		hexText := fingerprintHex(text)
		if (strings.HasPrefix(strings.ToLower(text), "sha256:") || len(hexText) == 16 || len(hexText) == 64) && isHex(hexText) {
			item.addFingerprint(text)
			if len(hexText) == 64 {
				if raw, err := hex.DecodeString(hexText); err == nil && len(raw) == 32 {
					item.addKeyBytes(raw)
				}
			}
			if len(item.fingerprints) > 0 || len(item.prefixes) > 0 || len(item.keys) > 0 {
				store.addEntry(item)
			}
			return nil
		}
		if raw := decodeKeyBytes(text); len(raw) > 0 {
			item.addKeyBytes(raw)
			store.addEntry(item)
		}
	case map[string]any:
		cleaned := map[string]any{}
		for k, val := range v {
			if k == "privkey" || k == "pq_privkey" || k == "private_key" || k == "secret_key" {
				continue
			}
			cleaned[k] = val
		}
		item := newTrustEntry()
		if err := applyLifecycle(item, cleaned); err != nil {
			return err
		}
		item.addParty(cleaned)
		if len(item.fingerprints) > 0 || len(item.prefixes) > 0 || len(item.keys) > 0 {
			store.addEntry(item)
		}
	}
	return nil
}

func isHex(text string) bool {
	if text == "" {
		return false
	}
	_, err := hex.DecodeString(text)
	return err == nil
}

func ingestJSONValue(store *TrustStore, value any) error {
	if list := asList(value); list != nil {
		if trustStoreLooksLikeReceipt(value) {
			return nil
		}
		for _, item := range list {
			if err := ingestEntry(store, item); err != nil {
				return err
			}
		}
		return nil
	}
	obj := asObj(value)
	if obj == nil {
		return nil
	}
	if list := asList(obj["trusted_keys"]); list != nil {
		for _, item := range list {
			if err := ingestEntry(store, item); err != nil {
				return err
			}
		}
		return nil
	}
	if list := asList(obj["keys"]); list != nil {
		for _, item := range list {
			if err := ingestEntry(store, item); err != nil {
				return err
			}
		}
		return nil
	}
	return ingestEntry(store, obj)
}

func trustStoreLooksLikeReceipt(value any) bool {
	list := asList(value)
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

func isKeyFilename(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".pub") || strings.HasSuffix(lower, ".pub.json")
}

// LoadTrustStore reads a JSON trust store or a directory of public key files.
func LoadTrustStore(path string) (*TrustStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("trusted-keys path is empty")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("trusted-keys path not found: %s", path)
	}
	store := newTrustStore()
	if info.IsDir() {
		err := filepath.Walk(path, func(full string, fi os.FileInfo, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if fi.IsDir() {
				name := fi.Name()
				if name == ".git" || name == "__pycache__" || name == "node_modules" {
					return filepath.SkipDir
				}
				return nil
			}
			if !isKeyFilename(fi.Name()) {
				return nil
			}
			raw, readErr := os.ReadFile(full)
			if readErr != nil {
				return nil
			}
			value, parseErr := parseJSON(raw)
			if parseErr != nil {
				text := strings.TrimSpace(string(raw))
				if text != "" {
					return ingestEntry(store, text)
				}
				return nil
			}
			return ingestJSONValue(store, value)
		})
		if err != nil {
			return nil, err
		}
		return store, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	value, err := parseJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("trusted-keys JSON: %w", err)
	}
	if err := ingestJSONValue(store, value); err != nil {
		return nil, err
	}
	return store, nil
}

func receiptParties(log []any) []map[string]any {
	if len(log) == 0 {
		return nil
	}
	first := asObj(log[0])
	if first == nil {
		return nil
	}
	content := asObj(first["content"])
	if content == nil {
		return nil
	}
	var parties []map[string]any
	for _, item := range asList(content["parties"]) {
		if party := asObj(item); party != nil {
			parties = append(parties, party)
		}
	}
	return parties
}

func receiptTimestamps(log []any) []*time.Time {
	var stamps []*time.Time
	for _, item := range log {
		entry := asObj(item)
		if entry == nil {
			continue
		}
		if text, ok := entry["ts"].(string); ok {
			if parsed := parseReceiptTS(text); parsed != nil {
				stamps = append(stamps, parsed)
			}
		}
	}
	return stamps
}

func partyFingerprint(party map[string]any) (string, string) {
	kid, _ := party["kid"].(string)
	if kid == "" {
		kid = "(unknown kid)"
	}
	ed := partyEd25519(party)
	pq := partyMLDSA87(party)
	fp := ""
	if len(ed) > 0 {
		if value, err := PublicKeyFingerprint(ed, pq); err == nil {
			fp = value
		}
	}
	return kid, fp
}

func entryAllows(matches []*TrustEntry, stamp *time.Time) string {
	var first string
	for _, entry := range matches {
		err := entry.policyError(stamp)
		if err == "" {
			return ""
		}
		if first == "" {
			first = err
		}
	}
	return first
}

func trustPolicyErrors(log []any, store *TrustStore) (string, []string) {
	var errors []string
	parties := receiptParties(log)
	for _, party := range parties {
		if store.MatchesParty(party) {
			continue
		}
		kid, fp := partyFingerprint(party)
		detail := fmt.Sprintf("%s: signer %s is not in the trust store", UntrustedKey, kid)
		if fp != "" {
			detail += " (fingerprint " + fp + ")"
		}
		errors = append(errors, detail)
	}
	if len(errors) > 0 {
		return UntrustedKey, errors
	}
	stamps := receiptTimestamps(log)
	if len(stamps) == 0 {
		stamps = []*time.Time{nil}
	}
	code := ""
	for _, party := range parties {
		matches := store.matchingEntries(party)
		kid, fp := partyFingerprint(party)
		for _, stamp := range stamps {
			policy := entryAllows(matches, stamp)
			if policy == "" {
				continue
			}
			if code == "" {
				code = policy
			}
			when := "(missing ts)"
			if stamp != nil {
				when = stamp.UTC().Format("2006-01-02T15:04:05Z")
			}
			detail := fmt.Sprintf("%s: signer %s at %s", policy, kid, when)
			if fp != "" {
				detail += " (fingerprint " + fp + ")"
			}
			errors = append(errors, detail)
			break
		}
	}
	return code, errors
}

func untrustedKeyErrors(log []any, store *TrustStore) []string {
	code, errors := trustPolicyErrors(log, store)
	if code == UntrustedKey {
		return errors
	}
	return nil
}

func applyTrustStore(result *VerifyResult, log []any, store *TrustStore) *VerifyResult {
	if store == nil || result == nil || !result.OK {
		return result
	}
	_, errors := trustPolicyErrors(log, store)
	if len(errors) == 0 {
		return result
	}
	out := *result
	out.OK = false
	out.Errors = append(append([]string{}, result.Errors...), errors...)
	return attachVerifyCodes(&out)
}

// VerifyWithTrustStore verifies a receipt, then checks every signer against the store.
func VerifyWithTrustStore(data []byte, store *TrustStore) (*VerifyResult, error) {
	return VerifyWithOptions(data, VerifyOptions{TrustStore: store})
}

// VerifyWithOptions is VerifyChain plus optional head and trust-store policy.
func VerifyWithOptions(data []byte, opts VerifyOptions) (*VerifyResult, error) {
	v, err := parseJSON(data)
	if err != nil {
		return nil, err
	}
	result := verifyValue(v, opts.ExpectedHead)
	return applyTrustStore(result, asList(v), opts.TrustStore), nil
}

// AuditChainWithTrustStore audits a chain and rejects untrusted signers.
func AuditChainWithTrustStore(paths []string, problems []string, store *TrustStore) *ChainReport {
	return auditChain(paths, problems, store)
}

func ReceiptHasUntrustedKey(errors []string) bool {
	return ReceiptTrustError(errors) == UntrustedKey
}

// ReceiptTrustError returns the first trust-store policy error code in errors.
func ReceiptTrustError(errors []string) string {
	codes := []string{UntrustedKey, KeyRevoked, KeyNotYetValid, KeyExpired}
	for _, err := range errors {
		for _, code := range codes {
			if strings.Contains(err, code) {
				return code
			}
		}
	}
	return ""
}

func IsTrustPolicyError(code string) bool {
	switch code {
	case UntrustedKey, KeyRevoked, KeyNotYetValid, KeyExpired:
		return true
	default:
		return false
	}
}
