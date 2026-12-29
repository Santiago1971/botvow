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
	"strings"
)

const UntrustedKey = "untrusted_key"

// TrustStore is an additive verification policy: after a receipt is
// cryptographically valid, every genesis party must match a pinned key.
type TrustStore struct {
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

func (s *TrustStore) addFingerprint(value string) {
	text := fingerprintHex(value)
	if text == "" {
		return
	}
	if _, err := hex.DecodeString(text); err != nil {
		return
	}
	switch len(text) {
	case 64:
		s.fingerprints[text] = struct{}{}
	case 16:
		s.prefixes[text] = struct{}{}
	}
}

func (s *TrustStore) addKeyBytes(raw []byte) {
	if len(raw) == 0 {
		return
	}
	s.keys[string(raw)] = struct{}{}
	digest := sha256Hex(raw)
	s.fingerprints[digest] = struct{}{}
	s.prefixes[digest[:16]] = struct{}{}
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

func (s *TrustStore) addParty(party map[string]any) {
	if party == nil {
		return
	}
	ed := partyEd25519(party)
	pq := partyMLDSA87(party)
	if len(ed) > 0 {
		s.addKeyBytes(ed)
	}
	if len(pq) > 0 {
		s.addKeyBytes(pq)
	}
	if len(ed) > 0 {
		if fp, err := PublicKeyFingerprint(ed, pq); err == nil {
			s.addFingerprint(fp)
		}
	}
	if fp, ok := party["fingerprint"].(string); ok {
		s.addFingerprint(fp)
	}
}

func (s *TrustStore) MatchesParty(party map[string]any) bool {
	if s == nil || party == nil {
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
		if _, ok := s.keys[string(key)]; ok {
			return true
		}
	}
	for _, digest := range fps {
		digest = strings.ToLower(digest)
		if _, ok := s.fingerprints[digest]; ok {
			return true
		}
		if len(digest) >= 16 {
			if _, ok := s.prefixes[digest[:16]]; ok {
				return true
			}
		}
	}
	return false
}

func ingestEntry(store *TrustStore, entry any) {
	switch v := entry.(type) {
	case string:
		text := strings.TrimSpace(v)
		hexText := fingerprintHex(text)
		if (strings.HasPrefix(strings.ToLower(text), "sha256:") || len(hexText) == 16 || len(hexText) == 64) && isHex(hexText) {
			store.addFingerprint(text)
			if len(hexText) == 64 {
				if raw, err := hex.DecodeString(hexText); err == nil && len(raw) == 32 {
					store.addKeyBytes(raw)
				}
			}
			return
		}
		if raw := decodeKeyBytes(text); len(raw) > 0 {
			store.addKeyBytes(raw)
		}
	case map[string]any:
		cleaned := map[string]any{}
		for k, val := range v {
			if k == "privkey" || k == "pq_privkey" || k == "private_key" || k == "secret_key" {
				continue
			}
			cleaned[k] = val
		}
		store.addParty(cleaned)
	}
}

func isHex(text string) bool {
	if text == "" {
		return false
	}
	_, err := hex.DecodeString(text)
	return err == nil
}

func ingestJSONValue(store *TrustStore, value any) {
	if list := asList(value); list != nil {
		if trustStoreLooksLikeReceipt(value) {
			return
		}
		for _, item := range list {
			ingestEntry(store, item)
		}
		return
	}
	obj := asObj(value)
	if obj == nil {
		return
	}
	if list := asList(obj["trusted_keys"]); list != nil {
		for _, item := range list {
			ingestEntry(store, item)
		}
		return
	}
	if list := asList(obj["keys"]); list != nil {
		for _, item := range list {
			ingestEntry(store, item)
		}
		return
	}
	ingestEntry(store, obj)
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
					ingestEntry(store, text)
				}
				return nil
			}
			ingestJSONValue(store, value)
			return nil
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
	ingestJSONValue(store, value)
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

func untrustedKeyErrors(log []any, store *TrustStore) []string {
	var errors []string
	for _, party := range receiptParties(log) {
		if store.MatchesParty(party) {
			continue
		}
		kid, _ := party["kid"].(string)
		if kid == "" {
			kid = "(unknown kid)"
		}
		detail := fmt.Sprintf("%s: signer %s is not in the trust store", UntrustedKey, kid)
		ed := partyEd25519(party)
		pq := partyMLDSA87(party)
		if len(ed) > 0 {
			if fp, err := PublicKeyFingerprint(ed, pq); err == nil {
				detail += " (fingerprint " + fp + ")"
			}
		}
		errors = append(errors, detail)
	}
	return errors
}

func applyTrustStore(result *VerifyResult, log []any, store *TrustStore) *VerifyResult {
	if store == nil || result == nil || !result.OK {
		return result
	}
	errors := untrustedKeyErrors(log, store)
	if len(errors) == 0 {
		return result
	}
	out := *result
	out.OK = false
	out.Errors = append(append([]string{}, result.Errors...), errors...)
	return &out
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
	for _, err := range errors {
		if strings.Contains(err, UntrustedKey) {
			return true
		}
	}
	return false
}
