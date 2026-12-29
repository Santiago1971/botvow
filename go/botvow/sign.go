// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package botvow

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

var hex64Digest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// KeyPair is a local BotVow signing identity. Private seeds stay in this
// struct or in a .key.json file. They are never written into a receipt.
type KeyPair struct {
	Spec      string `json:"spec"`
	Kid       string `json:"kid"`
	Name      string `json:"name"`
	Kind      string `json:"kind,omitempty"`
	Platform  string `json:"platform,omitempty"`
	AgentCard string `json:"agent_card,omitempty"`
	PubKey    string `json:"pubkey"`
	PQAlg     string `json:"pq_alg,omitempty"`
	PQPubKey  string `json:"pq_pubkey,omitempty"`
	PrivKey   string `json:"privkey,omitempty"`
	PQPrivKey string `json:"pq_privkey,omitempty"`

	edSeed []byte
	pqSeed []byte
	edPub  []byte
	pqPub  []byte
	hybrid bool
}

// Party is the public identity stored in a receipt genesis.
type Party struct {
	Kid       string `json:"kid"`
	Name      string `json:"name"`
	PubKey    string `json:"pubkey"`
	Kind      string `json:"kind,omitempty"`
	Platform  string `json:"platform,omitempty"`
	AgentCard string `json:"agent_card,omitempty"`
	PQAlg     string `json:"pq_alg,omitempty"`
	PQPubKey  string `json:"pq_pubkey,omitempty"`
}

// ReceiptOptions controls CreateSealedReceipt / Seal.
type ReceiptOptions struct {
	PayloadSHA256 string
	Summary       string
	Purpose       string
	Spec          string
	Timestamp     string
}

func b64u(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func utcNow() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05Z")
}

func jsonNumber(n int) json.Number {
	return json.Number(fmt.Sprintf("%d", n))
}

func asJSONValue(v any) (any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return parseJSON(raw)
}

func publicPartyOf(k *KeyPair) Party {
	p := Party{
		Kid:       k.Kid,
		Name:      k.Name,
		PubKey:    k.PubKey,
		Kind:      k.Kind,
		Platform:  k.Platform,
		AgentCard: k.AgentCard,
	}
	if k.hybrid {
		p.PQAlg = pqAlg
		p.PQPubKey = k.PQPubKey
	}
	return p
}

func (k *KeyPair) PublicParty() Party {
	return publicPartyOf(k)
}

func fillKeyMaterial(k *KeyPair) error {
	if k.PubKey == "" || k.Kid == "" || k.Name == "" {
		return fmt.Errorf("key file needs kid, name and pubkey")
	}
	edPub, err := ub64u(k.PubKey)
	if err != nil || len(edPub) != ed25519PubLen {
		return fmt.Errorf("invalid Ed25519 public key")
	}
	k.edPub = edPub
	if k.PQPubKey != "" || k.PQPrivKey != "" {
		if k.PQAlg != "" && k.PQAlg != pqAlg {
			return fmt.Errorf("pq_alg must be %s", pqAlg)
		}
		pqPub, err := ub64u(k.PQPubKey)
		if err != nil || len(pqPub) != mldsa87PubLen {
			return fmt.Errorf("invalid ML-DSA-87 public key")
		}
		if k.Kid != kidV2(edPub, pqPub) {
			return fmt.Errorf("kid does not match the two public keys")
		}
		k.pqPub = pqPub
		k.hybrid = true
		k.PQAlg = pqAlg
	} else if k.Kid != kidOf(edPub) {
		return fmt.Errorf("kid does not match the public key")
	}
	if k.PrivKey != "" {
		seed, err := ub64u(k.PrivKey)
		if err != nil || len(seed) != ed25519.SeedSize {
			return fmt.Errorf("invalid Ed25519 private seed")
		}
		derived := ed25519.NewKeyFromSeed(seed)
		if !equalBytes(derived[32:], edPub) {
			return fmt.Errorf("kid or pubkey does not match the private key")
		}
		k.edSeed = seed
	}
	if k.PQPrivKey != "" {
		seed, err := ub64u(k.PQPrivKey)
		if err != nil || len(seed) != mldsa87SeedLen {
			return fmt.Errorf("invalid ML-DSA-87 seed")
		}
		derived, err := mldsa87PublicFromSeed(seed)
		if err != nil {
			return err
		}
		if !equalBytes(derived, k.pqPub) {
			return fmt.Errorf("pq_pubkey does not match pq_privkey")
		}
		k.pqSeed = seed
	}
	if k.Kind == "" {
		k.Kind = "bot"
	}
	if k.Platform == "" {
		k.Platform = "bot"
	}
	return nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

func newEd25519() (seed, pub []byte, err error) {
	seed = make([]byte, ed25519.SeedSize)
	if _, err = rand.Read(seed); err != nil {
		return nil, nil, err
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return seed, []byte(priv.Public().(ed25519.PublicKey)), nil
}

func newKeyPair(name, kind, platform string, hybrid bool) (*KeyPair, error) {
	if name == "" {
		return nil, fmt.Errorf("name is required")
	}
	if kind == "" {
		kind = "bot"
	}
	if platform == "" {
		platform = "bot"
	}
	edSeed, edPub, err := newEd25519()
	if err != nil {
		return nil, err
	}
	k := &KeyPair{
		Name:     name,
		Kind:     kind,
		Platform: platform,
		PubKey:   b64u(edPub),
		PrivKey:  b64u(edSeed),
		edSeed:   edSeed,
		edPub:    edPub,
	}
	if !hybrid {
		k.Spec = "botvow/0.1-key"
		k.Kid = kidOf(edPub)
		return k, nil
	}
	pqSeed := make([]byte, mldsa87SeedLen)
	if _, err := rand.Read(pqSeed); err != nil {
		return nil, err
	}
	pqPub, err := mldsa87PublicFromSeed(pqSeed)
	if err != nil {
		return nil, err
	}
	k.Spec = "botvow/0.2-key"
	k.PQAlg = pqAlg
	k.PQPubKey = b64u(pqPub)
	k.PQPrivKey = b64u(pqSeed)
	k.Kid = kidV2(edPub, pqPub)
	k.pqSeed = pqSeed
	k.pqPub = pqPub
	k.hybrid = true
	return k, nil
}

// GenerateKeyPair01 creates a botvow/0.1 Ed25519 identity.
func GenerateKeyPair01(name string) (*KeyPair, error) {
	return newKeyPair(name, "bot", "bot", false)
}

// GenerateKeyPair03 creates a hybrid botvow/0.3 identity (Ed25519 + ML-DSA-87).
func GenerateKeyPair03(name string) (*KeyPair, error) {
	return newKeyPair(name, "bot", "bot", true)
}

// GenerateParty creates a signing identity. pq=true selects the hybrid 0.3 keys.
func GenerateParty(name string, pq bool, kind, platform string) (*KeyPair, error) {
	return newKeyPair(name, kind, platform, pq)
}

// LoadKeyFile reads a .key.json or .pub.json party file.
func LoadKeyFile(path string, needPrivate bool) (*KeyPair, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var k KeyPair
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := fillKeyMaterial(&k); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if needPrivate {
		if len(k.edSeed) == 0 {
			return nil, fmt.Errorf("%s: this file has no private key", path)
		}
		if k.hybrid && len(k.pqSeed) == 0 {
			return nil, fmt.Errorf("%s: a hybrid key file needs both privkey and pq_privkey", path)
		}
	}
	return &k, nil
}

func writeJSONFile(path string, obj any, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	raw, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// WriteKeyFiles writes the private .key.json and a matching .pub.json.
func WriteKeyFiles(k *KeyPair, keyPath string) (string, error) {
	priv := *k
	priv.edSeed, priv.pqSeed, priv.edPub, priv.pqPub = nil, nil, nil, nil
	if err := writeJSONFile(keyPath, priv, 0o600); err != nil {
		return "", err
	}
	pubPath := keyPath + ".pub.json"
	if len(keyPath) > 9 && keyPath[len(keyPath)-9:] == ".key.json" {
		pubPath = keyPath[:len(keyPath)-9] + ".pub.json"
	}
	pub := k.PublicParty()
	pubDoc := map[string]any{
		"kid":    pub.Kid,
		"name":   pub.Name,
		"pubkey": pub.PubKey,
	}
	if pub.Kind != "" {
		pubDoc["kind"] = pub.Kind
	}
	if pub.Platform != "" {
		pubDoc["platform"] = pub.Platform
	}
	if pub.AgentCard != "" {
		pubDoc["agent_card"] = pub.AgentCard
	}
	if k.hybrid {
		pubDoc["spec"] = "botvow/0.2-pub"
		pubDoc["pq_alg"] = pqAlg
		pubDoc["pq_pubkey"] = pub.PQPubKey
	} else {
		pubDoc["spec"] = "botvow/0.1-pub"
	}
	if err := writeJSONFile(pubPath, pubDoc, 0o644); err != nil {
		return "", err
	}
	return pubPath, nil
}

func chooseSpec(parties []*KeyPair, specName string) (string, error) {
	hybrid := 0
	for _, p := range parties {
		if p.hybrid {
			hybrid++
		}
	}
	if hybrid != 0 && hybrid != len(parties) {
		return "", fmt.Errorf("cannot mix botvow/0.1 (Ed25519 only) and hybrid keys in one receipt")
	}
	spec := specName
	if spec == "" {
		if hybrid == len(parties) {
			spec = specV3
		} else {
			spec = specV1
		}
	}
	if spec == specV3 && hybrid != len(parties) {
		return "", fmt.Errorf("botvow/0.3 needs hybrid keys (Ed25519 and ML-DSA-87) for every party")
	}
	if spec == specV1 && hybrid != 0 {
		return "", fmt.Errorf("botvow/0.1 receipts use Ed25519-only keys")
	}
	if spec != specV1 && spec != specV3 {
		return "", fmt.Errorf("Go signer writes botvow/0.1 or botvow/0.3")
	}
	return spec, nil
}

func chainIDFor(parties []Party, purpose string) string {
	var blob []byte
	for _, p := range parties {
		raw, _ := ub64u(p.PubKey)
		blob = append(blob, raw...)
	}
	blob = append(blob, []byte(purpose)...)
	sum := sha256.Sum256(blob)
	return "bv-" + hex.EncodeToString(sum[:])[:12]
}

func pqContextFor(spec string) []byte {
	if spec == specV3 {
		return pqContextV3
	}
	return pqContext
}

func signEntry(entry map[string]any, k *KeyPair) error {
	if len(k.edSeed) == 0 {
		return fmt.Errorf("missing private key for %s", k.Kid)
	}
	msg := canon(bodyOf(entry))
	priv := ed25519.NewKeyFromSeed(k.edSeed)
	edSig := ed25519.Sign(priv, msg)
	sigs, _ := entry["signatures"].([]any)
	sigs = append(sigs, map[string]any{"kid": k.Kid, "alg": "Ed25519", "sig": b64u(edSig)})
	if k.hybrid {
		if len(k.pqSeed) == 0 {
			return fmt.Errorf("missing ML-DSA-87 seed for %s", k.Kid)
		}
		spec, _ := entry["spec"].(string)
		pqSig, err := mldsa87SignSeed(k.pqSeed, msg, pqContextFor(spec), nil)
		if err != nil {
			return err
		}
		sigs = append(sigs, map[string]any{"kid": k.Kid, "alg": pqAlg, "sig": b64u(pqSig)})
	}
	entry["signatures"] = sigs
	return nil
}

func makeEntry(chain string, seq int, prev, ts, etype, author string, content map[string]any, signers []*KeyPair, spec string) (map[string]any, error) {
	entry := map[string]any{
		"spec":      spec,
		"chain_id":  chain,
		"seq":       jsonNumber(seq),
		"prev_hash": prev,
		"ts":        ts,
		"type":      etype,
		"author":    author,
		"content":   content,
	}
	ready, err := asJSONValue(entry)
	if err != nil {
		return nil, err
	}
	obj := asObj(ready)
	for _, signer := range signers {
		if err := signEntry(obj, signer); err != nil {
			return nil, err
		}
	}
	obj["entry_hash"] = entryHashOf(obj)
	return obj, nil
}

func summaryContent(text, payload string) map[string]any {
	return map[string]any{
		"summary":                    text,
		"summary_sha256":             sha256Hex([]byte(text)),
		"consent_to_publish_summary": true,
		"payload_sha256":             payload,
	}
}

// CreateSealedReceipt writes a complete two-party receipt. Every private key must be present.
func CreateSealedReceipt(parties []*KeyPair, opt ReceiptOptions) ([]map[string]any, error) {
	if len(parties) < 2 {
		return nil, fmt.Errorf("a vow needs at least two parties")
	}
	if !hex64Digest.MatchString(opt.PayloadSHA256) {
		return nil, fmt.Errorf("payload SHA-256 must be 64 lowercase hex characters")
	}
	if opt.Summary == "" {
		return nil, fmt.Errorf("provide a short summary")
	}
	for _, p := range parties {
		if p == nil || len(p.edSeed) == 0 {
			return nil, fmt.Errorf("CreateSealedReceipt needs every party's private key")
		}
	}
	spec, err := chooseSpec(parties, opt.Spec)
	if err != nil {
		return nil, err
	}
	purpose := opt.Purpose
	if purpose == "" {
		purpose = "delivery"
	}
	ts := opt.Timestamp
	if ts == "" {
		ts = utcNow()
	}
	public := make([]Party, len(parties))
	partyMaps := make([]any, len(parties))
	for i, p := range parties {
		public[i] = p.PublicParty()
		ready, err := asJSONValue(public[i])
		if err != nil {
			return nil, err
		}
		partyMaps[i] = ready
	}
	chain := chainIDFor(public, purpose)
	genesis, err := makeEntry(chain, 0, genesisPrev, ts, "genesis", public[0].Kid, map[string]any{
		"purpose": purpose,
		"parties": partyMaps,
		"privacy": "hashes-only for raw messages; summaries only with consent of both parties",
	}, parties, spec)
	if err != nil {
		return nil, err
	}
	proposal, err := makeEntry(chain, 1, genesis["entry_hash"].(string), ts, "proposal", public[0].Kid, map[string]any{
		"payload_sha256": opt.PayloadSHA256,
	}, []*KeyPair{parties[0]}, spec)
	if err != nil {
		return nil, err
	}
	agreement, err := makeEntry(chain, 2, proposal["entry_hash"].(string), ts, "agreement", public[0].Kid, summaryContent(opt.Summary, opt.PayloadSHA256), parties, spec)
	if err != nil {
		return nil, err
	}
	seal, err := makeEntry(chain, 3, agreement["entry_hash"].(string), ts, "seal", public[1].Kid, map[string]any{
		"entries": jsonNumber(3),
		"note":    "chain closed by both parties",
	}, parties, spec)
	if err != nil {
		return nil, err
	}
	receipt := []map[string]any{genesis, proposal, agreement, seal}
	raw, err := json.Marshal(receipt)
	if err != nil {
		return nil, err
	}
	checked, err := VerifyChain(raw)
	if err != nil {
		return nil, err
	}
	if !checked.OK {
		return nil, fmt.Errorf("sealed receipt did not verify: %v", checked.Errors)
	}
	return receipt, nil
}

// Seal is CreateSealedReceipt: both parties co-sign and close the chain.
func Seal(parties []*KeyPair, opt ReceiptOptions) ([]map[string]any, error) {
	return CreateSealedReceipt(parties, opt)
}

// SignReceipt creates a sealed receipt. It is the library entry point used by the CLI.
func SignReceipt(parties []*KeyPair, opt ReceiptOptions) ([]byte, error) {
	receipt, err := CreateSealedReceipt(parties, opt)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(receipt, "", "  ")
}

// Sign is SignReceipt.
func Sign(parties []*KeyPair, opt ReceiptOptions) ([]byte, error) {
	return SignReceipt(parties, opt)
}

// WriteReceipt writes a receipt JSON document.
func WriteReceipt(path string, receipt []map[string]any) error {
	return writeJSONFile(path, receipt, 0o644)
}
