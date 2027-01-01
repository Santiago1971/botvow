// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

// Package botvow is an independent, offline BotVow library: signer, verifier
// and chain auditor.
//
// It uses only the Go standard library plus a local ML-DSA-87 implementation
// (Go 1.22 and 1.23 do not ship ML-DSA). It writes botvow/0.1 and botvow/0.3
// receipts, checks botvow/0.1, botvow/0.2 and botvow/0.3 receipts, and audits
// multi-file chains. Verification needs no private keys and makes no network call.
package botvow

const (
	specV1 = "botvow/0.1"
	specV2 = "botvow/0.2"
	specV3 = "botvow/0.3"

	pqAlg = "ML-DSA-87"

	purchaseMandateProfile = "botvow-purchase-mandate/0.1"
	purchaseResultProfile  = "botvow-purchase-result/0.1"

	revokeEffect = "from_this_entry_on_this_key_authorises_nothing"
	genesisPrev  = "0000000000000000000000000000000000000000000000000000000000000000"

	ed25519PubLen = 32
	mldsa87PubLen = 2592
	ed25519SigLen = 64
	mldsa87SigLen = 4627
)

var (
	pqContext   = []byte("botvow/0.2")
	pqContextV3 = []byte("botvow/0.3")
	kidV2Tag    = []byte("botvow/0.2-kid\x00")

	entryKeys = []string{"spec", "chain_id", "seq", "prev_hash", "ts", "type", "author", "content", "signatures", "entry_hash"}
	typesV1   = []string{"genesis", "proposal", "counter", "agreement", "amendment", "termination", "seal"}
	typesV3   = []string{"genesis", "proposal", "counter", "agreement", "amendment", "termination", "seal", "revoke"}

	coSigned = map[string]struct{}{"genesis": {}, "agreement": {}, "seal": {}}

	partyKeys = map[string]struct{}{
		"kid": {}, "name": {}, "pubkey": {}, "kind": {}, "platform": {}, "agent_card": {},
	}
	partyKeysV2 = map[string]struct{}{
		"kid": {}, "name": {}, "pubkey": {}, "kind": {}, "platform": {}, "agent_card": {},
		"pq_alg": {}, "pq_pubkey": {},
	}
	partyKinds = map[string]struct{}{"bot": {}, "agent": {}}
	forbidden  = []string{"rules", "own_rules", "exceptions", "exception", "rules_override", "policy_override"}
	sigKeys    = []string{"kid", "alg", "sig"}
	refKeys    = map[string]struct{}{"type": {}, "sha256": {}, "id": {}, "vct": {}, "media_type": {}}

	purchaseStatuses = map[string]struct{}{"captured": {}, "declined": {}, "refunded": {}, "failed": {}}
	purchaseCounted  = map[string]struct{}{"captured": {}, "refunded": {}}
	purchaseSecrets  = map[string]struct{}{
		"pan": {}, "cvv": {}, "cvc": {}, "card_number": {}, "primary_account_number": {}, "account_number": {},
	}
)

// VerifyResult is the outcome of VerifyChain.
// Errors keeps the historical reason strings. Code and Codes are the matching
// BV-* values from the generated table.
type VerifyResult struct {
	OK              bool
	Errors          []string
	Code            string
	Codes           []string
	Head            string
	Spec            string
	Revocations     []Revocation
	Refs            []Ref
	ValidThroughSeq int64
	AsOfTS          string
	HeadHash        string
}

// Revocation is a botvow/0.3 revoke entry reported after a successful or failed verify.
type Revocation struct {
	Seq    int64
	Kid    string
	Effect string
}

// Ref is a botvow/0.3 content.refs item reported by VerifyChain.
type Ref struct {
	Seq       int64
	Type      string
	SHA256    string
	ID        string
	VCT       string
	MediaType string
}

// MandateResult is the outcome of CheckMandate.
// Errors keeps the historical reason strings. Code and Codes are the matching
// BV-* values from the generated table.
type MandateResult struct {
	OK     bool
	Errors []string
	Code   string
	Codes  []string
}

// VerifyChain verifies a receipt JSON document with the public keys in its genesis.
// A parse failure is returned as err. Rule failures set OK to false and fill Errors.
func VerifyChain(data []byte) (*VerifyResult, error) {
	return VerifyChainHead(data, "")
}

// VerifyChainHead is VerifyChain plus the anti-truncation check used by
// `botvow verify FILE --head HEX`: the last entry_hash must equal expectedHead.
func VerifyChainHead(data []byte, expectedHead string) (*VerifyResult, error) {
	v, err := parseJSON(data)
	if err != nil {
		return nil, err
	}
	return verifyValue(v, expectedHead), nil
}

// CheckMandate verifies the mandate receipt and the optional result receipt,
// then checks the purchase against the mandate. Pass a nil or empty resultData
// to check a cancelled mandate receipt on its own.
func CheckMandate(mandateData, resultData []byte) (*MandateResult, error) {
	mandate, err := parseJSON(mandateData)
	if err != nil {
		return nil, err
	}
	var logs []any
	logs = append(logs, mandate)
	if len(resultData) > 0 {
		result, err := parseJSON(resultData)
		if err != nil {
			return nil, err
		}
		logs = append(logs, result)
	}
	return checkMandateValues(logs), nil
}
