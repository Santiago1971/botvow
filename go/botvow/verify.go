// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package botvow

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

var (
	tsUTC   = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`)
	hex64   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	iso4217 = regexp.MustCompile(`^[A-Z]{3}$`)
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func ub64u(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

func kidOf(pub []byte) string {
	return "ed25519:" + sha256Hex(pub)[:16]
}

func kidV2(edRaw, pqRaw []byte) string {
	buf := make([]byte, 0, len(kidV2Tag)+len(edRaw)+len(pqRaw))
	buf = append(buf, kidV2Tag...)
	buf = append(buf, edRaw...)
	buf = append(buf, pqRaw...)
	return "bv2:" + sha256Hex(buf)[:32]
}

func entryHashOf(e map[string]any) string {
	return sha256Hex(canon(withoutHash(e)))
}

func ed25519Verify(pub, sig, msg []byte) bool {
	if len(pub) != ed25519PubLen || len(sig) != ed25519SigLen {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), msg, sig)
}

func contains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func sameStringSet(a, b map[string]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

func collectReport(log []any) ([]Revocation, []Ref) {
	var revocations []Revocation
	var refs []Ref
	for _, raw := range log {
		e := asObj(raw)
		if e == nil {
			continue
		}
		c := asObj(e["content"])
		if c == nil {
			c = map[string]any{}
		}
		if typ, _ := asString(e["type"]); typ == "revoke" {
			seq, _ := asInt64(e["seq"])
			kid, _ := asString(c["revoked_kid"])
			effect, _ := asString(c["effect"])
			revocations = append(revocations, Revocation{Seq: seq, Kid: kid, Effect: effect})
		}
		for _, item := range asList(c["refs"]) {
			ref := asObj(item)
			if ref == nil {
				continue
			}
			seq, _ := asInt64(e["seq"])
			typ, _ := asString(ref["type"])
			sha, _ := asString(ref["sha256"])
			r := Ref{Seq: seq, Type: typ, SHA256: sha}
			r.ID, _ = asString(ref["id"])
			r.VCT, _ = asString(ref["vct"])
			r.MediaType, _ = asString(ref["media_type"])
			refs = append(refs, r)
		}
	}
	return revocations, refs
}

func finishVerify(log []any, errors []string, expectedHead string) *VerifyResult {
	if expectedHead != "" && len(log) > 0 {
		last := asObj(log[len(log)-1])
		head, _ := asString(last["entry_hash"])
		if last == nil || head != expectedHead {
			errors = append(errors, "head hash differs from the published head (truncation or fork)")
		}
	}
	res := &VerifyResult{OK: len(errors) == 0, Errors: errors}
	if res.Errors == nil {
		res.Errors = []string{}
	}
	if len(log) > 0 {
		if last := asObj(log[len(log)-1]); last != nil {
			res.Head, _ = asString(last["entry_hash"])
			res.HeadHash = res.Head
			res.AsOfTS, _ = asString(last["ts"])
			if seq, ok := asInt64(last["seq"]); ok {
				res.ValidThroughSeq = seq
			}
		}
		if first := asObj(log[0]); first != nil {
			res.Spec, _ = asString(first["spec"])
		}
	}
	if res.Spec == specV3 {
		res.Revocations, res.Refs = collectReport(log)
	}
	return attachVerifyCodes(res)
}

func verifyValue(v any, expectedHead string) *VerifyResult {
	if leaked := privateKeyFieldErrors(v); len(leaked) > 0 {
		return finishVerify(nil, leaked, expectedHead)
	}
	log, ok := v.([]any)
	if !ok || len(log) == 0 {
		return finishVerify(nil, []string{"empty log"}, expectedHead)
	}
	spec := ""
	if g := asObj(log[0]); g != nil {
		spec, _ = asString(g["spec"])
	}
	switch spec {
	case specV2:
		return verifyHybrid(log, specV2, expectedHead)
	case specV3:
		return verifyHybrid(log, specV3, expectedHead)
	default:
		return verifyV1(log, expectedHead)
	}
}

func verifyV1(log []any, expectedHead string) *VerifyResult {
	if leaked := privateKeyFieldErrors(log); len(leaked) > 0 {
		return finishVerify(log, leaked, expectedHead)
	}
	var errors []string
	g := asObj(log[0])
	if g != nil {
		if content := asObj(g["content"]); content != nil {
			for _, p := range asList(content["parties"]) {
				party := asObj(p)
				if party == nil {
					continue
				}
				if _, ok := party["pq_pubkey"]; ok {
					errors = append(errors, "downgrade: botvow/0.2 keys (pq_pubkey) in a receipt labelled botvow/0.1; refused")
					break
				}
				if _, ok := party["pq_alg"]; ok {
					errors = append(errors, "downgrade: botvow/0.2 keys (pq_pubkey) in a receipt labelled botvow/0.1; refused")
					break
				}
			}
		}
	}
	seq0, seqOK := int64(0), false
	if g != nil {
		seq0, seqOK = asInt64(g["seq"])
	}
	gType, _ := asString(nilString(g, "type"))
	gPrev, _ := asString(nilString(g, "prev_hash"))
	if g == nil || gType != "genesis" || !seqOK || seq0 != 0 || gPrev != genesisPrev {
		errors = append(errors, "entry 0 is not a valid genesis")
	}
	keys := map[string][]byte{}
	var partiesIn []any
	if g != nil {
		if content := asObj(g["content"]); content != nil {
			partiesIn = asList(content["parties"])
		}
	}
	for _, raw := range partiesIn {
		p := asObj(raw)
		if p == nil {
			errors = append(errors, "genesis: invalid party key")
			continue
		}
		if extra := extraKeys(p, partyKeys); len(extra) > 0 {
			name, _ := asString(p["name"])
			errors = append(errors, fmt.Sprintf("genesis: party %s has fields outside the BotVow rules: %s", name, pyList(extra)))
		}
		kind := "bot"
		if _, ok := p["kind"]; ok {
			kind, _ = asString(p["kind"])
		}
		if _, ok := partyKinds[kind]; !ok {
			errors = append(errors, fmt.Sprintf("genesis: party kind %s not allowed", pyRepr(p["kind"])))
		}
		pubStr, _ := asString(p["pubkey"])
		kid, _ := asString(p["kid"])
		rawPub, err := ub64u(pubStr)
		if err != nil {
			errors = append(errors, "genesis: invalid party key")
			continue
		}
		if kidOf(rawPub) != kid {
			errors = append(errors, fmt.Sprintf("genesis: kid %s does not match its pubkey", kid))
		}
		keys[kid] = rawPub
	}
	if len(keys) < 2 {
		errors = append(errors, "genesis: needs at least two parties")
	}
	parties := map[string]struct{}{}
	for kid := range keys {
		parties[kid] = struct{}{}
	}
	var prev map[string]any
	chainID := any(nil)
	if g != nil {
		chainID = g["chain_id"]
	}
	for i, raw := range log {
		e := asObj(raw)
		if e == nil {
			errors = append(errors, fmt.Sprintf("entry %d: fields differ from the BotVow rules", i))
			prev = nil
			continue
		}
		typ, _ := asString(e["type"])
		tag := fmt.Sprintf("entry %d (%s)", i, typ)
		if !keysEqual(e, entryKeys) {
			extra := extraKeys(e, stringSet(entryKeys))
			var missing []string
			for _, k := range entryKeys {
				if _, ok := e[k]; !ok {
					missing = append(missing, k)
				}
			}
			errors = append(errors, fmt.Sprintf("%s: fields differ from the BotVow rules (extra: %s, missing: %s)", tag, pyList(extra), pyList(missing)))
		}
		if spec, _ := asString(e["spec"]); spec != specV1 {
			errors = append(errors, fmt.Sprintf("%s: unknown spec %s", tag, pyRepr(e["spec"])))
		}
		if !contains(typesV1, typ) {
			errors = append(errors, tag+": entry type not allowed by the BotVow rules")
		}
		if e["chain_id"] != chainID {
			errors = append(errors, tag+": chain_id mismatch (splice?)")
		}
		seq, ok := asInt64(e["seq"])
		if !ok || seq != int64(i) {
			errors = append(errors, fmt.Sprintf("%s: seq %v != position %d (deleted/reordered entry)", tag, e["seq"], i))
		}
		ts, _ := asString(e["ts"])
		if e["ts"] == nil {
			ts = ""
		} else if _, ok := e["ts"].(string); !ok {
			ts = fmt.Sprint(e["ts"])
		}
		if !tsUTC.MatchString(ts) {
			errors = append(errors, tag+": ts must be RFC 3339 UTC (…Z)")
		}
		if i > 0 && prev != nil {
			prevHash, _ := asString(prev["entry_hash"])
			curPrev, _ := asString(e["prev_hash"])
			if curPrev != prevHash {
				errors = append(errors, fmt.Sprintf("%s: prev_hash does not match hash of entry %d (broken chain)", tag, i-1))
			}
		}
		wantHash, _ := asString(e["entry_hash"])
		if entryHashOf(e) != wantHash {
			errors = append(errors, tag+": entry_hash does not match content (entry was modified)")
		}
		c := asObj(e["content"])
		if c == nil {
			errors = append(errors, tag+": content must be an object")
			c = map[string]any{}
		}
		var bad []string
		for _, k := range forbidden {
			if _, ok := c[k]; ok {
				bad = append(bad, k)
			}
		}
		if len(bad) > 0 {
			errors = append(errors, fmt.Sprintf("%s: own rules or exceptions are not allowed (%s) - every party follows the same BotVow rules", tag, pyList(bad)))
		}
		if hasFloat(e) {
			errors = append(errors, tag+": floating-point numbers are not allowed (canonical form)")
		}
		signedBy := map[string]struct{}{}
		msg := canon(bodyOf(e))
		for _, rawSig := range asList(e["signatures"]) {
			s := asObj(rawSig)
			if s == nil || !keysEqual(s, sigKeys) {
				errors = append(errors, tag+": signature fields differ from the rules")
			}
			kid, _ := asString(nilString(s, "kid"))
			alg, _ := asString(nilString(s, "alg"))
			rawPub := keys[kid]
			if rawPub == nil || alg != "Ed25519" {
				errors = append(errors, fmt.Sprintf("%s: signature by unknown key or algorithm %s", tag, kid))
				continue
			}
			sigStr, _ := asString(s["sig"])
			sig, err := ub64u(sigStr)
			if err != nil || !ed25519Verify(rawPub, sig, msg) {
				errors = append(errors, fmt.Sprintf("%s: INVALID signature by %s", tag, kid))
				continue
			}
			signedBy[kid] = struct{}{}
		}
		author, _ := asString(e["author"])
		if _, ok := signedBy[author]; !ok {
			errors = append(errors, tag+": author did not sign")
		}
		if _, ok := coSigned[typ]; ok && !sameStringSet(signedBy, parties) {
			errors = append(errors, tag+": needs signatures of ALL parties")
		}
		if _, ok := c["summary"]; ok {
			if c["consent_to_publish_summary"] != true {
				errors = append(errors, tag+": summary without consent of both parties")
			}
			summary := fmt.Sprint(c["summary"])
			sumHash, _ := asString(c["summary_sha256"])
			if sha256Hex([]byte(summary)) != sumHash {
				errors = append(errors, tag+": summary does not match summary_sha256")
			}
		}
		if i > 0 && prev != nil {
			if prevType, _ := asString(prev["type"]); prevType == "seal" {
				errors = append(errors, tag+": nothing may follow a seal")
			}
		}
		prev = e
	}
	last := asObj(log[len(log)-1])
	lastType, _ := asString(nilString(last, "type"))
	if last == nil || lastType != "seal" {
		errors = append(errors, "last entry is not a seal (log may be truncated)")
	} else {
		c := asObj(last["content"])
		entries, ok := asInt64(nilAny(c, "entries"))
		if c == nil || !ok || entries != int64(len(log)-1) {
			errors = append(errors, "seal entry count does not match")
		}
	}
	return finishVerify(log, errors, expectedHead)
}

func nilString(m map[string]any, key string) any {
	if m == nil {
		return nil
	}
	return m[key]
}

func nilAny(m map[string]any, key string) any {
	if m == nil {
		return nil
	}
	return m[key]
}

func stringSet(keys []string) map[string]struct{} {
	out := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		out[k] = struct{}{}
	}
	return out
}

type hybridKeys struct {
	ed    []byte
	pq    []byte
	mldsa *mldsaPrepared
}

func loadHybridKeys(log []any, spec string, errors *[]string) map[string]hybridKeys {
	g := asObj(log[0])
	seq0, seqOK := int64(0), false
	if g != nil {
		seq0, seqOK = asInt64(g["seq"])
	}
	gType, _ := asString(nilString(g, "type"))
	gPrev, _ := asString(nilString(g, "prev_hash"))
	if g == nil || gType != "genesis" || !seqOK || seq0 != 0 || gPrev != genesisPrev {
		*errors = append(*errors, "entry 0 is not a valid genesis")
	}
	keys := map[string]hybridKeys{}
	var partiesRaw []any
	if g != nil {
		if content := asObj(g["content"]); content != nil {
			partiesRaw = asList(content["parties"])
		}
	}
	for _, raw := range partiesRaw {
		p := asObj(raw)
		if p == nil {
			*errors = append(*errors, "genesis: party must be an object")
			continue
		}
		if extra := extraKeys(p, partyKeysV2); len(extra) > 0 {
			name, _ := asString(p["name"])
			*errors = append(*errors, fmt.Sprintf("genesis: party %s has fields outside the BotVow rules: %s", name, pyList(extra)))
		}
		kind := "bot"
		if _, ok := p["kind"]; ok {
			kind, _ = asString(p["kind"])
		}
		if _, ok := partyKinds[kind]; !ok {
			*errors = append(*errors, fmt.Sprintf("genesis: party kind %s not allowed", pyRepr(p["kind"])))
		}
		pqAlgGot, _ := asString(p["pq_alg"])
		if pqAlgGot != pqAlg {
			suffix := ""
			if spec == specV3 {
				suffix = "; botvow/0.3 is hybrid-only"
			}
			name, _ := asString(p["name"])
			*errors = append(*errors, fmt.Sprintf("genesis: party %s pq_alg must be %s (got %s)%s", name, pyRepr(pqAlg), pyRepr(p["pq_alg"]), suffix))
			continue
		}
		edStr, _ := asString(p["pubkey"])
		pqStr, _ := asString(p["pq_pubkey"])
		edRaw, err1 := ub64u(edStr)
		pqRaw, err2 := ub64u(pqStr)
		if err1 != nil || err2 != nil || len(edRaw) != ed25519PubLen || len(pqRaw) != mldsa87PubLen {
			*errors = append(*errors, "genesis: invalid party key")
			continue
		}
		kid, _ := asString(p["kid"])
		if kidV2(edRaw, pqRaw) != kid {
			*errors = append(*errors, fmt.Sprintf("genesis: kid %s does not match its two public keys", kid))
			continue
		}
		if _, exists := keys[kid]; exists {
			*errors = append(*errors, fmt.Sprintf("genesis: duplicate party %s", kid))
			continue
		}
		keys[kid] = hybridKeys{ed: edRaw, pq: pqRaw, mldsa: prepareMLDSA(pqRaw)}
	}
	if len(keys) < 2 {
		*errors = append(*errors, "genesis: needs at least two parties")
	}
	return keys
}

func hybridSignedBy(e map[string]any, keys map[string]hybridKeys, msg []byte, spec, tag string, errors *[]string, revoked map[string]struct{}) map[string]struct{} {
	seen := map[string]map[string]bool{}
	sigs, isList := e["signatures"].([]any)
	if !isList {
		*errors = append(*errors, tag+": signatures must be a list")
		sigs = nil
	}
	ctx := pqContext
	if spec == specV3 {
		ctx = pqContextV3
	}
	for _, raw := range sigs {
		s := asObj(raw)
		if s == nil || !keysEqual(s, sigKeys) {
			*errors = append(*errors, tag+": signature fields differ from the rules")
			continue
		}
		kid, _ := asString(s["kid"])
		alg, _ := asString(s["alg"])
		if revoked != nil {
			if _, ok := revoked[kid]; ok {
				*errors = append(*errors, fmt.Sprintf("%s: signed by revoked key %s", tag, kid))
			}
		}
		if alg != "Ed25519" && alg != pqAlg {
			*errors = append(*errors, fmt.Sprintf("%s: unknown algorithm %s (%s allows only Ed25519 + %s)", tag, pyRepr(alg), spec, pqAlg))
			continue
		}
		pair, ok := keys[kid]
		if !ok {
			*errors = append(*errors, fmt.Sprintf("%s: signature by unknown key %s", tag, kid))
			continue
		}
		if seen[kid] != nil {
			if _, dup := seen[kid][alg]; dup {
				*errors = append(*errors, fmt.Sprintf("%s: duplicate %s signature by %s", tag, alg, kid))
				continue
			}
		} else {
			seen[kid] = map[string]bool{}
		}
		sigStr, _ := asString(s["sig"])
		sig, err := ub64u(sigStr)
		okSig := false
		if err == nil {
			if alg == "Ed25519" {
				okSig = ed25519Verify(pair.ed, sig, msg)
			} else {
				okSig = mldsa87VerifyPrepared(pair.mldsa, sig, msg, ctx)
			}
		}
		seen[kid][alg] = okSig
		if !okSig {
			*errors = append(*errors, fmt.Sprintf("%s: INVALID %s signature by %s", tag, alg, kid))
		}
	}
	signedBy := map[string]struct{}{}
	for kid, algs := range seen {
		if algs["Ed25519"] && algs[pqAlg] {
			signedBy[kid] = struct{}{}
			continue
		}
		if _, hasEd := algs["Ed25519"]; !hasEd || !algsHasPQ(algs) {
			var missing []string
			if _, hasEd := algs["Ed25519"]; !hasEd {
				missing = append(missing, "Ed25519")
			}
			if !algsHasPQ(algs) {
				missing = append(missing, pqAlg)
			}
			*errors = append(*errors, fmt.Sprintf("%s: %s gave only half of the hybrid signature (missing: %s)", tag, kid, strings.Join(missing, ", ")))
		}
	}
	return signedBy
}

func algsHasPQ(algs map[string]bool) bool {
	_, ok := algs[pqAlg]
	return ok
}

func refErrors(content map[string]any, tag string) []string {
	if _, ok := content["refs"]; !ok {
		return nil
	}
	refs, ok := content["refs"].([]any)
	if !ok {
		return []string{tag + ": refs must be an array"}
	}
	var errors []string
	for i, raw := range refs {
		where := fmt.Sprintf("%s: refs[%d]", tag, i)
		item := asObj(raw)
		if item == nil {
			errors = append(errors, where+" must be an object")
			continue
		}
		if extra := extraKeys(item, refKeys); len(extra) > 0 {
			errors = append(errors, fmt.Sprintf("%s has fields outside the rules: %s", where, pyList(extra)))
		}
		_, hasType := item["type"]
		_, hasSHA := item["sha256"]
		if !hasType || !hasSHA {
			errors = append(errors, where+" needs type and sha256")
		}
		if hasType {
			typ, ok := asString(item["type"])
			if !ok || typ == "" {
				errors = append(errors, where+" type must be a non-empty string")
			}
		}
		if hasSHA {
			sha, ok := asString(item["sha256"])
			if !ok || !hex64.MatchString(sha) {
				errors = append(errors, where+" sha256 must be 64 lowercase hex characters")
			}
		}
		for _, opt := range []string{"id", "vct", "media_type"} {
			if _, ok := item[opt]; ok {
				s, isStr := asString(item[opt])
				if !isStr || s == "" {
					errors = append(errors, fmt.Sprintf("%s %s must be a non-empty string", where, opt))
				}
			}
		}
	}
	return errors
}

func verifyHybrid(log []any, spec, expectedHead string) *VerifyResult {
	if leaked := privateKeyFieldErrors(log); len(leaked) > 0 {
		return finishVerify(log, leaked, expectedHead)
	}
	var errors []string
	for _, raw := range log {
		if !isObj(raw) {
			return finishVerify(log, []string{"entries must be JSON objects"}, expectedHead)
		}
	}
	keys := loadHybridKeys(log, spec, &errors)
	parties := map[string]struct{}{}
	for kid := range keys {
		parties[kid] = struct{}{}
	}
	g := asObj(log[0])
	v3 := spec == specV3
	var prev map[string]any
	revoked := map[string]struct{}{}
	sealAt := -1
	allowedTypes := typesV1
	if v3 {
		allowedTypes = typesV3
	}
	for i, raw := range log {
		e := asObj(raw)
		typ, _ := asString(e["type"])
		tag := fmt.Sprintf("entry %d (%s)", i, typ)
		if !keysEqual(e, entryKeys) {
			extra := extraKeys(e, stringSet(entryKeys))
			var missing []string
			for _, k := range entryKeys {
				if _, ok := e[k]; !ok {
					missing = append(missing, k)
				}
			}
			errors = append(errors, fmt.Sprintf("%s: fields differ from the BotVow rules (extra: %s, missing: %s)", tag, pyList(extra), pyList(missing)))
		}
		if got, _ := asString(e["spec"]); got != spec {
			errors = append(errors, fmt.Sprintf("%s: spec %s in a %s receipt (mixed or downgraded versions are not allowed)", tag, pyRepr(e["spec"]), spec))
		}
		if !contains(allowedTypes, typ) {
			errors = append(errors, tag+": entry type not allowed by the BotVow rules")
		}
		if g == nil || e["chain_id"] != g["chain_id"] {
			errors = append(errors, tag+": chain_id mismatch (splice?)")
		}
		seq, ok := asInt64(e["seq"])
		if !ok || seq != int64(i) {
			errors = append(errors, fmt.Sprintf("%s: seq %v != position %d (deleted/reordered entry)", tag, e["seq"], i))
		}
		ts := ""
		if s, ok := e["ts"].(string); ok {
			ts = s
		} else if e["ts"] != nil {
			ts = fmt.Sprint(e["ts"])
		}
		if !tsUTC.MatchString(ts) {
			errors = append(errors, tag+": ts must be RFC 3339 UTC (…Z)")
		}
		if i > 0 && prev != nil {
			prevHash, _ := asString(prev["entry_hash"])
			curPrev, _ := asString(e["prev_hash"])
			if curPrev != prevHash {
				errors = append(errors, fmt.Sprintf("%s: prev_hash does not match hash of entry %d (broken chain)", tag, i-1))
			}
		}
		wantHash, _ := asString(e["entry_hash"])
		if entryHashOf(e) != wantHash {
			errors = append(errors, tag+": entry_hash does not match content (entry was modified)")
		}
		c := asObj(e["content"])
		if c == nil {
			errors = append(errors, tag+": content must be an object")
			c = map[string]any{}
		}
		var bad []string
		for _, k := range forbidden {
			if _, ok := c[k]; ok {
				bad = append(bad, k)
			}
		}
		if len(bad) > 0 {
			errors = append(errors, fmt.Sprintf("%s: own rules or exceptions are not allowed (%s) - every party follows the same BotVow rules", tag, pyList(bad)))
		}
		if hasFloat(e) {
			errors = append(errors, tag+": floating-point numbers are not allowed (canonical form)")
		}
		if v3 && typ == "revoke" {
			if !keysEqual(c, []string{"revoked_kid", "effect"}) {
				errors = append(errors, tag+": a revoke entry's content must be exactly revoked_kid and effect")
			}
			revokedKid, _ := asString(c["revoked_kid"])
			author, _ := asString(e["author"])
			if revokedKid != author {
				errors = append(errors, tag+": author must be the revoked key")
			}
			if _, ok := parties[revokedKid]; !ok {
				errors = append(errors, tag+": revoked_kid is not a party in this log")
			}
			effect, _ := asString(c["effect"])
			if effect != revokeEffect {
				errors = append(errors, fmt.Sprintf("%s: effect must be %s", tag, pyRepr(revokeEffect)))
			}
		} else if v3 {
			if _, ok := c["revoked_kid"]; ok {
				errors = append(errors, tag+": revoked_kid and effect are only allowed on a revoke entry")
			} else if _, ok := c["effect"]; ok {
				errors = append(errors, tag+": revoked_kid and effect are only allowed on a revoke entry")
			}
			errors = append(errors, refErrors(c, tag)...)
		}
		msg := canon(bodyOf(e))
		var revokedArg map[string]struct{}
		if v3 {
			revokedArg = revoked
		}
		signedBy := hybridSignedBy(e, keys, msg, spec, tag, &errors, revokedArg)
		author, _ := asString(e["author"])
		if _, ok := signedBy[author]; !ok {
			errors = append(errors, fmt.Sprintf("%s: author did not sign (both Ed25519 and %s are required)", tag, pqAlg))
		}
		if _, ok := coSigned[typ]; ok && !sameStringSet(signedBy, parties) {
			errors = append(errors, tag+": needs signatures of ALL parties (both algorithms each)")
		}
		if v3 && typ == "revoke" {
			onlyAuthor := map[string]struct{}{author: {}}
			if !sameStringSet(signedBy, onlyAuthor) {
				errors = append(errors, tag+": a revoke entry is signed only by the revoked key")
			}
		}
		if _, ok := c["summary"]; ok {
			if c["consent_to_publish_summary"] != true {
				errors = append(errors, tag+": summary without consent of both parties")
			}
			summary := fmt.Sprint(c["summary"])
			sumHash, _ := asString(c["summary_sha256"])
			if sha256Hex([]byte(summary)) != sumHash {
				errors = append(errors, tag+": summary does not match summary_sha256")
			}
		}
		if !v3 && i > 0 && prev != nil {
			if prevType, _ := asString(prev["type"]); prevType == "seal" {
				errors = append(errors, tag+": nothing may follow a seal")
			}
		}
		if v3 && sealAt >= 0 && i > sealAt && typ != "revoke" {
			errors = append(errors, tag+": only a revoke entry may follow a seal")
		}
		if typ == "seal" {
			if sealAt >= 0 {
				errors = append(errors, tag+": a log has one seal")
			}
			sealAt = i
		}
		if v3 && typ == "revoke" {
			effect, _ := asString(c["effect"])
			if _, ok := parties[author]; ok && effect == revokeEffect {
				if _, signed := signedBy[author]; signed {
					revoked[author] = struct{}{}
				}
			}
		}
		prev = e
	}
	last := asObj(log[len(log)-1])
	lastType, _ := asString(nilString(last, "type"))
	if !v3 {
		if lastType != "seal" {
			errors = append(errors, "last entry is not a seal (log may be truncated)")
		} else {
			c := asObj(last["content"])
			entries, ok := asInt64(nilAny(c, "entries"))
			if c == nil || !ok || entries != int64(len(log)-1) {
				errors = append(errors, "seal entry count does not match")
			}
		}
	} else if sealAt < 0 {
		errors = append(errors, "log has no seal")
	} else {
		seal := asObj(log[sealAt])
		c := asObj(nilAny(seal, "content"))
		entries, ok := asInt64(nilAny(c, "entries"))
		if c == nil || !ok || entries != int64(sealAt) {
			errors = append(errors, "seal entry count does not match")
		}
		if lastType != "seal" && lastType != "revoke" {
			errors = append(errors, "last entry is not a seal or a revoke (log may be truncated)")
		}
	}
	return finishVerify(log, errors, expectedHead)
}
