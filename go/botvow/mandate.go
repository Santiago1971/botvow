// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package botvow

import (
	"encoding/json"
	"fmt"
	"math/big"
	"sort"
	"strings"
)

func coerceLogs(values []any) [][]any {
	var logs [][]any
	for _, value := range values {
		list, ok := value.([]any)
		if !ok || len(list) == 0 {
			continue
		}
		if isObj(list[0]) {
			logs = append(logs, list)
			continue
		}
		if _, nested := list[0].([]any); nested {
			for _, item := range list {
				if log, ok := item.([]any); ok {
					logs = append(logs, log)
				}
			}
		}
	}
	return logs
}

func checkMandateValues(values []any) *MandateResult {
	logs := coerceLogs(values)
	if len(logs) == 0 {
		return attachMandateCodes(&MandateResult{OK: false, Errors: []string{"no receipt"}})
	}
	var errors []string
	multi := len(logs) > 1
	for i, log := range logs {
		prefix := ""
		if multi {
			prefix = fmt.Sprintf("receipt %d: ", i+1)
		}
		verified := verifyValue(log, "")
		for _, err := range verified.Errors {
			errors = append(errors, prefix+err)
		}
	}
	errors = append(errors, mandateRuleErrors(logs)...)
	errors = uniqueKeep(errors)
	if errors == nil {
		errors = []string{}
	}
	return attachMandateCodes(&MandateResult{OK: len(errors) == 0, Errors: errors})
}

func purchaseWalk(v any, where string, errors *[]string) {
	switch x := v.(type) {
	case map[string]any:
		var bad []string
		for _, k := range forbidden {
			if _, ok := x[k]; ok {
				bad = append(bad, k)
			}
		}
		if len(bad) > 0 {
			*errors = append(*errors, fmt.Sprintf("%s: own rules or exceptions are not allowed (%s)", where, pyList(bad)))
		}
		var secrets []string
		for k := range x {
			if _, ok := purchaseSecrets[strings.ToLower(k)]; ok {
				secrets = append(secrets, strings.ToLower(k))
			}
		}
		if len(secrets) > 0 {
			*errors = append(*errors, fmt.Sprintf("%s: payment secrets are not allowed (%s)", where, pyList(secrets)))
		}
		for _, child := range x {
			purchaseWalk(child, where, errors)
		}
	case []any:
		for _, child := range x {
			purchaseWalk(child, where, errors)
		}
	}
}

func minorError(value any, name string) string {
	if n, ok := value.(json.Number); ok && isFloatNumber(n) {
		return name + " must be an integer (floats are rejected)"
	}
	if _, ok := value.(float64); ok {
		return name + " must be an integer (floats are rejected)"
	}
	i, ok := asInt(value)
	if !ok {
		return name + " must be an integer"
	}
	if i.Sign() < 0 {
		return name + " must be zero or greater"
	}
	return ""
}

func allowlist(mandate map[string]any, key, where string, errors *[]string) ([]string, bool, bool) {
	// returns list, present, ok
	raw, present := mandate[key]
	if !present {
		return nil, false, true
	}
	list, ok := raw.([]any)
	if !ok || len(list) == 0 {
		*errors = append(*errors, fmt.Sprintf("%s: %s must be a non-empty list", where, key))
		return nil, true, false
	}
	good := true
	out := make([]string, 0, len(list))
	for _, item := range list {
		s, isStr := item.(string)
		if isStr && strings.Contains(s, "*") {
			*errors = append(*errors, fmt.Sprintf("%s: %s must not contain a wildcard", where, key))
			good = false
		} else if !isStr || s == "" {
			*errors = append(*errors, fmt.Sprintf("%s: %s entries must be non-empty strings", where, key))
			good = false
		} else {
			out = append(out, s)
		}
	}
	if !good {
		return nil, true, false
	}
	return out, true, true
}

func entryRefs(entry map[string]any) []map[string]any {
	if entry == nil {
		return nil
	}
	content := asObj(entry["content"])
	if content == nil {
		return nil
	}
	var refs []map[string]any
	for _, raw := range asList(content["refs"]) {
		if item := asObj(raw); item != nil {
			refs = append(refs, item)
		}
	}
	return refs
}

func refTypeErrors(entry map[string]any, typeName string, sha *string) []string {
	var hits []map[string]any
	for _, ref := range entryRefs(entry) {
		typ, _ := asString(ref["type"])
		if typ == typeName {
			hits = append(hits, ref)
		}
	}
	if len(hits) == 0 {
		return []string{"missing ref " + typeName}
	}
	var errors []string
	for _, ref := range hits {
		s, ok := asString(ref["sha256"])
		if !ok || !hex64.MatchString(s) {
			errors = append(errors, "ref "+typeName+" sha256 must be 64 lowercase hex characters")
		}
	}
	if sha != nil {
		matched := false
		for _, ref := range hits {
			s, _ := asString(ref["sha256"])
			if s == *sha {
				matched = true
				break
			}
		}
		if !matched {
			errors = append(errors, "ref "+typeName+" sha256 does not match")
		}
	}
	return errors
}

type mandateInfo struct {
	id             string
	entryHash      string
	ok             bool
	maxAmountMinor *big.Int
	currency       string
	merchants      []string
	mccs           []string
	hasMerchants   bool
	hasMCCs        bool
	notBefore      string
	expires        string
	maxPurchases   *big.Int
	cancelled      bool
}

type resultInfo struct {
	id               string
	mandateEntryHash string
	body             map[string]any
	entry            map[string]any
}

type cancelInfo struct {
	id        string
	entryHash string
}

func mandateShape(entry map[string]any, mandate any) (*mandateInfo, []string) {
	where := "purchase_mandate"
	var errors []string
	m := asObj(mandate)
	if m == nil {
		return nil, []string{where + " must be an object"}
	}
	purchaseWalk(m, where, &errors)
	profile, _ := asString(m["profile"])
	if profile != purchaseMandateProfile {
		errors = append(errors, fmt.Sprintf("%s: profile must be %s", where, pyRepr(purchaseMandateProfile)))
	}
	mandateID, idOK := asString(m["mandate_id"])
	if !idOK || mandateID == "" {
		errors = append(errors, where+": mandate_id must be a non-empty string")
		mandateID = ""
		idOK = false
	}
	amountError := minorError(m["max_amount_minor"], where+": max_amount_minor")
	if amountError != "" {
		errors = append(errors, amountError)
	}
	currency, curOK := asString(m["currency"])
	if !curOK || !iso4217.MatchString(currency) {
		errors = append(errors, where+": currency must be a 3-letter ISO 4217 code")
		currency = ""
		curOK = false
	}
	merchants, merchPresent, merchOK := allowlist(m, "merchant_allowlist", where, &errors)
	mccs, mccPresent, mccOK := allowlist(m, "mcc_allowlist", where, &errors)
	if !merchPresent && !mccPresent {
		errors = append(errors, where+": merchant_allowlist or mcc_allowlist is required")
	}
	notBefore, nbOK := asString(m["not_before"])
	expires, exOK := asString(m["expires"])
	if !nbOK || !tsUTC.MatchString(notBefore) {
		errors = append(errors, where+": not_before must be RFC 3339 UTC (…Z)")
		notBefore = ""
		nbOK = false
	}
	if !exOK || !tsUTC.MatchString(expires) {
		errors = append(errors, where+": expires must be RFC 3339 UTC (…Z)")
		expires = ""
		exOK = false
	}
	if nbOK && exOK && notBefore > expires {
		errors = append(errors, where+": not_before is after expires")
	}
	purpose, purOK := asString(m["purpose"])
	if !purOK || strings.TrimSpace(purpose) == "" || len(purpose) > 200 {
		errors = append(errors, where+": purpose must be a short non-empty string")
	}
	instrument := asObj(m["payment_instrument"])
	if instrument == nil || !keysEqual(instrument, []string{"provider", "kind", "ref_sha256"}) {
		errors = append(errors, where+": payment_instrument must contain only provider, kind and ref_sha256")
	} else {
		provider, _ := asString(instrument["provider"])
		kind, _ := asString(instrument["kind"])
		if provider == "" {
			errors = append(errors, where+": payment_instrument.provider must be a non-empty string")
		}
		if kind == "" {
			errors = append(errors, where+": payment_instrument.kind must be a non-empty string")
		}
		refSHA, shaOK := asString(instrument["ref_sha256"])
		if !shaOK || !hex64.MatchString(refSHA) {
			errors = append(errors, where+": payment_instrument.ref_sha256 must be 64 lowercase hex characters")
		} else if provider == "stripe" && kind == "shared_payment_token" {
			errors = append(errors, refTypeErrors(entry, "stripe.shared_payment_token", &refSHA)...)
		} else {
			found := false
			for _, ref := range entryRefs(entry) {
				s, _ := asString(ref["sha256"])
				if s == refSHA {
					found = true
					break
				}
			}
			if !found {
				errors = append(errors, where+": payment_instrument.ref_sha256 is not in content.refs")
			}
		}
	}
	purchases := m["max_purchases"]
	purchaseError := minorError(purchases, where+": max_purchases")
	if purchaseError != "" {
		errors = append(errors, purchaseError)
	} else if i, ok := asInt(purchases); ok && i.Cmp(big.NewInt(1)) < 0 {
		errors = append(errors, where+": max_purchases must be at least 1")
	}
	errors = append(errors, refTypeErrors(entry, "botvow.purchase_mandate", nil)...)
	entryHash, hashOK := asString(entry["entry_hash"])
	if !hashOK || !hex64.MatchString(entryHash) {
		errors = append(errors, where+": entry_hash must be 64 lowercase hex characters")
		hashOK = false
	}
	if !idOK || !hashOK {
		return nil, errors
	}
	maxAmount, _ := asInt(m["max_amount_minor"])
	maxPurchases, purchOK := asInt(purchases)
	comparable := amountError == "" && curOK && nbOK && exOK && notBefore <= expires &&
		((merchPresent && merchOK) || (mccPresent && mccOK)) &&
		purchOK && maxPurchases.Cmp(big.NewInt(1)) >= 0
	info := &mandateInfo{
		id:             mandateID,
		entryHash:      entryHash,
		ok:             comparable,
		maxAmountMinor: maxAmount,
		currency:       currency,
		notBefore:      notBefore,
		expires:        expires,
		maxPurchases:   maxPurchases,
	}
	if merchPresent && merchOK {
		info.merchants = merchants
		info.hasMerchants = true
	}
	if mccPresent && mccOK {
		info.mccs = mccs
		info.hasMCCs = true
	}
	return info, errors
}

func resultShape(result any) (*resultInfo, []string) {
	var errors []string
	m := asObj(result)
	if m == nil {
		return nil, []string{"purchase_result must be an object"}
	}
	purchaseWalk(m, "purchase_result", &errors)
	profile, _ := asString(m["profile"])
	if profile != purchaseResultProfile {
		errors = append(errors, fmt.Sprintf("purchase_result: profile must be %s", pyRepr(purchaseResultProfile)))
	}
	mandateID, idOK := asString(m["mandate_id"])
	if !idOK || mandateID == "" {
		errors = append(errors, "purchase_result: mandate_id must be a non-empty string")
		mandateID = ""
	}
	mandateHash, hashOK := asString(m["mandate_entry_hash"])
	if !hashOK || !hex64.MatchString(mandateHash) {
		errors = append(errors, "purchase_result: mandate_entry_hash must be 64 lowercase hex characters")
		mandateHash = ""
	}
	return &resultInfo{id: mandateID, mandateEntryHash: mandateHash, body: m}, errors
}

func collectPurchase(logs [][]any) ([]*mandateInfo, []*resultInfo, []cancelInfo, []string) {
	var mandates []*mandateInfo
	var results []*resultInfo
	var cancels []cancelInfo
	var shapeErrors []string
	for _, log := range logs {
		for _, raw := range log {
			entry := asObj(raw)
			if entry == nil {
				continue
			}
			content := asObj(entry["content"])
			if content == nil {
				continue
			}
			if mandate, ok := content["purchase_mandate"]; ok {
				info, errors := mandateShape(entry, mandate)
				shapeErrors = append(shapeErrors, errors...)
				if info != nil {
					mandates = append(mandates, info)
				}
			}
			if result, ok := content["purchase_result"]; ok {
				info, errors := resultShape(result)
				shapeErrors = append(shapeErrors, errors...)
				if info != nil {
					info.entry = entry
					results = append(results, info)
				}
			}
			cancelRaw, hasCancel := content["purchase_mandate_cancel"]
			if !hasCancel {
				continue
			}
			typ, _ := asString(entry["type"])
			if typ != "termination" {
				shapeErrors = append(shapeErrors, "purchase_mandate_cancel is only valid on a termination entry")
				continue
			}
			cancel := asObj(cancelRaw)
			if cancel == nil {
				shapeErrors = append(shapeErrors, "purchase_mandate_cancel must be an object")
				continue
			}
			purchaseWalk(cancel, "purchase_mandate_cancel", &shapeErrors)
			mandateID, idOK := asString(cancel["mandate_id"])
			if !idOK || mandateID == "" {
				shapeErrors = append(shapeErrors, "purchase_mandate_cancel: mandate_id must be a non-empty string")
				continue
			}
			mandateHash, hashOK := asString(cancel["mandate_entry_hash"])
			if !hashOK || !hex64.MatchString(mandateHash) {
				shapeErrors = append(shapeErrors, "purchase_mandate_cancel: mandate_entry_hash must be 64 lowercase hex characters")
				continue
			}
			cancels = append(cancels, cancelInfo{id: mandateID, entryHash: mandateHash})
		}
	}
	return mandates, results, cancels, shapeErrors
}

func mandateRuleErrors(logs [][]any) []string {
	if len(logs) == 0 {
		return []string{"no receipt"}
	}
	mandates, results, cancels, errors := collectPurchase(logs)
	idCount := map[string]int{}
	for _, item := range mandates {
		idCount[item.id]++
	}
	var ids []string
	for id := range idCount {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if idCount[id] > 1 {
			errors = append(errors, "duplicate mandate_id "+pyRepr(id))
		}
	}
	byID := map[string]*mandateInfo{}
	byHash := map[string]*mandateInfo{}
	for _, item := range mandates {
		byHash[item.entryHash] = item
		if idCount[item.id] == 1 {
			byID[item.id] = item
		}
	}
	for _, cancel := range cancels {
		match := byID[cancel.id]
		if match == nil {
			errors = append(errors, "purchase_mandate_cancel names unknown mandate_id "+pyRepr(cancel.id))
			continue
		}
		if cancel.entryHash != match.entryHash {
			errors = append(errors, "purchase_mandate_cancel mandate_entry_hash does not match mandate "+cancel.id)
		}
		match.cancelled = true
	}
	if len(mandates) == 0 {
		errors = append(errors, "no purchase mandate")
	}
	var cancelled []*mandateInfo
	for _, item := range mandates {
		if item.cancelled {
			cancelled = append(cancelled, item)
			errors = append(errors, "mandate "+item.id+" is cancelled")
		}
	}
	if len(results) == 0 {
		if len(mandates) > 0 && len(cancelled) == 0 {
			errors = append(errors, "no purchase result to check")
		}
		return uniqueKeep(errors)
	}
	counts := map[string]int{}
	for _, item := range mandates {
		counts[item.entryHash] = 0
	}
	for _, result := range results {
		body := result.body
		var linked *mandateInfo
		if result.id != "" && result.mandateEntryHash != "" {
			byHashHit := byHash[result.mandateEntryHash]
			byIDHit := byID[result.id]
			if byHashHit == nil && byIDHit == nil {
				errors = append(errors, "mandate_id "+pyRepr(result.id)+" does not match a purchase mandate")
			} else if byHashHit == nil || byIDHit == nil || byHashHit != byIDHit {
				if byIDHit != nil && (byHashHit == nil || byHashHit != byIDHit) {
					errors = append(errors, "mandate_entry_hash does not match the mandate entry")
				} else {
					errors = append(errors, "mandate_id "+pyRepr(result.id)+" does not match the mandate entry")
				}
			} else {
				linked = byHashHit
			}
		}
		if linked == nil || !linked.ok {
			continue
		}
		amountError := minorError(body["amount_minor"], "amount_minor")
		if amountError != "" {
			errors = append(errors, amountError)
		} else if linked.maxAmountMinor != nil {
			amount, _ := asInt(body["amount_minor"])
			if amount != nil && amount.Cmp(linked.maxAmountMinor) > 0 {
				errors = append(errors, fmt.Sprintf("amount_minor %s is greater than max_amount_minor %s", amount.String(), linked.maxAmountMinor.String()))
			}
		}
		currency := body["currency"]
		curStr, _ := asString(currency)
		if linked.currency != "" && curStr != linked.currency {
			errors = append(errors, fmt.Sprintf("currency %s does not match mandate currency %s", pyRepr(currency), pyRepr(linked.currency)))
		}
		if linked.hasMerchants {
			merchant, _ := asString(body["merchant"])
			if !contains(linked.merchants, merchant) {
				errors = append(errors, fmt.Sprintf("merchant %s is not in merchant_allowlist", pyRepr(body["merchant"])))
			}
		}
		if linked.hasMCCs {
			mcc, _ := asString(body["mcc"])
			if !contains(linked.mccs, mcc) {
				errors = append(errors, fmt.Sprintf("mcc %s is not in mcc_allowlist", pyRepr(body["mcc"])))
			}
		}
		purchasedAt, atOK := asString(body["purchased_at"])
		if !atOK || !tsUTC.MatchString(purchasedAt) {
			errors = append(errors, "purchased_at must be RFC 3339 UTC (…Z)")
		} else if linked.notBefore != "" && purchasedAt < linked.notBefore {
			errors = append(errors, fmt.Sprintf("purchased_at %s is before not_before %s", purchasedAt, linked.notBefore))
		} else if linked.expires != "" && purchasedAt > linked.expires {
			errors = append(errors, fmt.Sprintf("purchased_at %s is after expires %s", purchasedAt, linked.expires))
		}
		status, _ := asString(body["status"])
		if _, ok := purchaseStatuses[status]; !ok {
			errors = append(errors, fmt.Sprintf("status %s is not one of captured, declined, refunded, failed", pyRepr(body["status"])))
		} else if _, counted := purchaseCounted[status]; counted {
			counts[linked.entryHash]++
		}
		sha := result.mandateEntryHash
		errors = append(errors, refTypeErrors(result.entry, "botvow.purchase_mandate", &sha)...)
		errors = append(errors, refTypeErrors(result.entry, "payment.receipt", nil)...)
	}
	for _, item := range mandates {
		if !item.ok || item.maxPurchases == nil {
			continue
		}
		count := counts[item.entryHash]
		if big.NewInt(int64(count)).Cmp(item.maxPurchases) > 0 {
			errors = append(errors, fmt.Sprintf("max_purchases %s exceeded (%d purchases)", item.maxPurchases.String(), count))
		}
	}
	return uniqueKeep(errors)
}
