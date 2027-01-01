// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package botvow

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// CanonicalizeJSON parses one JSON document and returns its RFC 8785 canonical
// bytes. A parse failure is returned as err. The function does not panic.
func CanonicalizeJSON(data []byte) ([]byte, error) {
	v, err := parseJSON(data)
	if err != nil {
		return nil, err
	}
	return canon(v), nil
}

func parseJSON(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	// Decoder.More reports false after a scalar such as null, even when
	// leftover bytes remain. Reject any non-whitespace trailer.
	if len(bytes.TrimSpace(data[dec.InputOffset():])) > 0 {
		return nil, fmt.Errorf("trailing JSON data")
	}
	return v, nil
}

func isObj(v any) bool {
	_, ok := v.(map[string]any)
	return ok
}

func asObj(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func asList(v any) []any {
	a, _ := v.([]any)
	return a
}

func asString(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

func isFloatNumber(n json.Number) bool {
	s := n.String()
	return strings.ContainsAny(s, ".eE")
}

func asInt(v any) (*big.Int, bool) {
	switch n := v.(type) {
	case json.Number:
		if isFloatNumber(n) {
			return nil, false
		}
		i, ok := new(big.Int).SetString(n.String(), 10)
		return i, ok
	case int:
		return big.NewInt(int64(n)), true
	case int64:
		return big.NewInt(n), true
	default:
		return nil, false
	}
}

func asInt64(v any) (int64, bool) {
	i, ok := asInt(v)
	if !ok || !i.IsInt64() {
		return 0, false
	}
	return i.Int64(), true
}

func hasFloat(v any) bool {
	switch x := v.(type) {
	case json.Number:
		return isFloatNumber(x)
	case float64:
		return true
	case []any:
		for _, item := range x {
			if hasFloat(item) {
				return true
			}
		}
	case map[string]any:
		for _, item := range x {
			if hasFloat(item) {
				return true
			}
		}
	}
	return false
}

func keysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// compareUTF16 orders keys by UTF-16 code units (RFC 8785 §3.2.3).
// UTF-8 / Unicode code-point order would put U+E000 before U+1F600; UTF-16
// encodes U+1F600 as a surrogate pair starting at 0xD83D, which sorts first.
func compareUTF16(a, b string) int {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] < ub[i] {
			return -1
		}
		if ua[i] > ub[i] {
			return 1
		}
	}
	if len(ua) < len(ub) {
		return -1
	}
	if len(ua) > len(ub) {
		return 1
	}
	return 0
}

func canonKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		return compareUTF16(out[i], out[j]) < 0
	})
	return out
}

func keysEqual(m map[string]any, allowed []string) bool {
	if len(m) != len(allowed) {
		return false
	}
	for _, k := range allowed {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	return true
}

func extraKeys(m map[string]any, allowed map[string]struct{}) []string {
	var extra []string
	for k := range m {
		if _, ok := allowed[k]; !ok {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	return extra
}

func pyRepr(v any) string {
	switch x := v.(type) {
	case nil:
		return "None"
	case string:
		return "'" + strings.ReplaceAll(strings.ReplaceAll(x, `\`, `\\`), `'`, `\'`) + "'"
	case bool:
		if x {
			return "True"
		}
		return "False"
	case json.Number:
		return x.String()
	default:
		return fmt.Sprint(x)
	}
}

func pyList(xs []string) string {
	cp := append([]string(nil), xs...)
	sort.Strings(cp)
	parts := make([]string, len(cp))
	for i, x := range cp {
		parts[i] = pyRepr(x)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func canon(v any) []byte {
	var b bytes.Buffer
	writeCanon(&b, v)
	return b.Bytes()
}

func writeCanon(b *bytes.Buffer, v any) {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		writeJSONString(b, x)
	case json.Number:
		writeJSONNumber(b, x)
	case []any:
		b.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			writeCanon(b, item)
		}
		b.WriteByte(']')
	case map[string]any:
		b.WriteByte('{')
		keys := canonKeys(x)
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJSONString(b, k)
			b.WriteByte(':')
			writeCanon(b, x[k])
		}
		b.WriteByte('}')
	default:
		// Fallback for unexpected types after a round-trip.
		enc, err := json.Marshal(x)
		if err != nil {
			b.WriteString("null")
			return
		}
		b.Write(enc)
	}
}

func writeJSONNumber(b *bytes.Buffer, n json.Number) {
	s := n.String()
	if !isFloatNumber(n) {
		if i, ok := new(big.Int).SetString(s, 10); ok {
			b.WriteString(i.String())
			return
		}
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		b.WriteString(s)
		return
	}
	out := strconv.FormatFloat(f, 'g', -1, 64)
	if !strings.ContainsAny(out, ".eE") {
		out += ".0"
	}
	b.WriteString(out)
}

func writeJSONString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

func bodyOf(e map[string]any) map[string]any {
	out := make(map[string]any, len(e))
	for k, v := range e {
		if k != "signatures" && k != "entry_hash" {
			out[k] = v
		}
	}
	return out
}

func withoutHash(e map[string]any) map[string]any {
	out := make(map[string]any, len(e))
	for k, v := range e {
		if k != "entry_hash" {
			out[k] = v
		}
	}
	return out
}

func privateKeyFieldErrors(v any) []string {
	var found []string
	var walk func(any)
	walk = func(node any) {
		switch x := node.(type) {
		case map[string]any:
			for k, child := range x {
				if k == "privkey" || k == "pq_privkey" {
					found = append(found, k)
				}
				walk(child)
			}
		case []any:
			for _, child := range x {
				walk(child)
			}
		}
	}
	walk(v)
	if len(found) == 0 {
		return nil
	}
	uniq := uniqueStrings(found)
	sort.Strings(uniq)
	return []string{"receipt contains a private key field (" + strings.Join(uniq, ", ") + "); refuse to treat this as a BotVow receipt"}
}

func uniqueStrings(items []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, item := range items {
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
}

func uniqueKeep(items []string) []string {
	return uniqueStrings(items)
}
