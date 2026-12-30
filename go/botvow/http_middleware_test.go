// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package botvow

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func jsonRPCHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true,"echo":` + jsonString(string(body)) + `}}`))
	})
}

func jsonString(s string) string {
	raw, _ := json.Marshal(s)
	return string(raw)
}

func hybridParties(t *testing.T) []*KeyPair {
	t.Helper()
	a, err := GenerateKeyPair03("HTTP Hybrid Bot A (fictional)")
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateKeyPair03("HTTP Hybrid Bot B (fictional)")
	if err != nil {
		t.Fatal(err)
	}
	return []*KeyPair{a, b}
}

func classicParties(t *testing.T) []*KeyPair {
	t.Helper()
	a, err := GenerateKeyPair01("HTTP Demo Bot A (fictional)")
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateKeyPair01("HTTP Demo Bot B (fictional)")
	if err != nil {
		t.Fatal(err)
	}
	return []*KeyPair{a, b}
}

func writeTrustStore(t *testing.T, parties []*KeyPair, extra map[string]any) string {
	t.Helper()
	dir := t.TempDir()
	entries := make([]any, 0, len(parties))
	for _, p := range parties {
		item := map[string]any{
			"kid":    p.Kid,
			"name":   p.Name,
			"pubkey": p.PubKey,
		}
		if p.PQPubKey != "" {
			item["pq_alg"] = p.PQAlg
			item["pq_pubkey"] = p.PQPubKey
		}
		for k, v := range extra {
			item[k] = v
		}
		entries = append(entries, item)
	}
	raw, err := json.Marshal(map[string]any{"trusted_keys": entries})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "trust.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func roundTripJSONRPC(t *testing.T, spec string, parties []*KeyPair) *httptest.ResponseRecorder {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"tasks/send","params":{"id":"task-1"}}`
	req := httptest.NewRequest(http.MethodPost, "/a2a", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	signRec := httptest.NewRecorder()
	SignMiddleware(SignConfig{
		Parties:   parties,
		Spec:      spec,
		Timestamp: "2026-12-30T00:00:00Z",
	})(jsonRPCHandler()).ServeHTTP(signRec, httptest.NewRequest(http.MethodPost, "/a2a", strings.NewReader(body)))
	if signRec.Code != http.StatusOK {
		t.Fatalf("sign status %d body %s", signRec.Code, signRec.Body.String())
	}
	header := signRec.Header().Get(DefaultReceiptHeader)
	if header == "" {
		t.Fatal("missing receipt header")
	}
	raw, err := DecodeReceiptHeader(header)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !got.OK {
		t.Fatalf("%s receipt rejected: %v", spec, got.Errors)
	}
	if got.Spec != spec {
		t.Fatalf("spec %s want %s", got.Spec, spec)
	}

	verifyReq := httptest.NewRequest(http.MethodPost, "/a2a", strings.NewReader(body))
	verifyReq.Header.Set(DefaultReceiptHeader, header)
	verifyRec := httptest.NewRecorder()
	var seen *VerifiedReceipt
	VerifyMiddleware(VerifyConfig{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = VerifiedReceiptFromContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(verifyRec, verifyReq)
	if verifyRec.Code != http.StatusNoContent {
		t.Fatalf("verify status %d body %s", verifyRec.Code, verifyRec.Body.String())
	}
	if seen == nil || seen.Result == nil || !seen.Result.OK {
		t.Fatal("verified receipt missing from context")
	}
	if len(seen.Receipt) == 0 {
		t.Fatal("parsed receipt is empty")
	}
	return signRec
}

func TestHTTPMiddlewareRoundTripV01AndV03(t *testing.T) {
	roundTripJSONRPC(t, specV1, classicParties(t))
	roundTripJSONRPC(t, specV3, hybridParties(t))
}

func TestHTTPMiddlewareJSONRPCBodiesAndStatus(t *testing.T) {
	parties := classicParties(t)
	var stored []byte
	var exchange HTTPExchange
	handler := SignMiddleware(SignConfig{
		Parties:   parties,
		Spec:      specV1,
		Timestamp: "2026-12-30T00:00:00Z",
		OnReceipt: func(receipt []byte, ex HTTPExchange) {
			stored = append([]byte(nil), receipt...)
			exchange = ex
		},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(body, []byte(`"method":"tasks/send"`)) {
			t.Fatalf("handler lost request body: %s", body)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"state":"completed"}}`))
	}))
	req := httptest.NewRequest(http.MethodPost, "/rpc", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tasks/send"}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status %d", rec.Code)
	}
	if rec.Body.String() != `{"jsonrpc":"2.0","id":1,"result":{"state":"completed"}}` {
		t.Fatalf("body %s", rec.Body.String())
	}
	if rec.Header().Get(DefaultReceiptHeader) == "" {
		t.Fatal("missing receipt header")
	}
	if len(stored) == 0 {
		t.Fatal("OnReceipt was not called")
	}
	if exchange.Action != "tasks/send" {
		t.Fatalf("action %q", exchange.Action)
	}
	if exchange.RequestSHA256 != sha256Hex([]byte(`{"jsonrpc":"2.0","id":1,"method":"tasks/send"}`)) {
		t.Fatalf("request digest %s", exchange.RequestSHA256)
	}
	if exchange.ResponseSHA256 != sha256Hex([]byte(`{"jsonrpc":"2.0","id":1,"result":{"state":"completed"}}`)) {
		t.Fatalf("response digest %s", exchange.ResponseSHA256)
	}
	if exchange.Status != http.StatusAccepted {
		t.Fatalf("status %d", exchange.Status)
	}
}

func TestHTTPMiddlewareTrustStoreLifecycle(t *testing.T) {
	parties := classicParties(t)
	sign := SignMiddleware(SignConfig{
		Parties:   parties,
		Spec:      specV1,
		Timestamp: "2026-12-30T12:00:00Z",
	})(jsonRPCHandler())
	signRec := httptest.NewRecorder()
	sign.ServeHTTP(signRec, httptest.NewRequest(http.MethodPost, "/rpc", strings.NewReader(`{"jsonrpc":"2.0","method":"tasks/send"}`)))
	header := signRec.Header().Get(DefaultReceiptHeader)
	if header == "" {
		t.Fatal("missing receipt")
	}

	okStore, err := LoadTrustStore(writeTrustStore(t, parties, nil))
	if err != nil {
		t.Fatal(err)
	}
	okRec := httptest.NewRecorder()
	VerifyMiddleware(VerifyConfig{TrustStore: okStore})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := VerifiedReceiptFromContext(r.Context()); !ok {
			t.Fatal("expected verified receipt")
		}
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(okRec, requestWithReceipt(header))
	if okRec.Code != http.StatusNoContent {
		t.Fatalf("trusted key status %d body %s", okRec.Code, okRec.Body.String())
	}

	other := classicParties(t)
	badStore, err := LoadTrustStore(writeTrustStore(t, other, nil))
	if err != nil {
		t.Fatal(err)
	}
	assertVerifyRejected(t, VerifyConfig{TrustStore: badStore}, header, http.StatusForbidden, UntrustedKey)

	expired, err := LoadTrustStore(writeTrustStore(t, parties, map[string]any{"not_after": "2026-12-29T00:00:00Z"}))
	if err != nil {
		t.Fatal(err)
	}
	assertVerifyRejected(t, VerifyConfig{TrustStore: expired}, header, http.StatusForbidden, KeyExpired)

	revoked, err := LoadTrustStore(writeTrustStore(t, parties, map[string]any{"revoked": true}))
	if err != nil {
		t.Fatal(err)
	}
	assertVerifyRejected(t, VerifyConfig{TrustStore: revoked}, header, http.StatusForbidden, KeyRevoked)
}

func TestHTTPMiddlewareRejectsMissingAndTampered(t *testing.T) {
	parties := classicParties(t)
	signRec := httptest.NewRecorder()
	SignMiddleware(SignConfig{Parties: parties, Spec: specV1, Timestamp: "2026-12-30T00:00:00Z"})(jsonRPCHandler()).ServeHTTP(
		signRec, httptest.NewRequest(http.MethodPost, "/rpc", strings.NewReader(`{"method":"tasks/send"}`)),
	)
	header := signRec.Header().Get(DefaultReceiptHeader)

	missing := httptest.NewRecorder()
	VerifyMiddleware(VerifyConfig{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("handler should not run")
	})).ServeHTTP(missing, httptest.NewRequest(http.MethodPost, "/rpc", strings.NewReader(`{}`)))
	if missing.Code != http.StatusUnauthorized {
		t.Fatalf("missing header status %d", missing.Code)
	}

	raw, err := DecodeReceiptHeader(header)
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), raw...)
	for i := range tampered {
		if tampered[i] == 'H' {
			tampered[i] = 'X'
			break
		}
	}
	assertVerifyRejected(t, VerifyConfig{}, EncodeReceiptHeader(tampered), http.StatusUnauthorized, "")

	malformed := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/rpc", nil)
	req.Header.Set(DefaultReceiptHeader, "%%%not-a-receipt%%%")
	VerifyMiddleware(VerifyConfig{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("handler should not run")
	})).ServeHTTP(malformed, req)
	if malformed.Code != http.StatusUnauthorized {
		t.Fatalf("malformed status %d", malformed.Code)
	}
}

func TestHTTPMiddlewareAllowUnsignedAndAuditOnly(t *testing.T) {
	called := false
	VerifyMiddleware(VerifyConfig{AllowUnsigned: true})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	if !called {
		t.Fatal("AllowUnsigned should pass a missing header")
	}

	audit := httptest.NewRecorder()
	VerifyMiddleware(VerifyConfig{AuditOnly: true})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(audit, httptest.NewRequest(http.MethodGet, "/", nil))
	if audit.Code != http.StatusNoContent {
		t.Fatalf("audit status %d", audit.Code)
	}
}

func TestHTTPMiddlewareRawJSONHeaderAndCustomName(t *testing.T) {
	parties := classicParties(t)
	signRec := httptest.NewRecorder()
	SignMiddleware(SignConfig{
		Parties:   parties,
		Header:    "X-Custom-Receipt",
		Spec:      specV1,
		Timestamp: "2026-12-30T00:00:00Z",
	})(jsonRPCHandler()).ServeHTTP(signRec, httptest.NewRequest(http.MethodPost, "/rpc", strings.NewReader(`{"method":"tasks/send"}`)))
	encoded := signRec.Header().Get("X-Custom-Receipt")
	raw, err := DecodeReceiptHeader(encoded)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/rpc", strings.NewReader(`{}`))
	req.Header.Set("X-Custom-Receipt", string(raw))
	rec := httptest.NewRecorder()
	VerifyMiddleware(VerifyConfig{Header: "X-Custom-Receipt"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("raw JSON header status %d body %s", rec.Code, rec.Body.String())
	}
}

func TestReceiptTransportSignsOutboundRequest(t *testing.T) {
	parties := classicParties(t)
	var sawHeader string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawHeader = r.Header.Get(DefaultReceiptHeader)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	client := &http.Client{Transport: &ReceiptTransport{
		Sign: SignConfig{Parties: parties, Spec: specV1, Timestamp: "2026-12-30T00:00:00Z"},
	}}
	resp, err := client.Post(server.URL+"/rpc", "application/json", strings.NewReader(`{"jsonrpc":"2.0","method":"tasks/send"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if sawHeader == "" {
		t.Fatal("outbound request missing receipt header")
	}
	raw, err := DecodeReceiptHeader(sawHeader)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !got.OK {
		t.Fatalf("outbound receipt rejected: %v", got.Errors)
	}
}

func requestWithReceipt(header string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/rpc", strings.NewReader(`{"method":"tasks/send"}`))
	req.Header.Set(DefaultReceiptHeader, header)
	return req
}

func assertVerifyRejected(t *testing.T, cfg VerifyConfig, header string, status int, code string) {
	t.Helper()
	rec := httptest.NewRecorder()
	VerifyMiddleware(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("handler should not run")
	})).ServeHTTP(rec, requestWithReceipt(header))
	if rec.Code != status {
		t.Fatalf("status %d want %d body %s", rec.Code, status, rec.Body.String())
	}
	if code != "" && !strings.Contains(rec.Body.String(), code) {
		t.Fatalf("body %s missing %s", rec.Body.String(), code)
	}
}
