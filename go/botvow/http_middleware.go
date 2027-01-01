// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package botvow

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// DefaultReceiptHeader is the HTTP header that carries a BotVow receipt.
// The value is base64url-encoded JSON (RawURLEncoding, no padding). A verifier
// also accepts a raw JSON receipt in the same header.
const DefaultReceiptHeader = "X-BotVow-Receipt"

const defaultMaxBodyBytes int64 = 8 << 20

// Receipt is a parsed BotVow receipt log: a JSON array of chain entries.
type Receipt []map[string]any

type verifiedReceiptKey struct{}

// VerifiedReceipt is a receipt that passed VerifyMiddleware, plus the
// VerifyResult from VerifyWithOptions.
type VerifiedReceipt struct {
	Receipt Receipt
	Raw     []byte
	Result  *VerifyResult
}

// HTTPExchange is the request/response metadata signed into a receipt.
// Digests are SHA-256 of the captured body bytes. Raw bodies are not stored.
type HTTPExchange struct {
	Action         string
	Actor          string
	Target         string
	Method         string
	Path           string
	Status         int
	RequestSHA256  string
	ResponseSHA256 string
}

// SignConfig controls SignMiddleware and ReceiptTransport.
// Parties must include both private keys so the middleware can seal a
// botvow/0.1 or botvow/0.3 receipt with the existing Signer.
type SignConfig struct {
	Parties      []*KeyPair
	Header       string
	Spec         string
	Purpose      string
	Summary      string
	Timestamp    string
	MaxBodyBytes int64
	Extract      func(r *http.Request, reqBody []byte, status int, respBody []byte) HTTPExchange
	OnReceipt    func(receipt []byte, exchange HTTPExchange)
}

// VerifyConfig controls VerifyMiddleware.
type VerifyConfig struct {
	Header        string
	TrustStore    *TrustStore
	ExpectedHead  string
	AllowUnsigned bool
	AuditOnly     bool
	OnError       func(w http.ResponseWriter, r *http.Request, status int, result *VerifyResult, err error)
}

// VerifyBytes is VerifyChain: offline verification of a receipt JSON document.
func VerifyBytes(data []byte) (*VerifyResult, error) {
	return VerifyChain(data)
}

// EncodeReceiptHeader returns the default header value: base64url JSON.
func EncodeReceiptHeader(receipt []byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.TrimSpace(receipt))
}

// DecodeReceiptHeader accepts base64url JSON, standard base64 JSON, or raw JSON.
func DecodeReceiptHeader(value string) ([]byte, error) {
	text := strings.TrimSpace(value)
	if text == "" {
		return nil, fmt.Errorf("empty receipt header")
	}
	if strings.HasPrefix(text, "[") || strings.HasPrefix(text, "{") {
		if !json.Valid([]byte(text)) {
			return nil, fmt.Errorf("receipt header is not valid JSON")
		}
		return []byte(text), nil
	}
	if raw, err := base64.RawURLEncoding.DecodeString(text); err == nil && json.Valid(raw) {
		return raw, nil
	}
	if raw, err := base64.URLEncoding.DecodeString(padB64(text)); err == nil && json.Valid(raw) {
		return raw, nil
	}
	if raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(text, "=")); err == nil && json.Valid(raw) {
		return raw, nil
	}
	if raw, err := base64.StdEncoding.DecodeString(padB64(text)); err == nil && json.Valid(raw) {
		return raw, nil
	}
	return nil, fmt.Errorf("receipt header is not base64url JSON or raw JSON")
}

// VerifiedReceiptFromContext returns the receipt attached by VerifyMiddleware.
func VerifiedReceiptFromContext(ctx context.Context) (*VerifiedReceipt, bool) {
	if ctx == nil {
		return nil, false
	}
	got, ok := ctx.Value(verifiedReceiptKey{}).(*VerifiedReceipt)
	return got, ok && got != nil
}

func receiptHeaderName(name string) string {
	if strings.TrimSpace(name) == "" {
		return DefaultReceiptHeader
	}
	return name
}

func maxBodyBytes(n int64) int64 {
	if n <= 0 {
		return defaultMaxBodyBytes
	}
	return n
}

func readAndRestoreBody(r *http.Request, limit int64) ([]byte, error) {
	if r == nil || r.Body == nil {
		return nil, nil
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("request body exceeds %d bytes", limit)
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	r.ContentLength = int64(len(raw))
	return raw, nil
}

func defaultHTTPExchange(r *http.Request, reqBody []byte, status int, respBody []byte) HTTPExchange {
	ex := HTTPExchange{
		Method:         "",
		Path:           "",
		Status:         status,
		RequestSHA256:  sha256Hex(reqBody),
		ResponseSHA256: sha256Hex(respBody),
	}
	if r != nil {
		ex.Method = r.Method
		if r.URL != nil {
			ex.Path = r.URL.Path
		}
		ex.Action = strings.TrimSpace(r.Method + " " + ex.Path)
		ex.Target = r.Host + ex.Path
		if actor := strings.TrimSpace(r.Header.Get("X-BotVow-Actor")); actor != "" {
			ex.Actor = actor
		}
	}
	var rpc struct {
		Method string `json:"method"`
	}
	if json.Unmarshal(reqBody, &rpc) == nil && strings.TrimSpace(rpc.Method) != "" {
		ex.Action = rpc.Method
	}
	if ex.Action == "" {
		ex.Action = "http"
	}
	if ex.Actor == "" {
		ex.Actor = "local-agent"
	}
	if ex.Target == "" {
		ex.Target = "local-handler"
	}
	return ex
}

func exchangePayloadSHA256(ex HTTPExchange) (string, error) {
	record := map[string]any{
		"action":          ex.Action,
		"actor":           ex.Actor,
		"target":          ex.Target,
		"method":          ex.Method,
		"path":            ex.Path,
		"status":          jsonNumber(ex.Status),
		"request_sha256":  ex.RequestSHA256,
		"response_sha256": ex.ResponseSHA256,
	}
	ready, err := asJSONValue(record)
	if err != nil {
		return "", err
	}
	return sha256Hex(canon(ready)), nil
}

func defaultSummary(ex HTTPExchange) string {
	return fmt.Sprintf("HTTP %s recorded for %s to %s.", ex.Action, ex.Actor, ex.Target)
}

func signExchange(cfg SignConfig, ex HTTPExchange) ([]byte, error) {
	payload, err := exchangePayloadSHA256(ex)
	if err != nil {
		return nil, err
	}
	summary := cfg.Summary
	if summary == "" {
		summary = defaultSummary(ex)
	}
	purpose := cfg.Purpose
	if purpose == "" {
		purpose = "http-exchange"
	}
	return Sign(cfg.Parties, ReceiptOptions{
		PayloadSHA256: payload,
		Summary:       summary,
		Purpose:       purpose,
		Spec:          cfg.Spec,
		Timestamp:     cfg.Timestamp,
	})
}

type captureWriter struct {
	http.ResponseWriter
	status      int
	buf         bytes.Buffer
	wroteHeader bool
	limit       int64
	overflow    bool
}

func (w *captureWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.status = code
	w.wroteHeader = true
}

func (w *captureWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.overflow {
		return 0, fmt.Errorf("response body exceeds %d bytes", w.limit)
	}
	if int64(w.buf.Len()+len(p)) > w.limit {
		w.overflow = true
		return 0, fmt.Errorf("response body exceeds %d bytes", w.limit)
	}
	return w.buf.Write(p)
}

func (w *captureWriter) Flush() {
	// Headers and body are written after the handler returns so the receipt
	// can be attached. Flush during the handler is a no-op.
}

func writeCaptured(w http.ResponseWriter, cap *captureWriter) {
	status := cap.status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	if cap.buf.Len() > 0 {
		_, _ = w.Write(cap.buf.Bytes())
	}
}

func writeJSONError(w http.ResponseWriter, status int, code string, errors []string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	payload := map[string]any{"ok": false, "error": code, "errors": errors}
	if bv := PrimaryCode(errors); bv != "" {
		payload["code"] = bv
		payload["codes"] = CodesFor(errors)
	} else if code != "" {
		payload["code"] = Classify(code)
	}
	_ = json.NewEncoder(w).Encode(payload)
}

// SignMiddleware wraps next, captures the request and response bodies, seals a
// receipt with Parties, and attaches it on the response as Header (default
// X-BotVow-Receipt, base64url JSON). Status codes are preserved. The response
// is buffered until the handler returns so the header can be set first.
// Hybrid botvow/0.3 receipts are large; raise proxy header limits if needed.
func SignMiddleware(cfg SignConfig) func(http.Handler) http.Handler {
	header := receiptHeaderName(cfg.Header)
	limit := maxBodyBytes(cfg.MaxBodyBytes)
	extract := cfg.Extract
	if extract == nil {
		extract = defaultHTTPExchange
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqBody, err := readAndRestoreBody(r, limit)
			if err != nil {
				writeJSONError(w, http.StatusRequestEntityTooLarge, "request_too_large", []string{err.Error()})
				return
			}
			cap := &captureWriter{ResponseWriter: w, limit: limit}
			next.ServeHTTP(cap, r)
			if cap.overflow {
				writeJSONError(w, http.StatusInternalServerError, "response_too_large", []string{"response body exceeded capture limit"})
				return
			}
			status := cap.status
			if status == 0 {
				status = http.StatusOK
			}
			ex := extract(r, reqBody, status, cap.buf.Bytes())
			if ex.RequestSHA256 == "" {
				ex.RequestSHA256 = sha256Hex(reqBody)
			}
			if ex.ResponseSHA256 == "" {
				ex.ResponseSHA256 = sha256Hex(cap.buf.Bytes())
			}
			if ex.Status == 0 {
				ex.Status = status
			}
			receipt, err := signExchange(cfg, ex)
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, "sign_failed", []string{err.Error()})
				return
			}
			w.Header().Set(header, EncodeReceiptHeader(receipt))
			if cfg.OnReceipt != nil {
				cfg.OnReceipt(receipt, ex)
			}
			writeCaptured(w, cap)
		})
	}
}

// ReceiptMiddleware is SignMiddleware.
func ReceiptMiddleware(cfg SignConfig) func(http.Handler) http.Handler {
	return SignMiddleware(cfg)
}

func parseReceiptLog(raw []byte) (Receipt, error) {
	v, err := parseJSON(raw)
	if err != nil {
		return nil, err
	}
	list := asList(v)
	if list == nil {
		return nil, fmt.Errorf("receipt must be a JSON array")
	}
	out := make(Receipt, 0, len(list))
	for _, item := range list {
		obj := asObj(item)
		if obj == nil {
			return nil, fmt.Errorf("receipt entry must be a JSON object")
		}
		out = append(out, obj)
	}
	return out, nil
}

func verifyErrorStatus(result *VerifyResult, err error) (int, string) {
	if err != nil {
		return http.StatusUnauthorized, "malformed_receipt"
	}
	if result == nil {
		return http.StatusUnauthorized, "malformed_receipt"
	}
	if code := ReceiptTrustError(result.Errors); code != "" {
		return http.StatusForbidden, code
	}
	return http.StatusUnauthorized, "rejected"
}

func defaultVerifyError(w http.ResponseWriter, r *http.Request, status int, result *VerifyResult, err error) {
	code := "rejected"
	var errors []string
	if err != nil {
		code = "malformed_receipt"
		errors = []string{err.Error()}
	} else if result != nil {
		if trust := ReceiptTrustError(result.Errors); trust != "" {
			code = trust
		}
		errors = result.Errors
	}
	if len(errors) == 0 {
		errors = []string{code}
	}
	writeJSONError(w, status, code, errors)
}

// VerifyMiddleware reads Header (default X-BotVow-Receipt), verifies the
// receipt with VerifyWithOptions, and stores the result on r.Context().
// Missing, malformed or tampered receipts return 401. Untrusted, expired or
// revoked keys return 403. AllowUnsigned skips a missing header. AuditOnly
// never rejects: a present receipt is verified and attached when it is valid.
func VerifyMiddleware(cfg VerifyConfig) func(http.Handler) http.Handler {
	header := receiptHeaderName(cfg.Header)
	onError := cfg.OnError
	if onError == nil {
		onError = defaultVerifyError
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rawHeader := strings.TrimSpace(r.Header.Get(header))
			if rawHeader == "" {
				if cfg.AllowUnsigned || cfg.AuditOnly {
					next.ServeHTTP(w, r)
					return
				}
				onError(w, r, http.StatusUnauthorized, nil, fmt.Errorf("missing %s", header))
				return
			}
			raw, err := DecodeReceiptHeader(rawHeader)
			if err != nil {
				if cfg.AuditOnly {
					next.ServeHTTP(w, r)
					return
				}
				onError(w, r, http.StatusUnauthorized, nil, err)
				return
			}
			result, err := VerifyWithOptions(raw, VerifyOptions{
				TrustStore:   cfg.TrustStore,
				ExpectedHead: cfg.ExpectedHead,
			})
			if err != nil || result == nil || !result.OK {
				if cfg.AuditOnly {
					next.ServeHTTP(w, r)
					return
				}
				status, _ := verifyErrorStatus(result, err)
				onError(w, r, status, result, err)
				return
			}
			log, parseErr := parseReceiptLog(raw)
			if parseErr != nil {
				if cfg.AuditOnly {
					next.ServeHTTP(w, r)
					return
				}
				onError(w, r, http.StatusUnauthorized, result, parseErr)
				return
			}
			verified := &VerifiedReceipt{Receipt: log, Raw: raw, Result: result}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), verifiedReceiptKey{}, verified)))
		})
	}
}

// ReceiptTransport signs an outbound request and attaches the receipt header.
// If VerifyResponse is true, a receipt on the response is verified before
// RoundTrip returns.
type ReceiptTransport struct {
	Base           http.RoundTripper
	Sign           SignConfig
	VerifyResponse bool
	TrustStore     *TrustStore
}

// SignTransport is ReceiptTransport.
type SignTransport = ReceiptTransport

func (t *ReceiptTransport) base() http.RoundTripper {
	if t != nil && t.Base != nil {
		return t.Base
	}
	return http.DefaultTransport
}

// RoundTrip signs the outbound request, attaches the receipt header, and
// optionally verifies a receipt on the response.
func (t *ReceiptTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil {
		return nil, fmt.Errorf("nil request")
	}
	clone := req.Clone(req.Context())
	limit := maxBodyBytes(t.Sign.MaxBodyBytes)
	reqBody, err := readAndRestoreBody(clone, limit)
	if err != nil {
		return nil, err
	}
	extract := t.Sign.Extract
	if extract == nil {
		extract = defaultHTTPExchange
	}
	ex := extract(clone, reqBody, 0, nil)
	if ex.RequestSHA256 == "" {
		ex.RequestSHA256 = sha256Hex(reqBody)
	}
	if ex.ResponseSHA256 == "" {
		ex.ResponseSHA256 = sha256Hex(nil)
	}
	receipt, err := signExchange(t.Sign, ex)
	if err != nil {
		return nil, err
	}
	header := receiptHeaderName(t.Sign.Header)
	clone.Header.Set(header, EncodeReceiptHeader(receipt))
	if t.Sign.OnReceipt != nil {
		t.Sign.OnReceipt(receipt, ex)
	}
	resp, err := t.base().RoundTrip(clone)
	if err != nil {
		return resp, err
	}
	if !t.VerifyResponse || resp == nil {
		return resp, nil
	}
	rawHeader := strings.TrimSpace(resp.Header.Get(header))
	if rawHeader == "" {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("missing %s on response", header)
	}
	raw, err := DecodeReceiptHeader(rawHeader)
	if err != nil {
		_ = resp.Body.Close()
		return nil, err
	}
	result, err := VerifyWithOptions(raw, VerifyOptions{TrustStore: t.TrustStore})
	if err != nil {
		_ = resp.Body.Close()
		return nil, err
	}
	if result == nil || !result.OK {
		_ = resp.Body.Close()
		if result != nil {
			return nil, fmt.Errorf("response receipt rejected: %v", result.Errors)
		}
		return nil, fmt.Errorf("response receipt rejected")
	}
	return resp, nil
}
