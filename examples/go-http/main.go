// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"

	botvow "github.com/Santiago1971/botvow/go/botvow"
)

func main() {
	a, err := botvow.GenerateKeyPair01("HTTP Demo Bot A (fictional)")
	check(err)
	b, err := botvow.GenerateKeyPair01("HTTP Demo Bot B (fictional)")
	check(err)
	parties := []*botvow.KeyPair{a, b}

	src := httptest.NewServer(botvow.SignMiddleware(botvow.SignConfig{
		Parties: parties,
		Summary: "HTTP Demo Bot A recorded GET /hello for HTTP Demo Bot B.",
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("hello"))
	})))
	defer src.Close()

	client := &http.Client{Transport: &botvow.ReceiptTransport{
		Sign:           botvow.SignConfig{Parties: parties},
		VerifyResponse: true,
	}}
	resp, err := client.Get(src.URL + "/hello")
	check(err)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	header := resp.Header.Get(botvow.DefaultReceiptHeader)

	var id string
	gate := httptest.NewServer(botvow.VerifyMiddleware(botvow.VerifyConfig{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := botvow.VerifiedReceiptFromContext(r.Context())
		if !ok || got.Result == nil || !got.Result.OK {
			http.Error(w, "missing receipt", http.StatusUnauthorized)
			return
		}
		id = got.Result.Head
		w.WriteHeader(http.StatusNoContent)
	})))
	defer gate.Close()

	if !accepted(gate.URL, header) {
		fmt.Fprintln(os.Stderr, "expected VERIFY OK")
		os.Exit(1)
	}
	fmt.Println("VERIFY OK", id)

	raw, err := botvow.DecodeReceiptHeader(header)
	check(err)
	raw[len(raw)/2] ^= 0x01
	if accepted(gate.URL, botvow.EncodeReceiptHeader(raw)) {
		fmt.Fprintln(os.Stderr, "expected REJECTED")
		os.Exit(1)
	}
	fmt.Println("REJECTED")
}

func accepted(url, header string) bool {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	check(err)
	req.Header.Set(botvow.DefaultReceiptHeader, header)
	resp, err := http.DefaultClient.Do(req)
	check(err)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusNoContent
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
