# Go signer, verifier and chain auditor

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. Code is Apache License 2.0 (LICENSE). This note is CC BY 4.0 (LICENSE-docs).

`go/botvow` is an independent BotVow library: it generates keys, signs receipts, verifies receipts, and audits chains. It uses the Go standard library only: no third-party modules in `go.mod`. Go 1.22 and 1.23 do not ship ML-DSA, so this module includes a local ML-DSA-87 implementation for botvow/0.2 and botvow/0.3. Builds are CGO-free.

It checks the same rules as `python3 tools/botvow.py verify` and `check-mandate`:

- `botvow/0.1` (Ed25519), `botvow/0.2` and `botvow/0.3` (Ed25519 and ML-DSA-87, both required)
- co-signatures, hash chain, forbidden `content` keys, private-key fields in a receipt
- `revoke` after `seal`; later entries signed by the revoked key are rejected
- chain order is `seq` and `prev_hash`, not `ts`
- `VerifyChainHead`: the last `entry_hash` must match a published head (anti-truncation)
- purchase mandates: integer amounts (floats rejected), currency, merchant and MCC allowlists, time window, cancellation

## Library

```bash
go get github.com/Santiago1971/botvow/go/botvow
```

```go
package main

import (
	"fmt"
	"os"

	botvow "github.com/Santiago1971/botvow/go/botvow"
)

func main() {
	receipt, _ := os.ReadFile("receipt.json")
	verified, err := botvow.VerifyChain(receipt)
	if err != nil {
		panic(err)
	}
	fmt.Println(verified.OK, verified.Head, verified.Errors)

	mandate, _ := os.ReadFile("mandate.json")
	result, _ := os.ReadFile("result.json")
	checked, err := botvow.CheckMandate(mandate, result)
	if err != nil {
		panic(err)
	}
	fmt.Println(checked.OK, checked.Errors)
}
```

`VerifyChain` and `CheckMandate` need no private keys and make no network call. A cancelled mandate can be checked with `CheckMandate(mandate, nil)`. A rejected result keeps the historical `Errors` strings and adds `Code` / `Codes` from the generated table in `errors.json`. `Classify`, `ErrorCodes` and `FormatError` map a reason to a `[BV-…]` code, a one-line hint and an absolute `docs/errors.md` link. The CLI prints that formatted line on `REJECTED`.

Signing uses the same wire formats as Python and Node:

```go
a, _ := botvow.GenerateKeyPair03("Agent A (fictional)")
b, _ := botvow.GenerateKeyPair03("Agent B (fictional)")
receipt, err := botvow.Seal([]*botvow.KeyPair{a, b}, botvow.ReceiptOptions{
	PayloadSHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	Summary:       "Agent A delivered a fictional payload to Agent B.",
	Spec:          "botvow/0.3",
})
```

`GenerateKeyPair01` writes classic Ed25519 keys for botvow/0.1. `GenerateParty` selects hybrid keys when `pq` is true. `CreateSealedReceipt`, `SignReceipt` and `Sign` are the same sealed two-party path. `AuditChain` and `VerifyChainFiles` check every receipt, `prev_hash` / `previous_head` continuity, forks, duplicates and timestamp order. `VerifyChain` is unchanged.

## `net/http` middleware

`SignMiddleware` (alias `ReceiptMiddleware`) wraps an `http.Handler`, captures the request and response bodies, seals a receipt with the existing Signer, and attaches it as `X-BotVow-Receipt` (base64url JSON). `ReceiptTransport` does the same for an outbound request. `VerifyMiddleware` reads that header (base64url JSON or raw JSON), calls `VerifyWithOptions`, and stores the result on the request context. `VerifiedReceiptFromContext` returns it. A missing, malformed or tampered receipt returns 401. An untrusted, expired or revoked key returns 403 when a `*TrustStore` is set. `AllowUnsigned` and `AuditOnly` are optional. The default header name is configurable. Hybrid botvow/0.3 receipts are large; raise proxy header limits if needed.

```go
handler := botvow.VerifyMiddleware(botvow.VerifyConfig{TrustStore: store})(
	botvow.SignMiddleware(botvow.SignConfig{
		Parties: []*botvow.KeyPair{a, b},
		Spec:    "botvow/0.3",
	})(mux),
)
```

## CLI

From `go/botvow`:

```bash
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=0.6.1" ./cmd/botvow
./botvow --version
./botvow verify ../../examples/bot2bot-log.json
./botvow chain ../../examples/bot2bot-log.json --json
./botvow inspect ../../examples/bot2bot-log.json --json
```

`verify` prints `VERIFY OK` or `REJECTED`. `chain` prints `CHAIN OK` or `CHAIN FAILED` (exit 0 only for `CHAIN OK`). `inspect` prints a read-only summary; `--json` prints the same fields as JSON. `--trusted-keys PATH` pins authorized keys after the cryptographic check; an unlisted signer fails with `untrusted_key`. Optional `not_before`, `not_after`, `revoked_at` and `revoked` fields reject with `key_not_yet_valid`, `key_expired` or `key_revoked`. `--version` and `version` print the link-time version (`dev` unless `-X main.version=...` is set). `LoadTrustStore` and `VerifyWithTrustStore` are the library entry points.

Published `v*` GitHub Releases attach `botvow-linux-amd64`, `botvow-linux-arm64`, `botvow-darwin-amd64`, `botvow-darwin-arm64`, `botvow-windows-amd64.exe` and `SHA256SUMS.txt`. The root Dockerfile builds the same static Linux CLI into a `scratch` image.

The older verifier CLI stays available:

```bash
go run ./cmd/botvow-verify verify ../../conformance/vectors/v01-valid-sealed.json
go run ./cmd/botvow-verify verify ../../docs/verify/examples/valid-chain.json
# batch: a directory of .json receipts, or several paths
# go run ./cmd/botvow-verify verify /path/to/receipts --json
go run ./cmd/botvow-verify check-mandate \
  ../../conformance/vectors/mandate-valid.json \
  ../../conformance/vectors/mandate-result-valid.json
```

`botvow-verify verify` prints `VERIFY OK` or `REJECTED`. A valid receipt also prints `valid through seq N (as of <ts>, head <short_hash>)`. `check-mandate` prints `MANDATE OK` or `REJECTED`.

## Conformance Kit

```bash
cd go/botvow
go vet ./...
go test -v -race ./...
```

The tests load `conformance/manifest.json` and check all 38 vectors (28 `verify` and 10 `check-mandate`). See [conformance/README.md](../../conformance/README.md).

Native fuzz targets `FuzzVerify`, `FuzzParseReceipt`, `FuzzCanonicalJSON` and `FuzzCanonicalize` live in `fuzz_test.go`. Seeds are read from the conformance vectors. `go test ./...` runs the seed corpus. Short local runs:

```bash
go test -fuzz=FuzzVerify -fuzztime=5s
go test -fuzz=FuzzParseReceipt -fuzztime=5s
go test -fuzz=FuzzCanonicalJSON -fuzztime=5s
go test -fuzz=FuzzCanonicalize -fuzztime=5s
```

See [SECURITY.md](../../SECURITY.md).

A receipt is technical evidence, with no guaranteed legal value. Demo keys in `examples/` and `conformance/` are fictional.
