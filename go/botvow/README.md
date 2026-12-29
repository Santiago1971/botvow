# Go verifier

Copyright (c) 2026 Helder Manuel Viana and BotVow contributors. Code is Apache License 2.0 (LICENSE). This note is CC BY 4.0 (LICENSE-docs).

`go/botvow` is an independent offline verifier for BotVow receipts. It uses the Go standard library only: no third-party modules in `go.mod`. Go 1.22 and 1.23 do not ship ML-DSA, so this module includes a local ML-DSA-87 verifier for botvow/0.2 and botvow/0.3.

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

`VerifyChain` and `CheckMandate` need no private keys and make no network call. A cancelled mandate can be checked with `CheckMandate(mandate, nil)`.

## CLI

From `go/botvow`:

```bash
go run ./cmd/botvow-verify verify ../../conformance/vectors/v01-valid-sealed.json
go run ./cmd/botvow-verify verify ../../docs/verify/examples/valid-chain.json
# batch: a directory of .json receipts, or several paths
# go run ./cmd/botvow-verify verify /path/to/receipts --json
go run ./cmd/botvow-verify check-mandate \
  ../../conformance/vectors/mandate-valid.json \
  ../../conformance/vectors/mandate-result-valid.json
```

`verify` prints `VERIFY OK` or `REJECTED`. A valid receipt also prints `valid through seq N (as of <ts>, head <short_hash>)`. `check-mandate` prints `MANDATE OK` or `REJECTED`.

## Conformance Kit

```bash
cd go/botvow
go vet ./...
go test -v -race ./...
```

The tests load `conformance/manifest.json` and check all 38 vectors (28 `verify` and 10 `check-mandate`). See [conformance/README.md](../../conformance/README.md).

Native fuzz targets `FuzzVerify` and `FuzzCanonicalize` live in `fuzz_test.go`. `go test ./...` runs the seed corpus. Short local runs:

```bash
go test -fuzz=FuzzVerify -fuzztime=5s
go test -fuzz=FuzzCanonicalize -fuzztime=5s
```

See [SECURITY.md](../../SECURITY.md).

A receipt is technical evidence, with no guaranteed legal value. Demo keys in `examples/` and `conformance/` are fictional.
