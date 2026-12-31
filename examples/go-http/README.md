# Go HTTP middleware example

A tiny `net/http` program. An `httptest` server is wrapped with `SignMiddleware`. A client calls it with `ReceiptTransport`. `VerifyMiddleware` and `VerifiedReceiptFromContext` accept the response receipt, and the program prints `VERIFY OK` with the receipt head. The receipt is then tampered and the program prints `REJECTED`. Exit status is 0 when both checks hold.

`go.mod` replaces `github.com/Santiago1971/botvow/go/botvow` with `../../go/botvow`, so the run uses this repository's Go source. Keys are generated at runtime and are fictional.

## Run

From the repository root (Go 1.22 or later):

```bash
cd examples/go-http && go run .
```

A receipt is technical evidence, with no guaranteed legal value.
