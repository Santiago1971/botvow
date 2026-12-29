# BotVow benchmarks

Measured performance of receipt creation and offline verification. These numbers come from one run of `python3 benchmarks/run.py` on the machine described below. They are not a service-level guarantee. Re-run the same command on your own machine for local figures.

Reproduce:

```bash
python3 benchmarks/run.py
```

A short smoke run used in tests and CI:

```bash
python3 benchmarks/run.py --quick
```

Idiomatic Go in-process benches:

```bash
cd go/botvow && go test -bench=BenchmarkVerify -benchmem -count=1
```

## Environment

| Item | Value |
|---|---|
| Date (UTC) | 2026-12-29T21:32:01Z |
| CPU | Intel(R) Xeon(R) Processor, 4 cores, x86_64 |
| OS | Linux 6.12.120+ (glibc 2.39), `Linux-6.12.120+-x86_64-with-glibc2.39` |
| Python | 3.12.3 |
| cryptography | 51.0.1 |
| Node.js | v24.24.0 |
| Go | go1.22.2 linux/amd64 |

Keys were generated at runtime. No private key file is stored in this repository.

## What each implementation supports

| Implementation | Create / sign receipts | Offline verify | Ed25519 primitive | ML-DSA-87 primitive |
|---|---|---|---|---|
| Python (`tools/botvow.py`) | yes, botvow/0.1 and botvow/0.3 | yes | sign and verify (`cryptography`) | sign and verify (`cryptography`) |
| Node.js (`js/botvow-sign.mjs`, `js/botvow.mjs`) | yes, botvow/0.1 and botvow/0.3 | yes | sign and verify (`node:crypto`) | sign and verify (vendored noble ML-DSA-87) |
| Go (`go/botvow`) | no signing API | yes, botvow/0.1, 0.2 and 0.3 | sign and verify (standard library; not a BotVow receipt signer) | verify only, inside receipt verification |

botvow/0.3 receipts are hybrid: every party signs with Ed25519 and ML-DSA-87.

## Diagnosis: Go vs Python botvow/0.3 verify

Sprint 3 measured in-process botvow/0.3 verify at about 77.2 ops/s in Go and 275.8 ops/s in Python. Profiling `go/botvow` on this VM found:

- A sealed four-entry botvow/0.3 receipt carries **7 ML-DSA-87 signatures**. Before this sprint, each `mldsa87Verify` took about **1704 µs**, so crypto was about **12.0 ms** of a **12.0 ms** receipt verify.
- **JSON parse** of the 55 KB receipt was about **333 µs**. Canonical JSON of the four entries (body plus hash input) was about **440 µs**. Those costs are real, and they are not the gap.
- **`expandA`** (SHAKE128 rejection sampling of the 8×7 public matrix) was about **1078 µs**, **63%** of one ML-DSA verify. The same two party keys were expanded again on every signature.
- CPU profile: `mldsa87Verify` **90.6%**, `keccakF1600` **53.8%** flat, `rejNTTPoly` **55.7%** cumulative. The benchmark helper already timed `VerifyChain` in process; `go run` startup was outside the loop.
- Python `cryptography` 51 ML-DSA-87 verify was about **68–84 µs** (OpenSSL/C). Node noble ML-DSA-87 verify was about **2.4–3.7 ms**. Node botvow/0.3 receipt verify is almost entirely that primitive. Caching Node `KeyObject`s helps Ed25519; it does not close the noble gap. The vendored `@noble/post-quantum` 0.7.1 sources were left unchanged.

Avoidable Go work that this sprint removed:

1. Prepare each ML-DSA public key once per receipt: decode, `expandA`, `tr = SHAKE256(pk)`, and `NTT(t1 << d)`. Later signatures by the same party reuse that cache.
2. Absorb and squeeze SHAKE in 8-byte words, and rotate Keccak lanes with `math/bits`.
3. Run NTT in place on the working polynomial.

On this VM, before those changes, Go botvow/0.3 verify was **82 ops/s** (12175 µs). After them, the helper measured **185.1 ops/s** (p50 5362 µs): about **2.3×** versus the pre-optimisation figure on this VM, and about **2.4×** versus the Sprint 3 Go number. Python on this same run measured **429.0 ops/s**. The remaining Go gap is the pure-Go ML-DSA-87 verifier versus OpenSSL in `cryptography`, not leftover JSON or harness overhead. Wire format is unchanged. Conformance stayed 38/38.

## Side-by-side: botvow/0.1 vs botvow/0.3 (in-process)

Classic Ed25519 receipts are about 4 KB. Hybrid post-quantum receipts are about 55 KB. Create is listed where the implementation can sign.

| Spec | Implementation | Create ops/s | Create p50 / p95 (µs) | Verify ops/s | Verify p50 / p95 (µs) | Receipt bytes |
|---|---|---:|---:|---:|---:|---:|
| botvow/0.1 | Python | 213.1 | 4685 / 4771 | 1148.4 | 868 / 887 | 4011 |
| botvow/0.1 | Node.js | 423.3 | 2289 / 2831 | 1097.4 | 857 / 1159 | 4011 |
| botvow/0.1 | Go | — | — | 2063.7 | 473 / 559 | 4011 |
| botvow/0.3 | Python | 67.7 | 14754 / 15456 | 429.0 | 2325 / 2374 | 55215 |
| botvow/0.3 | Node.js | 9.6 | 103180 / 131684 | 49.4 | 20135 / 21382 | 55215 |
| botvow/0.3 | Go | — | — | 185.1 | 5362 / 5749 | 55215 |

The chained botvow/0.3 middleware receipt is slightly larger because later receipts carry a `botvow.previous_head` hash reference. Mean chained receipt size: Python 55769 bytes, Node.js 55770 bytes, Go 55818 bytes (last receipt). Four-receipt log total: 223078 bytes.

## In-process vs CLI / process startup

In-process loops call the verifier API. CLI timings start a new process for every receipt, so they include interpreter or binary launch.

| Implementation | Spec | In-process verify ops/s | CLI verify ops/s | CLI p50 (µs) |
|---|---|---:|---:|---:|
| Python | botvow/0.1 | 1148.4 | 8.7 | 113271 |
| Python | botvow/0.3 | 429.0 | 8.1 | 120817 |
| Node.js | botvow/0.1 | 1097.4 | 18.6 | 53780 |
| Node.js | botvow/0.3 | 49.4 | 8.9 | 120270 |
| Go (`botvow-verify`) | botvow/0.1 | 2063.7 | 438.9 | 2194 |
| Go (`botvow-verify`) | botvow/0.3 | 185.1 | 118.7 | 8127 |

Python and Node CLI verify spend most of the wall time starting the runtime. Batch verify (`python3 tools/botvow.py verify DIR` and `botvow-verify verify DIR`) checks many files in one process.

## Go `testing.B` (single-thread and `RunParallel`)

`cd go/botvow && go test -bench=BenchmarkVerify -benchmem -count=1 -benchtime=200ms`

| Benchmark | ops/s | µs/op | B/op | allocs/op |
|---|---:|---:|---:|---:|
| BenchmarkVerifyV01 | 1846.9 | 541.4 | 49680 | 458 |
| BenchmarkVerifyV01Parallel | 7103.8 | 140.8 | 49670 | 458 |
| BenchmarkVerifyV03 | 149.4 | 6692.6 | 894382 | 719 |
| BenchmarkVerifyV03Parallel | 574.4 | 1741.1 | 894587 | 720 |
| BenchmarkVerifyV03Chained | 153.5 | 6515.1 | 894803 | 722 |
| BenchmarkVerifyV03ChainedParallel | 579.2 | 1726.5 | 895001 | 723 |

`RunParallel` uses all 4 cores. Parallel throughput is higher; per-op latency is the wall time of one verification while other cores are busy.

## Receipt size (pretty-printed JSON, bytes)

| Receipt | Python | Node.js | Go (file read) |
|---|---:|---:|---:|
| Single sealed botvow/0.1 | 4011 | 4011 | 4011 |
| Single sealed botvow/0.3 | 55215 | 55215 | 55215 |
| Chained botvow/0.3 tool-call receipt (mean of 4) | 55769 | 55770 | 55818 (last receipt) |
| Chained botvow/0.3 log (4 receipts, total) | 223078 | 223078 | — |

## Python (in-process primitives and receipts)

| Operation | ops/s | p50 (µs) | p95 (µs) |
|---|---:|---:|---:|
| Ed25519 sign | 30998.7 | 32 | 32 |
| Ed25519 verify | 9462.7 | 105 | 111 |
| ML-DSA-87 sign | 3472.1 | 221 | 636 |
| ML-DSA-87 verify | 14611.5 | 68 | 69 |
| botvow/0.1 receipt create | 213.1 | 4685 | 4771 |
| botvow/0.1 receipt verify | 1148.4 | 868 | 887 |
| botvow/0.3 receipt create | 67.7 | 14754 | 15456 |
| botvow/0.3 receipt verify | 429.0 | 2325 | 2374 |
| botvow/0.3 chained receipt verify | 428.7 | 2326 | 2369 |

## Node.js (in-process primitives and receipts)

| Operation | ops/s | p50 (µs) | p95 (µs) |
|---|---:|---:|---:|
| Ed25519 sign | 27209.2 | 35 | 47 |
| Ed25519 verify | 9367.8 | 105 | 113 |
| ML-DSA-87 sign | 117.6 | 7107 | 17461 |
| ML-DSA-87 verify | 288.4 | 3737 | 4793 |
| botvow/0.1 receipt create | 423.3 | 2289 | 2831 |
| botvow/0.1 receipt verify | 1097.4 | 857 | 1159 |
| botvow/0.3 receipt create | 9.6 | 103180 | 131684 |
| botvow/0.3 receipt verify | 49.4 | 20135 | 21382 |
| botvow/0.3 chained receipt verify | 50.3 | 19915 | 20559 |

Node.js ML-DSA-87 uses the vendored `@noble/post-quantum` 0.7.1 implementation. That library has not been independently audited.

## Go (in-process)

| Operation | ops/s | p50 (µs) | p95 (µs) |
|---|---:|---:|---:|
| Ed25519 sign (standard library) | 47554.0 | 21 | 21 |
| Ed25519 verify (standard library) | 20686.8 | 48 | 55 |
| botvow/0.1 receipt verify | 2063.7 | 473 | 559 |
| botvow/0.3 receipt verify | 185.1 | 5362 | 5749 |
| botvow/0.3 chained receipt verify | 185.1 | 5311 | 5773 |

Go does not create BotVow receipts. ML-DSA-87 verify is included in the botvow/0.3 receipt verify timings.

## Method

Each in-process operation is warmed up, then timed in a loop. Latency samples are the per-call wall times. p50 and p95 are linear-interpolated percentiles of those samples, in microseconds. Throughput is iterations divided by total loop time. Receipt create includes co-signing a sealed four-entry chain. Receipt verify is a full offline verification of that chain.

CLI rows start one process per iteration. Go `testing.B` numbers come from `go test -bench`.

The runner lives in [`benchmarks/`](../benchmarks/). `tests/test_benchmarks.py` runs `--quick` so the scripts stay executable.
