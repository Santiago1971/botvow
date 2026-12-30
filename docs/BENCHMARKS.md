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

Rust in-process conformance timing (`--release`):

```bash
cd rust/botvow && cargo run --release --example bench_conformance
```

WASM conformance timing (Node, same methodology):

```bash
bash scripts/build_wasm.sh
node tests/bench_wasm_conformance.mjs
```

## Environment

| Item | Value |
|---|---|
| Date (UTC) | 2026-12-29T21:44:45Z |
| CPU | Intel(R) Xeon(R) Processor, 4 cores, x86_64 |
| OS | Linux 6.12.120+ (glibc 2.39), `Linux-6.12.120+-x86_64-with-glibc2.39` |
| Python | 3.12.3 |
| cryptography | 51.0.1 |
| Node.js | v24.24.0 |
| Go | go1.22.2 linux/amd64 |
| Rust | rustc 1.101.0 (4fe83d837 2026-12-22) |

Keys were generated at runtime. No private key file is stored in this repository.

## What each implementation supports

| Implementation | Create / sign receipts | Offline verify | Ed25519 primitive | ML-DSA-87 primitive |
|---|---|---|---|---|
| Python (`tools/botvow.py`) | yes, botvow/0.1 and botvow/0.3 | yes | sign and verify (`cryptography`) | sign and verify (`cryptography`) |
| Node.js (`js/botvow-sign.mjs`, `js/botvow.mjs`) | yes, botvow/0.1 and botvow/0.3 | yes | sign and verify (`node:crypto`) | sign and verify (vendored noble ML-DSA-87) |
| Go (`go/botvow`) | yes, botvow/0.1 and botvow/0.3 | yes, botvow/0.1, 0.2 and 0.3 | sign and verify (standard library) | sign and verify (local ML-DSA-87) |
| Rust (`rust/botvow`) | yes, botvow/0.1 and botvow/0.3 | yes, botvow/0.1, 0.2 and 0.3 | sign and verify (`ed25519-dalek`) | sign and verify (`fips204`, pure Rust) |
| WASM (`rust/botvow-wasm`, Node) | no | yes, botvow/0.1, 0.2 and 0.3 | verify (`ed25519-dalek` in WASM) | verify (`fips204` in WASM) |

botvow/0.3 receipts are hybrid: every party signs with Ed25519 and ML-DSA-87.

## Official conformance kit (38 vectors, in-process)

One timed pass over every vector in `conformance/manifest.json` (28 `verify` + 10 `check-mandate`). Each implementation must match the expected pass or fail. The runner reports 38/38, total elapsed milliseconds, and mean milliseconds per vector.

| Implementation | Passed | Total elapsed (ms) | Mean ms/vector |
|---|---:|---:|---:|
| Python | 38/38 | 119.067 | 3.133 |
| Node.js | 38/38 | 844.324 | 22.219 |
| Go | 38/38 | 263.361 | 6.931 |
| Rust | 38/38 | 121.257 | 3.191 |
| WASM (Node) | 38/38 | 543.623 | 14.306 |

The WASM row is one Node pass of `node tests/bench_wasm_conformance.mjs` on 2026-12-30T05:12:09Z after `bash scripts/build_wasm.sh`, on the same class of VM (Node.js v24.24.0, rustc 1.101.0). The Python, Node.js, Go and Rust rows above are the 2026-12-29 run.

## Diagnosis: Go vs Python botvow/0.3 verify

Sprint 3 measured in-process botvow/0.3 verify at about 77.2 ops/s in Go and 275.8 ops/s in Python. Profiling `go/botvow` on this VM found:

- A sealed four-entry botvow/0.3 receipt carries **7 ML-DSA-87 signatures**. Before this sprint, each `mldsa87Verify` took about **1704 µs**, so crypto was about **12.0 ms** of a **12.0 ms** receipt verify.
- **JSON parse** of the 55 KB receipt was about **333 µs**. Canonical JSON of the four entries (body plus hash input) was about **440 µs**. Those costs are real, and they are not the gap.
- **`expandA`** (SHAKE128 rejection sampling of the 8×7 public matrix) was about **1078 µs**, **63%** of one ML-DSA verify. The same two party keys were expanded again on every signature.
- CPU profile: `mldsa87Verify` **90.6%**, `keccakF1600` **53.8%** flat, `rejNTTPoly` **55.7%** cumulative. The benchmark helper already timed `VerifyChain` in process; `go run` startup was outside the loop.
- Python `cryptography` 51 ML-DSA-87 verify was about **68–84 µs** (OpenSSL/C). Node noble ML-DSA-87 verify was about **2.4–3.7 ms**. Node botvow/0.3 receipt verify is almost entirely that primitive. Caching Node `KeyObject`s helps Ed25519; it does not close the noble gap. The vendored `@noble/post-quantum` 0.7.1 sources were left unchanged.

Avoidable Go work that Sprint 4 removed:

1. Prepare each ML-DSA public key once per receipt: decode, `expandA`, `tr = SHAKE256(pk)`, and `NTT(t1 << d)`. Later signatures by the same party reuse that cache.
2. Absorb and squeeze SHAKE in 8-byte words, and rotate Keccak lanes with `math/bits`.
3. Run NTT in place on the working polynomial.

On this VM, this run measured Go botvow/0.3 verify at **154.8 ops/s** (p50 5810 µs). Python on this same run measured **427.0 ops/s**. The remaining Go gap is the pure-Go ML-DSA-87 verifier versus OpenSSL in `cryptography`, not leftover JSON or harness overhead. Wire format is unchanged. Conformance stayed 38/38.

## Side-by-side: botvow/0.1 vs botvow/0.3 (in-process)

Classic Ed25519 receipts are about 4 KB. Hybrid post-quantum receipts are about 55 KB. Create is listed where the implementation can sign.

| Spec | Implementation | Create ops/s | Create p50 / p95 (µs) | Verify ops/s | Verify p50 / p95 (µs) | Receipt bytes |
|---|---|---:|---:|---:|---:|---:|
| botvow/0.1 | Python | 210.1 | 4755 / 4884 | 1139.0 | 871 / 905 | 4011 |
| botvow/0.1 | Node.js | 438.8 | 2194 / 2797 | 1048.5 | 889 / 1385 | 4011 |
| botvow/0.1 | Go | — | — | 2095.4 | 466 / 496 | 4011 |
| botvow/0.3 | Python | 66.9 | 14920 / 15765 | 427.0 | 2329 / 2425 | 55215 |
| botvow/0.3 | Node.js | 9.4 | 106841 / 126500 | 45.8 | 21966 / 25464 | 55215 |
| botvow/0.3 | Go | — | — | 154.8 | 5810 / 9687 | 55215 |

The chained botvow/0.3 middleware receipt is slightly larger because later receipts carry a `botvow.previous_head` hash reference. Mean chained receipt size: Python 55829 bytes, Node.js 55770 bytes, Go 55898 bytes (last receipt). Four-receipt log total: Python 223318 bytes, Node.js 223078 bytes.

## In-process vs CLI / process startup

In-process loops call the verifier API. CLI timings start a new process for every receipt, so they include interpreter or binary launch.

| Implementation | Spec | In-process verify ops/s | CLI verify ops/s | CLI p50 (µs) |
|---|---|---:|---:|---:|
| Python | botvow/0.1 | 1139.0 | 8.3 | 116419 |
| Python | botvow/0.3 | 427.0 | 7.0 | 136223 |
| Node.js | botvow/0.1 | 1048.5 | 18.2 | 54613 |
| Node.js | botvow/0.3 | 45.8 | 7.5 | 125956 |
| Go (`botvow-verify`) | botvow/0.1 | 2095.4 | 191.6 | 4235 |
| Go (`botvow-verify`) | botvow/0.3 | 154.8 | 132.6 | 7493 |

Python and Node CLI verify spend most of the wall time starting the runtime. Batch verify (`python3 tools/botvow.py verify DIR` and `botvow-verify verify DIR`) checks many files in one process.

## Go `testing.B` (single-thread and `RunParallel`)

`cd go/botvow && go test -bench=BenchmarkVerify -benchmem -count=1 -benchtime=200ms`

| Benchmark | ops/s | µs/op | B/op | allocs/op |
|---|---:|---:|---:|---:|
| BenchmarkVerifyV01 | 1549.1 | 645.5 | 49675 | 458 |
| BenchmarkVerifyV01Parallel | 3478.0 | 287.5 | 49672 | 458 |
| BenchmarkVerifyV03 | 139.7 | 7158.0 | 894525 | 720 |
| BenchmarkVerifyV03Parallel | 307.3 | 3254.2 | 894709 | 722 |
| BenchmarkVerifyV03Chained | 170.4 | 5867.4 | 895005 | 724 |
| BenchmarkVerifyV03ChainedParallel | 273.2 | 3660.7 | 895024 | 724 |

`RunParallel` uses all 4 cores. Parallel throughput is higher; per-op latency is the wall time of one verification while other cores are busy.

## Receipt size (pretty-printed JSON, bytes)

| Receipt | Python | Node.js | Go (file read) |
|---|---:|---:|---:|
| Single sealed botvow/0.1 | 4011 | 4011 | 4011 |
| Single sealed botvow/0.3 | 55215 | 55215 | 55215 |
| Chained botvow/0.3 tool-call receipt (mean of 4) | 55829 | 55770 | 55898 (last receipt) |
| Chained botvow/0.3 log (4 receipts, total) | 223318 | 223078 | — |

## Python (in-process primitives and receipts)

| Operation | ops/s | p50 (µs) | p95 (µs) |
|---|---:|---:|---:|
| Ed25519 sign | 30114.3 | 32 | 41 |
| Ed25519 verify | 9537.3 | 103 | 114 |
| ML-DSA-87 sign | 3695.5 | 196 | 720 |
| ML-DSA-87 verify | 14439.8 | 68 | 77 |
| botvow/0.1 receipt create | 210.1 | 4755 | 4884 |
| botvow/0.1 receipt verify | 1139.0 | 871 | 905 |
| botvow/0.3 receipt create | 66.9 | 14920 | 15765 |
| botvow/0.3 receipt verify | 427.0 | 2329 | 2425 |
| botvow/0.3 chained receipt verify | 419.5 | 2356 | 2546 |

## Node.js (in-process primitives and receipts)

| Operation | ops/s | p50 (µs) | p95 (µs) |
|---|---:|---:|---:|
| Ed25519 sign | 27255.6 | 35 | 47 |
| Ed25519 verify | 9218.2 | 105 | 119 |
| ML-DSA-87 sign | 115.4 | 7804 | 18522 |
| ML-DSA-87 verify | 396.2 | 2426 | 3160 |
| botvow/0.1 receipt create | 438.8 | 2194 | 2797 |
| botvow/0.1 receipt verify | 1048.5 | 889 | 1385 |
| botvow/0.3 receipt create | 9.4 | 106841 | 126500 |
| botvow/0.3 receipt verify | 45.8 | 21966 | 25464 |
| botvow/0.3 chained receipt verify | 49.0 | 19617 | 22366 |

Node.js ML-DSA-87 uses the vendored `@noble/post-quantum` 0.7.1 implementation. That library has not been independently audited.

## Go (in-process)

| Operation | ops/s | p50 (µs) | p95 (µs) |
|---|---:|---:|---:|
| Ed25519 sign (standard library) | 47571.2 | 21 | 21 |
| Ed25519 verify (standard library) | 21497.7 | 46 | 47 |
| botvow/0.1 receipt verify | 2095.4 | 466 | 496 |
| botvow/0.3 receipt verify | 154.8 | 5810 | 9687 |
| botvow/0.3 chained receipt verify | 151.1 | 5578 | 11733 |

Go does not create BotVow receipts. ML-DSA-87 verify is included in the botvow/0.3 receipt verify timings.

## Method

Each in-process operation is warmed up, then timed in a loop. Latency samples are the per-call wall times. p50 and p95 are linear-interpolated percentiles of those samples, in microseconds. Throughput is iterations divided by total loop time. Receipt create includes co-signing a sealed four-entry chain. Receipt verify is a full offline verification of that chain.

The conformance table times one in-process pass over all 38 official vectors after an optional warmup pass. `--quick` skips that warmup and still requires 38/38. The Rust row is one `--release` pass of `cargo run --release --example bench_conformance` on this VM after a warmup pass. The WASM row is one Node pass of the same 38 vectors after a warmup pass.

CLI rows start one process per iteration. Go `testing.B` numbers come from `go test -bench`.

The runner lives in [`benchmarks/`](../benchmarks/). `tests/test_benchmarks.py` runs `--quick` so the scripts stay executable.
