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

## Environment

| Item | Value |
|---|---|
| Date (UTC) | 2026-12-29T21:16:18Z |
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

## Receipt size (pretty-printed JSON, bytes)

| Receipt | Python | Node.js | Go (file read) |
|---|---:|---:|---:|
| Single sealed botvow/0.1 | 4011 | 4011 | 4011 |
| Single sealed botvow/0.3 | 55215 | 55215 | 55215 |
| Chained botvow/0.3 tool-call receipt (mean of 4) | 55769 | 55770 | 55818 (last receipt) |
| Chained botvow/0.3 log (4 receipts, total) | 223078 | 223078 | — |

The chained log is four successive middleware receipts. Later receipts are slightly larger because they carry a `botvow.previous_head` hash reference.

## Python

| Operation | ops/s | p50 (µs) | p95 (µs) |
|---|---:|---:|---:|
| Ed25519 sign | 18400.3 | 52 | 74 |
| Ed25519 verify | 5954.8 | 168 | 175 |
| ML-DSA-87 sign | 2667.4 | 301 | 927 |
| ML-DSA-87 verify | 9462.0 | 104 | 117 |
| botvow/0.1 receipt create | 128.8 | 8052 | 8196 |
| botvow/0.1 receipt verify | 674.2 | 1490 | 1552 |
| botvow/0.3 receipt create | 44.5 | 22600 | 23551 |
| botvow/0.3 receipt verify | 275.8 | 3606 | 3696 |

## Node.js

| Operation | ops/s | p50 (µs) | p95 (µs) |
|---|---:|---:|---:|
| Ed25519 sign | 23959.7 | 36 | 61 |
| Ed25519 verify | 6709.8 | 160 | 205 |
| ML-DSA-87 sign | 89.0 | 9661 | 23784 |
| ML-DSA-87 verify | 313.3 | 3046 | 4296 |
| botvow/0.1 receipt create | 284.5 | 3573 | 4423 |
| botvow/0.1 receipt verify | 723.7 | 1398 | 1617 |
| botvow/0.3 receipt create | 6.5 | 158501 | 180818 |
| botvow/0.3 receipt verify | 41.1 | 22480 | 34336 |

Node.js ML-DSA-87 uses the vendored `@noble/post-quantum` 0.7.1 implementation. That library has not been independently audited.

## Go

| Operation | ops/s | p50 (µs) | p95 (µs) |
|---|---:|---:|---:|
| Ed25519 sign (standard library) | 30753.2 | 34 | 35 |
| Ed25519 verify (standard library) | 20705.2 | 47 | 57 |
| botvow/0.1 receipt verify | 1720.1 | 568 | 700 |
| botvow/0.3 receipt verify | 77.2 | 12710 | 13988 |
| botvow/0.3 chained receipt verify | 72.7 | 13595 | 16476 |

Go does not create BotVow receipts. ML-DSA-87 verify is included in the botvow/0.3 receipt verify timings.

## Method

Each operation is warmed up, then timed in a loop. Latency samples are the per-call wall times. p50 and p95 are linear-interpolated percentiles of those samples, in microseconds. Throughput is iterations divided by total loop time. Receipt create includes co-signing a sealed four-entry chain. Receipt verify is a full offline verification of that chain.

The runner lives in [`benchmarks/`](../benchmarks/). `tests/test_benchmarks.py` runs `--quick` so the scripts stay executable.
