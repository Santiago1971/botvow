# Benchmarks

Reproducible timings for BotVow receipt create and offline verify.

```bash
python3 benchmarks/run.py
python3 benchmarks/run.py --quick
```

The suite measures real operations on this machine. Python and Node.js create and verify botvow/0.1 (Ed25519) and botvow/0.3 (Ed25519 + ML-DSA-87) receipts. The Go module verifies those receipts; it does not sign them. Go also times the standard-library Ed25519 primitive.

In-process throughput is reported separately from CLI process startup. The runner also prints a side-by-side botvow/0.1 vs botvow/0.3 table and Go `testing.B` results, including `RunParallel`.

Keys are generated at runtime. Numbers from one machine are in [`docs/BENCHMARKS.md`](../docs/BENCHMARKS.md). `--quick` is the CI smoke run.
