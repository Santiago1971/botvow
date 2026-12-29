#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Measure Node.js BotVow create and verify. Prints one JSON object.
 * Keys are generated at runtime. No npm install.
 */
import { generateKeyPairSync, sign, verify } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ml_dsa87 } from "../docs/js/vendor/noble-post-quantum-0.7.1/post-quantum/ml-dsa.js";
import { checkMandate, verifyReceipt } from "../js/botvow.mjs";
import { createSealedReceipt, generateParty } from "../js/botvow-sign.mjs";
import { BotVowMCP } from "../js/mcp-middleware.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));

function percentile(sorted, pct) {
  if (!sorted.length) return 0;
  if (sorted.length === 1) return sorted[0];
  const rank = (sorted.length - 1) * (pct / 100);
  const low = Math.floor(rank);
  const high = Math.min(low + 1, sorted.length - 1);
  const frac = rank - low;
  return sorted[low] + (sorted[high] - sorted[low]) * frac;
}

function measure(fn, warmup, iterations) {
  for (let i = 0; i < warmup; i += 1) fn();
  const samples = [];
  const started = process.hrtime.bigint();
  for (let i = 0; i < iterations; i += 1) {
    const t0 = process.hrtime.bigint();
    fn();
    samples.push(Number(process.hrtime.bigint() - t0) / 1000);
  }
  const elapsedNs = Number(process.hrtime.bigint() - started);
  samples.sort((a, b) => a - b);
  const mean = samples.reduce((a, b) => a + b, 0) / samples.length;
  return {
    iterations,
    ops_per_sec: elapsedNs ? iterations / (elapsedNs / 1e9) : 0,
    p50_us: percentile(samples, 50),
    p95_us: percentile(samples, 95),
    mean_us: mean,
  };
}

async function measureAsync(fn, warmup, iterations) {
  for (let i = 0; i < warmup; i += 1) await fn();
  const samples = [];
  const started = process.hrtime.bigint();
  for (let i = 0; i < iterations; i += 1) {
    const t0 = process.hrtime.bigint();
    await fn();
    samples.push(Number(process.hrtime.bigint() - t0) / 1000);
  }
  const elapsedNs = Number(process.hrtime.bigint() - started);
  samples.sort((a, b) => a - b);
  const mean = samples.reduce((a, b) => a + b, 0) / samples.length;
  return {
    iterations,
    ops_per_sec: elapsedNs ? iterations / (elapsedNs / 1e9) : 0,
    p50_us: percentile(samples, 50),
    p95_us: percentile(samples, 95),
    mean_us: mean,
  };
}

function receiptBytes(receipt) {
  return Buffer.byteLength(JSON.stringify(receipt, null, 2) + "\n", "utf8");
}

function mean(values) {
  return Math.round(values.reduce((a, b) => a + b, 0) / values.length);
}

function createPair(pq) {
  const a = generateParty("Bench Party A (fictional)", { pq });
  const b = generateParty("Bench Party B (fictional)", { pq });
  return [a, b];
}

function seal(parties, spec, purpose) {
  const receipt = createSealedReceipt({
    parties,
    payloadSha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    summary: "Benchmark parties recorded a fictional delivery.",
    purpose,
    spec,
  });
  const checked = verifyReceipt(receipt);
  if (!checked.ok) throw new Error("benchmark receipt did not verify: " + checked.errors.join("; "));
  return receipt;
}

function loadJson(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}

function runConformance(quick) {
  const kit = join(HERE, "..", "conformance");
  const manifest = loadJson(join(kit, "manifest.json"));
  const vectors = manifest.vectors;
  if (vectors.length !== 38) {
    throw new Error(`expected 38 conformance vectors, got ${vectors.length}`);
  }

  function verifyAll() {
    let passed = 0;
    for (const vector of vectors) {
      const files = vector.files || [vector.file];
      const logs = files.map((name) => loadJson(join(kit, name)));
      let ok;
      if (vector.category === "check-mandate") {
        const result = logs.length === 1 ? checkMandate(logs[0]) : checkMandate(logs[0], logs[1]);
        ok = result.ok;
      } else {
        const options = vector.head ? { expectedHead: vector.head } : {};
        ok = verifyReceipt(logs[0], options).ok;
      }
      if (ok === (vector.expect === "pass")) passed += 1;
    }
    return passed;
  }

  if (!quick) verifyAll();
  const started = process.hrtime.bigint();
  const passed = verifyAll();
  const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;
  if (passed !== 38) throw new Error(`Node conformance ${passed}/38`);
  return {
    vectors: 38,
    passed,
    elapsed_ms: elapsedMs,
    mean_ms_per_vector: elapsedMs / 38,
    mode: "in_process",
  };
}

async function run({ quick = false, receiptDir = null } = {}) {
  const warmup = quick ? 1 : 3;
  const nCrypto = quick ? 8 : 80;
  const nReceipt = quick ? 3 : 25;
  const nHybrid = quick ? 2 : 12;
  const out = {
    language: "node",
    mode: "in_process",
    supports: {
      ed25519_sign: true,
      ed25519_verify: true,
      mldsa87_sign: true,
      mldsa87_verify: true,
      receipt_v01_create: true,
      receipt_v01_verify: true,
      receipt_v03_create: true,
      receipt_v03_verify: true,
      receipt_v03_chain_verify: true,
    },
    metrics: {},
    sizes_bytes: {},
  };

  const ed = generateKeyPairSync("ed25519");
  const msg = Buffer.from("botvow-benchmark-message");
  const edSig = sign(null, msg, ed.privateKey);
  out.metrics.ed25519_sign = measure(() => sign(null, msg, ed.privateKey), warmup, nCrypto);
  out.metrics.ed25519_verify = measure(() => verify(null, msg, ed.publicKey, edSig), warmup, nCrypto);

  const pq = ml_dsa87.keygen();
  const pqSig = ml_dsa87.sign(msg, pq.secretKey);
  out.metrics.mldsa87_sign = measure(() => ml_dsa87.sign(msg, pq.secretKey), warmup, nCrypto);
  out.metrics.mldsa87_verify = measure(() => ml_dsa87.verify(pqSig, msg, pq.publicKey), warmup, nCrypto);

  const parties01 = createPair(false);
  const parties03 = createPair(true);
  const rec01 = seal(parties01, "botvow/0.1", "bench-v01");
  const rec03 = seal(parties03, "botvow/0.3", "bench-v03");
  out.metrics.receipt_v01_create = measure(() => seal(parties01, "botvow/0.1", "bench-v01"), warmup, nReceipt);
  out.metrics.receipt_v01_verify = measure(() => verifyReceipt(rec01), warmup, nReceipt);
  out.metrics.receipt_v03_create = measure(() => seal(parties03, "botvow/0.3", "bench-v03"), warmup, nHybrid);
  out.metrics.receipt_v03_verify = measure(() => verifyReceipt(rec03), warmup, nHybrid);

  const sizes01 = [1, 2, 3].map(() => receiptBytes(seal(parties01, "botvow/0.1", "bench-v01")));
  const sizes03 = [1, 2, 3].map(() => receiptBytes(seal(parties03, "botvow/0.3", "bench-v03")));
  const vow = new BotVowMCP({ parties: parties03, purpose: "mcp-tool-call" });
  const chainSizes = [];
  for (let i = 0; i < 4; i += 1) {
    await vow.call("search_catalog", { q: "item", n: i }, async () => ({ hits: 1, n: i }));
    chainSizes.push(receiptBytes(vow.lastReceipt));
  }
  out.metrics.receipt_v03_chain_verify = measure(() => verifyReceipt(vow.lastReceipt), warmup, nHybrid);
  out.sizes_bytes = {
    sealed_v01_mean: mean(sizes01),
    sealed_v03_mean: mean(sizes03),
    chained_v03_receipt_mean: mean(chainSizes),
    chained_v03_log_total: chainSizes.reduce((a, b) => a + b, 0),
    chained_v03_log_receipts: 4,
  };
  if (receiptDir) {
    mkdirSync(receiptDir, { recursive: true });
    writeFileSync(join(receiptDir, "node-v01.json"), JSON.stringify(rec01, null, 2) + "\n");
    writeFileSync(join(receiptDir, "node-v03.json"), JSON.stringify(rec03, null, 2) + "\n");
    writeFileSync(join(receiptDir, "node-v03-chain-last.json"), JSON.stringify(vow.lastReceipt, null, 2) + "\n");
  }
  out.conformance = runConformance(quick);
  return out;
}

const args = process.argv.slice(2);
const quick = args.includes("--quick");
const dirFlag = args.indexOf("--receipt-dir");
const receiptDir = dirFlag >= 0 ? args[dirFlag + 1] : null;
const result = await run({ quick, receiptDir });
process.stdout.write(JSON.stringify(result, null, 2) + "\n");
void HERE;
