#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Time one in-process WASM pass over the 38 official conformance vectors.
 * Same methodology as docs/BENCHMARKS.md: warmup pass, then one timed pass.
 *
 *   node tests/bench_wasm_conformance.mjs
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadWasmEngine } from "../docs/verify/wasm-engine.mjs";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const WASM = path.join(ROOT, "docs", "verify", "wasm", "botvow_bg.wasm");
const GLUE = path.join(ROOT, "docs", "verify", "wasm", "botvow.js");
const MANIFEST = path.join(ROOT, "conformance", "manifest.json");

const engine = await loadWasmEngine({
  glueUrl: GLUE,
  wasmBytes: fs.readFileSync(WASM),
});
const manifest = JSON.parse(fs.readFileSync(MANIFEST, "utf8"));

function runAll() {
  let passed = 0;
  for (const vector of manifest.vectors) {
    const files = vector.files || [vector.file];
    const blobs = files.map((name) => fs.readFileSync(path.join(ROOT, "conformance", name), "utf8"));
    const outcome = vector.category === "check-mandate"
      ? engine.checkMandate(blobs[0], blobs[1] || "")
      : engine.verify(blobs[0], undefined, vector.head);
    if (outcome.ok === (vector.expect === "pass")) passed += 1;
    else console.error("mismatch", vector.id);
  }
  return passed;
}

runAll();
const started = process.hrtime.bigint();
const passed = runAll();
const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;
const total = manifest.vectors.length;
console.log(
  `WASM conformance ${passed}/${total}  total_elapsed_ms=${elapsedMs.toFixed(3)}  mean_ms_per_vector=${(elapsedMs / total).toFixed(3)}`,
);
if (passed !== total) process.exit(1);
