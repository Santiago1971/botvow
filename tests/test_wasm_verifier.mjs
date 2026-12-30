#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Node parity test for the Rust WebAssembly verifier.
 * 38 conformance vectors, 25+7 JCS vectors, 9 Trust Store vectors.
 *
 *   node tests/test_wasm_verifier.mjs
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadWasmEngine } from "../docs/verify/wasm-engine.mjs";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const WASM = path.join(ROOT, "docs", "verify", "wasm", "botvow_bg.wasm");
const GLUE = path.join(ROOT, "docs", "verify", "wasm", "botvow.js");
const MANIFEST = path.join(ROOT, "conformance", "manifest.json");
const JCS = path.join(ROOT, "tests", "jcs_vectors.json");
const TRUST = path.join(ROOT, "tests", "trust_store_vectors.json");

function loadJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function checkVerifyOutcome(vector, outcome) {
  const expectPass = vector.expect === "pass";
  if (outcome.ok !== expectPass) return false;
  if (!expectPass && vector.python_contains) {
    const joined = (outcome.errors || []).join("\n");
    if (!joined.includes(vector.python_contains)) return false;
  }
  if (expectPass && vector.expect_revocation) {
    if (!Array.isArray(outcome.revocations) || outcome.revocations.length === 0) return false;
  }
  if (expectPass && vector.expect_coverage) {
    if (outcome.valid_through_seq !== vector.valid_through_seq) return false;
    if (outcome.as_of_ts !== vector.as_of_ts) return false;
    if (outcome.head_hash !== vector.head_hash) return false;
    if (vector.expect_no_revocation && Array.isArray(outcome.revocations) && outcome.revocations.length) {
      return false;
    }
  }
  return true;
}

assert.equal(fs.existsSync(WASM), true, "docs/verify/wasm/botvow_bg.wasm is missing; run bash scripts/build_wasm.sh");
assert.equal(fs.existsSync(GLUE), true, "docs/verify/wasm/botvow.js is missing; run bash scripts/build_wasm.sh");

const engine = await loadWasmEngine({
  glueUrl: GLUE,
  wasmBytes: fs.readFileSync(WASM),
});

const manifest = loadJson(MANIFEST);
assert.equal(manifest.vectors.length, 38);
let confPass = 0;
for (const vector of manifest.vectors) {
  const files = vector.files || [vector.file];
  const blobs = files.map((name) => fs.readFileSync(path.join(ROOT, "conformance", name), "utf8"));
  let outcome;
  if (vector.category === "check-mandate") {
    outcome = engine.checkMandate(blobs[0], blobs[1] || "");
  } else {
    outcome = engine.verify(blobs[0], undefined, vector.head);
  }
  const ok = vector.category === "check-mandate"
    ? outcome.ok === (vector.expect === "pass")
      && (vector.expect === "pass" || !vector.python_contains || (outcome.errors || []).join("\n").includes(vector.python_contains))
    : checkVerifyOutcome(vector, outcome);
  assert.equal(ok, true, `${vector.id} mismatch ${JSON.stringify(outcome)}`);
  confPass += 1;
  console.log("PASS", vector.id);
}
assert.equal(confPass, 38);
console.log(`WASM CONFORMANCE ${confPass}/38`);

const jcs = loadJson(JCS);
assert.ok(jcs.valid.length >= 25, "expected 25 valid JCS vectors");
assert.equal(jcs.reject.length, 7, "expected 7 JCS reject vectors");
let jcsPass = 0;
for (const vec of jcs.valid) {
  const canonical = engine.jcs(vec.json);
  assert.equal(canonical, vec.canonical, vec.id);
  assert.equal(engine.jcsSha256(vec.json), vec.sha256, vec.id);
  assert.equal(sha256Hex(Buffer.from(canonical, "utf8")), vec.sha256, vec.id);
  jcsPass += 1;
}
for (const vec of jcs.reject) {
  assert.throws(() => engine.jcs(vec.json), vec.id);
  jcsPass += 1;
}
assert.equal(jcsPass, 32);
console.log(`WASM JCS ${jcsPass}/32`);

const trust = loadJson(TRUST);
assert.equal(JSON.stringify(trust).includes("privkey"), false);
assert.ok(trust.cases.length >= 9);
let trustPass = 0;
for (const testCase of trust.cases) {
  const receipt = trust.receipts[testCase.receipt];
  const outcome = engine.verify(JSON.stringify(receipt), JSON.stringify(testCase.trust_store));
  if (testCase.expect === "pass") {
    assert.equal(outcome.ok, true, `${testCase.id} expected pass ${JSON.stringify(outcome)}`);
  } else {
    assert.equal(outcome.ok, false, `${testCase.id} expected fail`);
    assert.equal(outcome.error, testCase.error, `${testCase.id} error code`);
  }
  trustPass += 1;
  console.log("PASS", testCase.id);
}
assert.equal(trustPass, 9);
console.log(`WASM TRUST STORE ${trustPass}/9`);
console.log("WASM PARITY OK 38/38 32/32 9/9");
