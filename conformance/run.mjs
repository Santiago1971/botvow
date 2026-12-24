#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Run every vector in conformance/manifest.json against the Node verifier.
 * No Python, no npm install, no network. Exit 0 only when all 38 vectors match.
 *
 *   node conformance/run.mjs
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { checkMandate, verifyReceipt } from "../js/botvow.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..");
const MANIFEST = join(HERE, "manifest.json");

function loadJson(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}

function runVector(vector) {
  const files = vector.files || [vector.file];
  const logs = files.map((name) => loadJson(join(HERE, name)));
  if (vector.category === "check-mandate") {
    const result = logs.length === 1
      ? checkMandate(logs[0])
      : checkMandate(logs[0], logs[1]);
    return { ok: result.ok, detail: result };
  }
  const options = vector.head ? { expectedHead: vector.head } : {};
  const result = verifyReceipt(logs[0], options);
  return { ok: result.ok, detail: result };
}

function checkOutcome(vector, outcome) {
  const expectPass = vector.expect === "pass";
  if (outcome.ok !== expectPass) return { ok: false, label: "MISMATCH" };
  if (expectPass && vector.expect_revocation) {
    const revs = outcome.detail && outcome.detail.revocations;
    if (!Array.isArray(revs) || revs.length === 0) return { ok: false, label: "MISMATCH" };
  }
  if (expectPass && vector.expect_coverage) {
    const detail = outcome.detail || {};
    if (detail.valid_through_seq !== vector.valid_through_seq) return { ok: false, label: "MISMATCH" };
    if (detail.as_of_ts !== vector.as_of_ts) return { ok: false, label: "MISMATCH" };
    if (detail.head_hash !== vector.head_hash) return { ok: false, label: "MISMATCH" };
    if (vector.expect_no_revocation) {
      const revs = detail.revocations;
      if (Array.isArray(revs) && revs.length) return { ok: false, label: "MISMATCH" };
    }
  }
  return { ok: true, label: expectPass ? "PASS" : "FAIL" };
}

function main() {
  const manifest = loadJson(MANIFEST);
  const vectors = manifest.vectors;
  let failed = 0;

  console.log("BotVow Conformance Kit (Node)");
  console.log(`manifest ${MANIFEST.slice(ROOT.length + 1)}  vectors ${vectors.length}`);
  console.log();
  const header = `${"id".padEnd(38)} ${"category".padEnd(14)} ${"spec".padEnd(12)} ${"expect".padEnd(6)} ${"node".padEnd(6)} result`;
  console.log(header);
  console.log("-".repeat(header.length));

  for (const vector of vectors) {
    let outcome;
    try {
      outcome = runVector(vector);
    } catch (err) {
      outcome = { ok: false, detail: String(err && err.message || err) };
    }
    const checked = checkOutcome(vector, outcome);
    if (!checked.ok) failed += 1;
    console.log(
      `${vector.id.padEnd(38)} ${vector.category.padEnd(14)} ${vector.spec.padEnd(12)} ${vector.expect.padEnd(6)} ${checked.label.padEnd(6)} ${checked.ok ? "OK" : "MISMATCH"}`,
    );
    if (!checked.ok) {
      const detail = outcome.detail;
      const text = typeof detail === "string" ? detail : JSON.stringify(detail);
      console.log("  node:", text);
    }
  }

  console.log();
  console.log(`${vectors.length - failed}/${vectors.length} vectors matched`);
  return failed ? 1 : 0;
}

process.exit(main());
