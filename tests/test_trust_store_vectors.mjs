// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { verifyReceipt } from "../js/botvow.mjs";
import { applyTrustStore, loadTrustStore } from "../js/trust.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(HERE, "..");
const VECTORS = path.join(HERE, "trust_store_vectors.json");
const CLI = path.join(ROOT, "js", "cli.mjs");

function runNode(args) {
  return spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", cwd: ROOT });
}

const vectors = JSON.parse(fs.readFileSync(VECTORS, "utf8"));
const dumped = JSON.stringify(vectors);
assert.equal(dumped.includes("privkey"), false);
assert.equal(dumped.includes("pq_privkey"), false);

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "botvow-tsv-node-"));
try {
  for (const testCase of vectors.cases) {
    const receipt = vectors.receipts[testCase.receipt];
    const crypto = verifyReceipt(receipt);
    assert.equal(crypto.ok, true, `${testCase.id} cryptographic verify`);
    const receiptPath = path.join(tmp, `${testCase.id}.json`);
    const storePath = path.join(tmp, `${testCase.id}.trust.json`);
    fs.writeFileSync(receiptPath, JSON.stringify(receipt));
    fs.writeFileSync(storePath, JSON.stringify(testCase.trust_store));
    const store = loadTrustStore(storePath);
    const result = applyTrustStore(crypto, receipt, store);
    const proc = runNode(["verify", receiptPath, "--trusted-keys", storePath, "--json"]);
    const payload = JSON.parse(proc.stdout);
    const inspect = runNode(["inspect", receiptPath, "--trusted-keys", storePath, "--json"]);
    const inspectPayload = JSON.parse(inspect.stdout);
    if (testCase.expect === "pass") {
      assert.equal(result.ok, true, testCase.id);
      assert.equal(proc.status, 0, proc.stdout + proc.stderr);
      assert.equal(payload.ok, true);
      assert.equal(inspect.status, 0, inspect.stdout + inspect.stderr);
    } else {
      assert.equal(result.ok, false, testCase.id);
      assert.equal(result.error, testCase.error);
      assert.equal(proc.status, 1, proc.stdout + proc.stderr);
      assert.equal(payload.ok, false);
      assert.equal(payload.error, testCase.error);
      assert.equal(payload.reason, testCase.error);
      assert.equal(inspect.status, 1, inspect.stdout + inspect.stderr);
      assert.equal(inspectPayload.error, testCase.error);
    }
    console.log("PASS", testCase.id);
  }

  const badPath = path.join(tmp, "bad-trust.json");
  fs.writeFileSync(badPath, JSON.stringify({
    trusted_keys: [{ fingerprint: "sha256:" + "ab".repeat(32), not_after: "yesterday" }],
  }));
  assert.throws(() => loadTrustStore(badPath), /ISO-8601/);
  console.log(`TRUST STORE VECTORS OK ${vectors.cases.length}`);
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
