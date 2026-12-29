#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * 4-way interoperability: a botvow/0.1 receipt signed by the playground JS
 * signer must verify in Python, Node, Go and the browser verifier. A
 * 1-character tamper must be rejected by all four.
 *
 *   node tests/test_playground_interop.mjs
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { verifyReceipt } from "../js/botvow.mjs";
import { verifyReceipt as verifyBrowser } from "../js/botvow-browser.mjs";
import {
  DEFAULT_PLAYGROUND_PAYLOAD,
  createPlaygroundReceipt,
  generateEphemeralParty,
} from "../js/botvow-sign-browser.mjs";
import { flipJsonText } from "../docs/verify/tamper.mjs";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");

function pythonVerify(file) {
  const proc = spawnSync("python3", [path.join(ROOT, "tools", "botvow.py"), "verify", file], {
    encoding: "utf8",
  });
  return { ok: proc.status === 0, out: (proc.stdout || "") + (proc.stderr || "") };
}

function goVerify(file) {
  const proc = spawnSync("go", ["run", "./cmd/botvow-verify", "verify", file], {
    cwd: path.join(ROOT, "go", "botvow"),
    encoding: "utf8",
  });
  return { ok: proc.status === 0, out: (proc.stdout || "") + (proc.stderr || "") };
}

const parties = [
  await generateEphemeralParty("Buyer Demo Bot (fictional)"),
  await generateEphemeralParty("Seller Demo Bot (fictional)"),
];
const signed = await createPlaygroundReceipt({
  parties,
  payload: DEFAULT_PLAYGROUND_PAYLOAD,
  summary: "Playground Demo Bot recorded tool search_catalog.",
  purpose: "mcp-tool",
});
assert.equal(signed.receipt[0].spec, "botvow/0.1");
assert.match(signed.payload_sha256, /^[0-9a-f]{64}$/);
assert.equal(signed.canonical.startsWith("{"), true);
assert.equal(signed.canonical.includes(": "), false);

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "botvow-play-"));
const good = path.join(dir, "receipt.botvow.json");
fs.writeFileSync(good, JSON.stringify(signed.receipt, null, 2) + "\n");

const nodeOk = verifyReceipt(signed.receipt);
assert.equal(nodeOk.ok, true, nodeOk.errors.join("; "));
const browserOk = await verifyBrowser(signed.receipt);
assert.equal(browserOk.ok, true, browserOk.errors.join("; "));
const pyOk = pythonVerify(good);
assert.equal(pyOk.ok, true, pyOk.out);
const goOk = goVerify(good);
assert.equal(goOk.ok, true, goOk.out);

const flipped = flipJsonText(JSON.stringify(signed.receipt, null, 2));
JSON.parse(flipped.text);
const bad = path.join(dir, "tampered.botvow.json");
fs.writeFileSync(bad, flipped.text);
const tampered = JSON.parse(flipped.text);
assert.equal(verifyReceipt(tampered).ok, false);
assert.equal((await verifyBrowser(tampered)).ok, false);
assert.equal(pythonVerify(bad).ok, false);
assert.equal(goVerify(bad).ok, false);

console.log("playground 4-way interop OK");
console.log("backend", parties[0].backend, parties[1].backend);
console.log("head", nodeOk.head);
