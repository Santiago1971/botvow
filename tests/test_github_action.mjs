#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * CLI tests for the BotVow GitHub Action entry point.
 * Run from the repo root: node tests/test_github_action.mjs
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const SCRIPT = path.join(ROOT, "action", "verify.mjs");
const ACTION_YML = path.join(ROOT, "action.yml");

function parseOutputs(text) {
  const out = {};
  for (const line of String(text).split(/\r?\n/)) {
    const match = /^(valid|checked|summary|verified|rejected)=(.*)$/.exec(line);
    if (match) out[match[1]] = match[2];
  }
  return out;
}

function runAction(envExtra = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "botvow-action-"));
  const outputFile = path.join(dir, "github_output");
  const summaryFile = path.join(dir, "github_step_summary");
  fs.writeFileSync(outputFile, "");
  fs.writeFileSync(summaryFile, "");
  const proc = spawnSync(process.execPath, [SCRIPT], {
    cwd: ROOT,
    encoding: "utf8",
    env: {
      ...process.env,
      INPUT_FILES: "",
      INPUT_MANDATE: "",
      INPUT_RESULT: "",
      INPUT_STRICT: "true",
      GITHUB_OUTPUT: outputFile,
      GITHUB_STEP_SUMMARY: summaryFile,
      ...envExtra,
    },
  });
  const outputs = parseOutputs(fs.readFileSync(outputFile, "utf8") + "\n" + proc.stdout);
  const summaryMd = fs.readFileSync(summaryFile, "utf8");
  fs.rmSync(dir, { recursive: true, force: true });
  return { proc, outputs, summaryMd };
}

function test(name, fn) {
  try {
    fn();
    process.stdout.write(`ok  ${name}\n`);
  } catch (err) {
    process.stderr.write(`not ok  ${name}\n${err && err.stack ? err.stack : err}\n`);
    process.exitCode = 1;
  }
}

test("action.yml is a composite action that runs action/verify.mjs via env inputs", () => {
  const yml = fs.readFileSync(ACTION_YML, "utf8");
  assert.match(yml, /using:\s*composite/);
  assert.match(yml, /node "\$\{\{ github\.action_path \}\}\/action\/verify\.mjs"/);
  assert.match(yml, /INPUT_FILES:\s*\$\{\{ inputs\.files \}\}/);
  assert.match(yml, /INPUT_MANDATE:\s*\$\{\{ inputs\.mandate \}\}/);
  assert.match(yml, /INPUT_RESULT:\s*\$\{\{ inputs\.result \}\}/);
  assert.match(yml, /INPUT_STRICT:\s*\$\{\{ inputs\.strict \}\}/);
  assert.match(yml, /INPUT_TRUSTED_KEYS:\s*\$\{\{ inputs\.trusted-keys \}\}/);
  assert.match(yml, /trusted-keys:/);
  assert.match(yml, /icon:\s*check-circle/);
  assert.match(yml, /color:\s*green/);
  assert.match(yml, /^name:\s*BotVow Verify$/m);
  const description = /^description:\s*(.+)$/m.exec(yml);
  assert.ok(description, "action.yml needs a description");
  assert.ok(description[1].trim().length < 125, "Marketplace description must be under 125 characters");
  assert.doesNotMatch(yml, /run:.*\$\{\{\s*inputs\./);
  const script = fs.readFileSync(SCRIPT, "utf8");
  assert.match(script, /verifyReceipt/);
  assert.match(script, /checkMandate/);
  assert.match(script, /from "\.\.\/js\/botvow\.mjs"/);
});

test("valid single receipt chain exits 0 with valid=true", () => {
  const { proc, outputs, summaryMd } = runAction({
    INPUT_FILES: "docs/verify/examples/valid-chain.json",
  });
  assert.equal(proc.status, 0, proc.stdout + proc.stderr);
  assert.equal(outputs.valid, "true");
  assert.equal(outputs.checked, "1");
  assert.equal(outputs.verified, "1");
  assert.equal(outputs.rejected, "0");
  assert.match(outputs.summary, /valid/);
  assert.match(summaryMd, /\| File \| Result \| Code \|/);
  assert.match(summaryMd, /OK/);
  assert.match(summaryMd, /valid-chain\.json/);
});

test("valid multiple receipt chains exit 0 with valid=true", () => {
  const { proc, outputs, summaryMd } = runAction({
    INPUT_FILES: [
      "docs/verify/examples/valid-chain.json",
      "examples/bot2bot-log.json",
    ].join("\n"),
  });
  assert.equal(proc.status, 0, proc.stdout + proc.stderr);
  assert.equal(outputs.valid, "true");
  assert.equal(outputs.checked, "2");
  assert.match(summaryMd, /valid-chain\.json/);
  assert.match(summaryMd, /bot2bot-log\.json/);
});

test("comma-separated files and a simple glob both match", () => {
  const comma = runAction({
    INPUT_FILES: "docs/verify/examples/valid-chain.json,examples/open-door-log.json",
  });
  assert.equal(comma.proc.status, 0, comma.proc.stdout + comma.proc.stderr);
  assert.equal(comma.outputs.checked, "2");

  const globbed = runAction({
    INPUT_FILES: "docs/verify/examples/valid-chain.json",
  });
  assert.equal(globbed.proc.status, 0, globbed.proc.stdout + globbed.proc.stderr);

  const pattern = runAction({
    INPUT_FILES: "docs/verify/examples/valid-*.json",
  });
  assert.equal(pattern.proc.status, 0, pattern.proc.stdout + pattern.proc.stderr);
  assert.equal(pattern.outputs.valid, "true");
  assert.equal(pattern.outputs.checked, "1");
});

test("tampered receipt chain exits 1 with valid=false", () => {
  const { proc, outputs, summaryMd } = runAction({
    INPUT_FILES: "docs/verify/examples/tampered-chain.json",
  });
  assert.equal(proc.status, 1, proc.stdout + proc.stderr);
  assert.equal(outputs.valid, "false");
  assert.equal(outputs.checked, "1");
  assert.equal(outputs.verified, "0");
  assert.equal(outputs.rejected, "1");
  assert.match(proc.stdout, /::error file=docs\/verify\/examples\/tampered-chain\.json::/);
  assert.match(proc.stdout, /\[BV-ENTRY-HASH\]/);
  assert.match(outputs.summary, /\[BV-ENTRY-HASH\]/);
  assert.match(summaryMd, /REJECTED/);
  assert.match(summaryMd, /BV-ENTRY-HASH/);
  assert.match(summaryMd, /Hint:/);
  assert.match(summaryMd, /https:\/\/github.com\/Santiago1971\/botvow\/blob\/main\/docs\/errors.md#bv-entry-hash/);
});

test("valid mandate + result pair exits 0 with valid=true", () => {
  const { proc, outputs, summaryMd } = runAction({
    INPUT_MANDATE: "docs/verify/examples/mandate-valid.json",
    INPUT_RESULT: "docs/verify/examples/mandate-result-valid.json",
  });
  assert.equal(proc.status, 0, proc.stdout + proc.stderr);
  assert.equal(outputs.valid, "true");
  assert.equal(outputs.checked, "2");
  assert.equal(outputs.verified, "1");
  assert.equal(outputs.rejected, "0");
  assert.match(summaryMd, /OK/);
  assert.match(summaryMd, /mandate check:/);
  assert.match(summaryMd, /mandate-valid\.json/);
  assert.match(summaryMd, /mandate-result-valid\.json/);
});

test("violated mandate + result pair exits 1 with valid=false", () => {
  const { proc, outputs, summaryMd } = runAction({
    INPUT_MANDATE: "docs/verify/examples/mandate-over-limit.json",
    INPUT_RESULT: "docs/verify/examples/mandate-result-over-limit.json",
  });
  assert.equal(proc.status, 1, proc.stdout + proc.stderr);
  assert.equal(outputs.valid, "false");
  assert.equal(outputs.checked, "2");
  assert.equal(outputs.verified, "0");
  assert.equal(outputs.rejected, "1");
  assert.match(proc.stdout, /amount_minor 6000 is greater than max_amount_minor 5000/);
  assert.match(proc.stdout, /\[BV-MANDATE-OVER-LIMIT\]/);
  assert.match(outputs.summary, /\[BV-MANDATE-OVER-LIMIT\]/);
  assert.match(summaryMd, /REJECTED/);
  assert.match(summaryMd, /BV-MANDATE-OVER-LIMIT/);
  assert.match(summaryMd, /mandate check:/);
});

test("missing or empty input exits 1", () => {
  const empty = runAction({});
  assert.equal(empty.proc.status, 1, empty.proc.stdout + empty.proc.stderr);
  assert.equal(empty.outputs.valid, "false");
  assert.equal(empty.outputs.checked, "0");

  const missing = runAction({
    INPUT_FILES: "docs/verify/examples/does-not-exist.json",
  });
  assert.equal(missing.proc.status, 1, missing.proc.stdout + missing.proc.stderr);
  assert.equal(missing.outputs.valid, "false");

  const unmatched = runAction({
    INPUT_FILES: "docs/verify/examples/no-such-*.json",
    INPUT_STRICT: "true",
  });
  assert.equal(unmatched.proc.status, 1, unmatched.proc.stdout + unmatched.proc.stderr);
  assert.equal(unmatched.outputs.valid, "false");
});

test("trusted-keys accepts a pinned receipt and rejects an unlisted signer", () => {
  const receipt = JSON.parse(fs.readFileSync(path.join(ROOT, "docs/verify/examples/valid-chain.json"), "utf8"));
  const parties = receipt[0].content.parties;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "botvow-action-trust-"));
  const trusted = path.join(dir, "trusted.json");
  const untrusted = path.join(dir, "untrusted.json");
  fs.writeFileSync(trusted, JSON.stringify({ trusted_keys: parties }));
  fs.writeFileSync(untrusted, JSON.stringify({ trusted_keys: ["sha256:" + "00".repeat(32)] }));
  try {
    const pass = runAction({
      INPUT_FILES: "docs/verify/examples/valid-chain.json",
      INPUT_TRUSTED_KEYS: trusted,
    });
    assert.equal(pass.proc.status, 0, pass.proc.stdout + pass.proc.stderr);
    assert.equal(pass.outputs.valid, "true");

    const fail = runAction({
      INPUT_FILES: "docs/verify/examples/valid-chain.json",
      INPUT_TRUSTED_KEYS: untrusted,
    });
    assert.equal(fail.proc.status, 1, fail.proc.stdout + fail.proc.stderr);
    assert.equal(fail.outputs.valid, "false");
    assert.match(fail.proc.stdout + fail.summaryMd, /untrusted_key/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("mandate without result exits 1", () => {
  const { proc, outputs } = runAction({
    INPUT_MANDATE: "docs/verify/examples/mandate-valid.json",
  });
  assert.equal(proc.status, 1, proc.stdout + proc.stderr);
  assert.equal(outputs.valid, "false");
});

if (process.exitCode) {
  process.stderr.write("GitHub Action tests failed\n");
  process.exit(1);
}
process.stdout.write("GitHub Action tests OK\n");
