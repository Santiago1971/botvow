#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * CLI tests for .github/actions/verify.
 * Run from the repo root: node tests/test_verify_action.mjs
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const SCRIPT = path.join(ROOT, ".github", "actions", "verify", "verify.mjs");
const ACTION_YML = path.join(ROOT, ".github", "actions", "verify", "action.yml");
const VALID = "docs/verify/examples/valid-chain.json";
const TAMPERED = "examples/bot2bot-log-tampered.json";

function parseOutputs(text) {
  const out = {};
  const lines = String(text).split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const simple = /^(report|valid|total)=(.*)$/.exec(line);
    if (simple) {
      out[simple[1]] = simple[2];
      continue;
    }
    const multi = /^(report|valid|total)<<BOTVOW_EOF$/.exec(line);
    if (multi) {
      const chunks = [];
      i += 1;
      while (i < lines.length && lines[i] !== "BOTVOW_EOF") {
        chunks.push(lines[i]);
        i += 1;
      }
      out[multi[1]] = chunks.join("\n");
    }
  }
  return out;
}

function runAction(envExtra = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "botvow-verify-action-"));
  const outputFile = path.join(dir, "github_output");
  const summaryFile = path.join(dir, "github_step_summary");
  fs.writeFileSync(outputFile, "");
  fs.writeFileSync(summaryFile, "");
  const proc = spawnSync(process.execPath, [SCRIPT], {
    cwd: ROOT,
    encoding: "utf8",
    env: {
      ...process.env,
      INPUT_PATH: "",
      INPUT_REPORT_PATH: "",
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

test("action.yml is a composite action with a required path input", () => {
  const yml = fs.readFileSync(ACTION_YML, "utf8");
  assert.match(yml, /using:\s*composite/);
  assert.match(yml, /path:/);
  assert.match(yml, /required:\s*true/);
  assert.match(yml, /report-path:/);
  assert.match(yml, /node "\$\{\{ github\.action_path \}\}\/verify\.mjs"/);
  assert.match(yml, /INPUT_PATH:\s*\$\{\{ inputs\.path \}\}/);
  assert.match(yml, /trusted-keys:/);
  assert.match(yml, /INPUT_TRUSTED_KEYS:\s*\$\{\{ inputs\.trusted-keys \}\}/);
  assert.doesNotMatch(yml, /run:.*\$\{\{\s*inputs\./);
});

test("valid receipt path exits 0 and writes a JSON report", () => {
  const { proc, outputs, summaryMd } = runAction({ INPUT_PATH: VALID });
  assert.equal(proc.status, 0, proc.stdout + proc.stderr);
  const report = JSON.parse(outputs.report);
  assert.equal(report.total, 1);
  assert.equal(report.valid, 1);
  assert.equal(report.rejected, 0);
  assert.equal(report.results[0].ok, true);
  assert.ok(report.elapsed_ms >= 0);
  assert.match(summaryMd, /BotVow verification/);
});

test("directory path verifies every receipt in the folder", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "botvow-receipts-"));
  try {
    fs.copyFileSync(path.join(ROOT, VALID), path.join(dir, "a.json"));
    fs.copyFileSync(path.join(ROOT, VALID), path.join(dir, "b.botvow.json"));
    const { proc, outputs } = runAction({ INPUT_PATH: dir });
    assert.equal(proc.status, 0, proc.stdout + proc.stderr);
    const report = JSON.parse(outputs.report);
    assert.equal(report.total, 2);
    assert.equal(report.valid, 2);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("absolute directory and glob outside the repo still match", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "botvow-abs-receipts-"));
  try {
    fs.copyFileSync(path.join(ROOT, VALID), path.join(dir, "one.botvow.json"));
    const directory = runAction({ INPUT_PATH: dir });
    assert.equal(directory.proc.status, 0, directory.proc.stdout + directory.proc.stderr);
    const glob = runAction({ INPUT_PATH: `${dir}/*.botvow.json` });
    assert.equal(glob.proc.status, 0, glob.proc.stdout + glob.proc.stderr);
    assert.equal(JSON.parse(glob.outputs.report).total, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("glob of valid receipts passes", () => {
  const dir = fs.mkdtempSync(path.join(ROOT, ".tmp-verify-glob-"));
  try {
    fs.copyFileSync(path.join(ROOT, VALID), path.join(dir, "ok.botvow.json"));
    const rel = path.relative(ROOT, dir).split(path.sep).join("/");
    const { proc, outputs } = runAction({ INPUT_PATH: `${rel}/*.botvow.json` });
    assert.equal(proc.status, 0, proc.stdout + proc.stderr);
    const report = JSON.parse(outputs.report);
    assert.equal(report.total, 1);
    assert.equal(report.valid, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("tampered receipt exits 1", () => {
  const { proc, outputs } = runAction({ INPUT_PATH: TAMPERED });
  assert.equal(proc.status, 1, proc.stdout + proc.stderr);
  const report = JSON.parse(outputs.report);
  assert.equal(report.rejected, 1);
  assert.equal(report.results[0].ok, false);
});

test("no matching files exits 1", () => {
  const { proc } = runAction({ INPUT_PATH: "receipts-missing/*.botvow.json" });
  assert.equal(proc.status, 1, proc.stdout + proc.stderr);
});

test("trusted-keys passes pinned receipts and fails unlisted signers with untrusted_key", () => {
  const receipt = JSON.parse(fs.readFileSync(path.join(ROOT, VALID), "utf8"));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "botvow-verify-trust-"));
  const trusted = path.join(dir, "trusted.json");
  const untrusted = path.join(dir, "untrusted.json");
  fs.writeFileSync(trusted, JSON.stringify({ trusted_keys: receipt[0].content.parties }));
  fs.writeFileSync(untrusted, JSON.stringify(["sha256:" + "00".repeat(32)]));
  try {
    const pass = runAction({ INPUT_PATH: VALID, INPUT_TRUSTED_KEYS: trusted });
    assert.equal(pass.proc.status, 0, pass.proc.stdout + pass.proc.stderr);
    const fail = runAction({ INPUT_PATH: VALID, INPUT_TRUSTED_KEYS: untrusted });
    assert.equal(fail.proc.status, 1, fail.proc.stdout + fail.proc.stderr);
    assert.match(fail.proc.stdout, /untrusted_key/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("report-path writes the JSON summary", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "botvow-report-"));
  const reportPath = path.join(dir, "report.json");
  try {
    const { proc } = runAction({ INPUT_PATH: VALID, INPUT_REPORT_PATH: reportPath });
    assert.equal(proc.status, 0, proc.stdout + proc.stderr);
    const report = JSON.parse(fs.readFileSync(reportPath, "utf8"));
    assert.equal(report.valid, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
