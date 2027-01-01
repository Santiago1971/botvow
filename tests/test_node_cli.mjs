#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { publicKeyFingerprint } from "../js/trust.mjs";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLI = path.join(ROOT, "js", "cli.mjs");
const PY = process.env.PYTHON || "python3";
const PY_CLI = path.join(ROOT, "tools", "botvow.py");

function runNode(args, opts = {}) {
  return spawnSync(process.execPath, [CLI, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    ...opts,
  });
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

test("cli --help and --version", () => {
  const help = runNode(["--help"]);
  assert.equal(help.status, 0, help.stdout + help.stderr);
  assert.match(help.stdout, /botvow verify/);
  const version = runNode(["--version"]);
  assert.equal(version.status, 0, version.stdout + version.stderr);
  assert.match(version.stdout.trim(), /^\d+\.\d+\.\d+/);
});

test("verify and inspect a sample receipt", () => {
  const file = "examples/bot2bot-log.json";
  const verified = runNode(["verify", file]);
  assert.equal(verified.status, 0, verified.stdout + verified.stderr);
  assert.match(verified.stdout, /VERIFY OK/);
  const inspected = runNode(["inspect", file, "--json"]);
  assert.equal(inspected.status, 0, inspected.stdout + inspected.stderr);
  const report = JSON.parse(inspected.stdout);
  assert.equal(report.spec, "botvow/0.1");
  assert.equal(report.valid, true);
  assert.ok(report.parties[0].fingerprint.startsWith("sha256:"));
});

test("rejected verify prints BV code, hint and docs link", () => {
  const rejected = runNode(["verify", "conformance/vectors/v01-tampered-prev-hash.json"]);
  assert.equal(rejected.status, 1, rejected.stdout + rejected.stderr);
  assert.match(rejected.stdout, /REJECTED/);
  assert.match(rejected.stdout, /prev_hash does not match/);
  assert.match(rejected.stdout, /\[BV-CHAIN-HASH\]/);
  assert.match(rejected.stdout, /Hint:/);
  assert.match(rejected.stdout, /https:\/\/github.com\/Santiago1971\/botvow\/blob\/main\/docs\/errors.md#bv-chain-hash/);
  const jsonOut = runNode(["verify", "conformance/vectors/v01-tampered-prev-hash.json", "--json"]);
  assert.equal(jsonOut.status, 1, jsonOut.stdout + jsonOut.stderr);
  const payload = JSON.parse(jsonOut.stdout);
  assert.equal(payload.ok, false);
  assert.equal(payload.code, "BV-CHAIN-HASH");
  assert.ok(payload.errors.some((err) => String(err).includes("prev_hash does not match")));
  const valid = runNode(["verify", "conformance/vectors/v01-valid-sealed.json", "--json"]);
  assert.equal(valid.status, 0, valid.stdout + valid.stderr);
  const okPayload = JSON.parse(valid.stdout);
  assert.equal(okPayload.ok, true);
  assert.equal(okPayload.code, null);
});

test("demo signs, verifies and rejects a tamper", () => {
  const demo = runNode(["demo"]);
  assert.equal(demo.status, 0, demo.stdout + demo.stderr);
  assert.match(demo.stdout, /VERIFY OK/);
  assert.match(demo.stdout, /REJECTED/);
});

test("trusted-keys authorizes pinned keys and rejects others with untrusted_key", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "botvow-node-cli-"));
  try {
    const a = path.join(dir, "a.key.json");
    const b = path.join(dir, "b.key.json");
    const receipt = path.join(dir, "receipt.json");
    for (const [name, out] of [["Node Bot A (fictional)", a], ["Node Bot B (fictional)", b]]) {
      const kg = spawnSync(PY, [PY_CLI, "keygen", "--profile", "ed25519", "--out", dir, "--name", name, "--json"], {
        encoding: "utf8",
      });
      assert.equal(kg.status, 0, kg.stdout + kg.stderr);
    }
    // keygen --name slug writes classic.key / node-bot files; use the two .key.json files present.
    const keys = fs.readdirSync(dir).filter((name) => name.endsWith(".key.json")).map((name) => path.join(dir, name));
    assert.equal(keys.length, 2);
    const created = spawnSync(PY, [
      PY_CLI, "create", "--key", keys[0], "--key", keys[1],
      "--payload-sha256", "ab".repeat(32),
      "--summary", "Node Bot A delivered a fictional payload to Node Bot B.",
      "--out", receipt,
    ], { encoding: "utf8" });
    assert.equal(created.status, 0, created.stdout + created.stderr);

    const pubs = fs.readdirSync(dir).filter((name) => name.endsWith(".pub.json"));
    const fingerprints = pubs.map((name) => JSON.parse(fs.readFileSync(path.join(dir, name), "utf8")).fingerprint);
    const trusted = path.join(dir, "trusted.json");
    fs.writeFileSync(trusted, JSON.stringify({ trusted_keys: fingerprints }));
    const pass = runNode(["verify", receipt, "--trusted-keys", trusted, "--json"]);
    assert.equal(pass.status, 0, pass.stdout + pass.stderr);
    assert.equal(JSON.parse(pass.stdout).ok, true);

    const other = path.join(dir, "other.json");
    fs.writeFileSync(other, JSON.stringify(["sha256:" + "00".repeat(32)]));
    const fail = runNode(["verify", receipt, "--trusted-keys", other, "--json"]);
    assert.equal(fail.status, 1, fail.stdout + fail.stderr);
    const payload = JSON.parse(fail.stdout);
    assert.equal(payload.error, "untrusted_key");
    const inspectFail = runNode(["inspect", receipt, "--trusted-keys", other, "--json"]);
    assert.equal(inspectFail.status, 1, inspectFail.stdout + inspectFail.stderr);
    assert.equal(JSON.parse(inspectFail.stdout).error, "untrusted_key");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("python fingerprint matches node helper", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "botvow-fp-"));
  try {
    const kg = spawnSync(PY, [PY_CLI, "keygen", "--profile", "ed25519", "--out", dir, "--name", "fp", "--json"], {
      encoding: "utf8",
    });
    assert.equal(kg.status, 0, kg.stdout + kg.stderr);
    const payload = JSON.parse(kg.stdout);
    const pub = JSON.parse(fs.readFileSync(payload.public_key_path, "utf8"));
    const raw = Buffer.from(pub.pubkey, "base64url");
    assert.equal(publicKeyFingerprint(raw), payload.fingerprint);
    assert.equal(pub.fingerprint, payload.fingerprint);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("npm pack --dry-run includes js/cli.mjs", () => {
  const packed = spawnSync("npm", ["pack", "--dry-run"], { cwd: ROOT, encoding: "utf8" });
  assert.equal(packed.status, 0, packed.stdout + packed.stderr);
  const text = packed.stdout + packed.stderr;
  assert.match(text, /js\/cli\.mjs/);
  assert.match(text, /js\/trust\.mjs/);
  assert.doesNotMatch(text, /botvow-browser\.mjs/);
});

test("CLI runs when argv[1] is an npm bin symlink", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "botvow-cli-link-"));
  try {
    const link = path.join(dir, "botvow");
    fs.symlinkSync(CLI, link);
    const verified = spawnSync(process.execPath, [link, "verify", "examples/bot2bot-log.json"], {
      cwd: ROOT,
      encoding: "utf8",
    });
    assert.equal(verified.status, 0, verified.stdout + verified.stderr);
    assert.match(verified.stdout, /VERIFY OK/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

if (process.exitCode) {
  process.stderr.write("Node CLI tests failed\n");
  process.exit(1);
}
process.stdout.write("Node CLI tests OK\n");
