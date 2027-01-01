#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Pack the npm tarball, check it against js/npm-pack-allowlist.txt, install
 * it in a temp directory, and verify three conformance receipts with the
 * packed CLI. Does not publish.
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const ALLOWLIST = path.join(ROOT, "js", "npm-pack-allowlist.txt");

const VECTORS = [
  {
    file: "conformance/vectors/v01-valid-sealed.json",
    expectOk: true,
  },
  {
    file: "conformance/vectors/v01-tampered-content.json",
    expectOk: false,
  },
  {
    file: "conformance/vectors/v03-valid-sealed-refs.json",
    expectOk: true,
  },
];

function fail(message) {
  process.stderr.write(message + "\n");
  process.exit(1);
}

function run(command, args, opts = {}) {
  const result = spawnSync(command, args, {
    encoding: "utf8",
    ...opts,
  });
  if (result.error) fail(String(result.error));
  return result;
}

function readAllowlist() {
  return fs
    .readFileSync(ALLOWLIST, "utf8")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"))
    .sort();
}

function listTarball(tarball) {
  const listed = run("tar", ["-tzf", tarball]);
  if (listed.status !== 0) fail(listed.stdout + listed.stderr);
  return listed.stdout
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => line.replace(/^package\//, ""))
    .filter((line) => line && !line.endsWith("/"))
    .sort();
}

function assertAllowlist(actual) {
  const expected = readAllowlist();
  const extra = actual.filter((name) => !expected.includes(name));
  const missing = expected.filter((name) => !actual.includes(name));
  if (extra.length || missing.length) {
    fail(
      "npm pack file list does not match js/npm-pack-allowlist.txt\n" +
        (missing.length ? "missing:\n  " + missing.join("\n  ") + "\n" : "") +
        (extra.length ? "extra:\n  " + extra.join("\n  ") + "\n" : ""),
    );
  }
  const banned = actual.filter((name) =>
    /(^|\/)(tests|conformance|anchors|tools|examples|\.github)\//.test(name) ||
    name.endsWith(".key.json") ||
    name.endsWith(".py") ||
    name.includes("botvow-browser") ||
    name.includes("botvow-sign-browser"),
  );
  if (banned.length) {
    fail("tarball contains files that must stay out of the npm package:\n  " + banned.join("\n  "));
  }
}

const dry = run("npm", ["pack", "--dry-run"], { cwd: ROOT });
if (dry.status !== 0) fail(dry.stdout + dry.stderr);
process.stdout.write(dry.stdout + dry.stderr);
for (const leftover of fs.readdirSync(ROOT)) {
  if (leftover.startsWith("botvow-") && leftover.endsWith(".tgz")) {
    fs.rmSync(path.join(ROOT, leftover), { force: true });
  }
}

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "botvow-npm-pack-"));
try {
  const packed = run("npm", ["pack", "--pack-destination", tmp], { cwd: ROOT });
  if (packed.status !== 0) fail(packed.stdout + packed.stderr);
  const tarballName = packed.stdout.trim().split(/\r?\n/).pop();
  const tarball = path.join(tmp, tarballName);
  if (!fs.existsSync(tarball)) fail("npm pack did not write " + tarball);

  const files = listTarball(tarball);
  assertAllowlist(files);

  const stat = fs.statSync(tarball);
  process.stdout.write("TARBALL " + tarballName + "\n");
  process.stdout.write("FILES " + files.length + "\n");
  process.stdout.write("BYTES " + stat.size + "\n");
  for (const name of files) process.stdout.write("  " + name + "\n");

  const installDir = path.join(tmp, "install");
  fs.mkdirSync(installDir);
  fs.writeFileSync(
    path.join(installDir, "package.json"),
    JSON.stringify({ name: "botvow-pack-check", private: true, type: "module" }, null, 2),
  );
  const installed = run(
    "npm",
    ["install", tarball, "--ignore-scripts", "--no-fund", "--no-audit"],
    { cwd: installDir },
  );
  if (installed.status !== 0) fail(installed.stdout + installed.stderr);

  for (const vector of VECTORS) {
    const receipt = path.join(ROOT, vector.file);
    const verified = run("npx", ["--no-install", "botvow", "verify", receipt], {
      cwd: installDir,
    });
    const text = verified.stdout + verified.stderr;
    if (vector.expectOk) {
      if (verified.status !== 0 || !verified.stdout.includes("VERIFY OK")) {
        fail("expected VERIFY OK for " + vector.file + "\n" + text);
      }
    } else if (verified.status === 0 || !verified.stdout.includes("REJECTED")) {
      fail("expected REJECTED for " + vector.file + "\n" + text);
    }
    process.stdout.write((vector.expectOk ? "VERIFY OK  " : "REJECTED   ") + vector.file + "\n");
  }

  const imported = run(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      'import { readFileSync } from "node:fs"; import { verifyReceipt } from "botvow"; const receipt = JSON.parse(readFileSync(process.argv[1], "utf8")); const result = verifyReceipt(receipt); if (!result.ok) { console.error(result); process.exit(1); } console.log("IMPORT OK", result.spec);',
      path.join(ROOT, "conformance/vectors/v02-valid-sealed.json"),
    ],
    { cwd: installDir },
  );
  if (imported.status !== 0 || !imported.stdout.includes("IMPORT OK")) {
    fail(imported.stdout + imported.stderr);
  }
  process.stdout.write(imported.stdout);

  const demo = run("npx", ["--no-install", "botvow", "demo"], { cwd: installDir });
  if (demo.status !== 0 || !demo.stdout.includes("VERIFY OK") || !demo.stdout.includes("REJECTED")) {
    fail("packed demo failed\n" + demo.stdout + demo.stderr);
  }
  process.stdout.write("DEMO OK\n");
  process.stdout.write("NPM PACK CHECK OK\n");
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
