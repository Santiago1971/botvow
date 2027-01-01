#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Node.js BotVow CLI: verify, inspect, demo.
 * Zero heavy runtime dependencies. Uses the existing ESM verifier and node:crypto.
 */

import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { verifyReceipt } from "./botvow.mjs";
import { attachCodes, formatError } from "./errors.mjs";
import { createSealedReceipt, generateParty } from "./botvow-sign.mjs";
import { applyTrustStore, isTrustPolicyError, loadTrustStore, publicKeyFingerprint } from "./trust.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));

function readVersion() {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(HERE, "..", "package.json"), "utf8"));
    return pkg.version || "0.6.1";
  } catch {
    return "0.6.1";
  }
}

function usage() {
  return `usage: botvow verify <file...> [--trusted-keys PATH] [--json]
       botvow inspect <file> [--trusted-keys PATH] [--json]
       botvow demo [--json]
       botvow --version
       botvow --help`;
}

function parseArgs(argv) {
  const out = { _: [], json: false, trustedKeys: null, help: false, version: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--json") out.json = true;
    else if (arg === "--help" || arg === "-h") out.help = true;
    else if (arg === "--version" || arg === "-v") out.version = true;
    else if (arg === "--trusted-keys") {
      if (i + 1 >= argv.length) throw new Error("usage: --trusted-keys PATH");
      out.trustedKeys = argv[++i];
    } else if (arg.startsWith("-")) {
      throw new Error(`unknown flag ${arg}`);
    } else {
      out._.push(arg);
    }
  }
  return out;
}

function loadJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

function fingerprintOfParty(party) {
  try {
    const ed = party && party.pubkey ? Buffer.from(party.pubkey, "base64url") : null;
    const pq = party && party.pq_pubkey ? Buffer.from(party.pq_pubkey, "base64url") : null;
    if (ed && ed.length === 32) return publicKeyFingerprint(ed, pq && pq.length ? pq : null);
  } catch {
    return null;
  }
  return null;
}

function shortFingerprint(b64) {
  try {
    return createHash("sha256").update(Buffer.from(b64, "base64url")).digest("hex").slice(0, 16);
  } catch {
    return null;
  }
}

function verifyOne(filePath, store) {
  let receipt;
  try {
    receipt = loadJson(filePath);
  } catch (err) {
    const raw = String(err && err.message ? err.message : err);
    const reason = /ENOENT|no such file/i.test(raw)
      ? `${filePath}: not found`
      : `malformed JSON (${raw})`;
    return attachCodes({
      file: filePath,
      ok: false,
      errors: [reason],
      head: null,
      spec: null,
    });
  }
  const result = applyTrustStore(verifyReceipt(receipt), receipt, store);
  return { file: filePath, receipt, ...result };
}

function printVerify(result, jsonOut) {
  if (jsonOut) {
    const coded = attachCodes(result);
    const payload = {
      ok: Boolean(coded.ok),
      errors: coded.errors || [],
      head: coded.head || null,
      spec: coded.spec || null,
      code: coded.ok ? null : (coded.code || null),
      codes: coded.ok ? [] : (coded.codes || []),
    };
    if (coded.error) {
      payload.error = coded.error;
      payload.reason = coded.reason || coded.error;
    }
    process.stdout.write(JSON.stringify(payload, null, 2) + "\n");
    return result.ok ? 0 : 1;
  }
  if (!result.ok) {
    process.stdout.write("REJECTED\n");
    if (isTrustPolicyError(result.error)) process.stdout.write(result.error + "\n");
    for (const err of result.errors || []) process.stdout.write(" - " + formatError(err) + "\n");
    return 1;
  }
  process.stdout.write("VERIFY OK\n");
  if (result.head) process.stdout.write("head " + result.head + "\n");
  return 0;
}

function cmdVerify(args) {
  if (!args._.length) {
    process.stderr.write("usage: botvow verify <file...> [--trusted-keys PATH] [--json]\n");
    return 2;
  }
  const store = args.trustedKeys ? loadTrustStore(args.trustedKeys) : null;
  if (args._.length === 1 && fs.existsSync(args._[0]) && fs.statSync(args._[0]).isFile()) {
    return printVerify(verifyOne(args._[0], store), args.json);
  }
  const results = [];
  for (const item of args._) {
    if (fs.existsSync(item) && fs.statSync(item).isDirectory()) {
      const names = fs.readdirSync(item).filter((name) => name.endsWith(".json")).sort();
      for (const name of names) results.push(verifyOne(path.join(item, name), store));
    } else {
      results.push(verifyOne(item, store));
    }
  }
  const valid = results.filter((row) => row.ok).length;
  if (args.json) {
    process.stdout.write(JSON.stringify({
      total: results.length,
      valid,
      rejected: results.length - valid,
      results: results.map((row) => {
        const coded = attachCodes(row);
        return {
          file: coded.file,
          ok: Boolean(coded.ok),
          errors: coded.errors || [],
          head: coded.head || null,
          spec: coded.spec || null,
          error: coded.error || undefined,
          code: coded.ok ? null : (coded.code || null),
          codes: coded.ok ? [] : (coded.codes || []),
        };
      }),
    }, null, 2) + "\n");
  } else {
    process.stdout.write(`BATCH ${results.length} files: ${valid} valid, ${results.length - valid} rejected\n`);
    for (const row of results) {
      if (row.ok) process.stdout.write(`VERIFY OK  ${row.file}\n`);
      else {
        process.stdout.write(`REJECTED   ${row.file}\n`);
        if (isTrustPolicyError(row.error)) process.stdout.write(row.error + "\n");
        for (const err of row.errors || []) process.stdout.write(" - " + formatError(err) + "\n");
      }
    }
  }
  return results.length && valid === results.length ? 0 : 1;
}

function inspectReceipt(filePath, store) {
  const receipt = loadJson(filePath);
  const verified = applyTrustStore(verifyReceipt(receipt), receipt, store);
  const parties = [];
  const first = Array.isArray(receipt) && receipt[0] && typeof receipt[0] === "object" ? receipt[0] : null;
  const content = first && first.content && typeof first.content === "object" ? first.content : {};
  for (const party of Array.isArray(content.parties) ? content.parties : []) {
    if (!party || typeof party !== "object") continue;
    parties.push({
      kid: party.kid || null,
      name: party.name || null,
      kind: party.kind || "bot",
      ed25519: typeof party.pubkey === "string" ? shortFingerprint(party.pubkey) : null,
      mldsa87: typeof party.pq_pubkey === "string" ? shortFingerprint(party.pq_pubkey) : null,
      fingerprint: fingerprintOfParty(party),
    });
  }
  const last = Array.isArray(receipt) && receipt.length ? receipt[receipt.length - 1] : null;
  return {
    file: filePath,
    spec: (first && first.spec) || verified.spec || null,
    entries: Array.isArray(receipt) ? receipt.length : 0,
    head: (last && last.entry_hash) || verified.head || null,
    parties,
    valid: Boolean(verified.ok),
    status: verified.ok ? "VERIFY OK" : "REJECTED",
    errors: verified.errors || [],
    error: verified.error || undefined,
    reason: verified.reason || undefined,
    code: verified.ok ? null : (verified.code || null),
    codes: verified.ok ? [] : (verified.codes || []),
  };
}

function cmdInspect(args) {
  if (args._.length !== 1) {
    process.stderr.write("usage: botvow inspect <file> [--trusted-keys PATH] [--json]\n");
    return 2;
  }
  const filePath = args._[0];
  if (!fs.existsSync(filePath)) {
    process.stderr.write(formatError(`${filePath}: not found`) + "\n");
    return 1;
  }
  let report;
  try {
    const store = args.trustedKeys ? loadTrustStore(args.trustedKeys) : null;
    report = inspectReceipt(filePath, store);
  } catch (err) {
    process.stderr.write(`error: ${filePath}: ${err && err.message ? err.message : err}\n`);
    return 1;
  }
  if (args.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  } else {
    process.stdout.write(`file ${report.file}\n`);
    process.stdout.write(`spec ${report.spec}\n`);
    process.stdout.write(`entries ${report.entries}\n`);
    process.stdout.write(`head ${report.head}\n`);
    process.stdout.write("parties:\n");
    for (const party of report.parties) {
      let line = `  ${party.kid}  ${party.name}  kind=${party.kind}`;
      if (party.ed25519) line += `  ed25519=${party.ed25519}`;
      if (party.mldsa87) line += `  mldsa87=${party.mldsa87}`;
      if (party.fingerprint) line += `  fingerprint=${party.fingerprint}`;
      process.stdout.write(line + "\n");
    }
    process.stdout.write(report.status + "\n");
    process.stdout.write(`valid ${report.valid}\n`);
    for (const err of report.errors) process.stdout.write(" - " + formatError(err) + "\n");
    if (isTrustPolicyError(report.error)) process.stdout.write(report.error + "\n");
  }
  if (args.trustedKeys && isTrustPolicyError(report.error)) return 1;
  return 0;
}

function cmdDemo(args) {
  const a = generateParty("Demo Bot A (fictional)", { pq: false });
  const b = generateParty("Demo Bot B (fictional)", { pq: false });
  const receipt = createSealedReceipt({
    parties: [a, b],
    payloadSha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    summary: "Demo Bot A delivered a fictional payload to Demo Bot B.",
    spec: "botvow/0.1",
  });
  const verified = verifyReceipt(receipt);
  const tampered = JSON.parse(JSON.stringify(receipt));
  if (tampered[2] && tampered[2].content && typeof tampered[2].content.summary === "string") {
    tampered[2].content.summary += " (tampered)";
  }
  const rejected = verifyReceipt(tampered);
  const payload = {
    spec: "botvow/0.1",
    verify: verified.ok ? "VERIFY OK" : "REJECTED",
    tamper: rejected.ok ? "UNEXPECTED" : "REJECTED",
    head: verified.head || null,
  };
  if (args.json) {
    process.stdout.write(JSON.stringify(payload, null, 2) + "\n");
  } else {
    process.stdout.write("BotVow demo  profile=ed25519  spec=botvow/0.1\n");
    process.stdout.write(verified.ok ? "VERIFY OK\n" : "REJECTED\n");
    if (verified.head) process.stdout.write("head " + verified.head + "\n");
    process.stdout.write(rejected.ok ? "UNEXPECTED: tampered receipt verified\n" : "REJECTED\n");
    process.stdout.write("tamper detection: REJECTED as expected\n");
  }
  return verified.ok && !rejected.ok ? 0 : 1;
}

export function run(argv) {
  let args;
  try {
    args = parseArgs(argv);
  } catch (err) {
    process.stderr.write(String(err && err.message ? err.message : err) + "\n");
    return 2;
  }
  if (args.help || argv.length === 0) {
    process.stdout.write(usage() + "\n");
    return args.help ? 0 : 2;
  }
  if (args.version) {
    process.stdout.write(readVersion() + "\n");
    return 0;
  }
  const cmd = args._.shift();
  try {
    if (cmd === "verify") return cmdVerify(args);
    if (cmd === "inspect") return cmdInspect(args);
    if (cmd === "demo") return cmdDemo(args);
  } catch (err) {
    process.stderr.write(`error: ${err && err.message ? err.message : err}\n`);
    return 1;
  }
  process.stderr.write(`unknown command ${JSON.stringify(cmd)}\n`);
  process.stderr.write(usage() + "\n");
  return 2;
}

function invokedDirectly() {
  const entry = process.argv[1];
  if (!entry) return false;
  const self = fileURLToPath(import.meta.url);
  try {
    // npm bin shims are symlinks under node_modules/.bin. Resolve them so
    // `npx botvow verify FILE` actually runs the CLI.
    return fs.realpathSync(entry) === fs.realpathSync(self);
  } catch {
    return path.resolve(entry) === self;
  }
}

if (invokedDirectly()) {
  process.exit(run(process.argv.slice(2)));
}
