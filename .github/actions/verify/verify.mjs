#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Composite GitHub Action entry: verify BotVow receipts named by `path`.
 * Uses the offline Node.js verifier in js/botvow.mjs. No npm install, no network.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { verifyReceipt } from "../../../js/botvow.mjs";
import { applyTrustStore, loadTrustStore } from "../../../js/trust.mjs";

let TRUST_STORE = null;

const ROOT = process.cwd();
const STARTED = process.hrtime.bigint();

function env(name) {
  const value = process.env[name];
  return value == null ? "" : String(value);
}

function toPosix(p) {
  return p.split(path.sep).join("/");
}

function escapeWorkflow(value) {
  return String(value)
    .replace(/%/g, "%25")
    .replace(/\r/g, "%0D")
    .replace(/\n/g, "%0A");
}

function annotate(kind, file, message) {
  const loc = file ? ` file=${escapeWorkflow(file)}` : "";
  process.stdout.write(`::${kind}${loc}::${escapeWorkflow(message)}\n`);
}

function writeOutput(name, value) {
  const text = String(value);
  const out = process.env.GITHUB_OUTPUT;
  if (out) {
    if (text.includes("\n")) {
      fs.appendFileSync(out, `${name}<<BOTVOW_EOF\n${text}\nBOTVOW_EOF\n`);
    } else {
      fs.appendFileSync(out, `${name}=${text}\n`);
    }
  }
}

function writeSummary(markdown) {
  const dest = process.env.GITHUB_STEP_SUMMARY;
  if (dest) fs.appendFileSync(dest, markdown.endsWith("\n") ? markdown : `${markdown}\n`);
}

function hasGlob(pattern) {
  return /[*?]/.test(pattern);
}

function globToRegExp(pattern) {
  const posix = toPosix(pattern).replace(/^\.\//, "");
  let re = "^";
  for (let i = 0; i < posix.length; i++) {
    const ch = posix[i];
    if (ch === "*" && posix[i + 1] === "*") {
      const after = posix[i + 2];
      if (after === "/") {
        re += "(?:.*/)?";
        i += 2;
      } else {
        re += ".*";
        i += 1;
      }
    } else if (ch === "*") {
      re += "[^/]*";
    } else if (ch === "?") {
      re += "[^/]";
    } else if ("+.^${}()|[]\\".includes(ch)) {
      re += `\\${ch}`;
    } else {
      re += ch;
    }
  }
  re += "$";
  return new RegExp(re);
}

function walkFiles(dir, acc) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (entry.name === ".git" || entry.name === "node_modules") continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkFiles(full, acc);
    else if (entry.isFile()) acc.push(full);
  }
}

function isReceiptName(filePath) {
  const base = path.basename(filePath).toLowerCase();
  return base.endsWith(".json") || base.endsWith(".botvow.json");
}

function listDirectoryReceipts(dir) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return [];
  }
  return entries
    .filter((entry) => entry.isFile() && isReceiptName(entry.name))
    .map((entry) => path.join(dir, entry.name))
    .sort();
}

function globSearchRoot(pattern) {
  const posix = toPosix(pattern);
  const idx = posix.search(/[*?]/);
  const prefix = idx === -1 ? posix : posix.slice(0, idx);
  const dir = prefix.endsWith("/") ? prefix.slice(0, -1) : path.posix.dirname(prefix);
  if (!dir || dir === ".") return ROOT;
  return path.resolve(ROOT, dir);
}

function globMatches(abs, pattern) {
  const matcher = globToRegExp(pattern);
  const relative = toPosix(path.relative(ROOT, abs));
  const absolute = toPosix(abs);
  return matcher.test(relative) || matcher.test(absolute);
}

function expandPath(raw) {
  const cleaned = String(raw || "").trim().replace(/\\/g, "/");
  if (!cleaned) return [];
  if (!hasGlob(cleaned)) {
    const abs = path.resolve(ROOT, cleaned);
    if (!fs.existsSync(abs)) return [];
    const stat = fs.statSync(abs);
    if (stat.isFile()) return [abs];
    if (stat.isDirectory()) return listDirectoryReceipts(abs);
    return [];
  }
  const found = [];
  walkFiles(globSearchRoot(cleaned), found);
  return found
    .filter((abs) => globMatches(abs, cleaned.replace(/^\.\//, "")))
    .sort();
}

function loadJson(filePath) {
  const text = fs.readFileSync(filePath, "utf8").replace(/^\uFEFF/, "");
  return JSON.parse(text);
}

function rel(filePath) {
  const relative = path.relative(ROOT, filePath);
  return relative && !relative.startsWith("..") ? toPosix(relative) : filePath;
}

function verifyFile(filePath) {
  const label = rel(filePath);
  let receipt;
  try {
    receipt = loadJson(filePath);
  } catch (err) {
    const reason = err && err.code === "ENOENT"
      ? "file not found"
      : `could not read JSON (${err && err.message ? err.message : err})`;
    return { file: label, ok: false, errors: [reason], spec: null, head: null };
  }
  const result = applyTrustStore(verifyReceipt(receipt), receipt, TRUST_STORE);
  return {
    file: label,
    ok: Boolean(result.ok),
    errors: result.errors || [],
    spec: result.spec || null,
    head: result.head || null,
    error: result.error || undefined,
  };
}

function elapsedMs() {
  return Number(process.hrtime.bigint() - STARTED) / 1e6;
}

function markdownTable(report) {
  const lines = [
    "## BotVow verification",
    "",
    "| File | Result |",
    "| --- | --- |",
  ];
  for (const row of report.results) {
    const status = row.ok ? "PASS" : "FAIL";
    const detail = row.ok ? status : `${status}: ${(row.errors[0] || "rejected")}`;
    lines.push(`| \`${row.file}\` | ${detail} |`);
  }
  lines.push("");
  lines.push(
    `**total:** ${report.total} · **valid:** ${report.valid} · **rejected:** ${report.rejected} · **elapsed_ms:** ${report.elapsed_ms}`,
  );
  lines.push("");
  return lines.join("\n");
}

function finish(report, exitCode) {
  const json = JSON.stringify(report);
  writeOutput("report", json);
  writeOutput("valid", report.rejected === 0 && report.total > 0 ? "true" : "false");
  writeOutput("total", String(report.total));
  writeSummary(markdownTable(report));
  const reportPath = env("INPUT_REPORT_PATH").trim();
  if (reportPath) {
    const dest = path.resolve(ROOT, reportPath);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, JSON.stringify(report, null, 2) + "\n");
  }
  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  if (exitCode !== 0) process.exit(exitCode);
}

function failEarly(message, file) {
  annotate("error", file, message);
  const report = {
    total: 0,
    valid: 0,
    rejected: 0,
    elapsed_ms: Math.round(elapsedMs() * 1000) / 1000,
    results: [],
    error: message,
  };
  finish(report, 1);
}

function main() {
  const pathRaw = env("INPUT_PATH").trim();
  const trustedRaw = env("INPUT_TRUSTED_KEYS").trim();
  TRUST_STORE = null;
  if (trustedRaw) {
    try {
      TRUST_STORE = loadTrustStore(path.resolve(ROOT, trustedRaw));
    } catch (err) {
      failEarly(`trusted-keys: ${err && err.message ? err.message : err}`, trustedRaw);
      return;
    }
  }
  if (!pathRaw) {
    failEarly("path is required");
    return;
  }

  const matched = [];
  const seen = new Set();
  for (const hit of expandPath(pathRaw)) {
    if (seen.has(hit)) continue;
    seen.add(hit);
    matched.push(hit);
  }

  if (matched.length === 0) {
    failEarly(`no matching receipt files: ${pathRaw}`, pathRaw);
    return;
  }

  const results = matched.map((filePath) => {
    const row = verifyFile(filePath);
    if (row.ok) {
      process.stdout.write(`PASS ${row.file}\n`);
    } else {
      const reason = row.errors.join("; ") || "REJECTED";
      annotate("error", row.file, reason);
      process.stdout.write(`FAIL ${row.file}: ${reason}\n`);
    }
    return row;
  });

  const valid = results.filter((row) => row.ok).length;
  const rejected = results.length - valid;
  const report = {
    total: results.length,
    valid,
    rejected,
    elapsed_ms: Math.round(elapsedMs() * 1000) / 1000,
    results,
  };
  finish(report, rejected === 0 ? 0 : 1);
}

const isDirect = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirect) {
  try {
    main();
  } catch (err) {
    annotate("error", "", err && err.message ? err.message : String(err));
    failEarly(err && err.message ? err.message : "verifier crashed");
  }
}

export { expandPath };
