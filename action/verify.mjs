#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * GitHub Action entry point for BotVow verification.
 *
 * Calls the same offline Node.js verifier as js/botvow.mjs:
 *   verifyReceipt  — receipt chain
 *   checkMandate   — purchase_mandate + purchase_result
 *
 * Inputs come from the environment (INPUT_FILES, INPUT_MANDATE, INPUT_RESULT,
 * INPUT_STRICT). Nothing is interpolated into a shell command. No npm install,
 * no Python, no network. Node 20+.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkMandate, verifyReceipt } from "../js/botvow.mjs";
import { attachCodes, classify, formatError, primaryCode } from "../js/errors.mjs";
import { applyTrustStore, loadTrustStore } from "../js/trust.mjs";

let TRUST_STORE = null;

const ROOT = process.cwd();

function env(name) {
  const value = process.env[name];
  return value == null ? "" : String(value);
}

function parseBool(raw, fallback) {
  const text = String(raw ?? "").trim().toLowerCase();
  if (text === "") return fallback;
  if (["true", "1", "yes", "on"].includes(text)) return true;
  if (["false", "0", "no", "off"].includes(text)) return false;
  return fallback;
}

function splitList(raw) {
  return String(raw || "")
    .split(/[\n,]/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function hasGlob(pattern) {
  return /[*?]/.test(pattern);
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
  const line = `${name}=${value}`;
  const out = process.env.GITHUB_OUTPUT;
  if (out) fs.appendFileSync(out, `${line}\n`);
  process.stdout.write(`${line}\n`);
}

function writeSummary(markdown) {
  const dest = process.env.GITHUB_STEP_SUMMARY;
  if (dest) fs.appendFileSync(dest, markdown.endsWith("\n") ? markdown : `${markdown}\n`);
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

function expandPattern(pattern) {
  const cleaned = pattern.replace(/\\/g, "/");
  if (!hasGlob(cleaned)) {
    const abs = path.resolve(ROOT, cleaned);
    if (fs.existsSync(abs) && fs.statSync(abs).isFile()) return [abs];
    return [];
  }
  const found = [];
  walkFiles(ROOT, found);
  const matcher = globToRegExp(cleaned);
  return found
    .filter((abs) => matcher.test(toPosix(path.relative(ROOT, abs))))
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
      ? `${label}: not found`
      : `malformed JSON (${err && err.message ? err.message : err})`;
    return attachCodes({ ok: false, label, kind: "receipt", errors: [reason] });
  }
  const result = applyTrustStore(verifyReceipt(receipt), receipt, TRUST_STORE);
  return attachCodes({
    ok: result.ok,
    label,
    kind: "receipt",
    errors: result.errors || [],
    spec: result.spec,
    head: result.head,
    error: result.error || undefined,
  });
}

function checkPair(mandatePath, resultPath) {
  const mandateLabel = rel(mandatePath);
  const resultLabel = rel(resultPath);
  const label = `${mandateLabel} + ${resultLabel}`;
  let mandate;
  let result;
  try {
    mandate = loadJson(mandatePath);
  } catch (err) {
    return attachCodes({
      ok: false,
      label,
      kind: "mandate",
      errors: [`malformed JSON (${err && err.message ? err.message : err})`],
    });
  }
  try {
    result = loadJson(resultPath);
  } catch (err) {
    return attachCodes({
      ok: false,
      label,
      kind: "mandate",
      errors: [`malformed JSON (${err && err.message ? err.message : err})`],
    });
  }
  const mandateVerified = applyTrustStore(verifyReceipt(mandate), mandate, TRUST_STORE);
  const resultVerified = applyTrustStore(verifyReceipt(result), result, TRUST_STORE);
  const checked = checkMandate(mandate, result);
  const errors = [...(checked.errors || [])];
  if (!mandateVerified.ok) errors.push(...(mandateVerified.errors || []).filter((err) => String(err).includes("untrusted_key")));
  if (!resultVerified.ok) errors.push(...(resultVerified.errors || []).filter((err) => String(err).includes("untrusted_key")));
  return attachCodes({
    ok: checked.ok && mandateVerified.ok && resultVerified.ok,
    label,
    kind: "mandate",
    errors,
    mandateLabel,
    resultLabel,
  });
}

function formatReasons(errors) {
  return (errors || []).map((err) => formatError(err)).join("; ") || "REJECTED";
}

function codesOf(row) {
  if (row.ok) return [];
  if (Array.isArray(row.codes) && row.codes.length) return row.codes;
  return (row.errors || []).map((err) => classify(String(err)));
}

function summaryLine(valid, checked, failed, checks, rows) {
  if (checked === 0) return "BotVow: nothing checked";
  if (valid) {
    return checked === 1
      ? "BotVow: 1 receipt chain valid"
      : `BotVow: ${checked} receipt chains valid`;
  }
  const codes = [];
  const seen = new Set();
  for (const row of rows || []) {
    const code = row.code || primaryCode(row.errors);
    if (code && !seen.has(code)) {
      seen.add(code);
      codes.push(code);
    }
  }
  const suffix = codes.length ? ` [${codes.join(", ")}]` : "";
  return `BotVow: ${failed} of ${checks} checks failed${suffix}`;
}

function markdownTable(rows, valid, checked, summary, verified, rejected) {
  const lines = [
    "## BotVow verification",
    "",
    "| File | Result | Code |",
    "| --- | --- | --- |",
  ];
  for (const row of rows) {
    const status = row.ok ? "OK" : "REJECTED";
    const file = row.kind === "mandate" ? `mandate check: \`${row.label}\`` : `\`${row.label}\``;
    const codes = codesOf(row);
    const codeCell = row.ok ? "—" : (codes[0] ? `\`${codes[0]}\`` : "`BV-REJECTED`");
    lines.push(`| ${file} | ${status} | ${codeCell} |`);
    if (!row.ok) {
      for (const err of row.errors || []) {
        lines.push(`| | ${formatError(err)} | \`${classify(String(err))}\` |`);
      }
    }
  }
  lines.push("");
  lines.push(`**verified:** ${verified} · **rejected:** ${rejected} · **valid:** ${valid ? "true" : "false"} · **checked:** ${checked}`);
  lines.push("");
  lines.push(summary);
  lines.push("");
  return lines.join("\n");
}

function finish({ valid, checked, summary, rows, exitCode }) {
  const verified = rows.filter((row) => row.ok).length;
  const rejected = rows.filter((row) => !row.ok).length;
  writeOutput("valid", valid ? "true" : "false");
  writeOutput("checked", String(checked));
  writeOutput("summary", summary.replace(/\r?\n/g, " "));
  writeOutput("verified", String(verified));
  writeOutput("rejected", String(rejected));
  writeSummary(markdownTable(rows, valid, checked, summary, verified, rejected));
  if (exitCode !== 0) process.exit(exitCode);
}

function failEarly(message, file) {
  const coded = attachCodes({ ok: false, errors: [message] });
  annotate("error", file, formatError(message));
  finish({
    valid: false,
    checked: 0,
    summary: `BotVow: ${message} [${coded.code}]`,
    rows: [{ ...coded, label: file || "(inputs)", kind: "receipt" }],
    exitCode: 1,
  });
}

function main() {
  const filesRaw = env("INPUT_FILES");
  const mandateRaw = env("INPUT_MANDATE").trim();
  const resultRaw = env("INPUT_RESULT").trim();
  const strict = parseBool(env("INPUT_STRICT"), true);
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

  const patterns = splitList(filesRaw);
  const hasMandate = mandateRaw !== "";
  const hasResult = resultRaw !== "";

  if (patterns.length === 0 && !hasMandate && !hasResult) {
    failEarly("no files, mandate, or result provided");
    return;
  }
  if (hasMandate !== hasResult) {
    failEarly("mandate and result must both be set to run checkMandate");
    return;
  }

  const matched = [];
  const seen = new Set();
  for (const pattern of patterns) {
    const hits = expandPattern(pattern);
    if (hits.length === 0) {
      if (!hasGlob(pattern)) {
        failEarly(`${pattern}: not found`, pattern);
        return;
      }
      continue;
    }
    for (const hit of hits) {
      if (seen.has(hit)) continue;
      seen.add(hit);
      matched.push(hit);
    }
  }

  if (patterns.length > 0 && matched.length === 0 && strict) {
    failEarly("no receipt files matched");
    return;
  }
  if (matched.length === 0 && !hasMandate) {
    failEarly("no receipt files matched");
    return;
  }

  const rows = [];
  for (const filePath of matched) {
    const row = verifyFile(filePath);
    rows.push(row);
    if (row.ok) {
      process.stdout.write(`PASS ${row.label}\n`);
    } else {
      const reason = formatReasons(row.errors);
      annotate("error", row.label, reason);
      process.stdout.write(`FAIL ${row.label}: ${reason}\n`);
    }
  }

  if (hasMandate) {
    const mandatePath = path.resolve(ROOT, mandateRaw);
    const resultPath = path.resolve(ROOT, resultRaw);
    if (!fs.existsSync(mandatePath)) {
      failEarly(`${mandateRaw}: not found`, mandateRaw);
      return;
    }
    if (!fs.existsSync(resultPath)) {
      failEarly(`${resultRaw}: not found`, resultRaw);
      return;
    }
    const row = checkPair(mandatePath, resultPath);
    rows.push(row);
    if (row.ok) {
      process.stdout.write(`PASS ${row.label}\n`);
    } else {
      const reason = formatReasons(row.errors);
      annotate("error", row.mandateLabel, reason);
      process.stdout.write(`FAIL ${row.label}: ${reason}\n`);
    }
  }

  const checked = matched.length + (hasMandate ? 2 : 0);
  const failed = rows.filter((row) => !row.ok).length;
  const valid = failed === 0 && rows.length > 0;
  const summary = summaryLine(valid, checked, failed, rows.length, rows);
  process.stdout.write(`${summary}\n`);
  finish({
    valid,
    checked,
    summary,
    rows,
    exitCode: valid ? 0 : 1,
  });
}

const isDirect = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirect) {
  try {
    main();
  } catch (err) {
    const message = err && err.message ? err.message : String(err);
    const coded = attachCodes({ ok: false, errors: [message] });
    annotate("error", "", formatError(message));
    finish({
      valid: false,
      checked: 0,
      summary: `BotVow: verifier crashed [${coded.code}]`,
      rows: [{ ...coded, label: "(verifier)", kind: "receipt" }],
      exitCode: 1,
    });
  }
}

export { expandPattern, splitList, parseBool };
