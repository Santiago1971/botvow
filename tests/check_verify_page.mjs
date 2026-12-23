#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Static check of the GitHub Pages /verify page.
 * Fails if the page loads an external script or CDN, or if a same-origin
 * asset named by the page is missing.
 *
 *   node tests/check_verify_page.mjs
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const PAGE = path.join(ROOT, "docs", "verify", "index.html");
const html = fs.readFileSync(PAGE, "utf8");

const SCRIPT_SRC = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi;

function localPath(url) {
  if (url.startsWith("mailto:") || url.startsWith("#")) return null;
  if (/^https?:\/\//i.test(url)) return null;
  const clean = url.split("?")[0].split("#")[0];
  if (clean.startsWith("/")) return path.join(ROOT, "docs", clean.slice(1));
  return path.join(ROOT, "docs", "verify", clean);
}

assert.equal(fs.existsSync(PAGE), true, "docs/verify/index.html is missing");
assert.match(html, /100% offline in your browser — zero server calls, zero uploads, zero tracking, no blockchain\./);
assert.doesNotMatch(html, /<script\b[^>]*\bsrc\s*=\s*["']https?:\/\//i);
assert.doesNotMatch(html, /cdn\.|unpkg\.com|jsdelivr|cdnjs|googleapis\.com\/ajax/i);

const scripts = [...html.matchAll(SCRIPT_SRC)].map((m) => m[1]);
assert.ok(scripts.length >= 1, "verify page must load a local module");
for (const src of scripts) {
  assert.equal(/^https?:\/\//i.test(src), false, `external script: ${src}`);
  const file = localPath(src);
  assert.ok(file && fs.existsSync(file), `missing script ${src}`);
}

for (const tag of html.matchAll(/<link\b[^>]*>/gi)) {
  const href = (tag[0].match(/\bhref\s*=\s*["']([^"']+)["']/) || [])[1];
  if (!href) continue;
  const rel = ((tag[0].match(/\brel\s*=\s*["']([^"']+)["']/) || [])[1] || "").toLowerCase();
  if (rel.includes("stylesheet") || rel.includes("icon")) {
    assert.equal(/^https?:\/\//i.test(href), false, `external ${rel}: ${href}`);
    const file = localPath(href);
    assert.ok(file && fs.existsSync(file), `missing asset ${href}`);
  }
}

const pageJs = fs.readFileSync(path.join(ROOT, "docs", "verify", "verify.js"), "utf8");
assert.doesNotMatch(pageJs, /(?:fetch|import)\s*\(\s*["']https?:\/\//);
assert.doesNotMatch(pageJs, /from\s+["']https?:\/\//);
assert.match(pageJs, /\/verify\/examples\/valid-chain\.json/);
assert.match(pageJs, /botvow-browser\.mjs/);

const examples = [
  "valid-chain.json",
  "tampered-chain.json",
  "mandate-valid.json",
  "mandate-result-valid.json",
  "mandate-over-limit.json",
  "mandate-result-over-limit.json",
];
for (const name of examples) {
  const file = path.join(ROOT, "docs", "verify", "examples", name);
  assert.ok(fs.existsSync(file), `missing example ${name}`);
  JSON.parse(fs.readFileSync(file, "utf8"));
}

for (const name of ["botvow-browser.mjs", "botvow-shared.mjs"]) {
  const a = fs.readFileSync(path.join(ROOT, "js", name));
  const b = fs.readFileSync(path.join(ROOT, "docs", "js", name));
  assert.equal(Buffer.compare(a, b), 0, `${name} docs copy differs from js/`);
}

assert.doesNotMatch(html, /<script\b[^>]*\bsrc\s*=\s*["']https?:\/\//i);
console.log("verify page static check OK");
