#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Static check of the GitHub Pages /verify page.
 * Fails if the page loads an external script or CDN, or if a same-origin
 * asset named by the page is missing. Also checks the four one-click
 * scenarios and the "Flip 1 byte & re-verify" tamper path.
 *
 *   node tests/check_verify_page.mjs
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkMandate, inspectReceipt } from "../docs/js/botvow-browser.mjs";
import { flipJsonText } from "../docs/verify/tamper.mjs";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const PAGE = path.join(ROOT, "docs", "verify", "index.html");
const html = fs.readFileSync(PAGE, "utf8");
const EXAMPLES = path.join(ROOT, "docs", "verify", "examples");

const SCRIPT_SRC = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi;

function localPath(url) {
  if (url.startsWith("mailto:") || url.startsWith("#")) return null;
  if (/^https?:\/\//i.test(url)) return null;
  const clean = url.split("?")[0].split("#")[0];
  if (clean.startsWith("/")) return path.join(ROOT, "docs", clean.slice(1));
  return path.join(ROOT, "docs", "verify", clean);
}

function loadExample(name) {
  const file = path.join(EXAMPLES, name);
  assert.ok(fs.existsSync(file), `missing example ${name}`);
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

assert.equal(fs.existsSync(PAGE), true, "docs/verify/index.html is missing");
const strings = fs.readFileSync(path.join(ROOT, "docs", "js", "strings.js"), "utf8");
assert.match(html, /100% offline no teu browser — zero chamadas ao servidor, zero envios, zero rastreio\./);
assert.match(strings, /'verify\.privacy': '100% offline no teu browser/);
assert.match(strings, /'verify\.privacy': '100% offline in your browser/);
assert.match(strings, /'verify\.privacy': '100 % hors ligne dans votre navigateur/);
assert.doesNotMatch(html, /100% offline in your browser/);
assert.doesNotMatch(html, /voto real/);
assert.match(strings, /nunca as uses para um recibo real/);
assert.doesNotMatch(html, /<script\b[^>]*\bsrc\s*=\s*["']https?:\/\//i);
assert.doesNotMatch(html, /cdn\.|unpkg\.com|jsdelivr|cdnjs|googleapis\.com\/ajax/i);
assert.match(html, /id="flipByte"/);
assert.match(strings, /'verify\.errorHint': 'Dica'/);
assert.match(strings, /'verify\.errorHint': 'Hint'/);
assert.match(strings, /'verify\.errorHint': 'Indication'/);
const verifyJs = fs.readFileSync(path.join(ROOT, "docs", "verify", "verify.js"), "utf8");
assert.match(verifyJs, /renderErrorList/);
assert.match(verifyJs, /error-ui\.mjs/);
assert.match(html, /id="tabVerify"/);
assert.match(html, /id="tabPlay"/);
assert.match(html, /id="playSign"/);
assert.match(html, /id="playPayload"/);
assert.match(html, /id="verifyPane"/);
assert.match(html, /id="playPane"/);
assert.match(html, /data-example="a2a"/);
assert.match(html, /data-example="mcp"/);
assert.match(html, /data-example="ap2-ok"/);
assert.match(html, /data-example="ap2-declined"/);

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
assert.match(pageJs, /\/verify\/examples\/a2a-receipt\.json/);
assert.match(pageJs, /\/verify\/examples\/mcp-tool-receipt\.json/);
assert.match(pageJs, /\/verify\/examples\/ap2-mandate-approved\.json/);
assert.match(pageJs, /\/verify\/examples\/mandate-declined-out-of-bounds\.json/);
assert.match(pageJs, /botvow-browser\.mjs/);
assert.match(pageJs, /wasm-engine\.mjs/);
assert.match(pageJs, /tamper\.mjs/);
assert.match(html, /id="engine"/);
assert.equal(fs.existsSync(path.join(ROOT, "docs", "verify", "wasm", "botvow.js")), true);
assert.equal(fs.existsSync(path.join(ROOT, "docs", "verify", "wasm", "botvow_bg.wasm")), true);
assert.equal(fs.existsSync(path.join(ROOT, "docs", "verify", "wasm-engine.mjs")), true);
const wasmEngineJs = fs.readFileSync(path.join(ROOT, "docs", "verify", "wasm-engine.mjs"), "utf8");
assert.doesNotMatch(wasmEngineJs, /(?:fetch|import)\s*\(\s*["']https?:\/\//);
assert.match(wasmEngineJs, /botvow_bg\.wasm/);
assert.match(wasmEngineJs, /arrayBuffer/);
assert.match(strings, /'verify\.engineWasm': 'Engine: WASM \(Rust\)'/);
assert.match(strings, /'verify\.engineWasm': 'Motor: WASM \(Rust\)'/);
assert.match(strings, /'verify\.engineWasm': 'Moteur : WASM \(Rust\)'/);
assert.match(pageJs, /flipByte/);
assert.match(pageJs, /playground\.mjs/);
assert.match(pageJs, /tabPlay/);
const playJs = fs.readFileSync(path.join(ROOT, "docs", "verify", "playground.mjs"), "utf8");
assert.doesNotMatch(playJs, /(?:fetch|import)\s*\(\s*["']https?:\/\//);
assert.match(playJs, /botvow-sign-browser\.mjs/);
assert.match(playJs, /botvow verify receipt\.botvow\.json/);
assert.match(playJs, /botvow inspect receipt\.botvow\.json/);
assert.match(strings, /'verify\.tabVerify': 'Verify receipt'/);
assert.match(strings, /'verify\.tabVerify': 'Verificar recibo'/);
assert.match(strings, /'verify\.tabVerify': 'Vérifier un reçu'/);
assert.match(strings, /'verify\.tabPlay': 'Generate & sign receipt'/);
assert.match(strings, /'verify\.tabPlay': 'Gerar e assinar recibo'/);
assert.match(strings, /'verify\.tabPlay': 'Générer et signer un reçu'/);

assert.match(strings, /'verify\.flip': 'Flip 1 byte & re-verify'/);
assert.match(strings, /'verify\.flip': 'Alterar 1 byte e re-verificar'/);
assert.match(strings, /'verify\.coverage': 'Valid through seq \{seq\} \(as of \{ts\}, head \{head\}\)'/);
assert.match(pageJs, /verify\.coverage/);
assert.match(pageJs, /valid_through_seq/);

const kept = [
  "valid-chain.json",
  "tampered-chain.json",
  "mandate-valid.json",
  "mandate-result-valid.json",
  "mandate-over-limit.json",
  "mandate-result-over-limit.json",
];
for (const name of kept) loadExample(name);

const a2a = loadExample("a2a-receipt.json");
const mcp = loadExample("mcp-tool-receipt.json");
const ap2Mandate = loadExample("ap2-mandate-approved.json");
const ap2Result = loadExample("ap2-result-approved.json");
const declinedMandate = loadExample("mandate-declined-out-of-bounds.json");
const declinedResult = loadExample("mandate-result-declined-out-of-bounds.json");

assert.equal(a2a[0].spec, "botvow/0.3");
assert.equal(mcp[0].spec, "botvow/0.3");
assert.equal((await inspectReceipt(a2a)).ok, true, "A2A receipt must verify");
assert.equal((await inspectReceipt(mcp)).ok, true, "MCP receipt must verify");
assert.equal((await inspectReceipt(ap2Mandate)).ok, true, "AP2 mandate chain must verify");
assert.equal((await inspectReceipt(ap2Result)).ok, true, "AP2 approved result chain must verify");
assert.equal((await checkMandate(ap2Mandate, ap2Result)).ok, true, "AP2 approved pair must pass check-mandate");
assert.equal((await inspectReceipt(declinedMandate)).ok, true, "declined mandate chain must still verify");
assert.equal((await inspectReceipt(declinedResult)).ok, true, "declined result chain must still verify");
const declined = await checkMandate(declinedMandate, declinedResult);
assert.equal(declined.ok, false, "AP2 declined out-of-bounds pair must fail check-mandate");
assert.match(declined.errors.join("\n"), /amount_minor 6000 is greater than max_amount_minor 5000/);
assert.equal(declinedResult.find((e) => e.content && e.content.purchase_result).content.purchase_result.status, "declined");

const a2aText = fs.readFileSync(path.join(EXAMPLES, "a2a-receipt.json"), "utf8");
assert.equal((await inspectReceipt(JSON.parse(a2aText))).ok, true);
const flippedA2a = flipJsonText(a2aText);
JSON.parse(flippedA2a.text);
const flippedA2aReport = await inspectReceipt(JSON.parse(flippedA2a.text));
assert.equal(flippedA2aReport.ok, false, "flipping 1 byte of a valid A2A receipt must fail verification");
assert.ok(flippedA2a.field, "tamper note must name the flipped field");

const approvedResultText = fs.readFileSync(path.join(EXAMPLES, "ap2-result-approved.json"), "utf8");
const flippedResult = flipJsonText(approvedResultText);
JSON.parse(flippedResult.text);
assert.equal(flippedResult.field, "purchase_result.amount_minor");
const flippedMandate = await checkMandate(ap2Mandate, JSON.parse(flippedResult.text));
assert.equal(flippedMandate.ok, false, "flipping 1 byte of a valid mandate result must fail check-mandate");
assert.equal((await inspectReceipt(JSON.parse(flippedResult.text))).ok, false, "flipped mandate result must fail cryptographic verification");

for (const name of ["botvow-browser.mjs", "botvow-shared.mjs", "botvow-sign-browser.mjs", "errors.mjs", "errors.json"]) {
  const a = fs.readFileSync(path.join(ROOT, "js", name));
  const b = fs.readFileSync(path.join(ROOT, "docs", "js", name));
  assert.equal(Buffer.compare(a, b), 0, `${name} docs copy differs from js/`);
}

assert.doesNotMatch(html, /<script\b[^>]*\bsrc\s*=\s*["']https?:\/\//i);
console.log("verify page static check OK");
