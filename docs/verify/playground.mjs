// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

// Client-side botvow/0.1 playground for /verify/. No network, no telemetry.
import {
  DEFAULT_PLAYGROUND_PAYLOAD,
  canonicalPayloadText,
  createPlaygroundReceipt,
  generateEphemeralParty,
  payloadSha256,
} from "/js/botvow-sign-browser.mjs?v=20261229d";
import { inspectReceipt } from "/js/botvow-browser.mjs?v=20261229d";
import { loadWasmEngine } from "/verify/wasm-engine.mjs";
import { flipJsonText } from "/verify/tamper.mjs";

const $ = (id) => document.getElementById(id);

let L = null;
let parties = null;
let signedSnapshot = null;
let lastReport = null;
let lastFlip = null;
let lastEstado = null;

function setPlayEstado(text, kind, key = null) {
  lastEstado = key ? { key, kind } : { text, kind };
  const el = $("playEstado");
  el.textContent = key ? L.tr(key) : text;
  el.className = "estado" + (kind ? " " + kind : "");
}

function parsePayload() {
  const raw = String($("playPayload").value || "").trim();
  if (!raw) throw new Error(L.tr("verify.playEmpty"));
  let value;
  try {
    value = JSON.parse(raw);
  } catch {
    throw new Error(L.tr("verify.jsonInvalido"));
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(L.tr("verify.playNeedObject"));
  }
  return value;
}

function clearSignedView() {
  $("playCanon").value = "";
  $("playDigest").value = "";
  $("playReceipt").value = "";
  $("playReport").replaceChildren();
  $("playFlipNote").hidden = true;
  signedSnapshot = null;
  lastReport = null;
  lastFlip = null;
}

function refreshJsonStatus() {
  const el = $("playJsonStatus");
  try {
    parsePayload();
    el.textContent = L.tr("verify.playJsonOk");
    el.className = "small mute ok";
    $("playSign").disabled = false;
    if (!lastReport && lastEstado && lastEstado.key === "verify.jsonInvalido") {
      setPlayEstado("", "");
    }
    return true;
  } catch (err) {
    el.textContent = String(err && err.message || err);
    el.className = "small mute bad";
    $("playSign").disabled = true;
    clearSignedView();
    setPlayEstado("", "bad", "verify.jsonInvalido");
    return false;
  }
}

function paintReport(report) {
  const box = $("playReport");
  box.replaceChildren();
  if (!report) return;
  const badge = document.createElement("p");
  const span = document.createElement("span");
  span.className = "badge " + (report.ok ? "pass" : "fail");
  span.textContent = report.ok ? "PASS" : "FAIL";
  badge.append(span);
  box.append(badge);
  if (report.errors && report.errors.length) {
    const ul = document.createElement("ul");
    ul.className = "errors";
    for (const err of report.errors) {
      const li = document.createElement("li");
      li.textContent = err;
      ul.append(li);
    }
    box.append(ul);
  }
}

function refreshLiveCopy() {
  if (parties) {
    $("playKeys").textContent = L.tr("verify.playKeys", {
      a: parties[0].kid,
      b: parties[1].kid,
      backend: parties[0].backend,
    });
  }
  const payloadOk = refreshJsonStatus();
  if (!payloadOk) return;
  if (lastFlip) {
    $("playFlipNote").hidden = false;
    $("playFlipNote").textContent = L.tr("verify.flipNote", lastFlip);
  }
  if (lastReport) {
    paintReport(lastReport);
    setPlayEstado("", lastReport.ok ? "ok" : "bad", lastReport.ok ? "verify.ok" : "verify.falhou");
  } else if (lastEstado && lastEstado.key) {
    setPlayEstado("", lastEstado.kind, lastEstado.key);
  } else {
    setPlayEstado("", "");
  }
}

async function ensureParties() {
  if (parties) return parties;
  parties = [
    await generateEphemeralParty("Buyer Demo Bot (fictional)"),
    await generateEphemeralParty("Seller Demo Bot (fictional)"),
  ];
  $("playKeys").textContent = L.tr("verify.playKeys", {
    a: parties[0].kid,
    b: parties[1].kid,
    backend: parties[0].backend,
  });
  return parties;
}

async function renderLive(receipt) {
  const inspectReport = await inspectReceipt(receipt);
  let report = inspectReport;
  try {
    const engine = await loadWasmEngine();
    const wasmReport = engine.verify(JSON.stringify(receipt));
    report = {
      ...inspectReport,
      ok: wasmReport.ok,
      errors: wasmReport.errors || [],
      spec: wasmReport.spec || inspectReport.spec,
      head: wasmReport.head || inspectReport.head,
      head_hash: wasmReport.head_hash || inspectReport.head_hash,
    };
  } catch {
    report = inspectReport;
  }
  lastReport = report;
  paintReport(report);
  setPlayEstado("", report.ok ? "ok" : "bad", report.ok ? "verify.ok" : "verify.falhou");
  return report;
}

async function signLocal() {
  if (!refreshJsonStatus()) {
    setPlayEstado("", "bad", "verify.jsonInvalido");
    return;
  }
  try {
    const payload = parsePayload();
    const keys = await ensureParties();
    const tool = typeof payload.tool === "string" ? payload.tool : "call";
    const signed = await createPlaygroundReceipt({
      parties: keys,
      payload,
      summary: `Playground Demo Bot recorded tool ${tool}.`,
      purpose: "mcp-tool",
    });
    $("playCanon").value = signed.canonical;
    $("playDigest").value = signed.payload_sha256;
    const text = JSON.stringify(signed.receipt, null, 2) + "\n";
    $("playReceipt").value = text;
    signedSnapshot = text;
    $("playFlipNote").hidden = true;
    lastFlip = null;
    await renderLive(signed.receipt);
  } catch (err) {
    setPlayEstado(String(err && err.message || err), "bad");
  }
}

async function regenerateKeys() {
  parties = null;
  await ensureParties();
  if ($("playReceipt").value.trim()) await signLocal();
}

async function liveFromEditor() {
  const raw = $("playReceipt").value;
  if (!raw.trim()) return;
  try {
    const receipt = JSON.parse(raw);
    await renderLive(receipt);
  } catch {
    setPlayEstado("", "bad", "verify.jsonInvalido");
  }
}

async function tamperReceipt() {
  try {
    if (!$("playReceipt").value.trim()) await signLocal();
    const flipped = flipJsonText($("playReceipt").value);
    $("playReceipt").value = flipped.text;
    lastFlip = {
      seq: flipped.seq,
      field: flipped.field,
      from: flipped.from,
      to: flipped.to,
    };
    $("playFlipNote").hidden = false;
    $("playFlipNote").textContent = L.tr("verify.flipNote", lastFlip);
    await liveFromEditor();
  } catch (err) {
    setPlayEstado(String(err && err.message || err), "bad");
  }
}

async function restoreAndResign() {
  $("playFlipNote").hidden = true;
  lastFlip = null;
  if (signedSnapshot) {
    $("playReceipt").value = signedSnapshot;
    await liveFromEditor();
    return;
  }
  await signLocal();
}

function downloadReceipt() {
  const text = $("playReceipt").value;
  if (!text.trim()) {
    setPlayEstado("", "bad", "verify.playNeedReceipt");
    return;
  }
  const blob = new Blob([text], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "receipt.botvow.json";
  a.click();
  URL.revokeObjectURL(url);
}

async function copyCli() {
  const text = "botvow verify receipt.botvow.json\nbotvow inspect receipt.botvow.json\n";
  try {
    await navigator.clipboard.writeText(text);
    setPlayEstado("", "ok", "verify.playCopied");
  } catch {
    setPlayEstado(L.tr("verify.playCopyCli") + ": " + text.trim(), "");
  }
}

export async function initPlayground(lang) {
  L = lang;
  if (!$("playPayload").value.trim()) {
    $("playPayload").value = JSON.stringify(DEFAULT_PLAYGROUND_PAYLOAD, null, 2);
  }
  refreshJsonStatus();
  await ensureParties();
  try {
    const payload = parsePayload();
    $("playCanon").value = canonicalPayloadText(payload);
    $("playDigest").value = await payloadSha256(payload);
  } catch { /* status already shown */ }
}

export function bindPlayground() {
  $("playPayload").addEventListener("input", () => {
    if (!refreshJsonStatus()) return;
    try {
      const payload = parsePayload();
      $("playCanon").value = canonicalPayloadText(payload);
      payloadSha256(payload).then((hex) => { $("playDigest").value = hex; }).catch(() => {});
    } catch { /* invalid JSON */ }
  });
  document.querySelectorAll(".langs a[data-lang]").forEach((a) => {
    a.addEventListener("click", () => {
      queueMicrotask(() => refreshLiveCopy());
    });
  });
  $("playSign").addEventListener("click", () => signLocal());
  $("playRegen").addEventListener("click", () => regenerateKeys());
  $("playTamper").addEventListener("click", () => tamperReceipt());
  $("playRestore").addEventListener("click", () => restoreAndResign());
  $("playDownload").addEventListener("click", () => downloadReceipt());
  $("playCopyCli").addEventListener("click", () => copyCli());
  $("playReceipt").addEventListener("input", () => liveFromEditor());
}
