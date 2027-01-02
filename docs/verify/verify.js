// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

// Offline /verify page. Same-origin examples only. No uploads, no third-party scripts.
import { initLang } from "/js/i18n.js?v=20270101e";
import { STRINGS } from "/js/strings.js?v=20270101e";
import { checkMandate, inspectReceipt, webCryptoSupport } from "/js/botvow-browser.mjs";
import { renderErrorList } from "/js/error-ui.mjs";
import { flipJsonText } from "/verify/tamper.mjs";
import { bindPlayground, initPlayground } from "/verify/playground.mjs?v=20261229d";
import { loadWasmEngine } from "/verify/wasm-engine.mjs";

const L = initLang({ storageKey: "botvow-lang", origin: "https://botvow.org", path: "/verify/", strings: STRINGS });
const $ = (id) => document.getElementById(id);
const EXAMPLES = {
  a2a: { mode: "receipt", files: ["/verify/examples/a2a-receipt.json"] },
  mcp: { mode: "receipt", files: ["/verify/examples/mcp-tool-receipt.json"] },
  "ap2-ok": { mode: "mandate", files: ["/verify/examples/ap2-mandate-approved.json", "/verify/examples/ap2-result-approved.json"] },
  "ap2-declined": { mode: "mandate", files: ["/verify/examples/mandate-declined-out-of-bounds.json", "/verify/examples/mandate-result-declined-out-of-bounds.json"] },
};

let mode = "receipt";
let snapshot = null;
let wasmEngine = null;

function setEngine(name) {
  const el = $("engine");
  if (!el) return;
  el.hidden = false;
  el.textContent = name === "wasm" ? L.tr("verify.engineWasm") : L.tr("verify.engineJs");
}

function mergeWasmReceipt(wasmReport, inspectReport) {
  return {
    ...inspectReport,
    ok: wasmReport.ok,
    errors: wasmReport.errors || [],
    spec: wasmReport.spec || inspectReport.spec,
    head: wasmReport.head || inspectReport.head,
    head_hash: wasmReport.head_hash || inspectReport.head_hash,
    valid_through_seq: wasmReport.valid_through_seq ?? inspectReport.valid_through_seq,
    as_of_ts: wasmReport.as_of_ts || inspectReport.as_of_ts,
    revocations: wasmReport.revocations || inspectReport.revocations,
    refs: wasmReport.refs || inspectReport.refs,
  };
}

function setMode(next) {
  mode = next;
  $("modeReceipt").setAttribute("aria-pressed", next === "receipt" ? "true" : "false");
  $("modeMandate").setAttribute("aria-pressed", next === "mandate" ? "true" : "false");
  $("receiptFields").hidden = next !== "receipt";
  $("mandateFields").hidden = next !== "mandate";
  $("resultado").hidden = true;
  $("report").replaceChildren();
  setEstado("", "");
}

function setEstado(text, kind) {
  const el = $("estado");
  el.textContent = text;
  el.className = "estado" + (kind ? " " + kind : "");
}

function revealStatus() {
  const el = $("estado");
  if (!el) return;
  el.setAttribute("tabindex", "-1");
  el.setAttribute("role", "status");
  el.setAttribute("aria-live", "polite");
  const reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  el.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "center" });
  try { el.focus({ preventScroll: true }); } catch { el.focus(); }
}

function hideFlipUi() {
  $("flipNote").hidden = true;
  $("flipNote").textContent = "";
  $("restoreByte").hidden = true;
}

function currentTexts() {
  return {
    mode,
    receipt: $("receiptJson").value,
    mandate: $("mandateJson").value,
    result: $("resultJson").value,
  };
}

function applyTexts(texts) {
  setMode(texts.mode);
  $("receiptJson").value = texts.receipt || "";
  $("mandateJson").value = texts.mandate || "";
  $("resultJson").value = texts.result || "";
}

function parseJson(text, emptyKey) {
  const raw = String(text || "").trim();
  if (!raw) throw new Error(L.tr(emptyKey));
  try {
    return JSON.parse(raw);
  } catch {
    throw new Error(L.tr("verify.jsonInvalido"));
  }
}

async function readFile(input) {
  const file = input.files && input.files[0];
  if (!file) return null;
  return file.text();
}

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else node.setAttribute(k, v);
  }
  for (const child of children) node.append(child);
  return node;
}

function kv(rows) {
  const dl = el("dl", { class: "kv" });
  for (const [k, v] of rows) {
    dl.append(el("dt", { text: k }), el("dd", { text: v == null || v === "" ? "—" : String(v) }));
  }
  return dl;
}

function sigText(sigs) {
  if (!sigs.length) return "—";
  return sigs.map((s) => `${s.alg} ${s.kid}: ${s.ok ? "OK" : "FAIL"}`).join("; ");
}

function renderReceipt(report, title) {
  const box = el("div");
  if (title) box.append(el("h3", { text: title }));
  box.append(el("p", {}, [
    el("span", { class: "badge " + (report.ok ? "pass" : "fail"), text: report.ok ? "PASS" : "FAIL" }),
  ]));
  box.append(kv([
    [L.tr("verify.spec"), report.spec],
    [L.tr("verify.chain"), report.chain_id],
    [L.tr("verify.head"), report.head],
  ]));
  if (report.ok && report.valid_through_seq != null && report.as_of_ts && report.head_hash) {
    const short = String(report.head_hash).slice(0, 8);
    box.append(el("p", {
      class: "coverage",
      text: L.tr("verify.coverage", { seq: report.valid_through_seq, ts: report.as_of_ts, head: short }),
    }));
  }
  if (report.errors && report.errors.length) {
    box.append(renderErrorList(report.errors, L));
  }
  if (report.parties && report.parties.length) {
    box.append(el("h3", { text: L.tr("verify.parties") }));
    const table = el("table", { class: "report-table" });
    table.append(el("thead", {}, [el("tr", {}, [
      el("th", { text: L.tr("verify.kid") }),
      el("th", { text: L.tr("verify.name") }),
      el("th", { text: "Ed25519" }),
      el("th", { text: "ML-DSA-87" }),
    ])]));
    const tb = el("tbody");
    for (const p of report.parties) {
      tb.append(el("tr", {}, [
        el("td", { text: p.kid || "—" }),
        el("td", { text: p.name || "—" }),
        el("td", { text: p.ed25519 || "—" }),
        el("td", { text: p.mldsa87 || "—" }),
      ]));
    }
    table.append(tb);
    box.append(el("div", { class: "table-scroll" }, [table]));
  }
  if (report.entries && report.entries.length) {
    box.append(el("h3", { text: L.tr("verify.entries") }));
    const table = el("table", { class: "report-table" });
    table.append(el("thead", {}, [el("tr", {}, [
      el("th", { text: "#" }),
      el("th", { text: L.tr("verify.type") }),
      el("th", { text: L.tr("verify.hash") }),
      el("th", { text: L.tr("verify.prev") }),
      el("th", { text: L.tr("verify.sigs") }),
    ])]));
    const tb = el("tbody");
    for (const e of report.entries) {
      tb.append(el("tr", {}, [
        el("td", { text: String(e.seq) }),
        el("td", { text: e.type || "—" }),
        el("td", { class: e.hash_ok ? "ok" : "bad", text: e.hash_ok ? "OK" : "FAIL" }),
        el("td", { class: e.prev_ok ? "ok" : "bad", text: e.prev_ok ? "OK" : "FAIL" }),
        el("td", { text: sigText(e.signatures || []) }),
      ]));
    }
    table.append(tb);
    box.append(el("div", { class: "table-scroll" }, [table]));
  }
  if (report.revocations && report.revocations.length) {
    box.append(el("h3", { text: L.tr("verify.revs") }));
    const ul = el("ul", { class: "errors" });
    for (const r of report.revocations) ul.append(el("li", { text: `${r.seq}: ${r.kid}` }));
    box.append(ul);
  }
  return box;
}

function renderMandate(checked, mandateReport, resultReport) {
  const box = el("div");
  box.append(el("p", {}, [
    el("span", { class: "badge " + (checked.ok ? "pass" : "fail"), text: checked.ok ? "PASS" : "FAIL" }),
  ]));
  if (checked.errors && checked.errors.length) {
    box.append(renderErrorList(checked.errors, L));
  }
  const details = checked.mandate || { mandates: [], results: [] };
  if (details.mandates.length || details.results.length) {
    box.append(el("h3", { text: L.tr("verify.mandateDetails") }));
    for (const m of details.mandates) {
      box.append(kv([
        [L.tr("verify.mandateId"), m.id],
        [L.tr("verify.cap"), m.max_amount_minor],
        [L.tr("verify.currency"), m.currency],
        [L.tr("verify.merchant"), (m.merchants || []).join(", ")],
        [L.tr("verify.mcc"), (m.mccs || []).join(", ")],
        [L.tr("verify.window"), `${m.not_before || "—"} → ${m.expires || "—"}`],
      ]));
    }
    for (const r of details.results) {
      box.append(kv([
        [L.tr("verify.amount"), r.amount_minor],
        [L.tr("verify.currency"), r.currency],
        [L.tr("verify.merchant"), r.merchant],
        [L.tr("verify.mcc"), r.mcc],
        [L.tr("verify.purchased"), r.purchased_at],
        [L.tr("verify.hashLink"), r.mandate_entry_hash],
      ]));
    }
  }
  if (mandateReport) box.append(renderReceipt(mandateReport, L.tr("verify.mandateChain")));
  if (resultReport) box.append(renderReceipt(resultReport, L.tr("verify.resultChain")));
  return box;
}

async function runVerify() {
  $("resultado").hidden = true;
  $("report").replaceChildren();
  try {
    if (mode === "receipt") {
      const receiptText = $("receiptJson").value;
      const receipt = parseJson(receiptText, "verify.erroVazio");
      let report;
      if (wasmEngine) {
        try {
          const wasmReport = wasmEngine.verify(receiptText);
          report = mergeWasmReceipt(wasmReport, await inspectReceipt(receipt));
          setEngine("wasm");
        } catch {
          wasmEngine = null;
          setEngine("js");
          report = await inspectReceipt(receipt);
        }
      } else {
        report = await inspectReceipt(receipt);
        setEngine("js");
      }
      $("report").append(renderReceipt(report));
      setEstado(report.ok ? L.tr("verify.ok") : L.tr("verify.falhou"), report.ok ? "ok" : "bad");
    } else {
      const mandateText = $("mandateJson").value;
      const mandate = parseJson(mandateText, "verify.erroMandato");
      const resultText = $("resultJson").value.trim();
      const result = resultText ? parseJson(resultText, "verify.erroResultado") : undefined;
      let checked;
      if (wasmEngine) {
        try {
          checked = wasmEngine.checkMandate(mandateText, resultText);
          setEngine("wasm");
        } catch {
          wasmEngine = null;
          setEngine("js");
          checked = await checkMandate(mandate, result);
        }
      } else {
        checked = await checkMandate(mandate, result);
        setEngine("js");
      }
      const mandateReport = wasmEngine
        ? mergeWasmReceipt(wasmEngine.verify(mandateText), await inspectReceipt(mandate))
        : await inspectReceipt(mandate);
      const resultReport = result
        ? (wasmEngine
          ? mergeWasmReceipt(wasmEngine.verify(resultText), await inspectReceipt(result))
          : await inspectReceipt(result))
        : null;
      $("report").append(renderMandate(checked, mandateReport, resultReport));
      setEstado(checked.ok ? L.tr("verify.mandateOk") : L.tr("verify.mandateFail"), checked.ok ? "ok" : "bad");
    }
    $("resultado").hidden = false;
    revealStatus();
  } catch (err) {
    setEstado(String(err && err.message || err), "bad");
    revealStatus();
  }
}

async function fetchExample(id) {
  const spec = EXAMPLES[id];
  if (!spec) throw new Error(L.tr("verify.exemploErro"));
  const texts = [];
  for (const path of spec.files) {
    const res = await fetch(path);
    if (!res.ok) throw new Error(L.tr("verify.exemploErro"));
    texts.push(await res.text());
  }
  return { spec, texts };
}

async function loadExample(id) {
  setEstado(L.tr("verify.aCarregar"), "");
  hideFlipUi();
  snapshot = null;
  try {
    const { spec, texts } = await fetchExample(id);
    setMode(spec.mode);
    if (spec.mode === "receipt") {
      $("receiptJson").value = texts[0];
    } else {
      $("mandateJson").value = texts[0];
      $("resultJson").value = texts[1] || "";
    }
    await runVerify();
  } catch (err) {
    setEstado(String(err && err.message || err), "bad");
    revealStatus();
  }
}

function activeJsonEmpty() {
  if (mode === "receipt") return !$("receiptJson").value.trim();
  return !$("mandateJson").value.trim();
}

async function flipAndVerify() {
  try {
    if (activeJsonEmpty()) {
      const { spec, texts } = await fetchExample("a2a");
      setMode(spec.mode);
      $("receiptJson").value = texts[0];
    }
    snapshot = currentTexts();
    let flipped;
    if (mode === "receipt") {
      flipped = flipJsonText($("receiptJson").value);
      $("receiptJson").value = flipped.text;
    } else if ($("resultJson").value.trim()) {
      flipped = flipJsonText($("resultJson").value);
      $("resultJson").value = flipped.text;
    } else {
      flipped = flipJsonText($("mandateJson").value);
      $("mandateJson").value = flipped.text;
    }
    $("flipNote").hidden = false;
    $("flipNote").textContent = L.tr("verify.flipNote", {
      seq: flipped.seq,
      field: flipped.field,
      from: flipped.from,
      to: flipped.to,
    });
    $("restoreByte").hidden = false;
    await runVerify();
  } catch (err) {
    setEstado(String(err && err.message || err), "bad");
    revealStatus();
  }
}

async function restoreAndVerify() {
  if (!snapshot) return;
  applyTexts(snapshot);
  hideFlipUi();
  snapshot = null;
  await runVerify();
}

function setPageTab(next) {
  const verifyOn = next !== "play";
  $("tabVerify").setAttribute("aria-selected", verifyOn ? "true" : "false");
  $("tabVerify").setAttribute("aria-pressed", verifyOn ? "true" : "false");
  $("tabPlay").setAttribute("aria-selected", verifyOn ? "false" : "true");
  $("tabPlay").setAttribute("aria-pressed", verifyOn ? "false" : "true");
  $("verifyPane").hidden = !verifyOn;
  $("playPane").hidden = verifyOn;
}

$("tabVerify").addEventListener("click", () => setPageTab("verify"));
$("tabPlay").addEventListener("click", () => setPageTab("play"));
$("modeReceipt").addEventListener("click", () => { hideFlipUi(); snapshot = null; setMode("receipt"); });
$("modeMandate").addEventListener("click", () => { hideFlipUi(); snapshot = null; setMode("mandate"); });
$("verificar").addEventListener("click", () => runVerify());
$("flipByte").addEventListener("click", () => flipAndVerify());
$("restoreByte").addEventListener("click", () => restoreAndVerify());
$("receiptFile").addEventListener("change", async () => {
  const text = await readFile($("receiptFile"));
  if (text != null) $("receiptJson").value = text;
});
$("mandateFile").addEventListener("change", async () => {
  const text = await readFile($("mandateFile"));
  if (text != null) $("mandateJson").value = text;
});
$("resultFile").addEventListener("change", async () => {
  const text = await readFile($("resultFile"));
  if (text != null) $("resultJson").value = text;
});
document.querySelectorAll("[data-example]").forEach((btn) => {
  btn.addEventListener("click", () => loadExample(btn.dataset.example));
});
document.querySelectorAll(".langs a[data-lang]").forEach((a) => {
  a.addEventListener("click", () => {
    setTimeout(() => {
      if (!$("resultado").hidden) runVerify();
    }, 0);
  });
});

bindPlayground();
await initPlayground(L);

try {
  wasmEngine = await loadWasmEngine();
  setEngine("wasm");
} catch {
  wasmEngine = null;
  setEngine("js");
}

const support = await webCryptoSupport();
if (!support.sha256 && !support.ed25519) {
  $("semEd").hidden = false;
}
