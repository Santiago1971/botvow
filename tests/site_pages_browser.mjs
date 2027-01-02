#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Headless check of docs/, docs/verify/, docs/dev/, docs/spec/, docs/schemas/,
 * docs/overview.html and docs/ed25519.html: PT/EN/FR at 1366x800 and 390x844.
 * Serves docs/ with python -m http.server and drives the runner Chrome over
 * the DevTools protocol.
 * Run from the repo root: node tests/site_pages_browser.mjs
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { STRINGS } from "../docs/js/strings.js";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const DOCS = path.join(ROOT, "docs");
const LANGS = ["pt", "en", "fr"];
const VIEWPORTS = [
  { width: 1366, height: 800 },
  { width: 390, height: 844 },
];
const NEXT_LANG = { pt: "en", en: "fr", fr: "pt" };
const VERIFY_EXAMPLES = [
  { id: "a2a", ok: true, status: "verify.ok" },
  { id: "mcp", ok: true, status: "verify.ok" },
  { id: "ap2-ok", ok: true, status: "verify.mandateOk" },
  { id: "ap2-declined", ok: false, status: "verify.mandateFail", codes: ["BV-MANDATE-OVER-LIMIT"] },
];
const RECEIPT_FILES = [
  { file: path.join(DOCS, "verify", "examples", "valid-chain.json"), ok: true, status: "verify.ok" },
  { file: path.join(DOCS, "verify", "examples", "tampered-chain.json"), ok: false, status: "verify.falhou", codes: ["BV-ENTRY-HASH"] },
  { file: path.join(DOCS, "examples", "receipt-demo.json"), ok: true, status: "verify.ok" },
  { file: path.join(DOCS, "examples", "receipt-demo-v02.json"), ok: true, status: "verify.ok" },
  { file: path.join(DOCS, "examples", "receipt-demo-v03.json"), ok: true, status: "verify.ok" },
];
const QS_TABS = ["tab-python", "tab-go", "tab-rust", "tab-node", "tab-action"];
const VERIFIERS = ["Python", "Node", "Go", "Rust", "WASM"];

function fail(message) {
  throw new Error(message);
}

function findChrome() {
  const candidates = [
    process.env.CHROME_PATH,
    process.env.GOOGLE_CHROME_BIN,
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/opt/google/chrome/chrome",
  ].filter(Boolean);
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  fail("Chrome is not installed (looked for google-chrome / chromium)");
}

function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close((err) => (err ? reject(err) : resolve(port)));
    });
    server.on("error", reject);
  });
}

function waitFor(check, timeoutMs, label) {
  const start = Date.now();
  return new Promise((resolve, reject) => {
    const tick = async () => {
      try {
        const value = await check();
        if (value) {
          resolve(value);
          return;
        }
      } catch {
        /* retry until timeout */
      }
      if (Date.now() - start > timeoutMs) {
        reject(new Error("timed out waiting for " + label));
        return;
      }
      setTimeout(tick, 100);
    };
    tick();
  });
}

function tr(lang, key) {
  const raw = STRINGS[lang]?.[key];
  if (!raw) fail(`missing string ${lang}.${key}`);
  return String(raw);
}

class Cdp {
  constructor(ws) {
    this.ws = ws;
    this.id = 0;
    this.pending = new Map();
    this.consoleErrors = [];
    this.httpErrors = [];
    this.origin = "";
    this.ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(JSON.stringify(msg.error)));
        else resolve(msg.result);
        return;
      }
      if (msg.method === "Runtime.consoleAPICalled" && msg.params?.type === "error") {
        const text = (msg.params.args || []).map((arg) => arg.value ?? arg.description ?? "").join(" ");
        this.consoleErrors.push(text || "console.error");
      }
      if (msg.method === "Runtime.exceptionThrown") {
        const detail = msg.params?.exceptionDetails;
        this.consoleErrors.push(detail?.exception?.description || detail?.text || "uncaught exception");
      }
      if (msg.method === "Network.responseReceived") {
        const response = msg.params?.response;
        const url = response?.url || "";
        if (this.origin && url.startsWith(this.origin) && response.status >= 400) {
          this.httpErrors.push(`${response.status} ${url}`);
        }
      }
    });
  }

  send(method, params = {}) {
    const id = ++this.id;
    this.ws.send(JSON.stringify({ id, method, params }));
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id);
          reject(new Error("CDP timeout " + method));
        }
      }, 30000);
    });
  }

  async evaluate(expression) {
    const result = await this.send("Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise: true,
    });
    if (result.exceptionDetails) {
      fail(result.exceptionDetails.text + " " + (result.exceptionDetails.exception?.description || ""));
    }
    return result.result?.value;
  }

  resetPageErrors() {
    this.consoleErrors = [];
    this.httpErrors = [];
  }

  assertClean(label) {
    if (this.consoleErrors.length) fail(`${label}: console errors: ${this.consoleErrors.join(" | ")}`);
    if (this.httpErrors.length) fail(`${label}: HTTP errors: ${this.httpErrors.join(" | ")}`);
  }
}

async function connectPage(debugPort) {
  const list = await waitFor(async () => {
    const res = await fetch(`http://127.0.0.1:${debugPort}/json/list`);
    if (!res.ok) return null;
    const pages = await res.json();
    return pages.find((page) => page.type === "page" && page.webSocketDebuggerUrl);
  }, 15000, "Chrome page target");
  const ws = new WebSocket(list.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve);
    ws.addEventListener("error", reject);
  });
  const cdp = new Cdp(ws);
  await cdp.send("Runtime.enable");
  await cdp.send("Page.enable");
  await cdp.send("Network.enable");
  await cdp.send("DOM.enable");
  return { cdp, ws };
}

async function setViewport(cdp, viewport) {
  // mobile:true mis-reports innerWidth in this headless Chrome, so keep
  // mobile:false and set the CSS viewport the layout actually uses.
  await cdp.send("Emulation.setDeviceMetricsOverride", {
    width: viewport.width,
    height: viewport.height,
    deviceScaleFactor: 1,
    mobile: false,
  });
}

async function navigate(cdp, url) {
  cdp.resetPageErrors();
  await cdp.send("Page.navigate", { url });
  await waitFor(async () => cdp.evaluate("document.readyState === 'complete'"), 15000, "load " + url);
}

async function assertViewport(cdp, viewport, label) {
  const size = await cdp.evaluate("({ w: window.innerWidth, h: window.innerHeight })");
  if (size.w !== viewport.width || size.h !== viewport.height) {
    fail(`${label}: expected ${viewport.width}x${viewport.height} viewport, got ${size.w}x${size.h}`);
  }
}

async function statusBox(cdp, id) {
  return cdp.evaluate(`(() => {
    const el = document.getElementById(${JSON.stringify(id)});
    const rect = el.getBoundingClientRect();
    return {
      className: el.className,
      text: el.textContent,
      hidden: el.hidden,
      top: rect.top,
      bottom: rect.bottom,
      height: rect.height,
      innerHeight: window.innerHeight,
      innerWidth: window.innerWidth,
      scrollY: window.scrollY,
      inView: rect.height > 0 && rect.top >= 0 && rect.bottom <= window.innerHeight,
      codes: [...document.querySelectorAll('.error-code')].map((node) => node.textContent),
    };
  })()`);
}

async function waitStatusInView(cdp, id, label) {
  try {
    return await waitFor(async () => {
      const state = await statusBox(cdp, id);
      return state.inView ? state : null;
    }, 5000, label + " in viewport");
  } catch (err) {
    const state = await statusBox(cdp, id);
    fail(`${err.message}: ${JSON.stringify(state)}`);
  }
}

async function setFileInput(cdp, selector, filePath) {
  const { root } = await cdp.send("DOM.getDocument", { depth: 0 });
  const { nodeId } = await cdp.send("DOM.querySelector", { nodeId: root.nodeId, selector });
  if (!nodeId) fail("missing file input " + selector);
  await cdp.send("DOM.setFileInputFiles", { nodeId, files: [filePath] });
}

async function waitEngine(cdp, lang, label) {
  const wasm = tr(lang, "verify.engineWasm");
  const js = tr(lang, "verify.engineJs");
  const engine = await waitFor(async () => {
    const state = await cdp.evaluate(`(() => {
      const el = document.getElementById('engine');
      return el && !el.hidden ? el.textContent : '';
    })()`);
    return state || null;
  }, 20000, label + " engine label");
  if (engine !== wasm && engine !== js) {
    fail(`${label}: engine label ${JSON.stringify(engine)} is neither WASM nor the JS fallback`);
  }
  return engine;
}

async function assertVerifyResult(cdp, lang, expect, label) {
  const wanted = tr(lang, expect.status);
  const verified = await waitFor(async () => {
    const state = await statusBox(cdp, "estado");
    if (state.className.includes(expect.ok ? "ok" : "bad") && state.text === wanted) return state;
    if (state.className.includes(expect.ok ? "bad" : "ok") && state.text) {
      fail(`${label} unexpected status: ${state.text}`);
    }
    return null;
  }, 30000, label + " status");
  const visible = await waitStatusInView(cdp, "estado", label);
  if (expect.ok) {
    if (visible.codes.length) fail(`${label}: VALID result listed BV codes ${visible.codes.join(", ")}`);
  } else {
    for (const code of expect.codes || []) {
      if (!visible.codes.some((item) => item.includes(code))) {
        fail(`${label}: missing ${code} in ${JSON.stringify(visible.codes)}`);
      }
    }
  }
  return verified;
}

async function testHome(cdp, origin, lang, viewport) {
  const label = `home ${lang} ${viewport.width}x${viewport.height}`;
  await navigate(cdp, `${origin}/?lang=${lang}`);
  await waitFor(async () => {
    const text = await cdp.evaluate("document.getElementById('demoEstado')?.textContent || ''");
    return text === tr(lang, "demo.ok");
  }, 20000, label + " demo VERIFY OK");
  await assertViewport(cdp, viewport, label);

  const hero = await cdp.evaluate(`(() => {
    const tryBtn = document.querySelector('a[data-i18n="hero.cta.try"]');
    const github = document.querySelector('a[data-i18n="hero.cta.github"]');
    const pill = document.getElementById('demoPill');
    return {
      tryText: tryBtn && tryBtn.textContent,
      tryHref: tryBtn && tryBtn.getAttribute('href'),
      githubText: github && github.textContent,
      githubTarget: github && github.getAttribute('target'),
      githubRel: github && github.getAttribute('rel'),
      h1: document.querySelector('h1') && document.querySelector('h1').textContent,
      pill: pill && pill.textContent,
      pillHidden: pill && pill.hidden,
      demo: document.getElementById('demoEstado').textContent,
    };
  })()`);
  if (hero.tryText !== tr(lang, "hero.cta.try")) fail(`${label}: try button text ${JSON.stringify(hero.tryText)}`);
  if (hero.tryHref !== "#quickstart") fail(`${label}: try button href ${hero.tryHref}`);
  if (hero.githubText !== tr(lang, "hero.cta.github")) fail(`${label}: GitHub button text ${JSON.stringify(hero.githubText)}`);
  if (hero.githubTarget !== "_blank") fail(`${label}: GitHub target ${hero.githubTarget}`);
  if (hero.githubRel !== "noopener noreferrer") fail(`${label}: GitHub rel ${hero.githubRel}`);
  if (hero.h1 !== tr(lang, "hero.h1")) fail(`${label}: h1 ${JSON.stringify(hero.h1)}`);
  if (hero.pillHidden || hero.pill !== "VERIFY OK") fail(`${label}: demo pill ${JSON.stringify(hero)}`);
  if (hero.demo !== tr(lang, "demo.ok")) fail(`${label}: demo status ${JSON.stringify(hero.demo)}`);

  await cdp.evaluate("window.scrollTo(0, 0)");
  await cdp.evaluate(`document.querySelector('a[data-i18n="hero.cta.try"]').click()`);
  const quickstart = await waitFor(async () => {
    return cdp.evaluate(`(() => {
      const el = document.getElementById('quickstart');
      const rect = el.getBoundingClientRect();
      const visible = rect.height > 0 && rect.top < window.innerHeight && rect.bottom > 0;
      return visible ? { hash: location.hash, top: rect.top, bottom: rect.bottom } : null;
    })()`);
  }, 5000, label + " #quickstart visible");
  if (quickstart.hash !== "#quickstart") fail(`${label}: hash ${quickstart.hash}`);

  const other = NEXT_LANG[lang];
  await cdp.evaluate(`document.querySelector('.langs a[data-lang="${other}"]').click()`);
  await waitFor(async () => {
    const state = await cdp.evaluate(`({
      h1: document.querySelector('h1').textContent,
      demo: document.getElementById('demoEstado').textContent,
    })`);
    return state.h1 === tr(other, "hero.h1") && state.demo === tr(other, "demo.ok");
  }, 5000, label + " switch to " + other);
  const switched = await cdp.evaluate(`({
    tryText: document.querySelector('a[data-i18n="hero.cta.try"]').textContent,
    demo: document.getElementById('demoEstado').textContent,
    lang: document.documentElement.lang,
  })`);
  if (switched.tryText !== tr(other, "hero.cta.try")) fail(`${label}: after switch try ${JSON.stringify(switched.tryText)}`);
  if (switched.demo !== tr(other, "demo.ok")) fail(`${label}: after switch demo ${JSON.stringify(switched.demo)}`);

  await cdp.evaluate(`document.querySelector('.langs a[data-lang="${lang}"]').click()`);
  await waitFor(async () => {
    const state = await cdp.evaluate(`({
      h1: document.querySelector('h1').textContent,
      demo: document.getElementById('demoEstado').textContent,
    })`);
    return state.h1 === tr(lang, "hero.h1") && state.demo === tr(lang, "demo.ok");
  }, 5000, label + " switch back to " + lang);
  const back = await cdp.evaluate(`({
    tryText: document.querySelector('a[data-i18n="hero.cta.try"]').textContent,
    demo: document.getElementById('demoEstado').textContent,
    githubRel: document.querySelector('a[data-i18n="hero.cta.github"]').getAttribute('rel'),
  })`);
  if (back.tryText !== tr(lang, "hero.cta.try")) fail(`${label}: after switch back try ${JSON.stringify(back.tryText)}`);
  if (back.demo !== tr(lang, "demo.ok")) fail(`${label}: after switch back demo ${JSON.stringify(back.demo)}`);
  if (back.githubRel !== "noopener noreferrer") fail(`${label}: GitHub rel after switch ${back.githubRel}`);

  await cdp.evaluate("window.scrollTo(0, 0)");
  await cdp.evaluate(`document.querySelector('a[data-i18n="hero.cta.try"]').click()`);
  await waitFor(async () => {
    return cdp.evaluate(`(() => {
      const rect = document.getElementById('quickstart').getBoundingClientRect();
      return rect.height > 0 && rect.top < window.innerHeight && rect.bottom > 0;
    })()`);
  }, 5000, label + " #quickstart visible after switch back");

  cdp.assertClean(label);
  console.log(`${label}: hero, demo OK, language switch`);
}

async function testVerify(cdp, origin, lang, viewport) {
  const label = `verify ${lang} ${viewport.width}x${viewport.height}`;
  await navigate(cdp, `${origin}/verify/?lang=${lang}`);
  const engine = await waitEngine(cdp, lang, label);
  await assertViewport(cdp, viewport, label);
  const heading = await cdp.evaluate("document.querySelector('h1').textContent");
  if (heading !== tr(lang, "verify.h1")) fail(`${label}: h1 ${JSON.stringify(heading)}`);

  for (const example of VERIFY_EXAMPLES) {
    await cdp.evaluate("window.scrollTo(0, 0)");
    await cdp.evaluate(`document.querySelector('[data-example="${example.id}"]').click()`);
    await assertVerifyResult(cdp, lang, example, `${label} ${example.id}`);
    console.log(`${label} ${example.id}: ${example.ok ? "PASS" : "FAIL"}`);
  }

  await cdp.evaluate("document.querySelector('[data-example=\"a2a\"]').click()");
  await assertVerifyResult(cdp, lang, { ok: true, status: "verify.ok" }, `${label} a2a before flip`);
  await cdp.evaluate("window.scrollTo(0, 0)");
  await cdp.evaluate("document.getElementById('flipByte').click()");
  await assertVerifyResult(cdp, lang, {
    ok: false,
    status: "verify.falhou",
    codes: ["BV-ENTRY-HASH"],
  }, `${label} tampered copy`);
  await cdp.evaluate("document.getElementById('restoreByte').click()");
  await assertVerifyResult(cdp, lang, { ok: true, status: "verify.ok" }, `${label} restore`);

  await cdp.evaluate("document.getElementById('modeReceipt').click()");
  for (const sample of RECEIPT_FILES) {
    await setFileInput(cdp, "#receiptFile", sample.file);
    await waitFor(async () => {
      const len = await cdp.evaluate("document.getElementById('receiptJson').value.length");
      return len > 20;
    }, 5000, `${label} file ${path.basename(sample.file)}`);
    await cdp.evaluate("window.scrollTo(0, 0)");
    await cdp.evaluate("document.getElementById('verificar').click()");
    await assertVerifyResult(cdp, lang, sample, `${label} file ${path.basename(sample.file)}`);
    console.log(`${label} file ${path.basename(sample.file)}: ${sample.ok ? "PASS" : "FAIL"}`);
  }

  await cdp.evaluate("document.getElementById('modeMandate').click()");
  await setFileInput(cdp, "#mandateFile", path.join(DOCS, "verify", "examples", "mandate-valid.json"));
  await setFileInput(cdp, "#resultFile", path.join(DOCS, "verify", "examples", "mandate-result-valid.json"));
  await waitFor(async () => {
    const lens = await cdp.evaluate(`({
      mandate: document.getElementById('mandateJson').value.length,
      result: document.getElementById('resultJson').value.length,
    })`);
    return lens.mandate > 20 && lens.result > 20;
  }, 5000, label + " mandate files");
  await cdp.evaluate("window.scrollTo(0, 0)");
  await cdp.evaluate("document.getElementById('verificar').click()");
  await assertVerifyResult(cdp, lang, { ok: true, status: "verify.mandateOk" }, `${label} mandate valid files`);

  await setFileInput(cdp, "#mandateFile", path.join(DOCS, "verify", "examples", "mandate-over-limit.json"));
  await setFileInput(cdp, "#resultFile", path.join(DOCS, "verify", "examples", "mandate-result-over-limit.json"));
  await waitFor(async () => {
    const text = await cdp.evaluate("document.getElementById('resultJson').value");
    return text.includes("6000") || text.length > 20;
  }, 5000, label + " over-limit files");
  await cdp.evaluate("window.scrollTo(0, 0)");
  await cdp.evaluate("document.getElementById('verificar').click()");
  await assertVerifyResult(cdp, lang, {
    ok: false,
    status: "verify.mandateFail",
    codes: ["BV-MANDATE-OVER-LIMIT"],
  }, `${label} mandate over-limit files`);

  const engineAfter = await cdp.evaluate("document.getElementById('engine').textContent");
  if (engineAfter !== tr(lang, "verify.engineWasm") && engineAfter !== tr(lang, "verify.engineJs")) {
    fail(`${label}: engine label lost: ${JSON.stringify(engineAfter)}`);
  }
  cdp.assertClean(label);
  console.log(`${label}: examples, files, tamper, engine=${engine}`);
}

async function testDev(cdp, origin, lang, viewport) {
  const label = `dev ${lang} ${viewport.width}x${viewport.height}`;
  await navigate(cdp, `${origin}/dev/?lang=${lang}`);
  await waitFor(async () => cdp.evaluate("document.querySelector('#interop-snapshot-totals table') !== null"), 15000, label + " matrix");
  await waitFor(async () => cdp.evaluate("document.querySelector('.qs.js-ready') !== null"), 10000, label + " quickstart tabs");
  await assertViewport(cdp, viewport, label);

  const heading = await cdp.evaluate("document.querySelector('h1').textContent");
  if (heading !== tr(lang, "dev.h1")) fail(`${label}: h1 ${JSON.stringify(heading)}`);

  const matrix = await cdp.evaluate(`(() => {
    const totals = [...document.querySelectorAll('#interop-snapshot-totals tbody tr')].map((row) => ({
      name: row.querySelector('th') && row.querySelector('th').textContent,
      value: row.querySelector('td') && row.querySelector('td').textContent,
    }));
    const detail = document.getElementById('interop-snapshot-detail');
    const rows = [...document.querySelectorAll('#interop-snapshot-rows tbody tr')].map((row) => {
      const cells = [...row.querySelectorAll('td')].map((cell) => cell.textContent);
      return { id: row.querySelector('th') && row.querySelector('th').textContent, cells };
    });
    return { totals, detailHidden: detail ? detail.hidden : true, rows };
  })()`);
  if (matrix.totals.length !== VERIFIERS.length) fail(`${label}: totals rows ${matrix.totals.length}`);
  for (const name of VERIFIERS) {
    const row = matrix.totals.find((item) => item.name === name);
    if (!row || row.value !== "38/38") fail(`${label}: ${name} total ${JSON.stringify(row)}`);
  }
  if (matrix.detailHidden) fail(`${label}: per-vector detail stayed hidden`);
  if (matrix.rows.length !== 38) fail(`${label}: detail rows ${matrix.rows.length}`);
  for (const row of matrix.rows) {
    const outcomes = row.cells.slice(1);
    if (outcomes.length !== VERIFIERS.length) fail(`${label}: ${row.id} verifier cells ${outcomes.length}`);
    if (outcomes.some((cell) => !cell || cell === "—")) fail(`${label}: ${row.id} missing verifier result ${JSON.stringify(outcomes)}`);
  }

  for (const tabId of QS_TABS) {
    await cdp.evaluate(`document.getElementById(${JSON.stringify(tabId)}).click()`);
    const tabState = await cdp.evaluate(`(() => {
      const tab = document.getElementById(${JSON.stringify(tabId)});
      const panel = document.getElementById(tab.getAttribute('aria-controls'));
      return {
        selected: tab.getAttribute('aria-selected'),
        hidden: panel.hidden,
        copy: panel.querySelector('.qs-copy') && panel.querySelector('.qs-copy').textContent,
      };
    })()`);
    if (tabState.selected !== "true" || tabState.hidden) fail(`${label}: tab ${tabId} ${JSON.stringify(tabState)}`);
    const copySel = `#${tabId.replace("tab-", "panel-")} .qs-copy`;
    await cdp.evaluate(`document.querySelector(${JSON.stringify(copySel)}).click()`);
    const copied = tr(lang, "dev.qs.copied");
    await waitFor(async () => {
      const text = await cdp.evaluate(`document.querySelector(${JSON.stringify(copySel)}).textContent`);
      return text === copied;
    }, 3000, `${label} ${tabId} copy`);
    await waitFor(async () => {
      const text = await cdp.evaluate(`document.querySelector(${JSON.stringify(copySel)}).textContent`);
      return text === tr(lang, "dev.qs.copy");
    }, 3000, `${label} ${tabId} copy restore`);
  }

  cdp.assertClean(label);
  console.log(`${label}: matrix 38/38, tabs and copy`);
}

function isExternalHref(href, origin) {
  if (!href) return false;
  const raw = String(href).trim();
  if (!raw || raw.startsWith("#") || /^(mailto|javascript|blob|data):/i.test(raw)) return false;
  try {
    const url = new URL(raw, origin + "/");
    if (url.protocol !== "http:" && url.protocol !== "https:") return false;
    const host = url.hostname.toLowerCase();
    if (host === "botvow.org" || host.endsWith(".botvow.org")) return false;
    if (host === new URL(origin).hostname) return false;
    return true;
  } catch {
    return false;
  }
}

async function pageSnapshot(cdp) {
  return cdp.evaluate(`(() => ({
    title: document.title,
    h1: document.querySelector('h1') && document.querySelector('h1').textContent,
    lang: document.documentElement.lang,
    overflow: document.documentElement.scrollWidth - window.innerWidth,
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
    innerHeight: window.innerHeight,
    ids: [...document.querySelectorAll('[id]')].map((el) => el.id),
    links: [...document.querySelectorAll('a[href]')].map((a) => ({
      href: a.getAttribute('href'),
      target: a.getAttribute('target'),
      rel: a.getAttribute('rel'),
    })),
    i18n: [...document.querySelectorAll('[data-i18n]')].map((el) => ({
      key: el.getAttribute('data-i18n'),
      value: el.textContent,
    })),
    i18nHtml: [...document.querySelectorAll('[data-i18n-html]')].map((el) => ({
      key: el.getAttribute('data-i18n-html'),
      value: el.innerHTML,
    })),
    i18nAttr: [...document.querySelectorAll('[data-i18n-attr]')].flatMap((el) =>
      el.getAttribute('data-i18n-attr').split(';').map((pair) => {
        const idx = pair.indexOf(':');
        if (idx < 0) return null;
        const attr = pair.slice(0, idx).trim();
        const key = pair.slice(idx + 1).trim();
        return { key, value: el.getAttribute(attr) };
      }).filter(Boolean)
    ),
  }))()`);
}

async function assertNoOverflow(cdp, label) {
  const size = await cdp.evaluate(`({
    overflow: document.documentElement.scrollWidth - window.innerWidth,
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
  })`);
  if (size.overflow > 1) {
    fail(`${label}: horizontal overflow ${size.overflow}px (scrollWidth=${size.scrollWidth}, innerWidth=${size.innerWidth})`);
  }
}

async function assertPageLinks(cdp, origin, pagePath, label) {
  const snap = await pageSnapshot(cdp);
  for (const link of snap.links) {
    const href = link.href || "";
    if (href.startsWith("#")) {
      const id = href.slice(1);
      if (id && !snap.ids.includes(id)) fail(`${label}: missing anchor ${href}`);
      continue;
    }
    if (isExternalHref(href, origin)) {
      const rel = new Set((link.rel || "").split(/\s+/).filter(Boolean));
      if (link.target !== "_blank" || !rel.has("noopener") || !rel.has("noreferrer")) {
        fail(`${label}: external ${href} needs target=_blank and rel noopener noreferrer (target=${link.target} rel=${link.rel})`);
      }
      continue;
    }
    if (/^(mailto|javascript|blob|data):/i.test(href)) continue;
    let abs;
    try {
      abs = new URL(href, origin + pagePath).href;
    } catch {
      fail(`${label}: bad href ${href}`);
    }
    const url = new URL(abs);
    if (url.origin !== origin) continue;
    const res = await fetch(url.href, { redirect: "follow" });
    if (!res.ok) fail(`${label}: internal ${href} -> ${res.status}`);
  }
}

async function assertI18nKeys(cdp, lang, label) {
  const snap = await pageSnapshot(cdp);
  for (const item of [...snap.i18n, ...snap.i18nHtml, ...snap.i18nAttr]) {
    const expected = STRINGS[lang]?.[item.key];
    if (expected === undefined) fail(`${label}: missing i18n key ${item.key}`);
    if (item.value === item.key) fail(`${label}: untranslated key ${item.key}`);
    if (String(item.value) !== String(expected) && snap.i18nHtml.every((row) => row.key !== item.key)) {
      fail(`${label}: ${item.key} is ${JSON.stringify(item.value)}, expected ${JSON.stringify(expected)}`);
    }
  }
  for (const item of snap.i18nHtml) {
    const expected = STRINGS[lang]?.[item.key];
    const got = String(item.value).replace(/\s+/g, " ").trim();
    const want = String(expected).replace(/\s+/g, " ").trim();
    if (got !== want) fail(`${label}: html ${item.key} is ${JSON.stringify(got)}`);
  }
}

async function clickSkipIfPresent(cdp, label) {
  const hasSkip = await cdp.evaluate("!!document.querySelector('a.skip')");
  if (!hasSkip) return;
  await cdp.evaluate("window.scrollTo(0, 0)");
  await cdp.evaluate("document.querySelector('a.skip').click()");
  const skip = await waitFor(async () => {
    return cdp.evaluate(`(() => {
      const el = document.getElementById('conteudo');
      if (!el) return { missing: true };
      const rect = el.getBoundingClientRect();
      return {
        hash: location.hash,
        visible: rect.height > 0 && rect.top < window.innerHeight && rect.bottom > 0,
      };
    })()`);
  }, 3000, label + " skip");
  if (skip.missing || !skip.visible) fail(`${label}: skip link did not show #conteudo ${JSON.stringify(skip)}`);
}

async function boxState(cdp, id) {
  return cdp.evaluate(`(() => {
    const el = document.getElementById(${JSON.stringify(id)});
    const rect = el.getBoundingClientRect();
    return {
      text: el.textContent,
      className: el.className,
      hidden: !!el.hidden,
      top: rect.top,
      bottom: rect.bottom,
      height: rect.height,
      inView: rect.height > 0 && rect.top >= 0 && rect.bottom <= window.innerHeight,
    };
  })()`);
}

async function clickControl(cdp, id) {
  await cdp.evaluate(`document.getElementById(${JSON.stringify(id)}).scrollIntoView({ block: 'center' })`);
  await cdp.evaluate(`document.getElementById(${JSON.stringify(id)}).click()`);
}

async function testSpec(cdp, origin, lang, viewport) {
  const label = `spec ${lang} ${viewport.width}x${viewport.height}`;
  await navigate(cdp, `${origin}/spec/?lang=${lang}`);
  await waitFor(async () => {
    const h1 = await cdp.evaluate("document.querySelector('h1') && document.querySelector('h1').textContent");
    return h1 === tr(lang, "spec.h1");
  }, 10000, label + " i18n");
  await assertViewport(cdp, viewport, label);
  await assertNoOverflow(cdp, label);
  await assertI18nKeys(cdp, lang, label);
  const title = await cdp.evaluate("document.title");
  if (title !== tr(lang, "spec.meta.title")) fail(`${label}: title ${JSON.stringify(title)}`);
  await clickSkipIfPresent(cdp, label);
  await assertPageLinks(cdp, origin, "/spec/", label);

  const other = NEXT_LANG[lang];
  await cdp.evaluate(`document.querySelector('.langs a[data-lang="${other}"]').click()`);
  await waitFor(async () => {
    const h1 = await cdp.evaluate("document.querySelector('h1').textContent");
    return h1 === tr(other, "spec.h1");
  }, 5000, label + " switch to " + other);
  await assertI18nKeys(cdp, other, label + " after switch");
  await assertPageLinks(cdp, origin, "/spec/", label + " after switch");
  await cdp.evaluate(`document.querySelector('.langs a[data-lang="${lang}"]').click()`);
  await waitFor(async () => {
    const h1 = await cdp.evaluate("document.querySelector('h1').textContent");
    return h1 === tr(lang, "spec.h1");
  }, 5000, label + " switch back");
  await assertI18nKeys(cdp, lang, label + " after switch back");

  for (const id of ["formatos", "verificacao", "revogacao", "rfc3161", "matrix", "desempenho", "interop"]) {
    await cdp.evaluate(`location.hash = ${JSON.stringify("#" + id)}`);
    try {
      await waitFor(async () => {
        return cdp.evaluate(`(() => {
          const el = document.getElementById(${JSON.stringify(id)});
          if (!el) return false;
          const rect = el.getBoundingClientRect();
          return rect.height > 0 && rect.top < window.innerHeight && rect.bottom > 0;
        })()`);
      }, 3000, `${label} #${id} visible`);
    } catch (err) {
      const vis = await cdp.evaluate(`(() => {
        const el = document.getElementById(${JSON.stringify(id)});
        if (!el) return { missing: true };
        const rect = el.getBoundingClientRect();
        return { missing: false, top: rect.top, bottom: rect.bottom, hash: location.hash };
      })()`);
      fail(`${err.message}: ${JSON.stringify(vis)}`);
    }
  }

  cdp.assertClean(label);
  console.log(`${label}: i18n, language switch, skip, anchors, links`);
}

async function testSchemas(cdp, origin, lang, viewport) {
  const label = `schemas ${lang} ${viewport.width}x${viewport.height}`;
  await navigate(cdp, `${origin}/schemas/?lang=${lang}`);
  await assertViewport(cdp, viewport, label);
  await assertNoOverflow(cdp, label);
  const heading = await cdp.evaluate("document.querySelector('h1') && document.querySelector('h1').textContent");
  if (heading !== "JSON Schemas") fail(`${label}: h1 ${JSON.stringify(heading)}`);
  await clickSkipIfPresent(cdp, label);
  await assertPageLinks(cdp, origin, "/schemas/", label);
  const schemas = await cdp.evaluate(`(async () => {
    const receipt = await fetch('/schemas/botvow-0.3.schema.json');
    const mandate = await fetch('/schemas/purchase-mandate.schema.json');
    const receiptJson = await receipt.json();
    const mandateJson = await mandate.json();
    return {
      receipt: receipt.status,
      mandate: mandate.status,
      receiptId: receiptJson.$id,
      mandateId: mandateJson.$id,
    };
  })()`);
  if (schemas.receipt !== 200 || schemas.mandate !== 200) fail(`${label}: schema fetch ${JSON.stringify(schemas)}`);
  if (schemas.receiptId !== "https://botvow.org/schemas/botvow-0.3.schema.json") {
    fail(`${label}: receipt schema id ${schemas.receiptId}`);
  }
  if (schemas.mandateId !== "https://botvow.org/schemas/purchase-mandate.schema.json") {
    fail(`${label}: mandate schema id ${schemas.mandateId}`);
  }
  cdp.assertClean(label);
  console.log(`${label}: skip, schema JSON, links`);
}

async function testOverview(cdp, origin, lang, viewport) {
  const label = `overview ${lang} ${viewport.width}x${viewport.height}`;
  await navigate(cdp, `${origin}/overview.html?lang=${lang}`);
  await assertViewport(cdp, viewport, label);
  await assertNoOverflow(cdp, label);
  const heading = await cdp.evaluate("document.querySelector('h1') && document.querySelector('h1').textContent");
  if (heading !== "BotVow — overview") fail(`${label}: h1 ${JSON.stringify(heading)}`);
  await assertPageLinks(cdp, origin, "/overview.html", label);
  cdp.assertClean(label);
  console.log(`${label}: loaded, no overflow, links`);
}

async function testEd25519(cdp, origin, lang, viewport) {
  const label = `ed25519 ${lang} ${viewport.width}x${viewport.height}`;
  await navigate(cdp, `${origin}/ed25519.html?lang=${lang}`);
  await waitFor(async () => cdp.evaluate("window.__botvowEd25519 && window.__botvowEd25519.kid"), 10000, label + " ready");
  await assertViewport(cdp, viewport, label);
  await assertNoOverflow(cdp, label);
  await assertPageLinks(cdp, origin, "/ed25519.html", label);

  const loaded = await cdp.evaluate(`({
    kid: document.getElementById('kid').textContent,
    textClass: document.getElementById('result-text').className,
    jsonClass: document.getElementById('result-json').className,
  })`);
  if (!loaded.kid.startsWith("ed25519:")) fail(`${label}: kid ${loaded.kid}`);
  if (!loaded.textClass.includes("ok") || !loaded.jsonClass.includes("ok")) {
    fail(`${label}: auto-sign ${JSON.stringify(loaded)}`);
  }

  await clickControl(cdp, "reveal");
  const priv = await waitFor(async () => {
    const state = await boxState(cdp, "privwrap");
    return !state.hidden && state.text ? state : null;
  }, 3000, label + " private key");
  if (!priv.inView) fail(`${label}: private key not in viewport ${JSON.stringify(priv)}`);

  const oldKid = loaded.kid;
  await clickControl(cdp, "newkey");
  const newKid = await cdp.evaluate("document.getElementById('kid').textContent");
  if (!newKid || newKid === oldKid) fail(`${label}: new key kept kid ${oldKid}`);

  await clickControl(cdp, "verify-text");
  const verified = await waitFor(async () => {
    const state = await boxState(cdp, "result-text");
    return state.className.includes("ok") ? state : null;
  }, 3000, label + " verify sentence");
  if (!verified.inView) fail(`${label}: sentence result not in viewport ${JSON.stringify(verified)}`);

  await cdp.evaluate(`(() => {
    const box = document.getElementById('message');
    box.scrollIntoView({ block: 'center' });
    box.value = box.value.replace('page.', 'page!');
    box.dispatchEvent(new Event('input'));
  })()`);
  await clickControl(cdp, "verify-text");
  const tamperedText = await waitFor(async () => {
    const state = await boxState(cdp, "result-text");
    return state.className.includes("bad") ? state : null;
  }, 3000, label + " tamper sentence");
  if (!tamperedText.inView) fail(`${label}: tampered sentence result not in viewport ${JSON.stringify(tamperedText)}`);

  await clickControl(cdp, "sign-text");
  await waitFor(async () => {
    const state = await boxState(cdp, "result-text");
    return state.className.includes("ok") ? state : null;
  }, 3000, label + " re-sign sentence");

  await clickControl(cdp, "tamper-json");
  const tamperedJson = await waitFor(async () => {
    const state = await boxState(cdp, "result-json");
    return state.className.includes("bad") ? state : null;
  }, 3000, label + " tamper JSON");
  if (!tamperedJson.inView) fail(`${label}: tampered JSON result not in viewport ${JSON.stringify(tamperedJson)}`);

  await clickControl(cdp, "sign-json");
  const signedJson = await waitFor(async () => {
    const state = await boxState(cdp, "result-json");
    return state.className.includes("ok") ? state : null;
  }, 3000, label + " sign JSON");
  if (!signedJson.inView) fail(`${label}: signed JSON result not in viewport ${JSON.stringify(signedJson)}`);

  await clickControl(cdp, "verify-json");
  const verifiedJson = await waitFor(async () => {
    const state = await boxState(cdp, "result-json");
    return state.className.includes("ok") ? state : null;
  }, 3000, label + " verify JSON");
  if (!verifiedJson.inView) fail(`${label}: verified JSON result not in viewport ${JSON.stringify(verifiedJson)}`);

  cdp.assertClean(label);
  console.log(`${label}: key, sentence and JSON controls`);
}

const chromePath = findChrome();
const httpPort = await freePort();
const debugPort = await freePort();
const userData = fs.mkdtempSync(path.join(os.tmpdir(), "botvow-site-"));
const origin = `http://127.0.0.1:${httpPort}`;

const httpServer = spawn(
  "python3",
  ["-m", "http.server", String(httpPort), "--bind", "127.0.0.1", "--directory", DOCS],
  { stdio: ["ignore", "pipe", "pipe"] },
);
const chrome = spawn(
  chromePath,
  [
    "--headless=new",
    "--no-sandbox",
    "--disable-gpu",
    "--disable-dev-shm-usage",
    `--remote-debugging-port=${debugPort}`,
    `--user-data-dir=${userData}`,
    "--window-size=1366,800",
    "about:blank",
  ],
  { stdio: ["ignore", "pipe", "pipe"] },
);

let cdp;
let ws;
try {
  await waitFor(async () => {
    const res = await fetch(`${origin}/`);
    return res.ok;
  }, 10000, "local docs server");
  await waitFor(async () => {
    const res = await fetch(`http://127.0.0.1:${debugPort}/json/version`);
    return res.ok;
  }, 15000, "Chrome debugger");

  ({ cdp, ws } = await connectPage(debugPort));
  cdp.origin = origin;
  try {
    await cdp.send("Browser.grantPermissions", {
      origin,
      permissions: ["clipboardReadWrite", "clipboardSanitizedWrite"],
    });
  } catch {
    /* Copy still has the execCommand fallback. */
  }
  await cdp.send("Page.bringToFront").catch(() => {});

  for (const viewport of VIEWPORTS) {
    await setViewport(cdp, viewport);
    for (const lang of LANGS) {
      await testHome(cdp, origin, lang, viewport);
      await testVerify(cdp, origin, lang, viewport);
      await testDev(cdp, origin, lang, viewport);
      await testSpec(cdp, origin, lang, viewport);
      await testSchemas(cdp, origin, lang, viewport);
      await testOverview(cdp, origin, lang, viewport);
      await testEd25519(cdp, origin, lang, viewport);
    }
  }
  console.log("site_pages_browser.mjs: home, /verify/, /dev/, /spec/, /schemas/, overview and Ed25519 work in PT/EN/FR at 1366x800 and 390x844");
} finally {
  try { ws?.close(); } catch {}
  chrome.kill("SIGTERM");
  httpServer.kill("SIGTERM");
  try { fs.rmSync(userData, { recursive: true, force: true }); } catch {}
}
