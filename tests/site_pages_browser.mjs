#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Headless check of docs/, docs/verify/ and docs/dev/: PT/EN/FR at 1366x800
 * and 390x844. Serves docs/ with python -m http.server and drives the runner
 * Chrome over the DevTools protocol.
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
    }
  }
  console.log("site_pages_browser.mjs: home, /verify/ and /dev/ work in PT/EN/FR at 1366x800 and 390x844");
} finally {
  try { ws?.close(); } catch {}
  chrome.kill("SIGTERM");
  httpServer.kill("SIGTERM");
  try { fs.rmSync(userData, { recursive: true, force: true }); } catch {}
}
