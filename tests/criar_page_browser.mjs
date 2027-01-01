#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Headless check of docs/criar/: PT/EN/FR example buttons verify and bring
 * #estado into a 1366x800 viewport. Serves docs/ with python -m http.server
 * and drives the runner Chrome over the DevTools protocol.
 * Run from the repo root: node tests/criar_page_browser.mjs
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
const BUTTONS = [
  { id: "carregarExemplo", key: "criar.exemploOk" },
  { id: "carregarExemploV2", key: "criar.exemploV2Ok" },
  { id: "carregarExemploV3", key: "criar.exemploV3Ok" },
];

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

function expectedPrefix(lang, key) {
  const raw = STRINGS[lang]?.[key];
  if (!raw) fail(`missing string ${lang}.${key}`);
  return String(raw).split("{impl}")[0];
}

class Cdp {
  constructor(ws) {
    this.ws = ws;
    this.id = 0;
    this.pending = new Map();
    this.ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(JSON.stringify(msg.error)));
        else resolve(msg.result);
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
  await cdp.send("Emulation.setDeviceMetricsOverride", {
    width: 1366,
    height: 800,
    deviceScaleFactor: 1,
    mobile: false,
  });
  return { cdp, ws };
}

async function snapshot(cdp) {
  return cdp.evaluate(`(() => {
    const estado = document.getElementById('estado');
    const rect = estado.getBoundingClientRect();
    return {
      className: estado.className,
      text: estado.textContent,
      top: rect.top,
      bottom: rect.bottom,
      height: rect.height,
      innerHeight: window.innerHeight,
      innerWidth: window.innerWidth,
      scrollY: window.scrollY,
      inView: rect.height > 0 && rect.top >= 0 && rect.bottom <= window.innerHeight,
      ariaLive: estado.getAttribute('aria-live'),
      tabindex: estado.getAttribute('tabindex'),
      resultadoHidden: document.getElementById('resultado').hidden,
      buttons: ['carregarExemplo','carregarExemploV2','carregarExemploV3'].map((id) => ({
        id,
        disabled: document.getElementById(id).disabled,
        text: document.getElementById(id).textContent,
      })),
    };
  })()`);
}

const chromePath = findChrome();
const httpPort = await freePort();
const debugPort = await freePort();
const userData = fs.mkdtempSync(path.join(os.tmpdir(), "botvow-criar-"));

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
    const res = await fetch(`http://127.0.0.1:${httpPort}/criar/`);
    return res.ok;
  }, 10000, "local docs server");
  await waitFor(async () => {
    const res = await fetch(`http://127.0.0.1:${debugPort}/json/version`);
    return res.ok;
  }, 15000, "Chrome debugger");

  ({ cdp, ws } = await connectPage(debugPort));

  for (const lang of LANGS) {
    await cdp.send("Page.navigate", { url: `http://127.0.0.1:${httpPort}/criar/?lang=${lang}` });
    await waitFor(async () => cdp.evaluate("!!window.__botvowCriar"), 15000, `criar.js on ${lang}`);
    const ready = await snapshot(cdp);
    if (ready.innerWidth !== 1366 || ready.innerHeight !== 800) {
      fail(`expected 1366x800 viewport, got ${ready.innerWidth}x${ready.innerHeight}`);
    }
    if (ready.ariaLive !== "polite") fail(`${lang}: #estado aria-live is ${ready.ariaLive}`);
    if (ready.tabindex !== "-1") fail(`${lang}: #estado tabindex is ${ready.tabindex}`);

    for (const button of BUTTONS) {
      await cdp.evaluate("window.scrollTo(0, 0)");
      const prefix = expectedPrefix(lang, button.key);
      await cdp.evaluate(`document.getElementById(${JSON.stringify(button.id)}).click()`);
      const verified = await waitFor(async () => {
        const state = await snapshot(cdp);
        if (state.className.includes("bad")) {
          fail(`${lang} ${button.id} failed: ${state.text}`);
        }
        if (state.className.includes("ok") && state.text.startsWith(prefix) && !state.resultadoHidden) {
          return state;
        }
        return null;
      }, 30000, `${lang} ${button.id} verified text`);

      let visible;
      try {
        visible = await waitFor(async () => {
          const state = await snapshot(cdp);
          return state.inView ? state : null;
        }, 5000, `${lang} ${button.id} #estado in viewport`);
      } catch (err) {
        const state = await snapshot(cdp);
        fail(`${err.message}: ${JSON.stringify(state)}`);
      }

      const after = await snapshot(cdp);
      const clicked = after.buttons.find((item) => item.id === button.id);
      if (clicked.disabled) fail(`${lang} ${button.id} stayed disabled after load`);
      if (!after.text.startsWith(prefix)) {
        fail(`${lang} ${button.id} text ${JSON.stringify(after.text)} does not start with ${JSON.stringify(prefix)}`);
      }
      console.log(
        `${lang} ${button.id}: ok, inView top=${visible.top.toFixed(1)} scrollY=${visible.scrollY.toFixed(1)} text=${verified.text}`,
      );
    }
  }
  console.log("criar_page_browser.mjs: PT/EN/FR example buttons verify and #estado is in the 1366x800 viewport");
} finally {
  try { ws?.close(); } catch {}
  chrome.kill("SIGTERM");
  httpServer.kill("SIGTERM");
  try { fs.rmSync(userData, { recursive: true, force: true }); } catch {}
}
