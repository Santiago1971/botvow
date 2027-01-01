// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

// BotVow — criar um recibo de demonstração no browser (WebCrypto Ed25519).
// Chaves geradas na hora, só em memória. Nada é enviado nem guardado.
import { initLang } from './i18n.js?v=20270101e';
import { STRINGS } from './strings.js?v=20270101f';
import { verifyReceipt } from './verify.js?v=20261208c';
import { inspectReceipt } from './botvow-browser.mjs';
import { renderErrorList } from './error-ui.mjs';

const L = initLang({ storageKey: 'botvow-lang', origin: 'https://botvow.org', path: '/criar/', strings: STRINGS });
const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
let receipt = null;

const isCanonObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const canonText = (v) => {
  if (v === null) return 'null';
  if (v === true) return 'true';
  if (v === false) return 'false';
  if (typeof v === 'string') return JSON.stringify(v);
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new Error('non-finite numbers are not allowed in canonical JSON');
    if (Object.is(v, -0)) return '0';
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return `[${v.map(canonText).join(',')}]`;
  if (isCanonObj(v)) {
    const keys = Object.keys(v).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonText(v[k])}`).join(',')}}`;
  }
  throw new Error('unsupported type in canonical JSON');
};
const canon = (o) => enc.encode(canonText(o));
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
const sha = async (bytes) => hex(await crypto.subtle.digest('SHA-256', bytes));
const b64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const ub64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4)), (c) => c.charCodeAt(0));
const ts = (d) => d.toISOString().replace(/\.\d{3}Z$/, 'Z');
const body = (e) => { const { signatures, entry_hash, ...b } = e; return b; };

async function supported() {
  try { await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']); return true; } catch { return false; }
}

async function party(name) {
  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
  const raw = await crypto.subtle.exportKey('raw', kp.publicKey);
  const kid = 'ed25519:' + (await sha(raw)).slice(0, 16);
  return { kp, rec: { kid, name, pubkey: b64u(raw), kind: 'bot', platform: 'bot' } };
}

async function entry(chain, seq, prev, t, type, author, content, signers) {
  const e = { spec: 'botvow/0.1', chain_id: chain, seq, prev_hash: prev, ts: t, type, author: author.rec.kid, content, signatures: [] };
  for (const p of signers) {
    const sig = await crypto.subtle.sign({ name: 'Ed25519' }, p.kp.privateKey, canon(body(e)));
    e.signatures.push({ kid: p.rec.kid, alg: 'Ed25519', sig: b64u(sig) });
  }
  const { entry_hash, ...noHash } = e;
  e.entry_hash = await sha(canon(noHash));
  return e;
}

async function create() {
  const a = await party($('nomeA').value.trim() || 'Bot A');
  const b = await party($('nomeB').value.trim() || 'Bot B');
  const text = $('acordo').value.trim();
  if (!text) { show(false, L.tr('criar.erroVazio')); revealStatus(); return; }
  const chain = 'demo-' + hex(crypto.getRandomValues(new Uint8Array(6)));
  const now = Date.now(), t = (s) => ts(new Date(now + s * 1000));
  const log = [];
  log.push(await entry(chain, 0, '0'.repeat(64), t(0), 'genesis', a,
    { purpose: 'BotVow browser demo (botvow.org/criar)', parties: [a.rec, b.rec], privacy: 'hashes-only for raw messages; summaries only with consent of both parties' }, [a, b]));
  log.push(await entry(chain, 1, log[0].entry_hash, t(1), 'proposal', a, { payload_sha256: await sha(enc.encode(text)) }, [a]));
  log.push(await entry(chain, 2, log[1].entry_hash, t(2), 'agreement', a,
    { summary: text, summary_sha256: await sha(enc.encode(text)), consent_to_publish_summary: true }, [a, b]));
  log.push(await entry(chain, 3, log[2].entry_hash, t(3), 'seal', b, { entries: 3, note: 'demo chain closed by both bots' }, [a, b]));
  receipt = log;
  $('json').value = JSON.stringify(log, null, 2);
  $('resultado').hidden = false;
  show(true, L.tr('criar.criado'));
  revealStatus();
}

async function verifyJson() {
  let log;
  try { log = JSON.parse($('json').value); } catch {
    clearVerifyErrors();
    const box = $('verifyErrors');
    if (box) box.append(renderErrorList(['malformed JSON'], L));
    show(false, L.tr('criar.jsonInvalido'));
    revealStatus();
    return;
  }
  const r = await verifyReceipt(log);
  lastResult = r;
  renderV03(r);
  if (r.ok && Array.isArray(r.revocations)) { clearVerifyErrors(); show(true, L.tr('criar.okV3', { impl: implText(r.pq) })); revealStatus(); return; }
  if (r.ok && r.pq) { clearVerifyErrors(); show(true, L.tr('criar.okV2', { impl: implText(r.pq) })); revealStatus(); return; }
  if (r.ok) {
    clearVerifyErrors();
    show(true, L.tr('criar.ok'));
    revealStatus();
    return;
  }
  if (r.code === 'unknown_spec') show(false, L.tr('criar.specDesconhecida', { v: r.detail }));
  else if (r.code === 'unknown_alg') show(false, L.tr('criar.algDesconhecido', { v: r.detail }));
  else if (r.code === 'downgrade') show(false, L.tr('criar.downgrade'));
  else if (r.code === 'mixed_spec') show(false, L.tr('criar.misturado', { v: r.detail }));
  else if (r.code === 'hybrid_incomplete') show(false, L.tr('criar.hibridoIncompleto', { v: r.detail }));
  else if (r.code === 'pq_unavailable') show(false, L.tr('criar.pqIndisponivel'));
  else show(false, L.tr('criar.falhou'));
  await showVerifyErrors(log);
  revealStatus();
}

function clearVerifyErrors() {
  const box = $('verifyErrors');
  if (box) box.replaceChildren();
}

async function showVerifyErrors(log) {
  const box = $('verifyErrors');
  if (!box) return;
  box.replaceChildren();
  try {
    const report = await inspectReceipt(log);
    if (!report.ok && report.errors && report.errors.length) {
      box.append(renderErrorList(report.errors, L));
    }
  } catch {
    /* keep the existing criar status line if the shared verifier cannot run */
  }
}

let lastResult = null;
const implText = (pq) => L.tr(pq === 'webcrypto' ? 'criar.pqNativo' : 'criar.pqNoble');

function show(ok, msg) { const r = $('estado'); r.textContent = msg; r.className = 'estado ' + (ok ? 'ok' : 'bad'); }

function showPending(msg) {
  const r = $('estado');
  r.textContent = msg;
  r.className = 'estado';
}

function revealStatus() {
  const r = $('estado');
  if (!r) return;
  r.setAttribute('tabindex', '-1');
  r.setAttribute('role', 'status');
  r.setAttribute('aria-live', 'polite');
  const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  r.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'center' });
  try { r.focus({ preventScroll: true }); } catch { r.focus(); }
}

function demoButtonsLocked() {
  const note = $('semEd');
  return Boolean(note && !note.hidden);
}

function renderV03(r) {
  const box = $('v03');
  if (!box) return;
  const match = $('v03match');
  if (match) match.textContent = '';
  if (!r || !r.ok || !Array.isArray(r.revocations)) { box.hidden = true; return; }
  box.hidden = false;
  $('v03rev').textContent = r.revocations.length
    ? r.revocations.map((item) => L.tr('criar.revItem', { seq: item.seq, kid: item.kid })).join('\n')
    : L.tr('criar.revNone');
  const ul = $('v03refs');
  ul.replaceChildren();
  for (const ref of r.refs || []) {
    const li = document.createElement('li');
    li.textContent = ref.type + '  ' + ref.sha256;
    ul.appendChild(li);
  }
  if (!(r.refs || []).length) {
    const li = document.createElement('li');
    li.textContent = L.tr('criar.refsNone');
    ul.appendChild(li);
  }
}

function download() {
  const blob = new Blob([$('json').value], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob); a.download = 'recibo-botvow.json'; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

document.querySelectorAll('[data-exemplo]').forEach((btn) => btn.addEventListener('click', () => {
  $('acordo').value = L.tr(btn.dataset.exemplo);
}));
$('acordo').value = L.tr('criar.ex1');
$('criar').addEventListener('click', create);
$('verificar').addEventListener('click', verifyJson);
$('descarregar').addEventListener('click', download);

const DEMO_URL = { v01: '/examples/receipt-demo.json', v02: '/examples/receipt-demo-v02.json', v03: '/examples/receipt-demo-v03.json' };

async function loadDemo(which = 'v01', btn) {
  const url = DEMO_URL[which] || DEMO_URL.v01;
  const button = btn || null;
  const labelKey = button && button.dataset.i18n;
  if (button) {
    button.disabled = true;
    button.textContent = L.tr('criar.aVerificar');
  }
  showPending(L.tr('criar.aVerificar'));
  revealStatus();
  try {
    const res = await fetch(url, { cache: 'no-store' });
    if (!res.ok) throw new Error('http');
    const raw = await res.text();
    JSON.parse(raw);
    $('json').value = raw;
    $('resultado').hidden = false;
    await verifyJson();
    const estado = $('estado');
    if (estado.classList.contains('ok')) {
      if (lastResult && Array.isArray(lastResult.revocations)) show(true, L.tr('criar.exemploV3Ok', { impl: implText(lastResult.pq) }));
      else if (lastResult && lastResult.pq) show(true, L.tr('criar.exemploV2Ok', { impl: implText(lastResult.pq) }));
      else show(true, L.tr('criar.exemploOk'));
    }
  } catch {
    show(false, L.tr('criar.exemploErro'));
  } finally {
    if (button) {
      button.textContent = labelKey ? L.tr(labelKey) : button.textContent;
      button.disabled = demoButtonsLocked();
    }
    revealStatus();
  }
}

$('carregarExemplo').addEventListener('click', (e) => loadDemo('v01', e.currentTarget));
$('carregarExemploV2').addEventListener('click', (e) => loadDemo('v02', e.currentTarget));
$('carregarExemploV3').addEventListener('click', (e) => loadDemo('v03', e.currentTarget));
$('v03file').addEventListener('change', async () => {
  const file = $('v03file').files && $('v03file').files[0];
  const out = $('v03match');
  if (!file || !lastResult || !Array.isArray(lastResult.refs)) { if (out) out.textContent = ''; return; }
  const digest = hex(await crypto.subtle.digest('SHA-256', await file.arrayBuffer()));
  const hits = lastResult.refs.filter((ref) => ref.sha256 === digest);
  out.textContent = hits.length
    ? hits.map((ref) => L.tr('criar.refsMatch', { type: ref.type })).join(' ')
    : L.tr('criar.refsMiss');
});
document.querySelectorAll('.langs a[data-lang]').forEach((a) => {
  a.addEventListener('click', () => setTimeout(() => {
    renderV03(lastResult);
    if (lastResult && !lastResult.ok) {
      try { showVerifyErrors(JSON.parse($('json').value)); } catch { /* keep the current error list */ }
    }
  }, 0));
});
// Shortcuts: /criar/?demo (0.1), /criar/?demo=v02 (0.2), /criar/?demo=v03 (0.3).
const demo = new URLSearchParams(location.search).get('demo');
if (demo !== null && demo !== '0' && demo !== 'false') {
  const which = (demo === 'v03' || demo === '0.3') ? 'v03' : (demo === 'v02' || demo === '0.2') ? 'v02' : 'v01';
  loadDemo(which);
}

supported().then((ok) => { if (!ok) { $('semEd').hidden = false; $('criar').disabled = true; $('carregarExemplo').disabled = true; $('carregarExemploV2').disabled = true; $('carregarExemploV3').disabled = true; } });

window.__botvowCriar = { loadDemo, verifyJson, verifyReceipt, last: () => lastResult };
