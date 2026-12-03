// BotVow — criar um recibo de demonstração no browser (WebCrypto Ed25519).
// Chaves geradas na hora, só em memória. Nada é enviado nem guardado.
import { initLang } from './i18n.js?v=20261201a';
import { STRINGS } from './strings.js?v=20261202a';

const L = initLang({ storageKey: 'botvow-lang', origin: 'https://botvow.org', path: '/criar/', strings: STRINGS });
const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
let receipt = null;

const sortKeys = (v) => Array.isArray(v) ? v.map(sortKeys)
  : (v && typeof v === 'object') ? Object.keys(v).sort().reduce((o, k) => (o[k] = sortKeys(v[k]), o), {}) : v;
const canon = (o) => enc.encode(JSON.stringify(sortKeys(o)));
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
  if (!text) { show(false, L.tr('criar.erroVazio')); return; }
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
}

async function verifyJson() {
  let log;
  try { log = JSON.parse($('json').value); } catch { return show(false, L.tr('criar.jsonInvalido')); }
  try {
    const parties = log[0].content.parties, keys = {};
    for (const p of parties) {
      const raw = ub64u(p.pubkey);
      if ('ed25519:' + (await sha(raw)).slice(0, 16) !== p.kid) throw 0;
      keys[p.kid] = await crypto.subtle.importKey('raw', raw, { name: 'Ed25519' }, false, ['verify']);
    }
    for (let i = 0; i < log.length; i++) {
      const e = log[i];
      if (e.seq !== i || (i > 0 && e.prev_hash !== log[i - 1].entry_hash)) throw 0;
      const { entry_hash, ...noHash } = e;
      if ((await sha(canon(noHash))) !== entry_hash) throw 0;
      const signed = new Set();
      for (const s of e.signatures) {
        if (!keys[s.kid] || !(await crypto.subtle.verify({ name: 'Ed25519' }, keys[s.kid], ub64u(s.sig), canon(body(e))))) throw 0;
        signed.add(s.kid);
      }
      if (['genesis', 'agreement', 'seal'].includes(e.type) && signed.size !== parties.length) throw 0;
      if (e.content.summary !== undefined && (await sha(enc.encode(e.content.summary))) !== e.content.summary_sha256) throw 0;
    }
    if (log[log.length - 1].type !== 'seal') throw 0;
    show(true, L.tr('criar.ok'));
  } catch { show(false, L.tr('criar.falhou')); }
}

function show(ok, msg) { const r = $('estado'); r.textContent = msg; r.className = 'estado ' + (ok ? 'ok' : 'bad'); }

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

const DEMO_URL = '/examples/receipt-demo.json';

async function loadDemo() {
  try {
    const res = await fetch(DEMO_URL, { cache: 'no-store' });
    if (!res.ok) throw new Error('http');
    const raw = await res.text();
    JSON.parse(raw);
    $('json').value = raw;
    $('resultado').hidden = false;
    await verifyJson();
    const estado = $('estado');
    if (estado.classList.contains('ok')) show(true, L.tr('criar.exemploOk'));
  } catch {
    show(false, L.tr('criar.exemploErro'));
  }
}

$('carregarExemplo').addEventListener('click', loadDemo);
const demo = new URLSearchParams(location.search).get('demo');
if (demo !== null && demo !== '0' && demo !== 'false') loadDemo();

supported().then((ok) => { if (!ok) { $('semEd').hidden = false; $('criar').disabled = true; $('carregarExemplo').disabled = true; } });

window.__botvowCriar = { loadDemo, verifyJson };
