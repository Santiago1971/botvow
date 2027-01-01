// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

// Homepage: language switcher plus an offline tamper demo of a real signed receipt.
import { initLang } from './i18n.js?v=20261229c';
import { STRINGS } from './strings.js?v=20270101a';
import { inspectReceipt, webCryptoSupport } from './botvow-browser.mjs';
import { appendErrorItem } from './error-ui.mjs';
import { flipJsonText } from '../verify/tamper.mjs';

const L = initLang({
  storageKey: 'botvow-lang',
  origin: 'https://botvow.org',
  path: '/',
  strings: STRINGS,
});

const $ = (id) => document.getElementById(id);
const EXAMPLE = '/verify/examples/a2a-receipt.json';

let originalText = '';
let currentText = '';

function setStatus(text, kind) {
  const el = $('demoEstado');
  el.textContent = text;
  el.className = 'estado' + (kind ? ' ' + kind : '');
  const pill = $('demoPill');
  if (!kind) {
    pill.hidden = true;
    return;
  }
  pill.hidden = false;
  pill.className = 'status-pill ' + kind;
  pill.textContent = kind === 'ok' ? 'VERIFY OK' : 'REJECTED';
}

async function verifyCurrent() {
  try {
    const receipt = JSON.parse(currentText);
    const report = await inspectReceipt(receipt);
    setStatus(report.ok ? L.tr('demo.ok') : L.tr('demo.fail'), report.ok ? 'ok' : 'bad');
    $('demoErrors').replaceChildren();
    if (!report.ok && report.errors && report.errors.length) {
      const ul = document.createElement('ul');
      ul.className = 'errors';
      for (const err of report.errors) appendErrorItem(ul, err, L);
      $('demoErrors').append(ul);
    }
  } catch (err) {
    setStatus(String(err && err.message || err), 'bad');
  }
}

async function loadExample() {
  setStatus(L.tr('demo.load'), '');
  const res = await fetch(EXAMPLE);
  if (!res.ok) throw new Error(L.tr('verify.exemploErro'));
  originalText = await res.text();
  currentText = originalText;
  $('demoJson').value = currentText;
  $('demoNote').hidden = true;
  $('demoReset').hidden = true;
  await verifyCurrent();
}

async function flipAndVerify() {
  if (!originalText) await loadExample();
  const flipped = flipJsonText(currentText === originalText ? originalText : currentText);
  currentText = flipped.text;
  $('demoJson').value = currentText;
  $('demoNote').hidden = false;
  $('demoNote').textContent = L.tr('demo.note', {
    seq: flipped.seq,
    field: flipped.field,
    from: flipped.from,
    to: flipped.to,
  });
  $('demoReset').hidden = false;
  await verifyCurrent();
}

async function resetAndVerify() {
  currentText = originalText;
  $('demoJson').value = currentText;
  $('demoNote').hidden = true;
  $('demoReset').hidden = true;
  await verifyCurrent();
}

document.querySelectorAll('.langs a[data-lang]').forEach((a) => {
  a.addEventListener('click', () => setTimeout(() => { if (currentText) verifyCurrent(); }, 0));
});
$('demoFlip').addEventListener('click', () => flipAndVerify());
$('demoReset').addEventListener('click', () => resetAndVerify());
$('demoJson').addEventListener('input', async () => {
  currentText = $('demoJson').value;
  $('demoReset').hidden = currentText === originalText;
  await verifyCurrent();
});

const support = await webCryptoSupport();
if (!support.sha256 || !support.ed25519) {
  setStatus(L.tr('verify.semEd'), 'bad');
  $('demoFlip').disabled = true;
} else {
  try {
    await loadExample();
  } catch (err) {
    setStatus(String(err && err.message || err), 'bad');
  }
}
