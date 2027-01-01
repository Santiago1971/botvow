// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

import { initLang } from './i18n.js?v=20270101e';
import { STRINGS } from './strings.js?v=20270101e';

const ORIGIN = 'https://botvow.org';
const path = document.documentElement.dataset.i18nPath || '/dev/';
const VERIFIERS = ['python', 'node', 'go', 'rust', 'wasm'];
const VERIFIER_LABEL = {
  python: 'Python',
  node: 'Node',
  go: 'Go',
  rust: 'Rust',
  wasm: 'WASM',
};

const langCtl = initLang({
  storageKey: 'botvow-lang',
  origin: ORIGIN,
  path,
  strings: STRINGS,
});

function copyText(text) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    return navigator.clipboard.writeText(text);
  }
  return new Promise((resolve, reject) => {
    const area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.left = '-9999px';
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand('copy');
      resolve();
    } catch (err) {
      reject(err);
    } finally {
      area.remove();
    }
  });
}

function setupQuickstart() {
  const root = document.querySelector('.qs');
  if (!root) return;
  const tabs = Array.from(root.querySelectorAll('[role=tab]'));
  const panels = Array.from(root.querySelectorAll('[role=tabpanel]'));
  if (!tabs.length || tabs.length !== panels.length) return;
  root.classList.add('js-ready');

  function activate(index, moveFocus) {
    tabs.forEach((tab, i) => {
      const on = i === index;
      tab.setAttribute('aria-selected', on ? 'true' : 'false');
      tab.tabIndex = on ? 0 : -1;
      panels[i].hidden = !on;
    });
    if (moveFocus) tabs[index].focus();
  }

  tabs.forEach((tab, i) => {
    tab.addEventListener('click', () => activate(i, true));
    tab.addEventListener('keydown', (event) => {
      let next = null;
      if (event.key === 'ArrowRight' || event.key === 'ArrowDown') next = (i + 1) % tabs.length;
      if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') next = (i - 1 + tabs.length) % tabs.length;
      if (event.key === 'Home') next = 0;
      if (event.key === 'End') next = tabs.length - 1;
      if (next == null) return;
      event.preventDefault();
      activate(next, true);
    });
  });
  activate(0, false);

  root.querySelectorAll('.qs-copy').forEach((button) => {
    button.addEventListener('click', async () => {
      const panel = button.closest('[role=tabpanel]') || button.closest('.qs-panel');
      const code = panel && panel.querySelector('pre');
      if (!code) return;
      const original = button.textContent;
      try {
        await copyText(code.innerText);
        button.textContent = button.dataset.copied || original;
        setTimeout(() => { button.textContent = original; }, 1600);
      } catch {
        button.textContent = original;
      }
    });
  });
}

function cellText(result) {
  if (!result) return '—';
  const outcome = result.outcome || '';
  return result.code ? `${outcome} ${result.code}` : outcome;
}

function renderInteropSnapshot(payload) {
  const totalsRoot = document.getElementById('interop-snapshot-totals');
  const rowsRoot = document.getElementById('interop-snapshot-rows');
  if (!totalsRoot || !rowsRoot || !payload) return;
  const tr = langCtl.tr;

  const totalsTable = document.createElement('table');
  totalsTable.className = 'compare totals';
  const caption = document.createElement('caption');
  caption.className = 'sr-only';
  caption.textContent = tr('dev.snap.caption');
  totalsTable.appendChild(caption);
  const totalsHead = document.createElement('thead');
  const totalsHeadRow = document.createElement('tr');
  for (const key of ['dev.snap.impl', 'dev.snap.passed']) {
    const th = document.createElement('th');
    th.scope = 'col';
    th.textContent = tr(key);
    totalsHeadRow.appendChild(th);
  }
  totalsHead.appendChild(totalsHeadRow);
  totalsTable.appendChild(totalsHead);
  const totalsBody = document.createElement('tbody');
  for (const name of VERIFIERS) {
    const row = document.createElement('tr');
    const th = document.createElement('th');
    th.scope = 'row';
    th.textContent = VERIFIER_LABEL[name];
    const td = document.createElement('td');
    const info = payload.verifiers && payload.verifiers[name];
    if (payload.totals && payload.totals[name]) {
      td.textContent = payload.totals[name];
    } else if (info && info.total) {
      td.textContent = `${info.matched}/${info.total}`;
    } else {
      td.textContent = '—';
    }
    row.appendChild(th);
    row.appendChild(td);
    totalsBody.appendChild(row);
  }
  totalsTable.appendChild(totalsBody);
  totalsRoot.replaceChildren(totalsTable);

  const detailTable = document.createElement('table');
  detailTable.className = 'compare detail';
  const detailHead = document.createElement('thead');
  const detailHeadRow = document.createElement('tr');
  const headers = [
    tr('dev.snap.vector'),
    tr('dev.snap.expect'),
    ...VERIFIERS.map((name) => VERIFIER_LABEL[name]),
  ];
  for (const label of headers) {
    const th = document.createElement('th');
    th.scope = 'col';
    th.textContent = label;
    detailHeadRow.appendChild(th);
  }
  detailHead.appendChild(detailHeadRow);
  detailTable.appendChild(detailHead);
  const detailBody = document.createElement('tbody');
  for (const item of payload.rows || []) {
    const row = document.createElement('tr');
    const idCell = document.createElement('th');
    idCell.scope = 'row';
    idCell.textContent = item.id || '';
    row.appendChild(idCell);
    const expectCell = document.createElement('td');
    expectCell.textContent = item.expect || '';
    row.appendChild(expectCell);
    for (const name of VERIFIERS) {
      const td = document.createElement('td');
      td.textContent = cellText(item.results && item.results[name]);
      row.appendChild(td);
    }
    detailBody.appendChild(row);
  }
  detailTable.appendChild(detailBody);
  rowsRoot.replaceChildren(detailTable);
  const detail = document.getElementById('interop-snapshot-detail');
  if (detail) detail.hidden = false;
}

async function setupInteropSnapshot() {
  const totalsRoot = document.getElementById('interop-snapshot-totals');
  if (!totalsRoot) return;
  try {
    const response = await fetch('/interop-matrix.json', { cache: 'no-store' });
    if (!response.ok) return;
    const payload = await response.json();
    renderInteropSnapshot(payload);
    document.querySelectorAll('.langs a[data-lang]').forEach((link) => {
      link.addEventListener('click', () => {
        queueMicrotask(() => renderInteropSnapshot(payload));
      });
    });
  } catch {
    /* The no-JS fallback links stay visible. */
  }
}

function setupDevPage() {
  setupQuickstart();
  setupInteropSnapshot();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', setupDevPage);
} else {
  setupDevPage();
}
