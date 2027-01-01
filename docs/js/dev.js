// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

import { initLang } from './i18n.js?v=20261229c';
import { STRINGS } from './strings.js?v=20261231e';

const ORIGIN = 'https://botvow.org';
const path = document.documentElement.dataset.i18nPath || '/dev/';

initLang({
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

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', setupQuickstart);
} else {
  setupQuickstart();
}
