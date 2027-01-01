// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

// Kit de base comum — PT | EN | FR.
// Ordem da língua: ?lang= no endereço > escolha guardada > língua do browser
// (pt-* → PT, fr-* → FR, en-* → EN; a primeira destas na lista do browser ganha; se nenhuma, EN).

export const LANGS = ['pt', 'en', 'fr'];
export const HTML_LANG = { pt: 'pt-PT', en: 'en-GB', fr: 'fr-FR' };
export const OG_LOCALE = { pt: 'pt_PT', en: 'en_GB', fr: 'fr_FR' };
export const LANG_NAME = { pt: 'Português', en: 'English', fr: 'Français' };

export function detectLang(languages = []) {
  for (const l of languages || []) {
    const p = String(l).toLowerCase().split('-')[0];
    if (LANGS.includes(p)) return p;
  }
  return 'en';
}

export const normLang = (x) => (LANGS.includes(String(x || '').toLowerCase()) ? String(x).toLowerCase() : null);

export function t(strings, lang, key, params = {}) {
  const s = strings[lang]?.[key] ?? strings.pt?.[key];
  if (s === undefined) return key;
  return String(s).replace(/\{(\w+)\}/g, (_, k) => (k in params ? String(params[k]) : `{${k}}`));
}

function setMeta(sel, value) {
  const el = document.querySelector(sel);
  if (el && value != null) el.setAttribute('content', value);
}

export function applyI18n({ lang, tr, origin, path = '/' }) {
  document.documentElement.lang = HTML_LANG[lang] || 'pt-PT';
  document.querySelectorAll('[data-i18n]').forEach((el) => { el.textContent = tr(el.dataset.i18n); });
  document.querySelectorAll('[data-i18n-html]').forEach((el) => { el.innerHTML = tr(el.dataset.i18nHtml); });
  document.querySelectorAll('[data-i18n-attr]').forEach((el) => {
    for (const pair of el.dataset.i18nAttr.split(';')) {
      const [attr, key] = pair.split(':');
      if (attr && key) el.setAttribute(attr.trim(), tr(key.trim()));
    }
  });
  const titleKey = document.documentElement.dataset.titleKey || 'meta.title';
  const title = tr(titleKey);
  if (title && title !== titleKey) document.title = title;
  setMeta('meta[name="description"]', tr('meta.desc'));
  setMeta('meta[property="og:title"]', title);
  setMeta('meta[property="og:description"]', tr('meta.desc'));
  setMeta('meta[name="twitter:title"]', title);
  setMeta('meta[name="twitter:description"]', tr('meta.shortDesc') !== 'meta.shortDesc' ? tr('meta.shortDesc') : tr('meta.desc'));
  setMeta('meta[property="og:locale"]', OG_LOCALE[lang]);
  document.querySelectorAll('meta[property="og:locale:alternate"]').forEach((m, i) => {
    const others = LANGS.filter((l) => l !== lang).map((l) => OG_LOCALE[l]);
    if (others[i]) m.setAttribute('content', others[i]);
  });
  if (origin) {
    const url = `${origin}${path}${path.includes('?') ? '&' : '?'}lang=${lang}`;
    setMeta('meta[property="og:url"]', url);
    document.querySelector('link[rel="canonical"]')?.setAttribute('href', url);
  }
  document.querySelectorAll('.langs a[data-lang]').forEach((a) => {
    if (a.dataset.lang === lang) a.setAttribute('aria-current', 'true');
    else a.removeAttribute('aria-current');
  });
  hardenExternalLinks(document);
}

function isInternalHost(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/\.$/, '');
  return host === 'botvow.org' || host.endsWith('.botvow.org');
}

function isExternalHttpHref(href) {
  if (!href) return false;
  const raw = String(href).trim();
  if (!raw || raw.charAt(0) === '#' || /^(mailto|javascript|blob|data):/i.test(raw)) return false;
  // Relative paths stay on this site. Only absolute http(s) URLs can be external.
  if (!/^https?:\/\//i.test(raw) && !raw.startsWith('//')) return false;
  try {
    const base = typeof location !== 'undefined' ? location.href : 'https://botvow.org/';
    const url = new URL(raw.startsWith('//') ? `https:${raw}` : raw, base);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return false;
    if (isInternalHost(url.hostname)) return false;
    if (typeof location !== 'undefined' && url.hostname === location.hostname) return false;
    return true;
  } catch {
    return false;
  }
}

export function hardenExternalLinks(root) {
  if (!root || typeof root.querySelectorAll !== 'function') return;
  root.querySelectorAll('a[href]').forEach((anchor) => {
    if (!isExternalHttpHref(anchor.getAttribute('href'))) return;
    if (anchor.getAttribute('target') !== '_blank') anchor.setAttribute('target', '_blank');
    const tokens = String(anchor.getAttribute('rel') || '').split(/\s+/).filter(Boolean);
    let changed = false;
    for (const token of ['noopener', 'noreferrer']) {
      if (!tokens.includes(token)) {
        tokens.push(token);
        changed = true;
      }
    }
    if (changed || !anchor.getAttribute('rel')) anchor.setAttribute('rel', tokens.join(' '));
  });
}

let watchingExternalLinks = false;

function watchExternalLinks() {
  if (watchingExternalLinks || typeof document === 'undefined' || typeof MutationObserver === 'undefined') return;
  watchingExternalLinks = true;
  const run = () => hardenExternalLinks(document);
  run();
  const observer = new MutationObserver(run);
  observer.observe(document.documentElement, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ['href'],
  });
}

export function initLang({ storageKey, origin, path = '/', strings }) {
  const store = {
    get: () => { try { return localStorage.getItem(storageKey); } catch { return null; } },
    set: (v) => { try { localStorage.setItem(storageKey, v); } catch { /* modo privado */ } },
  };
  const fromUrl = normLang(new URLSearchParams(location.search).get('lang'));
  let lang = fromUrl || normLang(store.get()) || detectLang(navigator.languages?.length ? navigator.languages : [navigator.language]);
  const tr = (k, p) => t(strings, lang, k, p);

  function apply() { applyI18n({ lang, tr, origin, path }); }

  function setLang(l) {
    if (!normLang(l) || l === lang) return;
    lang = l;
    store.set(l);
    const u = new URL(location.href);
    u.searchParams.set('lang', l);
    history.replaceState(null, '', u);
    apply();
  }

  document.querySelectorAll('.langs a[data-lang]').forEach((a) => {
    a.addEventListener('click', (e) => { e.preventDefault(); setLang(a.dataset.lang); });
  });

  apply();
  watchExternalLinks();
  return { getLang: () => lang, setLang, tr: (k, p) => t(strings, lang, k, p) };
}
