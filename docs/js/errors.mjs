// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Stable BV-* verification codes for the Node verifier, CLI, browser UI and
 * GitHub Action. The table is generated from tools/botvow/errors.py into
 * js/errors.json. Original verifier reason strings stay unchanged.
 */

import table from "./errors.json" with { type: "json" };

const COMPILED = (table.rules || []).map((rule) => ({
  code: rule.code,
  re: new RegExp(rule.pattern, rule.flags || ""),
}));

export const ERROR_TABLE = table;
export const DOC_PATH = table.doc_path;
export const DOC_URL = table.doc_url;
export const SITE_DOC_PATH = table.site_doc_path;
export const FALLBACK_CODE = table.fallback || "BV-REJECTED";

function stripPrefix(message) {
  return String(message || "").replace(/^receipt \d+:\s*/, "");
}

export function classify(message) {
  const text = stripPrefix(message);
  for (const rule of COMPILED) {
    if (rule.re.test(text)) return rule.code;
  }
  return FALLBACK_CODE;
}

export function hintFor(code) {
  const info = table.codes[code] || table.codes[FALLBACK_CODE];
  return info && info.hint ? info.hint : "";
}

export function meaningFor(code) {
  const info = table.codes[code] || table.codes[FALLBACK_CODE];
  return info && info.meaning ? info.meaning : "";
}

export function docAnchor(code) {
  const info = table.codes[code];
  if (info && info.anchor) return info.anchor;
  return String(code || FALLBACK_CODE).toLowerCase();
}

export function docHref(code, { absolute = true } = {}) {
  const anchor = docAnchor(code);
  if (absolute) return `${DOC_URL}#${anchor}`;
  return `${SITE_DOC_PATH}#${anchor}`;
}

export function formatError(message, { absolute = true } = {}) {
  const original = String(message);
  const code = classify(original);
  const hint = hintFor(code);
  return `error [${code}]: ${original}. Hint: ${hint} See ${docHref(code, { absolute })}`;
}

export function formatErrors(errors, options) {
  return (errors || []).map((item) => formatError(item, options));
}

export function codesFor(errors) {
  return (errors || []).map((item) => classify(String(item)));
}

export function primaryCode(errors) {
  const codes = codesFor(errors);
  return codes.length ? codes[0] : null;
}

export function describeError(message, { absolute = true } = {}) {
  const original = String(message);
  const code = classify(original);
  return {
    code,
    reason: original,
    hint: hintFor(code),
    meaning: meaningFor(code),
    href: docHref(code, { absolute }),
    anchor: docAnchor(code),
  };
}

export function attachCodes(result) {
  const out = { ...result };
  let errors = out.errors || [];
  if (!Array.isArray(errors)) errors = [errors];
  if (out.ok === true || (!errors.length && out.ok !== false)) {
    if (out.code === undefined) out.code = null;
    if (out.codes === undefined) out.codes = [];
    return out;
  }
  let codes = codesFor(errors);
  if (!codes.length && out.error) codes = [classify(String(out.error))];
  out.codes = codes;
  out.code = codes.length ? codes[0] : FALLBACK_CODE;
  return out;
}
