// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

// Render a verifier reason with its BV-* code, English hint and docs link.
import { describeError } from "./errors.mjs";

export function appendErrorItem(ul, err, L) {
  const info = describeError(err, { absolute: false });
  const li = document.createElement("li");
  li.className = "error-item";

  const code = document.createElement("span");
  code.className = "error-code";
  code.textContent = `[${info.code}]`;

  const reason = document.createElement("span");
  reason.className = "error-reason";
  reason.textContent = info.reason;

  const hint = document.createElement("span");
  hint.className = "error-hint";
  const hintLabel = L && typeof L.tr === "function" ? L.tr("verify.errorHint") : "Hint";
  hint.textContent = `${hintLabel}: ${info.hint}`;

  const link = document.createElement("a");
  link.className = "error-doc";
  link.href = info.href;
  try {
    const url = new URL(info.href, typeof location !== "undefined" ? location.href : "https://botvow.org/");
    const host = String(url.hostname || "").toLowerCase();
    const internal = host === "botvow.org" || host.endsWith(".botvow.org");
    if ((url.protocol === "http:" || url.protocol === "https:") && !internal) {
      link.target = "_blank";
      link.rel = "noopener noreferrer";
    }
  } catch {
    /* Relative docs links stay in the same tab. */
  }
  link.textContent = L && typeof L.tr === "function" ? L.tr("verify.errorDocs") : "docs/errors.md";

  li.append(code, document.createTextNode(" "), reason, hint, link);
  ul.append(li);
  return li;
}

export function renderErrorList(errors, L) {
  const ul = document.createElement("ul");
  ul.className = "errors";
  for (const err of errors || []) appendErrorItem(ul, err, L);
  return ul;
}
