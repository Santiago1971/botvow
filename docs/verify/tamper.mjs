// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

// Flip one character inside a signed field. The result stays valid JSON so
// Web Crypto runs and fails on the hash or signature, not on a parse error.

const clone = (value) => JSON.parse(JSON.stringify(value));

function flipChar(ch) {
  if (ch >= "0" && ch <= "8") return String.fromCharCode(ch.charCodeAt(0) + 1);
  if (ch === "9") return "0";
  if (ch >= "a" && ch <= "y") return String.fromCharCode(ch.charCodeAt(0) + 1);
  if (ch === "z") return "a";
  if (ch >= "A" && ch <= "Y") return String.fromCharCode(ch.charCodeAt(0) + 1);
  if (ch === "Z") return "A";
  return "x";
}

function flipLast(text) {
  const from = text[text.length - 1];
  const to = flipChar(from);
  return { text: text.slice(0, -1) + to, from, to };
}

function note(seq, field, from, to) {
  return { seq, field, from, to };
}

/**
 * Mutate one signed character of a receipt chain.
 * Prefers purchase_result.amount_minor, then a summary, then genesis purpose.
 * Returns { log, seq, field, from, to }.
 */
export function flipOneSignedByte(receipt) {
  if (!Array.isArray(receipt) || !receipt.length) {
    throw new Error("not a receipt chain");
  }
  const log = clone(receipt);
  for (const entry of log) {
    const result = entry && entry.content && entry.content.purchase_result;
    if (result && Number.isInteger(result.amount_minor)) {
      const flipped = flipLast(String(result.amount_minor));
      const next = Number(flipped.text);
      if (!Number.isInteger(next) || next === result.amount_minor) continue;
      result.amount_minor = next;
      return { log, ...note(entry.seq, "purchase_result.amount_minor", flipped.from, flipped.to) };
    }
  }
  for (const entry of log) {
    const summary = entry && entry.content && entry.content.summary;
    if (typeof summary === "string" && summary.length) {
      const flipped = flipLast(summary);
      entry.content.summary = flipped.text;
      return { log, ...note(entry.seq, "summary", flipped.from, flipped.to) };
    }
  }
  for (const entry of log) {
    const purpose = entry && entry.content && entry.content.purpose;
    if (typeof purpose === "string" && purpose.length) {
      const flipped = flipLast(purpose);
      entry.content.purpose = flipped.text;
      return { log, ...note(entry.seq, "purpose", flipped.from, flipped.to) };
    }
  }
  throw new Error("no signed field to flip");
}

export function flipJsonText(text) {
  const parsed = JSON.parse(String(text || ""));
  const flipped = flipOneSignedByte(parsed);
  return {
    text: JSON.stringify(flipped.log, null, 2) + "\n",
    seq: flipped.seq,
    field: flipped.field,
    from: flipped.from,
    to: flipped.to,
  };
}
