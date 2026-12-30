// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Additive key pinning for BotVow verification.
 * Receipt wire formats are unchanged. After cryptographic verification,
 * every genesis party must match a pinned key or fingerprint. Optional
 * per-key metadata is then evaluated against each receipt entry timestamp.
 */

import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const UNTRUSTED_KEY = "untrusted_key";
export const KEY_NOT_YET_VALID = "key_not_yet_valid";
export const KEY_EXPIRED = "key_expired";
export const KEY_REVOKED = "key_revoked";
export const TRUST_POLICY_ERRORS = [UNTRUSTED_KEY, KEY_NOT_YET_VALID, KEY_EXPIRED, KEY_REVOKED];

const PRIVATE_FIELDS = new Set(["privkey", "pq_privkey", "private_key", "secret_key"]);
const ISO8601_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function isHex(text) {
  return typeof text === "string" && text.length > 0 && text.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(text);
}

export function decodeKeyBytes(value) {
  if (value == null) return null;
  if (value instanceof Uint8Array) return value;
  if (typeof Buffer !== "undefined" && Buffer.isBuffer(value)) return new Uint8Array(value);
  if (typeof value !== "string") return null;
  const text = value.trim();
  if (!text) return null;
  if (isHex(text)) {
    try {
      return new Uint8Array(Buffer.from(text, "hex"));
    } catch {
      /* fall through */
    }
  }
  for (const encoding of ["base64url", "base64"]) {
    try {
      const raw = Buffer.from(text, encoding);
      if (raw.length) return new Uint8Array(raw);
    } catch {
      /* try next */
    }
  }
  return null;
}

/** Canonical fingerprint: sha256:<hex> of Ed25519 bytes, or Ed25519 || ML-DSA-87. */
export function publicKeyFingerprint(edRaw, pqRaw = null) {
  if (!edRaw || !edRaw.length) throw new Error("public key fingerprint needs Ed25519 public key bytes");
  const material = pqRaw && pqRaw.length ? Buffer.concat([Buffer.from(edRaw), Buffer.from(pqRaw)]) : Buffer.from(edRaw);
  return "sha256:" + sha256Hex(material);
}

function fingerprintHex(value) {
  const text = String(value || "").trim().toLowerCase();
  return text.startsWith("sha256:") ? text.slice(7) : text;
}

export function parseIso8601Utc(value, field) {
  if (typeof value !== "string" || !value.trim()) {
    throw new Error(`trust store ${field} must be an ISO-8601 UTC timestamp`);
  }
  const text = value.trim();
  if (!ISO8601_UTC.test(text)) {
    throw new Error(`trust store ${field} is not a parseable ISO-8601 UTC timestamp: ${value}`);
  }
  const ms = Date.parse(text);
  if (Number.isNaN(ms)) {
    throw new Error(`trust store ${field} is not a parseable ISO-8601 UTC timestamp: ${value}`);
  }
  return ms;
}

function parseReceiptTs(value) {
  try {
    return parseIso8601Utc(value, "ts");
  } catch {
    return null;
  }
}

function partyEd25519(party) {
  if (!party || typeof party !== "object") return null;
  for (const field of ["pubkey", "ed25519_public_key", "public_key", "ed25519"]) {
    const raw = decodeKeyBytes(party[field]);
    if (raw && raw.length === 32) return raw;
  }
  return null;
}

function partyMldsa87(party) {
  if (!party || typeof party !== "object") return null;
  for (const field of ["pq_pubkey", "mldsa87_public_key", "pq_public_key"]) {
    const raw = decodeKeyBytes(party[field]);
    if (raw && raw.length === 2592) return raw;
  }
  return null;
}

export class TrustEntry {
  constructor() {
    this.fingerprints = new Set();
    this.prefixes = new Set();
    this.keys = new Set();
    this.label = null;
    this.notBefore = null;
    this.notAfter = null;
    this.revokedAt = null;
    this.revoked = false;
  }

  addFingerprint(value) {
    const text = fingerprintHex(value);
    if (!text || !/^[0-9a-f]+$/.test(text)) return;
    if (text.length === 64) this.fingerprints.add(text);
    else if (text.length === 16) this.prefixes.add(text);
  }

  addKeyBytes(raw) {
    if (!raw || !raw.length) return;
    const blob = Buffer.from(raw);
    this.keys.add(blob.toString("hex"));
    const digest = sha256Hex(blob);
    this.fingerprints.add(digest);
    this.prefixes.add(digest.slice(0, 16));
  }

  addParty(party) {
    if (!party || typeof party !== "object") return;
    const ed = partyEd25519(party);
    const pq = partyMldsa87(party);
    if (ed) this.addKeyBytes(ed);
    if (pq) this.addKeyBytes(pq);
    if (ed) {
      try {
        this.addFingerprint(publicKeyFingerprint(ed, pq));
      } catch {
        /* ignore */
      }
    }
    if (typeof party.fingerprint === "string") this.addFingerprint(party.fingerprint);
  }

  matchesParty(party) {
    const ed = partyEd25519(party);
    const pq = partyMldsa87(party);
    const keys = [];
    const fps = [];
    if (ed) {
      keys.push(ed);
      fps.push(sha256Hex(ed));
      try {
        fps.push(fingerprintHex(publicKeyFingerprint(ed, pq)));
      } catch {
        /* ignore */
      }
    }
    if (pq) {
      keys.push(pq);
      fps.push(sha256Hex(pq));
    }
    if (party && typeof party.fingerprint === "string") fps.push(fingerprintHex(party.fingerprint));
    for (const key of keys) {
      if (this.keys.has(Buffer.from(key).toString("hex"))) return true;
    }
    for (const digest of fps) {
      const hex = String(digest || "").toLowerCase();
      if (this.fingerprints.has(hex)) return true;
      if (hex.length >= 16 && this.prefixes.has(hex.slice(0, 16))) return true;
    }
    return false;
  }

  policyError(receiptTs) {
    if (receiptTs == null) return null;
    if (this.revoked && this.revokedAt == null) return KEY_REVOKED;
    if (this.revokedAt != null && receiptTs >= this.revokedAt) return KEY_REVOKED;
    if (this.notBefore != null && receiptTs < this.notBefore) return KEY_NOT_YET_VALID;
    if (this.notAfter != null && receiptTs > this.notAfter) return KEY_EXPIRED;
    return null;
  }
}

export class TrustStore {
  constructor() {
    this.entries = [];
    this.fingerprints = new Set();
    this.prefixes = new Set();
    this.keys = new Set();
  }

  addEntry(entry) {
    this.entries.push(entry);
    for (const fp of entry.fingerprints) this.fingerprints.add(fp);
    for (const prefix of entry.prefixes) this.prefixes.add(prefix);
    for (const key of entry.keys) this.keys.add(key);
  }

  matchingEntries(party) {
    return this.entries.filter((entry) => entry.matchesParty(party));
  }

  matchesParty(party) {
    return this.matchingEntries(party).length > 0;
  }
}

function looksLikeReceipt(value) {
  if (!Array.isArray(value) || !value.length || !value[0] || typeof value[0] !== "object") return false;
  const first = value[0];
  if (typeof first.spec === "string" && first.spec.startsWith("botvow/")) return true;
  return "chain_id" in first && "seq" in first && "entry_hash" in first;
}

function applyLifecycle(entry, source) {
  if (!source || typeof source !== "object") return;
  if (Object.prototype.hasOwnProperty.call(source, "label") && source.label != null) {
    if (typeof source.label !== "string") throw new Error("trust store label must be a string");
    entry.label = source.label;
  }
  for (const field of ["not_before", "not_after", "revoked_at"]) {
    if (!Object.prototype.hasOwnProperty.call(source, field) || source[field] == null) continue;
    const parsed = parseIso8601Utc(source[field], field);
    if (field === "not_before") entry.notBefore = parsed;
    if (field === "not_after") entry.notAfter = parsed;
    if (field === "revoked_at") entry.revokedAt = parsed;
  }
  if (Object.prototype.hasOwnProperty.call(source, "revoked") && source.revoked != null) {
    if (typeof source.revoked !== "boolean") throw new Error("trust store revoked must be a boolean");
    entry.revoked = source.revoked;
  }
}

function ingestEntry(store, entry) {
  if (typeof entry === "string") {
    const text = entry.trim();
    const item = new TrustEntry();
    const hex = fingerprintHex(text);
    if ((/^sha256:/i.test(text) || hex.length === 16 || hex.length === 64) && /^[0-9a-f]+$/.test(hex)) {
      item.addFingerprint(text);
      if (hex.length === 64) {
        const raw = decodeKeyBytes(hex);
        if (raw && raw.length === 32) item.addKeyBytes(raw);
      }
      if (item.fingerprints.size || item.prefixes.size || item.keys.size) store.addEntry(item);
      return;
    }
    const raw = decodeKeyBytes(text);
    if (raw) {
      item.addKeyBytes(raw);
      store.addEntry(item);
    }
    return;
  }
  if (entry && typeof entry === "object" && !Array.isArray(entry)) {
    const cleaned = {};
    for (const [k, v] of Object.entries(entry)) {
      if (!PRIVATE_FIELDS.has(k)) cleaned[k] = v;
    }
    const item = new TrustEntry();
    applyLifecycle(item, cleaned);
    item.addParty(cleaned);
    if (item.fingerprints.size || item.prefixes.size || item.keys.size) store.addEntry(item);
  }
}

function ingestJsonValue(store, value) {
  if (Array.isArray(value)) {
    if (looksLikeReceipt(value)) return;
    for (const item of value) ingestEntry(store, item);
    return;
  }
  if (value && typeof value === "object") {
    if (Array.isArray(value.trusted_keys)) {
      for (const item of value.trusted_keys) ingestEntry(store, item);
      return;
    }
    if (Array.isArray(value.keys)) {
      for (const item of value.keys) ingestEntry(store, item);
      return;
    }
    ingestEntry(store, value);
  }
}

function isKeyFilename(name) {
  const lower = name.toLowerCase();
  return lower.endsWith(".json") || lower.endsWith(".pub") || lower.endsWith(".pub.json");
}

function walkFiles(dir, acc) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (entry.name === ".git" || entry.name === "__pycache__" || entry.name === "node_modules") continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkFiles(full, acc);
    else if (entry.isFile() && isKeyFilename(entry.name)) acc.push(full);
  }
}

export function loadTrustStore(filePath) {
  if (!filePath) throw new Error("trusted-keys path is empty");
  if (!fs.existsSync(filePath)) throw new Error(`trusted-keys path not found: ${filePath}`);
  const store = new TrustStore();
  const stat = fs.statSync(filePath);
  if (stat.isDirectory()) {
    const files = [];
    walkFiles(filePath, files);
    for (const full of files) {
      let text;
      try {
        text = fs.readFileSync(full, "utf8");
      } catch {
        continue;
      }
      try {
        ingestJsonValue(store, JSON.parse(text));
      } catch (err) {
        if (err && /trust store/.test(String(err.message || err))) throw err;
        const trimmed = text.trim();
        if (trimmed) ingestEntry(store, trimmed);
      }
    }
    return store;
  }
  const value = JSON.parse(fs.readFileSync(filePath, "utf8"));
  ingestJsonValue(store, value);
  return store;
}

export function receiptParties(receipt) {
  if (!Array.isArray(receipt) || !receipt.length || !receipt[0] || typeof receipt[0] !== "object") return [];
  const content = receipt[0].content && typeof receipt[0].content === "object" ? receipt[0].content : {};
  return Array.isArray(content.parties) ? content.parties.filter((p) => p && typeof p === "object") : [];
}

function receiptTimestamps(receipt) {
  const stamps = [];
  if (!Array.isArray(receipt)) return stamps;
  for (const entry of receipt) {
    if (!entry || typeof entry !== "object") continue;
    const parsed = parseReceiptTs(entry.ts);
    if (parsed != null) stamps.push(parsed);
  }
  return stamps;
}

function partyLabel(party) {
  const kid = party.kid || "(unknown kid)";
  let fp = null;
  const ed = partyEd25519(party);
  const pq = partyMldsa87(party);
  if (ed) {
    try {
      fp = publicKeyFingerprint(ed, pq);
    } catch {
      fp = null;
    }
  }
  return { kid, fp };
}

function entryAllows(matches, stamp) {
  let first = null;
  for (const entry of matches) {
    const err = entry.policyError(stamp);
    if (!err) return null;
    if (!first) first = err;
  }
  return first;
}

export function trustPolicyErrors(receipt, store) {
  const errors = [];
  const parties = receiptParties(receipt);
  for (const party of parties) {
    if (store.matchesParty(party)) continue;
    const { kid, fp } = partyLabel(party);
    let detail = `${UNTRUSTED_KEY}: signer ${kid} is not in the trust store`;
    if (fp) detail += ` (fingerprint ${fp})`;
    errors.push(detail);
  }
  if (errors.length) return { code: UNTRUSTED_KEY, errors };

  let stamps = receiptTimestamps(receipt);
  if (!stamps.length) stamps = [null];
  let code = null;
  for (const party of parties) {
    const matches = store.matchingEntries(party);
    const { kid, fp } = partyLabel(party);
    for (const stamp of stamps) {
      const policy = entryAllows(matches, stamp);
      if (!policy) continue;
      if (!code) code = policy;
      const when = stamp == null ? "(missing ts)" : new Date(stamp).toISOString().replace(/\.\d{3}Z$/, "Z");
      let detail = `${policy}: signer ${kid} at ${when}`;
      if (fp) detail += ` (fingerprint ${fp})`;
      errors.push(detail);
      break;
    }
  }
  return { code, errors };
}

export function untrustedKeyErrors(receipt, store) {
  const result = trustPolicyErrors(receipt, store);
  return result.code === UNTRUSTED_KEY ? result.errors : [];
}

export function applyTrustStore(result, receipt, store) {
  if (!store || !result || !result.ok) return result;
  const policy = trustPolicyErrors(receipt, store);
  if (!policy.errors.length) return { ...result, trusted: true };
  return {
    ...result,
    ok: false,
    error: policy.code,
    reason: policy.code,
    trusted: false,
    errors: [...(result.errors || []), ...policy.errors],
  };
}

export function isTrustPolicyError(code) {
  return TRUST_POLICY_ERRORS.includes(code);
}
