// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Shared BotVow verifier logic: canonical JSON, receipt rules helpers, and the
 * purchase-mandate profile. No Node builtins, no DOM, no network.
 * Used by js/botvow.mjs (Node) and js/botvow-browser.mjs (Web Crypto).
 */

import { attachCodes } from "./errors.mjs";

export const SPEC = "botvow/0.1";
export const SPEC_V2 = "botvow/0.2";
export const SPEC_V3 = "botvow/0.3";
export const KNOWN_SPECS = [SPEC, SPEC_V2, SPEC_V3];
export const PQ_ALG = "ML-DSA-87";
export const PURCHASE_MANDATE_PROFILE = "botvow-purchase-mandate/0.1";
export const PURCHASE_RESULT_PROFILE = "botvow-purchase-result/0.1";

export const PQ_CONTEXT = utf8("botvow/0.2");
export const PQ_CONTEXT_V3 = utf8("botvow/0.3");
export const KID_V2_TAG = utf8("botvow/0.2-kid\0");
export const REVOKE_EFFECT = "from_this_entry_on_this_key_authorises_nothing";
export const GENESIS_PREV = "0".repeat(64);
export const ENTRY_KEYS = ["spec", "chain_id", "seq", "prev_hash", "ts", "type", "author", "content", "signatures", "entry_hash"];
export const TYPES = ["genesis", "proposal", "counter", "agreement", "amendment", "termination", "seal"];
export const TYPES_V3 = [...TYPES, "revoke"];
export const CO_SIGNED = new Set(["genesis", "agreement", "seal"]);
export const PARTY_KEYS = new Set(["kid", "name", "pubkey", "kind", "platform", "agent_card"]);
export const PARTY_KEYS_V2 = new Set([...PARTY_KEYS, "pq_alg", "pq_pubkey"]);
export const PARTY_KINDS = new Set(["bot", "agent"]);
export const FORBIDDEN = new Set(["rules", "own_rules", "exceptions", "exception", "rules_override", "policy_override"]);
export const SIG_KEYS = new Set(["kid", "alg", "sig"]);
export const REF_KEYS = new Set(["type", "sha256", "id", "vct", "media_type"]);
export const PURCHASE_STATUSES = new Set(["captured", "declined", "refunded", "failed"]);
export const PURCHASE_COUNTED = new Set(["captured", "refunded"]);
export const PURCHASE_SECRETS = new Set(["pan", "cvv", "cvc", "card_number", "primary_account_number", "account_number"]);
export const TS_UTC = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/;
export const HEX64 = /^[0-9a-f]{64}$/;
export const ISO4217 = /^[A-Z]{3}$/;
export const ED25519_PUB_LEN = 32;
export const MLDSA87_PUB_LEN = 2592;
export const ED25519_SIG_LEN = 64;
export const MLDSA87_SIG_LEN = 4627;

export function utf8(s) {
  return new TextEncoder().encode(String(s));
}

export const isObj = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
export const sameSet = (a, b) => a.size === b.size && [...a].every((x) => b.has(x));
export const sorted = (xs) => [...xs].sort();
export const pyList = (xs) => `[${sorted(xs).map((x) => pyRepr(x)).join(", ")}]`;
export const pyRepr = (v) => {
  if (typeof v === "string") return `'${v.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}'`;
  if (v === null || v === undefined) return "None";
  if (typeof v === "boolean") return v ? "True" : "False";
  return String(v);
};

export const sortKeys = (v) => Array.isArray(v) ? v.map(sortKeys)
  : isObj(v) ? Object.keys(v).sort().reduce((o, k) => (o[k] = sortKeys(v[k]), o), {}) : v;

/** Serialize one JSON value. Objects emit keys in UTF-16 order; JSON.stringify would
 *  reorder integer-like keys ("2" before "10") and break RFC 8785. */
function canonText(v) {
  if (v === null) return "null";
  if (v === true) return "true";
  if (v === false) return "false";
  if (typeof v === "string") return JSON.stringify(v);
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new Error("non-finite numbers are not allowed in canonical JSON");
    if (Object.is(v, -0)) return "0";
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return `[${v.map(canonText).join(",")}]`;
  if (isObj(v)) {
    const keys = Object.keys(v).sort(); // JS string sort is UTF-16 code units (RFC 8785 §3.2.3)
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonText(v[k])}`).join(",")}}`;
  }
  throw new Error("unsupported type in canonical JSON");
}

/** Canonical JSON: UTF-16 sorted keys, no spaces, UTF-8. Same subset as tools/botvow.py canon(). */
export function canon(obj) {
  return utf8(canonText(obj));
}

export function hex(bytes) {
  return [...new Uint8Array(bytes)].map((x) => x.toString(16).padStart(2, "0")).join("");
}

export function concatBytes(...parts) {
  const arrays = parts.map((p) => p instanceof Uint8Array ? p : new Uint8Array(p));
  const out = new Uint8Array(arrays.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of arrays) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function ub64u(s) {
  if (typeof s !== "string") throw new Error("not base64url");
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - s.length % 4) % 4);
  if (typeof Buffer !== "undefined") return new Uint8Array(Buffer.from(s, "base64url"));
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bodyOf(e) {
  const out = {};
  for (const [k, v] of Object.entries(e)) {
    if (k !== "signatures" && k !== "entry_hash") out[k] = v;
  }
  return out;
}

export function withoutHash(e) {
  const out = {};
  for (const [k, v] of Object.entries(e)) {
    if (k !== "entry_hash") out[k] = v;
  }
  return out;
}

export function hasFloat(x) {
  if (typeof x === "number" && !Number.isInteger(x)) return true;
  if (Array.isArray(x)) return x.some(hasFloat);
  if (isObj(x)) return Object.values(x).some(hasFloat);
  return false;
}

export function extraKeys(obj, allowed) {
  return Object.keys(obj).filter((k) => !allowed.has(k));
}

export function keysEqual(obj, allowed) {
  const names = Object.keys(obj);
  return names.length === allowed.size && names.every((k) => allowed.has(k));
}

export function privateKeyFieldErrors(obj) {
  const found = [];
  const walk = (node) => {
    if (isObj(node)) {
      for (const [k, v] of Object.entries(node)) {
        if (k === "privkey" || k === "pq_privkey") found.push(k);
        walk(v);
      }
    } else if (Array.isArray(node)) {
      for (const v of node) walk(v);
    }
  };
  walk(obj);
  if (!found.length) return [];
  const names = sorted(new Set(found)).join(", ");
  return [`receipt contains a private key field (${names}); refuse to treat this as a BotVow receipt`];
}

export function expectedHeadOf(options) {
  if (!options || typeof options !== "object") return null;
  const head = options.expectedHead ?? options.head ?? null;
  return typeof head === "string" && head ? head : null;
}

export function collectReport(log) {
  const revocations = [];
  const refs = [];
  if (!Array.isArray(log)) return { revocations, refs };
  for (const e of log) {
    if (!isObj(e)) continue;
    const c = isObj(e.content) ? e.content : {};
    if (e.type === "revoke") {
      revocations.push({ seq: e.seq, kid: c.revoked_kid, effect: c.effect });
    }
    for (const ref of c.refs || []) {
      if (!isObj(ref)) continue;
      const item = { seq: e.seq, type: ref.type, sha256: ref.sha256 };
      for (const k of ["id", "vct", "media_type"]) {
        if (k in ref) item[k] = ref[k];
      }
      refs.push(item);
    }
  }
  return { revocations, refs };
}

export function coverageOf(log) {
  const last = Array.isArray(log) && log.length && isObj(log[log.length - 1]) ? log[log.length - 1] : null;
  return {
    valid_through_seq: last && Number.isInteger(last.seq) ? last.seq : null,
    as_of_ts: last && typeof last.ts === "string" ? last.ts : null,
    head_hash: last && typeof last.entry_hash === "string" ? last.entry_hash : null,
  };
}

export function formatCoverageLine(log) {
  const cov = coverageOf(log);
  if (cov.valid_through_seq == null || !cov.as_of_ts || !cov.head_hash) return null;
  return `valid through seq ${cov.valid_through_seq} (as of ${cov.as_of_ts}, head ${cov.head_hash.slice(0, 8)})`;
}

export function finishVerify(log, errors, options) {
  const expected = expectedHeadOf(options);
  if (expected && Array.isArray(log) && log.length && isObj(log[log.length - 1]) && log[log.length - 1].entry_hash !== expected) {
    errors.push("head hash differs from the published head (truncation or fork)");
  }
  const spec = Array.isArray(log) && log.length && isObj(log[0]) ? log[0].spec : null;
  const report = spec === SPEC_V3 ? collectReport(log) : { revocations: [], refs: [] };
  const cov = coverageOf(log);
  return attachCodes({
    ok: errors.length === 0,
    errors,
    head: cov.head_hash,
    spec: typeof spec === "string" ? spec : null,
    revocations: report.revocations,
    refs: report.refs,
    valid_through_seq: cov.valid_through_seq,
    as_of_ts: cov.as_of_ts,
    head_hash: cov.head_hash,
  });
}

export function unique(items) {
  const out = [];
  const seen = new Set();
  for (const item of items) {
    if (!seen.has(item)) {
      seen.add(item);
      out.push(item);
    }
  }
  return out;
}

export function coerceLogs(mandateReceipt, resultReceipt) {
  const logs = [];
  const push = (value) => {
    if (Array.isArray(value) && value.length && isObj(value[0])) logs.push(value);
    else if (Array.isArray(value) && value.length && Array.isArray(value[0])) {
      for (const log of value) if (Array.isArray(log)) logs.push(log);
    }
  };
  push(mandateReceipt);
  if (resultReceipt !== undefined && resultReceipt !== null) push(resultReceipt);
  return logs;
}

function purchaseWalk(obj, where, errors) {
  if (isObj(obj)) {
    const bad = [...FORBIDDEN].filter((k) => k in obj);
    if (bad.length) errors.push(`${where}: own rules or exceptions are not allowed (${pyList(bad)})`);
    const secrets = Object.keys(obj).map((k) => String(k).toLowerCase()).filter((k) => PURCHASE_SECRETS.has(k));
    if (secrets.length) errors.push(`${where}: payment secrets are not allowed (${pyList(secrets)})`);
    for (const value of Object.values(obj)) purchaseWalk(value, where, errors);
  } else if (Array.isArray(obj)) {
    for (const value of obj) purchaseWalk(value, where, errors);
  }
}

function minorError(value, name) {
  if (typeof value === "number" && !Number.isInteger(value)) return `${name} must be an integer (floats are rejected)`;
  if (typeof value !== "number" || !Number.isInteger(value)) return `${name} must be an integer`;
  if (value < 0) return `${name} must be zero or greater`;
  return null;
}

function allowlist(mandate, key, where, errors) {
  if (!(key in mandate)) return null;
  const value = mandate[key];
  if (!Array.isArray(value) || !value.length) {
    errors.push(`${where}: ${key} must be a non-empty list`);
    return "bad";
  }
  let ok = true;
  for (const item of value) {
    if (typeof item === "string" && item.includes("*")) {
      errors.push(`${where}: ${key} must not contain a wildcard`);
      ok = false;
    } else if (typeof item !== "string" || item === "") {
      errors.push(`${where}: ${key} entries must be non-empty strings`);
      ok = false;
    }
  }
  return ok ? value : "bad";
}

function entryRefs(entry) {
  const content = isObj(entry) ? entry.content : null;
  const refs = isObj(content) ? content.refs : null;
  if (!Array.isArray(refs)) return [];
  return refs.filter(isObj);
}

function refTypeErrors(entry, typeName, sha = null) {
  const hits = entryRefs(entry).filter((ref) => ref.type === typeName);
  if (!hits.length) return [`missing ref ${typeName}`];
  const errors = [];
  for (const ref of hits) {
    if (typeof ref.sha256 !== "string" || !HEX64.test(ref.sha256)) {
      errors.push(`ref ${typeName} sha256 must be 64 lowercase hex characters`);
    }
  }
  if (sha !== null && !hits.some((ref) => ref.sha256 === sha)) errors.push(`ref ${typeName} sha256 does not match`);
  return errors;
}

function mandateShape(entry, mandate) {
  const where = "purchase_mandate";
  const errors = [];
  if (!isObj(mandate)) return { info: null, errors: [`${where} must be an object`] };
  purchaseWalk(mandate, where, errors);
  if (mandate.profile !== PURCHASE_MANDATE_PROFILE) {
    errors.push(`${where}: profile must be ${pyRepr(PURCHASE_MANDATE_PROFILE)}`);
  }
  let mandateId = mandate.mandate_id;
  if (typeof mandateId !== "string" || mandateId === "") {
    errors.push(`${where}: mandate_id must be a non-empty string`);
    mandateId = null;
  }
  const amountError = minorError(mandate.max_amount_minor, `${where}: max_amount_minor`);
  if (amountError) errors.push(amountError);
  let currency = mandate.currency;
  if (typeof currency !== "string" || !ISO4217.test(currency)) {
    errors.push(`${where}: currency must be a 3-letter ISO 4217 code`);
    currency = null;
  }
  const merchants = allowlist(mandate, "merchant_allowlist", where, errors);
  const mccs = allowlist(mandate, "mcc_allowlist", where, errors);
  if (merchants === null && mccs === null) errors.push(`${where}: merchant_allowlist or mcc_allowlist is required`);
  let notBefore = mandate.not_before;
  let expires = mandate.expires;
  if (typeof notBefore !== "string" || !TS_UTC.test(notBefore)) {
    errors.push(`${where}: not_before must be RFC 3339 UTC (…Z)`);
    notBefore = null;
  }
  if (typeof expires !== "string" || !TS_UTC.test(expires)) {
    errors.push(`${where}: expires must be RFC 3339 UTC (…Z)`);
    expires = null;
  }
  if (notBefore && expires && notBefore > expires) errors.push(`${where}: not_before is after expires`);
  const purpose = mandate.purpose;
  if (typeof purpose !== "string" || !purpose.trim() || purpose.length > 200) {
    errors.push(`${where}: purpose must be a short non-empty string`);
  }
  const instrument = mandate.payment_instrument;
  let instrumentSha = null;
  if (!isObj(instrument) || !keysEqual(instrument, new Set(["provider", "kind", "ref_sha256"]))) {
    errors.push(`${where}: payment_instrument must contain only provider, kind and ref_sha256`);
  } else {
    if (typeof instrument.provider !== "string" || instrument.provider === "") {
      errors.push(`${where}: payment_instrument.provider must be a non-empty string`);
    }
    if (typeof instrument.kind !== "string" || instrument.kind === "") {
      errors.push(`${where}: payment_instrument.kind must be a non-empty string`);
    }
    if (typeof instrument.ref_sha256 !== "string" || !HEX64.test(instrument.ref_sha256)) {
      errors.push(`${where}: payment_instrument.ref_sha256 must be 64 lowercase hex characters`);
    } else {
      instrumentSha = instrument.ref_sha256;
      if (instrument.provider === "stripe" && instrument.kind === "shared_payment_token") {
        errors.push(...refTypeErrors(entry, "stripe.shared_payment_token", instrumentSha));
      } else if (!entryRefs(entry).some((ref) => ref.sha256 === instrumentSha)) {
        errors.push(`${where}: payment_instrument.ref_sha256 is not in content.refs`);
      }
    }
  }
  const purchases = mandate.max_purchases;
  const purchaseError = minorError(purchases, `${where}: max_purchases`);
  if (purchaseError) errors.push(purchaseError);
  else if (purchases < 1) errors.push(`${where}: max_purchases must be at least 1`);
  errors.push(...refTypeErrors(entry, "botvow.purchase_mandate"));
  let entryHashValue = entry.entry_hash;
  if (typeof entryHashValue !== "string" || !HEX64.test(entryHashValue)) {
    errors.push(`${where}: entry_hash must be 64 lowercase hex characters`);
    entryHashValue = null;
  }
  if (mandateId === null || entryHashValue === null) return { info: null, errors };
  const comparable = (
    amountError === null
    && currency !== null
    && notBefore !== null
    && expires !== null
    && notBefore <= expires
    && (Array.isArray(merchants) || Array.isArray(mccs))
    && typeof purchases === "number" && Number.isInteger(purchases) && purchases >= 1
  );
  return {
    info: {
      id: mandateId,
      entry_hash: entryHashValue,
      ok: comparable,
      max_amount_minor: mandate.max_amount_minor,
      currency,
      merchants: Array.isArray(merchants) ? merchants : null,
      mccs: Array.isArray(mccs) ? mccs : null,
      not_before: notBefore,
      expires,
      max_purchases: typeof purchases === "number" && Number.isInteger(purchases) ? purchases : null,
      cancelled: false,
    },
    errors,
  };
}

function resultShape(result) {
  const errors = [];
  if (!isObj(result)) return { info: null, errors: ["purchase_result must be an object"] };
  purchaseWalk(result, "purchase_result", errors);
  if (result.profile !== PURCHASE_RESULT_PROFILE) {
    errors.push(`purchase_result: profile must be ${pyRepr(PURCHASE_RESULT_PROFILE)}`);
  }
  let mandateId = result.mandate_id;
  if (typeof mandateId !== "string" || mandateId === "") {
    errors.push("purchase_result: mandate_id must be a non-empty string");
    mandateId = null;
  }
  let mandateHash = result.mandate_entry_hash;
  if (typeof mandateHash !== "string" || !HEX64.test(mandateHash)) {
    errors.push("purchase_result: mandate_entry_hash must be 64 lowercase hex characters");
    mandateHash = null;
  }
  return {
    info: { id: mandateId, mandate_entry_hash: mandateHash, body: result, shape_errors: errors },
    errors,
  };
}

function collectPurchase(logs) {
  const mandates = [];
  const results = [];
  const cancels = [];
  const shapeErrors = [];
  for (const log of logs) {
    for (const entry of log) {
      if (!isObj(entry) || !isObj(entry.content)) continue;
      const content = entry.content;
      if ("purchase_mandate" in content) {
        const { info, errors } = mandateShape(entry, content.purchase_mandate);
        shapeErrors.push(...errors);
        if (info) mandates.push(info);
      }
      if ("purchase_result" in content) {
        const { info, errors } = resultShape(content.purchase_result);
        shapeErrors.push(...errors);
        if (info) {
          info.entry = entry;
          results.push(info);
        }
      }
      if (!("purchase_mandate_cancel" in content)) continue;
      const cancel = content.purchase_mandate_cancel;
      if (entry.type !== "termination") {
        shapeErrors.push("purchase_mandate_cancel is only valid on a termination entry");
        continue;
      }
      if (!isObj(cancel)) {
        shapeErrors.push("purchase_mandate_cancel must be an object");
        continue;
      }
      purchaseWalk(cancel, "purchase_mandate_cancel", shapeErrors);
      const mandateId = cancel.mandate_id;
      const mandateHash = cancel.mandate_entry_hash;
      if (typeof mandateId !== "string" || mandateId === "") {
        shapeErrors.push("purchase_mandate_cancel: mandate_id must be a non-empty string");
        continue;
      }
      if (typeof mandateHash !== "string" || !HEX64.test(mandateHash)) {
        shapeErrors.push("purchase_mandate_cancel: mandate_entry_hash must be 64 lowercase hex characters");
        continue;
      }
      cancels.push({ id: mandateId, entry_hash: mandateHash });
    }
  }
  return { mandates, results, cancels, errors: shapeErrors };
}

/** Purchase-mandate profile rules. Same checks as tools/botvow.py check_mandate() after verify. */
export function mandateRuleErrors(logs) {
  if (!logs.length) return ["no receipt"];
  const { mandates, results, cancels, errors } = collectPurchase(logs);
  const ids = mandates.map((item) => item.id);
  for (const mandateId of sorted(new Set(ids))) {
    if (ids.filter((id) => id === mandateId).length > 1) errors.push(`duplicate mandate_id ${pyRepr(mandateId)}`);
  }
  const byId = {};
  const byHash = {};
  for (const item of mandates) {
    byHash[item.entry_hash] = item;
    if (ids.filter((id) => id === item.id).length === 1) byId[item.id] = item;
  }
  for (const cancel of cancels) {
    const match = byId[cancel.id];
    if (!match) {
      errors.push(`purchase_mandate_cancel names unknown mandate_id ${pyRepr(cancel.id)}`);
      continue;
    }
    if (cancel.entry_hash !== match.entry_hash) {
      errors.push(`purchase_mandate_cancel mandate_entry_hash does not match mandate ${cancel.id}`);
    }
    match.cancelled = true;
  }
  if (!mandates.length) errors.push("no purchase mandate");
  for (const item of mandates.filter((m) => m.cancelled)) {
    errors.push(`mandate ${item.id} is cancelled`);
  }
  if (!results.length) {
    if (mandates.length && !mandates.some((m) => m.cancelled)) errors.push("no purchase result to check");
    return unique(errors);
  }
  const counts = Object.fromEntries(mandates.map((item) => [item.entry_hash, 0]));
  for (const result of results) {
    const body = result.body;
    let linked = null;
    if (result.id !== null && result.mandate_entry_hash !== null) {
      const byHashHit = byHash[result.mandate_entry_hash];
      const byIdHit = byId[result.id];
      if (!byHashHit && !byIdHit) {
        errors.push(`mandate_id ${pyRepr(result.id)} does not match a purchase mandate`);
      } else if (!byHashHit || !byIdHit || byHashHit !== byIdHit) {
        if (byIdHit && (!byHashHit || byHashHit !== byIdHit)) {
          errors.push("mandate_entry_hash does not match the mandate entry");
        } else {
          errors.push(`mandate_id ${pyRepr(result.id)} does not match the mandate entry`);
        }
      } else {
        linked = byHashHit;
      }
    }
    if (!linked || !linked.ok) continue;
    const amountError = minorError(body.amount_minor, "amount_minor");
    if (amountError) errors.push(amountError);
    else if (typeof linked.max_amount_minor === "number" && Number.isInteger(linked.max_amount_minor)) {
      if (body.amount_minor > linked.max_amount_minor) {
        errors.push(`amount_minor ${body.amount_minor} is greater than max_amount_minor ${linked.max_amount_minor}`);
      }
    }
    if (linked.currency && body.currency !== linked.currency) {
      errors.push(`currency ${pyRepr(body.currency)} does not match mandate currency ${pyRepr(linked.currency)}`);
    }
    if (linked.merchants !== null && !linked.merchants.includes(body.merchant)) {
      errors.push(`merchant ${pyRepr(body.merchant)} is not in merchant_allowlist`);
    }
    if (linked.mccs !== null && !linked.mccs.includes(body.mcc)) {
      errors.push(`mcc ${pyRepr(body.mcc)} is not in mcc_allowlist`);
    }
    const purchasedAt = body.purchased_at;
    if (typeof purchasedAt !== "string" || !TS_UTC.test(purchasedAt)) {
      errors.push("purchased_at must be RFC 3339 UTC (…Z)");
    } else if (linked.not_before && purchasedAt < linked.not_before) {
      errors.push(`purchased_at ${purchasedAt} is before not_before ${linked.not_before}`);
    } else if (linked.expires && purchasedAt > linked.expires) {
      errors.push(`purchased_at ${purchasedAt} is after expires ${linked.expires}`);
    }
    const status = body.status;
    if (!PURCHASE_STATUSES.has(status)) {
      errors.push(`status ${pyRepr(status)} is not one of captured, declined, refunded, failed`);
    } else if (PURCHASE_COUNTED.has(status)) {
      counts[linked.entry_hash] += 1;
    }
    errors.push(...refTypeErrors(result.entry, "botvow.purchase_mandate", result.mandate_entry_hash));
    errors.push(...refTypeErrors(result.entry, "payment.receipt"));
  }
  for (const item of mandates) {
    if (!item.ok || typeof item.max_purchases !== "number" || !Number.isInteger(item.max_purchases)) continue;
    const count = counts[item.entry_hash] || 0;
    if (count > item.max_purchases) {
      errors.push(`max_purchases ${item.max_purchases} exceeded (${count} purchases)`);
    }
  }
  return unique(errors);
}

export function mandateDetails(logs) {
  const { mandates, results } = collectPurchase(logs);
  return {
    mandates: mandates.map((m) => ({
      id: m.id,
      max_amount_minor: m.max_amount_minor,
      currency: m.currency,
      merchants: m.merchants,
      mccs: m.mccs,
      not_before: m.not_before,
      expires: m.expires,
      max_purchases: m.max_purchases,
      cancelled: m.cancelled,
      entry_hash: m.entry_hash,
    })),
    results: results.map((r) => ({
      mandate_id: r.id,
      mandate_entry_hash: r.mandate_entry_hash,
      amount_minor: r.body && r.body.amount_minor,
      currency: r.body && r.body.currency,
      merchant: r.body && r.body.merchant,
      mcc: r.body && r.body.mcc,
      purchased_at: r.body && r.body.purchased_at,
      status: r.body && r.body.status,
    })),
  };
}
