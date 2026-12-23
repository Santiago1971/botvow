// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Independent Node.js verifier for BotVow receipts.
 *
 * Same offline rules as tools/botvow.py verify() and check_mandate():
 * botvow/0.1 (Ed25519), botvow/0.2 and botvow/0.3 (Ed25519 + ML-DSA-87),
 * revoke after seal, chain-position ordering, --head / expectedHead,
 * private-key-in-receipt rejection, and the purchase-mandate profile.
 *
 * Crypto: Node built-in node:crypto for SHA-256 and Ed25519; the repository's
 * vendored @noble/post-quantum 0.7.1 for ML-DSA-87. No npm install, no network.
 * Needs Node 20+.
 */

import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";
import { ml_dsa87 } from "../docs/js/vendor/noble-post-quantum-0.7.1/post-quantum/ml-dsa.js";

export const SPEC = "botvow/0.1";
export const SPEC_V2 = "botvow/0.2";
export const SPEC_V3 = "botvow/0.3";
export const KNOWN_SPECS = [SPEC, SPEC_V2, SPEC_V3];
export const PQ_ALG = "ML-DSA-87";
export const PURCHASE_MANDATE_PROFILE = "botvow-purchase-mandate/0.1";
export const PURCHASE_RESULT_PROFILE = "botvow-purchase-result/0.1";

const PQ_CONTEXT = Buffer.from("botvow/0.2");
const PQ_CONTEXT_V3 = Buffer.from("botvow/0.3");
const KID_V2_TAG = Buffer.from("botvow/0.2-kid\0");
const REVOKE_EFFECT = "from_this_entry_on_this_key_authorises_nothing";
const GENESIS_PREV = "0".repeat(64);
const ENTRY_KEYS = ["spec", "chain_id", "seq", "prev_hash", "ts", "type", "author", "content", "signatures", "entry_hash"];
const TYPES = ["genesis", "proposal", "counter", "agreement", "amendment", "termination", "seal"];
const TYPES_V3 = [...TYPES, "revoke"];
const CO_SIGNED = new Set(["genesis", "agreement", "seal"]);
const PARTY_KEYS = new Set(["kid", "name", "pubkey", "kind", "platform", "agent_card"]);
const PARTY_KEYS_V2 = new Set([...PARTY_KEYS, "pq_alg", "pq_pubkey"]);
const PARTY_KINDS = new Set(["bot", "agent"]);
const FORBIDDEN = new Set(["rules", "own_rules", "exceptions", "exception", "rules_override", "policy_override"]);
const SIG_KEYS = new Set(["kid", "alg", "sig"]);
const REF_KEYS = new Set(["type", "sha256", "id", "vct", "media_type"]);
const PURCHASE_STATUSES = new Set(["captured", "declined", "refunded", "failed"]);
const PURCHASE_COUNTED = new Set(["captured", "refunded"]);
const PURCHASE_SECRETS = new Set(["pan", "cvv", "cvc", "card_number", "primary_account_number", "account_number"]);
const TS_UTC = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/;
const HEX64 = /^[0-9a-f]{64}$/;
const ISO4217 = /^[A-Z]{3}$/;
const ED25519_PUB_LEN = 32;
const MLDSA87_PUB_LEN = 2592;
const ED25519_SIG_LEN = 64;
const MLDSA87_SIG_LEN = 4627;

const isObj = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
const sameSet = (a, b) => a.size === b.size && [...a].every((x) => b.has(x));
const sorted = (xs) => [...xs].sort();
const pyList = (xs) => `[${sorted(xs).map((x) => pyRepr(x)).join(", ")}]`;
const pyRepr = (v) => {
  if (typeof v === "string") return `'${v.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}'`;
  if (v === null || v === undefined) return "None";
  if (typeof v === "boolean") return v ? "True" : "False";
  return String(v);
};

const sortKeys = (v) => Array.isArray(v) ? v.map(sortKeys)
  : isObj(v) ? Object.keys(v).sort().reduce((o, k) => (o[k] = sortKeys(v[k]), o), {}) : v;

/** Canonical JSON: sorted keys, no spaces, UTF-8. Same subset as tools/botvow.py canon(). */
export function canon(obj) {
  return Buffer.from(JSON.stringify(sortKeys(obj)), "utf8");
}

export function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function ub64u(s) {
  if (typeof s !== "string") throw new Error("not base64url");
  return Buffer.from(s, "base64url");
}

function kidOf(pubBytes) {
  return "ed25519:" + sha256Hex(pubBytes).slice(0, 16);
}

export function kidV2(edRaw, pqRaw) {
  return "bv2:" + sha256Hex(Buffer.concat([KID_V2_TAG, Buffer.from(edRaw), Buffer.from(pqRaw)])).slice(0, 32);
}

function bodyOf(e) {
  const out = {};
  for (const [k, v] of Object.entries(e)) {
    if (k !== "signatures" && k !== "entry_hash") out[k] = v;
  }
  return out;
}

function entryHash(e) {
  const out = {};
  for (const [k, v] of Object.entries(e)) {
    if (k !== "entry_hash") out[k] = v;
  }
  return sha256Hex(canon(out));
}

function hasFloat(x) {
  if (typeof x === "number" && !Number.isInteger(x)) return true;
  if (Array.isArray(x)) return x.some(hasFloat);
  if (isObj(x)) return Object.values(x).some(hasFloat);
  return false;
}

function extraKeys(obj, allowed) {
  return Object.keys(obj).filter((k) => !allowed.has(k));
}

function keysEqual(obj, allowed) {
  const names = Object.keys(obj);
  return names.length === allowed.size && names.every((k) => allowed.has(k));
}

function ed25519Verify(rawPub, sig, msg) {
  if (rawPub.length !== ED25519_PUB_LEN || sig.length !== ED25519_SIG_LEN) return false;
  try {
    const key = createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(rawPub).toString("base64url") },
      format: "jwk",
    });
    return cryptoVerify(null, msg, key, sig);
  } catch {
    return false;
  }
}

function mldsaVerify(rawPub, sig, msg, context) {
  if (rawPub.length !== MLDSA87_PUB_LEN || sig.length !== MLDSA87_SIG_LEN) return false;
  try {
    return ml_dsa87.verify(new Uint8Array(sig), new Uint8Array(msg), new Uint8Array(rawPub), {
      context: new Uint8Array(context),
    });
  } catch {
    return false;
  }
}

function privateKeyFieldErrors(obj) {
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

function expectedHeadOf(options) {
  if (!options || typeof options !== "object") return null;
  const head = options.expectedHead ?? options.head ?? null;
  return typeof head === "string" && head ? head : null;
}

function collectReport(log) {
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

function finishVerify(log, errors, options) {
  const expected = expectedHeadOf(options);
  if (expected && Array.isArray(log) && log.length && isObj(log[log.length - 1]) && log[log.length - 1].entry_hash !== expected) {
    errors.push("head hash differs from the published head (truncation or fork)");
  }
  const last = Array.isArray(log) && log.length && isObj(log[log.length - 1]) ? log[log.length - 1] : null;
  const spec = Array.isArray(log) && log.length && isObj(log[0]) ? log[0].spec : null;
  const report = spec === SPEC_V3 ? collectReport(log) : { revocations: [], refs: [] };
  return {
    ok: errors.length === 0,
    errors,
    head: last && typeof last.entry_hash === "string" ? last.entry_hash : null,
    spec: typeof spec === "string" ? spec : null,
    revocations: report.revocations,
    refs: report.refs,
  };
}

function verifyV1(log, options) {
  const leaked = privateKeyFieldErrors(log);
  if (leaked.length) return finishVerify(log, leaked, options);
  const errors = [];
  if (!Array.isArray(log) || !log.length) return finishVerify(log, ["empty log"], options);
  const g = log[0];
  if (isObj(g) && isObj(g.content) && Array.isArray(g.content.parties)
      && g.content.parties.some((p) => isObj(p) && ("pq_pubkey" in p || "pq_alg" in p))) {
    errors.push("downgrade: botvow/0.2 keys (pq_pubkey) in a receipt labelled botvow/0.1; refused");
  }
  if (!isObj(g) || g.type !== "genesis" || g.seq !== 0 || g.prev_hash !== GENESIS_PREV) {
    errors.push("entry 0 is not a valid genesis");
  }
  const keys = {};
  const partiesIn = isObj(g) && isObj(g.content) && Array.isArray(g.content.parties) ? g.content.parties : [];
  for (const p of partiesIn) {
    if (!isObj(p)) {
      errors.push("genesis: invalid party key");
      continue;
    }
    const extra = extraKeys(p, PARTY_KEYS);
    if (extra.length) errors.push(`genesis: party ${p.name} has fields outside the BotVow rules: ${pyList(extra)}`);
    const kind = p.kind === undefined ? "bot" : p.kind;
    if (!PARTY_KINDS.has(kind)) errors.push(`genesis: party kind ${pyRepr(p.kind)} not allowed`);
    try {
      const raw = ub64u(p.pubkey);
      if (kidOf(raw) !== p.kid) errors.push(`genesis: kid ${p.kid} does not match its pubkey`);
      keys[p.kid] = raw;
    } catch {
      errors.push("genesis: invalid party key");
    }
  }
  if (Object.keys(keys).length < 2) errors.push("genesis: needs at least two parties");
  const parties = new Set(Object.keys(keys));
  let prev = null;
  for (let i = 0; i < log.length; i++) {
    const e = log[i];
    if (!isObj(e)) {
      errors.push(`entry ${i}: fields differ from the BotVow rules`);
      prev = e;
      continue;
    }
    const tag = `entry ${i} (${e.type})`;
    if (!keysEqual(e, new Set(ENTRY_KEYS))) {
      const extra = extraKeys(e, new Set(ENTRY_KEYS));
      const missing = ENTRY_KEYS.filter((k) => !(k in e));
      errors.push(`${tag}: fields differ from the BotVow rules (extra: ${pyList(extra)}, missing: ${pyList(missing)})`);
    }
    if (e.spec !== SPEC) errors.push(`${tag}: unknown spec ${pyRepr(e.spec)}`);
    if (!TYPES.includes(e.type)) errors.push(`${tag}: entry type not allowed by the BotVow rules`);
    if (e.chain_id !== (isObj(g) ? g.chain_id : undefined)) errors.push(`${tag}: chain_id mismatch (splice?)`);
    if (e.seq !== i) errors.push(`${tag}: seq ${e.seq} != position ${i} (deleted/reordered entry)`);
    if (!TS_UTC.test(String(e.ts ?? ""))) errors.push(`${tag}: ts must be RFC 3339 UTC (…Z)`);
    if (i > 0 && isObj(prev) && e.prev_hash !== prev.entry_hash) {
      errors.push(`${tag}: prev_hash does not match hash of entry ${i - 1} (broken chain)`);
    }
    if (entryHash(e) !== e.entry_hash) errors.push(`${tag}: entry_hash does not match content (entry was modified)`);
    let c = e.content;
    if (!isObj(c)) {
      errors.push(`${tag}: content must be an object`);
      c = {};
    }
    const bad = [...FORBIDDEN].filter((k) => k in c);
    if (bad.length) errors.push(`${tag}: own rules or exceptions are not allowed (${pyList(bad)}) - every party follows the same BotVow rules`);
    if (hasFloat(e)) errors.push(`${tag}: floating-point numbers are not allowed (canonical form)`);
    const signedBy = new Set();
    const msg = canon(bodyOf(e));
    const sigs = Array.isArray(e.signatures) ? e.signatures : [];
    for (const s of sigs) {
      if (!isObj(s) || !keysEqual(s, SIG_KEYS)) errors.push(`${tag}: signature fields differ from the rules`);
      const raw = isObj(s) ? keys[s.kid] : undefined;
      if (!raw || !isObj(s) || s.alg !== "Ed25519") {
        errors.push(`${tag}: signature by unknown key or algorithm ${isObj(s) ? s.kid : undefined}`);
        continue;
      }
      try {
        if (ed25519Verify(raw, ub64u(s.sig), msg)) signedBy.add(s.kid);
        else errors.push(`${tag}: INVALID signature by ${s.kid}`);
      } catch {
        errors.push(`${tag}: INVALID signature by ${s.kid}`);
      }
    }
    if (!signedBy.has(e.author)) errors.push(`${tag}: author did not sign`);
    if (CO_SIGNED.has(e.type) && !sameSet(signedBy, parties)) errors.push(`${tag}: needs signatures of ALL parties`);
    if ("summary" in c) {
      if (c.consent_to_publish_summary !== true) errors.push(`${tag}: summary without consent of both parties`);
      if (sha256Hex(Buffer.from(String(c.summary), "utf8")) !== c.summary_sha256) {
        errors.push(`${tag}: summary does not match summary_sha256`);
      }
    }
    if (i > 0 && isObj(prev) && prev.type === "seal") errors.push(`${tag}: nothing may follow a seal`);
    prev = e;
  }
  const last = log[log.length - 1];
  if (!isObj(last) || last.type !== "seal") errors.push("last entry is not a seal (log may be truncated)");
  else if (!isObj(last.content) || last.content.entries !== log.length - 1) errors.push("seal entry count does not match");
  return finishVerify(log, errors, options);
}

function loadHybridKeys(log, spec, errors) {
  const g = log[0];
  if (!isObj(g) || g.type !== "genesis" || g.seq !== 0 || g.prev_hash !== GENESIS_PREV) {
    errors.push("entry 0 is not a valid genesis");
  }
  const keys = {};
  const partiesRaw = isObj(g) && isObj(g.content) && Array.isArray(g.content.parties) ? g.content.parties : [];
  for (const p of partiesRaw) {
    if (!isObj(p)) {
      errors.push("genesis: party must be an object");
      continue;
    }
    const extra = extraKeys(p, PARTY_KEYS_V2);
    if (extra.length) errors.push(`genesis: party ${p.name} has fields outside the BotVow rules: ${pyList(extra)}`);
    const kind = p.kind === undefined ? "bot" : p.kind;
    if (!PARTY_KINDS.has(kind)) errors.push(`genesis: party kind ${pyRepr(p.kind)} not allowed`);
    if (p.pq_alg !== PQ_ALG) {
      const suffix = spec === SPEC_V3 ? "; botvow/0.3 is hybrid-only" : "";
      errors.push(`genesis: party ${p.name} pq_alg must be ${pyRepr(PQ_ALG)} (got ${pyRepr(p.pq_alg)})${suffix}`);
      continue;
    }
    try {
      const edRaw = ub64u(p.pubkey);
      const pqRaw = ub64u(p.pq_pubkey);
      if (edRaw.length !== ED25519_PUB_LEN || pqRaw.length !== MLDSA87_PUB_LEN) throw new Error("key length");
      if (kidV2(edRaw, pqRaw) !== p.kid) {
        errors.push(`genesis: kid ${p.kid} does not match its two public keys`);
        continue;
      }
      if (keys[p.kid]) {
        errors.push(`genesis: duplicate party ${p.kid}`);
        continue;
      }
      keys[p.kid] = { ed: edRaw, pq: pqRaw };
    } catch {
      errors.push("genesis: invalid party key");
    }
  }
  if (Object.keys(keys).length < 2) errors.push("genesis: needs at least two parties");
  return keys;
}

function hybridSignedBy(e, keys, msg, spec, tag, errors, revoked) {
  const seen = {};
  const sigs = e.signatures;
  const list = Array.isArray(sigs) ? sigs : (errors.push(`${tag}: signatures must be a list`), []);
  const context = spec === SPEC_V3 ? PQ_CONTEXT_V3 : PQ_CONTEXT;
  for (const s of list) {
    if (!isObj(s) || !keysEqual(s, SIG_KEYS)) {
      errors.push(`${tag}: signature fields differ from the rules`);
      continue;
    }
    const kid = s.kid;
    const alg = s.alg;
    if (revoked && revoked.has(kid)) errors.push(`${tag}: signed by revoked key ${kid}`);
    if (alg !== "Ed25519" && alg !== PQ_ALG) {
      errors.push(`${tag}: unknown algorithm ${pyRepr(alg)} (${spec} allows only Ed25519 + ${PQ_ALG})`);
      continue;
    }
    if (!keys[kid]) {
      errors.push(`${tag}: signature by unknown key ${kid}`);
      continue;
    }
    if (seen[kid] && alg in seen[kid]) {
      errors.push(`${tag}: duplicate ${alg} signature by ${kid}`);
      continue;
    }
    if (!seen[kid]) seen[kid] = {};
    try {
      const sig = ub64u(s.sig);
      const ok = alg === "Ed25519"
        ? ed25519Verify(keys[kid].ed, sig, msg)
        : mldsaVerify(keys[kid].pq, sig, msg, context);
      seen[kid][alg] = ok;
      if (!ok) errors.push(`${tag}: INVALID ${alg} signature by ${kid}`);
    } catch {
      seen[kid][alg] = false;
      errors.push(`${tag}: INVALID ${alg} signature by ${kid}`);
    }
  }
  const signedBy = new Set();
  for (const [kid, algs] of Object.entries(seen)) {
    if (algs.Ed25519 && algs[PQ_ALG]) signedBy.add(kid);
    else if (!("Ed25519" in algs) || !(PQ_ALG in algs)) {
      const missing = sorted(["Ed25519", PQ_ALG].filter((a) => !(a in algs)));
      errors.push(`${tag}: ${kid} gave only half of the hybrid signature (missing: ${missing.join(", ")})`);
    }
  }
  return signedBy;
}

function refErrors(content, tag) {
  if (!("refs" in content)) return [];
  const refs = content.refs;
  if (!Array.isArray(refs)) return [`${tag}: refs must be an array`];
  const errors = [];
  refs.forEach((item, i) => {
    const where = `${tag}: refs[${i}]`;
    if (!isObj(item)) {
      errors.push(`${where} must be an object`);
      return;
    }
    const extra = extraKeys(item, REF_KEYS);
    if (extra.length) errors.push(`${where} has fields outside the rules: ${pyList(extra)}`);
    if (!("type" in item) || !("sha256" in item)) errors.push(`${where} needs type and sha256`);
    if ("type" in item && (typeof item.type !== "string" || item.type === "")) {
      errors.push(`${where} type must be a non-empty string`);
    }
    if ("sha256" in item && (typeof item.sha256 !== "string" || !HEX64.test(item.sha256))) {
      errors.push(`${where} sha256 must be 64 lowercase hex characters`);
    }
    for (const opt of ["id", "vct", "media_type"]) {
      if (opt in item && (typeof item[opt] !== "string" || item[opt] === "")) {
        errors.push(`${where} ${opt} must be a non-empty string`);
      }
    }
  });
  return errors;
}

function verifyHybrid(log, spec, options) {
  const leaked = privateKeyFieldErrors(log);
  if (leaked.length) return finishVerify(log, leaked, options);
  const errors = [];
  if (!Array.isArray(log) || !log.length) return finishVerify(log, ["empty log"], options);
  if (!log.every(isObj)) return finishVerify(log, ["entries must be JSON objects"], options);
  const keys = loadHybridKeys(log, spec, errors);
  const parties = new Set(Object.keys(keys));
  const g = log[0];
  const v3 = spec === SPEC_V3;
  let prev = null;
  const revoked = new Set();
  let sealAt = null;
  for (let i = 0; i < log.length; i++) {
    const e = log[i];
    const tag = `entry ${i} (${e.type})`;
    if (!keysEqual(e, new Set(ENTRY_KEYS))) {
      const extra = extraKeys(e, new Set(ENTRY_KEYS));
      const missing = ENTRY_KEYS.filter((k) => !(k in e));
      errors.push(`${tag}: fields differ from the BotVow rules (extra: ${pyList(extra)}, missing: ${pyList(missing)})`);
    }
    if (e.spec !== spec) errors.push(`${tag}: spec ${pyRepr(e.spec)} in a ${spec} receipt (mixed or downgraded versions are not allowed)`);
    if (!(v3 ? TYPES_V3 : TYPES).includes(e.type)) errors.push(`${tag}: entry type not allowed by the BotVow rules`);
    if (e.chain_id !== g.chain_id) errors.push(`${tag}: chain_id mismatch (splice?)`);
    if (e.seq !== i) errors.push(`${tag}: seq ${e.seq} != position ${i} (deleted/reordered entry)`);
    if (!TS_UTC.test(String(e.ts ?? ""))) errors.push(`${tag}: ts must be RFC 3339 UTC (…Z)`);
    if (i > 0 && isObj(prev) && e.prev_hash !== prev.entry_hash) {
      errors.push(`${tag}: prev_hash does not match hash of entry ${i - 1} (broken chain)`);
    }
    if (entryHash(e) !== e.entry_hash) errors.push(`${tag}: entry_hash does not match content (entry was modified)`);
    let c = e.content;
    if (!isObj(c)) {
      errors.push(`${tag}: content must be an object`);
      c = {};
    }
    const bad = [...FORBIDDEN].filter((k) => k in c);
    if (bad.length) errors.push(`${tag}: own rules or exceptions are not allowed (${pyList(bad)}) - every party follows the same BotVow rules`);
    if (hasFloat(e)) errors.push(`${tag}: floating-point numbers are not allowed (canonical form)`);
    if (v3 && e.type === "revoke") {
      if (!keysEqual(c, new Set(["revoked_kid", "effect"]))) {
        errors.push(`${tag}: a revoke entry's content must be exactly revoked_kid and effect`);
      }
      if (c.revoked_kid !== e.author) errors.push(`${tag}: author must be the revoked key`);
      if (!parties.has(c.revoked_kid)) errors.push(`${tag}: revoked_kid is not a party in this log`);
      if (c.effect !== REVOKE_EFFECT) errors.push(`${tag}: effect must be ${pyRepr(REVOKE_EFFECT)}`);
    } else if (v3) {
      if ("revoked_kid" in c || "effect" in c) errors.push(`${tag}: revoked_kid and effect are only allowed on a revoke entry`);
      errors.push(...refErrors(c, tag));
    }
    const msg = canon(bodyOf(e));
    const signedBy = hybridSignedBy(e, keys, msg, spec, tag, errors, v3 ? revoked : null);
    if (!signedBy.has(e.author)) errors.push(`${tag}: author did not sign (both Ed25519 and ${PQ_ALG} are required)`);
    if (CO_SIGNED.has(e.type) && !sameSet(signedBy, parties)) {
      errors.push(`${tag}: needs signatures of ALL parties (both algorithms each)`);
    }
    if (v3 && e.type === "revoke" && !sameSet(signedBy, new Set([e.author]))) {
      errors.push(`${tag}: a revoke entry is signed only by the revoked key`);
    }
    if ("summary" in c) {
      if (c.consent_to_publish_summary !== true) errors.push(`${tag}: summary without consent of both parties`);
      if (sha256Hex(Buffer.from(String(c.summary), "utf8")) !== c.summary_sha256) {
        errors.push(`${tag}: summary does not match summary_sha256`);
      }
    }
    if (!v3 && i > 0 && isObj(prev) && prev.type === "seal") errors.push(`${tag}: nothing may follow a seal`);
    if (v3 && sealAt !== null && i > sealAt && e.type !== "revoke") {
      errors.push(`${tag}: only a revoke entry may follow a seal`);
    }
    if (e.type === "seal") {
      if (sealAt !== null) errors.push(`${tag}: a log has one seal`);
      sealAt = i;
    }
    if (v3 && e.type === "revoke" && parties.has(e.author) && c.effect === REVOKE_EFFECT && signedBy.has(e.author)) {
      revoked.add(e.author);
    }
    prev = e;
  }
  const last = log[log.length - 1];
  if (!v3) {
    if (last.type !== "seal") errors.push("last entry is not a seal (log may be truncated)");
    else if (!isObj(last.content) || last.content.entries !== log.length - 1) errors.push("seal entry count does not match");
  } else if (sealAt === null) {
    errors.push("log has no seal");
  } else {
    const seal = log[sealAt];
    if (!isObj(seal.content) || seal.content.entries !== sealAt) errors.push("seal entry count does not match");
    if (last.type !== "seal" && last.type !== "revoke") {
      errors.push("last entry is not a seal or a revoke (log may be truncated)");
    }
  }
  return finishVerify(log, errors, options);
}

/**
 * Verify a receipt with the public keys listed in its genesis.
 * options.expectedHead or options.head is the anti-truncation check (same as verify --head).
 */
export function verifyReceipt(receipt, options = {}) {
  try {
    const leaked = privateKeyFieldErrors(receipt);
    if (leaked.length) return finishVerify(receipt, leaked, options);
    if (!Array.isArray(receipt) || !receipt.length) return finishVerify(receipt, ["empty log"], options);
    const spec = isObj(receipt[0]) ? receipt[0].spec : null;
    if (spec === SPEC_V2) return verifyHybrid(receipt, SPEC_V2, options);
    if (spec === SPEC_V3) return verifyHybrid(receipt, SPEC_V3, options);
    return verifyV1(receipt, options);
  } catch (err) {
    return finishVerify(receipt, [String(err && err.message || err)], options);
  }
}

function unique(items) {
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

function coerceLogs(mandateReceipt, resultReceipt) {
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

function mandateRuleErrors(logs) {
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

/**
 * Verify the mandate receipt (and optional result receipt), then check the purchase
 * against the mandate. Same rules as tools/botvow.py check_mandate().
 * A cancelled mandate can be checked from the mandate receipt alone.
 */
export function checkMandate(mandateReceipt, resultReceipt, options = {}) {
  if (resultReceipt && !Array.isArray(resultReceipt) && typeof resultReceipt === "object") {
    options = resultReceipt;
    resultReceipt = undefined;
  }
  const logs = coerceLogs(mandateReceipt, resultReceipt);
  if (!logs.length) return { ok: false, errors: ["no receipt"] };
  const errors = [];
  const multi = logs.length > 1;
  logs.forEach((log, i) => {
    const prefix = multi ? `receipt ${i + 1}: ` : "";
    const verified = verifyReceipt(log, options);
    for (const err of verified.errors) errors.push(prefix + err);
  });
  errors.push(...mandateRuleErrors(logs));
  const uniq = unique(errors);
  return { ok: uniq.length === 0, errors: uniq };
}
