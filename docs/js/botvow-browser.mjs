// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Browser / isomorphic BotVow verifier.
 *
 * Same rules as js/botvow.mjs and tools/botvow.py. SHA-256 and Ed25519 use
 * the Web Crypto API (globalThis.crypto.subtle). ML-DSA-87 uses native
 * WebCrypto when the runtime has it; otherwise the vendored
 * @noble/post-quantum 0.7.1 copy (no CDN, no npm install). That library has
 * not been independently audited.
 *
 * verifyReceipt and checkMandate are async because Web Crypto is async.
 */

import {
  CO_SIGNED,
  ED25519_PUB_LEN,
  ED25519_SIG_LEN,
  ENTRY_KEYS,
  FORBIDDEN,
  GENESIS_PREV,
  HEX64,
  KID_V2_TAG,
  KNOWN_SPECS,
  MLDSA87_PUB_LEN,
  MLDSA87_SIG_LEN,
  PARTY_KEYS,
  PARTY_KEYS_V2,
  PARTY_KINDS,
  PQ_ALG,
  PQ_CONTEXT,
  PQ_CONTEXT_V3,
  PURCHASE_MANDATE_PROFILE,
  PURCHASE_RESULT_PROFILE,
  REF_KEYS,
  REVOKE_EFFECT,
  SIG_KEYS,
  SPEC,
  SPEC_V2,
  SPEC_V3,
  TS_UTC,
  TYPES,
  TYPES_V3,
  bodyOf,
  canon,
  coerceLogs,
  concatBytes,
  extraKeys,
  finishVerify,
  hasFloat,
  hex,
  isObj,
  keysEqual,
  mandateDetails,
  mandateRuleErrors,
  privateKeyFieldErrors,
  pyList,
  pyRepr,
  sameSet,
  sorted,
  ub64u,
  unique,
  utf8,
  withoutHash,
} from "./botvow-shared.mjs";
import { attachCodes } from "./errors.mjs";

export {
  KNOWN_SPECS,
  PQ_ALG,
  PURCHASE_MANDATE_PROFILE,
  PURCHASE_RESULT_PROFILE,
  SPEC,
  SPEC_V2,
  SPEC_V3,
  canon,
};

const subtleOf = (subtle) => subtle || (globalThis.crypto && globalThis.crypto.subtle);

export async function webCryptoSupport(subtle = subtleOf()) {
  const out = { sha256: false, ed25519: false, mldsa87: false };
  if (!subtle) return out;
  try {
    await subtle.digest("SHA-256", utf8("botvow"));
    out.sha256 = true;
  } catch { /* missing */ }
  try {
    await subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
    out.ed25519 = true;
  } catch { /* missing */ }
  try {
    await subtle.generateKey({ name: PQ_ALG }, false, ["sign", "verify"]);
    out.mldsa87 = true;
  } catch { /* missing */ }
  return out;
}

let nobleEdPromise = null;
async function loadNobleEd25519() {
  if (!nobleEdPromise) {
    nobleEdPromise = (async () => {
      const edCandidates = [
        new URL("./vendor/noble-ed25519/index.js", import.meta.url),
        new URL("../docs/vendor/noble-ed25519/index.js", import.meta.url),
      ];
      const hashCandidates = [
        new URL("./vendor/noble-hashes/sha2.js", import.meta.url),
        new URL("../docs/vendor/noble-hashes/sha2.js", import.meta.url),
      ];
      let ed = null;
      let sha2 = null;
      let last = null;
      for (const url of edCandidates) {
        try {
          ed = await import(url.href);
          break;
        } catch (err) {
          last = err;
        }
      }
      for (const url of hashCandidates) {
        try {
          sha2 = await import(url.href);
          break;
        } catch (err) {
          last = err;
        }
      }
      if (!ed || !sha2) throw last || new Error("embedded Ed25519 code could not be loaded");
      ed.hashes.sha512 = sha2.sha512;
      ed.hashes.sha512Async = async (message) => sha2.sha512(message);
      return { ed, sha256: sha2.sha256 };
    })();
  }
  return nobleEdPromise;
}

export async function sha256Hex(bytes, subtle = subtleOf()) {
  if (subtle) {
    try {
      return hex(await subtle.digest("SHA-256", bytes));
    } catch { /* fall through to the local hash */ }
  }
  const noble = await loadNobleEd25519();
  return hex(noble.sha256(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)));
}

async function kidOf(pubBytes, subtle) {
  return "ed25519:" + (await sha256Hex(pubBytes, subtle)).slice(0, 16);
}

export async function kidV2(edRaw, pqRaw, subtle = subtleOf()) {
  return "bv2:" + (await sha256Hex(concatBytes(KID_V2_TAG, edRaw, pqRaw), subtle)).slice(0, 32);
}

async function entryHash(e, subtle) {
  return sha256Hex(canon(withoutHash(e)), subtle);
}

async function ed25519Verify(rawPub, sig, msg, subtle) {
  if (rawPub.length !== ED25519_PUB_LEN || sig.length !== ED25519_SIG_LEN) return false;
  if (subtle) {
    try {
      const key = await subtle.importKey("raw", rawPub, { name: "Ed25519" }, false, ["verify"]);
      return await subtle.verify({ name: "Ed25519" }, key, sig, msg);
    } catch { /* fall through to the local verifier */ }
  }
  try {
    const noble = await loadNobleEd25519();
    return noble.ed.verify(sig, msg, rawPub);
  } catch {
    return false;
  }
}

let noblePromise = null;
async function loadNoble() {
  if (!noblePromise) {
    noblePromise = (async () => {
      const candidates = [
        new URL("./vendor/noble-post-quantum-0.7.1/post-quantum/ml-dsa.js", import.meta.url),
        new URL("../docs/js/vendor/noble-post-quantum-0.7.1/post-quantum/ml-dsa.js", import.meta.url),
      ];
      let last = null;
      for (const url of candidates) {
        try {
          const mod = await import(url.href);
          if (mod && mod.ml_dsa87) return mod.ml_dsa87;
        } catch (err) {
          last = err;
        }
      }
      throw last || new Error("embedded ML-DSA code could not be loaded");
    })();
  }
  return noblePromise;
}

async function pqBackend(subtle, sampleKey) {
  try {
    await subtle.importKey("raw-public", sampleKey, { name: PQ_ALG }, false, ["verify"]);
    return {
      name: "webcrypto",
      verify: async (rawPub, sig, msg, context) => {
        try {
          const key = await subtle.importKey("raw-public", rawPub, { name: PQ_ALG }, false, ["verify"]);
          return await subtle.verify({ name: PQ_ALG, context }, key, sig, msg);
        } catch {
          return false;
        }
      },
    };
  } catch {
    const ml = await loadNoble();
    return {
      name: "noble",
      verify: async (rawPub, sig, msg, context) => {
        try {
          return ml.verify(new Uint8Array(sig), new Uint8Array(msg), new Uint8Array(rawPub), {
            context: new Uint8Array(context),
          });
        } catch {
          return false;
        }
      },
    };
  }
}

async function mldsaVerify(backend, rawPub, sig, msg, context) {
  if (rawPub.length !== MLDSA87_PUB_LEN || sig.length !== MLDSA87_SIG_LEN) return false;
  return backend.verify(rawPub, sig, msg, context);
}

async function verifyV1(log, options, subtle) {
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
      if ((await kidOf(raw, subtle)) !== p.kid) errors.push(`genesis: kid ${p.kid} does not match its pubkey`);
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
    if ((await entryHash(e, subtle)) !== e.entry_hash) errors.push(`${tag}: entry_hash does not match content (entry was modified)`);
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
        if (await ed25519Verify(raw, ub64u(s.sig), msg, subtle)) signedBy.add(s.kid);
        else errors.push(`${tag}: INVALID signature by ${s.kid}`);
      } catch {
        errors.push(`${tag}: INVALID signature by ${s.kid}`);
      }
    }
    if (!signedBy.has(e.author)) errors.push(`${tag}: author did not sign`);
    if (CO_SIGNED.has(e.type) && !sameSet(signedBy, parties)) errors.push(`${tag}: needs signatures of ALL parties`);
    if ("summary" in c) {
      if (c.consent_to_publish_summary !== true) errors.push(`${tag}: summary without consent of both parties`);
      if ((await sha256Hex(utf8(String(c.summary)), subtle)) !== c.summary_sha256) {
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

async function loadHybridKeys(log, spec, errors, subtle) {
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
      if ((await kidV2(edRaw, pqRaw, subtle)) !== p.kid) {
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

async function hybridSignedBy(e, keys, msg, spec, tag, errors, revoked, subtle, backend) {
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
        ? await ed25519Verify(keys[kid].ed, sig, msg, subtle)
        : await mldsaVerify(backend, keys[kid].pq, sig, msg, context);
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

async function verifyHybrid(log, spec, options, subtle) {
  const leaked = privateKeyFieldErrors(log);
  if (leaked.length) return finishVerify(log, leaked, options);
  const errors = [];
  if (!Array.isArray(log) || !log.length) return finishVerify(log, ["empty log"], options);
  if (!log.every(isObj)) return finishVerify(log, ["entries must be JSON objects"], options);
  const keys = await loadHybridKeys(log, spec, errors, subtle);
  const parties = new Set(Object.keys(keys));
  const g = log[0];
  const v3 = spec === SPEC_V3;
  let prev = null;
  const revoked = new Set();
  let sealAt = null;
  let backend = null;
  const sample = Object.values(keys)[0];
  if (sample) backend = await pqBackend(subtle, sample.pq);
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
    if ((await entryHash(e, subtle)) !== e.entry_hash) errors.push(`${tag}: entry_hash does not match content (entry was modified)`);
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
    const signedBy = backend
      ? await hybridSignedBy(e, keys, msg, spec, tag, errors, v3 ? revoked : null, subtle, backend)
      : new Set();
    if (!signedBy.has(e.author)) errors.push(`${tag}: author did not sign (both Ed25519 and ${PQ_ALG} are required)`);
    if (CO_SIGNED.has(e.type) && !sameSet(signedBy, parties)) {
      errors.push(`${tag}: needs signatures of ALL parties (both algorithms each)`);
    }
    if (v3 && e.type === "revoke" && !sameSet(signedBy, new Set([e.author]))) {
      errors.push(`${tag}: a revoke entry is signed only by the revoked key`);
    }
    if ("summary" in c) {
      if (c.consent_to_publish_summary !== true) errors.push(`${tag}: summary without consent of both parties`);
      if ((await sha256Hex(utf8(String(c.summary)), subtle)) !== c.summary_sha256) {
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
  const result = finishVerify(log, errors, options);
  if (backend) result.pq = backend.name;
  return result;
}

/**
 * Verify a receipt with the public keys listed in its genesis.
 * options.expectedHead or options.head is the anti-truncation check (same as verify --head).
 */
export async function verifyReceipt(receipt, options = {}, subtle = subtleOf()) {
  try {
    if (!subtle) {
      try { await loadNobleEd25519(); } catch {
        return finishVerify(receipt, ["Web Crypto is not available in this browser"], options);
      }
    }
    const leaked = privateKeyFieldErrors(receipt);
    if (leaked.length) return finishVerify(receipt, leaked, options);
    if (!Array.isArray(receipt) || !receipt.length) return finishVerify(receipt, ["empty log"], options);
    const spec = isObj(receipt[0]) ? receipt[0].spec : null;
    if (spec === SPEC_V2) return verifyHybrid(receipt, SPEC_V2, options, subtle);
    if (spec === SPEC_V3) return verifyHybrid(receipt, SPEC_V3, options, subtle);
    return verifyV1(receipt, options, subtle);
  } catch (err) {
    return finishVerify(receipt, [String(err && err.message || err)], options);
  }
}

/**
 * Verify the mandate receipt (and optional result receipt), then check the purchase
 * against the mandate. Same rules as tools/botvow.py check_mandate().
 */
export async function checkMandate(mandateReceipt, resultReceipt, options = {}, subtle = subtleOf()) {
  if (resultReceipt && !Array.isArray(resultReceipt) && typeof resultReceipt === "object") {
    options = resultReceipt;
    resultReceipt = undefined;
  }
  const logs = coerceLogs(mandateReceipt, resultReceipt);
  if (!logs.length) return attachCodes({ ok: false, errors: ["no receipt"] });
  const errors = [];
  const multi = logs.length > 1;
  const verified = [];
  for (let i = 0; i < logs.length; i++) {
    const prefix = multi ? `receipt ${i + 1}: ` : "";
    const result = await verifyReceipt(logs[i], options, subtle);
    verified.push(result);
    for (const err of result.errors) errors.push(prefix + err);
  }
  errors.push(...mandateRuleErrors(logs));
  const uniq = unique(errors);
  return attachCodes({ ok: uniq.length === 0, errors: uniq, receipts: verified, mandate: mandateDetails(logs) });
}

async function fingerprint(raw, subtle) {
  return (await sha256Hex(raw, subtle)).slice(0, 16);
}

/**
 * Structured report for the /verify page: parties, per-entry hash and signature status.
 */
export async function inspectReceipt(receipt, options = {}, subtle = subtleOf()) {
  const verified = await verifyReceipt(receipt, options, subtle);
  const parties = [];
  const entries = [];
  if (Array.isArray(receipt) && receipt.length && isObj(receipt[0]) && isObj(receipt[0].content)
      && Array.isArray(receipt[0].content.parties)) {
    for (const p of receipt[0].content.parties) {
      if (!isObj(p)) continue;
      const item = { kid: p.kid || null, name: p.name || null, kind: p.kind || "bot" };
      try {
        if (typeof p.pubkey === "string") item.ed25519 = await fingerprint(ub64u(p.pubkey), subtle);
      } catch { item.ed25519 = null; }
      try {
        if (typeof p.pq_pubkey === "string") item.mldsa87 = await fingerprint(ub64u(p.pq_pubkey), subtle);
      } catch { item.mldsa87 = null; }
      parties.push(item);
    }
  }
  if (Array.isArray(receipt)) {
    let backend = null;
    for (let i = 0; i < receipt.length; i++) {
      const e = receipt[i];
      if (!isObj(e)) {
        entries.push({ seq: i, type: null, hash_ok: false, signatures: [] });
        continue;
      }
      let hashOk = false;
      try { hashOk = (await entryHash(e, subtle)) === e.entry_hash; } catch { hashOk = false; }
      const prevOk = i === 0 ? e.prev_hash === GENESIS_PREV : (isObj(receipt[i - 1]) && e.prev_hash === receipt[i - 1].entry_hash);
      const signatures = [];
      let msg = null;
      try { msg = canon(bodyOf(e)); } catch { msg = null; }
      const partyMap = {};
      for (const p of parties) partyMap[p.kid] = p;
      const genesisParties = Array.isArray(receipt[0] && receipt[0].content && receipt[0].content.parties)
        ? receipt[0].content.parties : [];
      for (const s of Array.isArray(e.signatures) ? e.signatures : []) {
        if (!isObj(s)) continue;
        const row = { kid: s.kid, alg: s.alg, ok: false };
        try {
          const party = genesisParties.find((p) => isObj(p) && p.kid === s.kid);
          if (s.alg === "Ed25519" && party && msg) {
            row.ok = await ed25519Verify(ub64u(party.pubkey), ub64u(s.sig), msg, subtle);
          } else if (s.alg === PQ_ALG && party && party.pq_pubkey) {
            if (!backend) backend = await pqBackend(subtle, ub64u(party.pq_pubkey));
            const context = e.spec === SPEC_V3 ? PQ_CONTEXT_V3 : PQ_CONTEXT;
            row.ok = await mldsaVerify(backend, ub64u(party.pq_pubkey), ub64u(s.sig), msg, context);
          }
        } catch { row.ok = false; }
        signatures.push(row);
      }
      entries.push({
        seq: e.seq,
        type: e.type,
        author: e.author,
        ts: e.ts,
        entry_hash: e.entry_hash,
        hash_ok: hashOk,
        prev_ok: prevOk,
        signatures,
      });
    }
  }
  return {
    ...verified,
    chain_id: Array.isArray(receipt) && isObj(receipt[0]) ? receipt[0].chain_id : null,
    parties,
    entries,
  };
}
