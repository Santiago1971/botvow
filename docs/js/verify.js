// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

// BotVow — browser verifier for spec botvow/0.1, botvow/0.2 and botvow/0.3 (same rules as tools/botvow.py verify).
// Pure module: no DOM, no network. Used by /criar/ and by tests/verify_browser_unit.mjs (Node).
//
// botvow/0.1: Ed25519 only (unchanged).
// botvow/0.2: every signer signs with Ed25519 AND ML-DSA-87 (FIPS 204, context "botvow/0.2"); both must
//   verify (SPEC.md section 11). ML-DSA-87 is checked with the browser's own WebCrypto when it has it;
//   otherwise with @noble/post-quantum 0.7.1, embedded in ./vendor/ (no CDN, loaded only for hybrid receipts).
//   That library says it has NOT been independently audited.
// botvow/0.3: the same hybrid keys, with ML-DSA context "botvow/0.3", plus a revoke entry and optional
//   content.refs (SPEC.md section 12). A ref is a label and a SHA-256. This module does not fetch or parse it.
//
// Result: { ok: true } for 0.1; { ok: true, pq: 'webcrypto' | 'noble' } for 0.2 (which ML-DSA code ran);
// { ok: true, pq, revocations, refs } for 0.3;
// or { ok: false, code, detail } with code:
//   unknown_spec       version this page does not know
//   unknown_alg        signature algorithm not allowed for the receipt's version
//   mixed_spec         entries with different versions in one receipt
//   downgrade          a hybrid receipt (ML-DSA keys) relabelled as botvow/0.1
//   hybrid_incomplete  hybrid signer without both signatures (detail = the missing algorithm)
//   pq_unavailable     no ML-DSA-87 implementation could be loaded
//   invalid            anything else (altered, malformed or not a valid receipt)
export const KNOWN_SPECS = ['botvow/0.1', 'botvow/0.2', 'botvow/0.3'];
export const ALGS_BY_SPEC = { 'botvow/0.1': ['Ed25519'], 'botvow/0.2': ['Ed25519', 'ML-DSA-87'], 'botvow/0.3': ['Ed25519', 'ML-DSA-87'] };
export const KNOWN_ALGS = ['Ed25519', 'ML-DSA-87'];
export const PQ_ALG = 'ML-DSA-87';
export const NOBLE_PATH = './vendor/noble-post-quantum-0.7.1/post-quantum/ml-dsa.js';

const ENTRY_KEYS = ['spec', 'chain_id', 'seq', 'prev_hash', 'ts', 'type', 'author', 'content', 'signatures', 'entry_hash'];
const TYPES = ['genesis', 'proposal', 'counter', 'agreement', 'amendment', 'termination', 'seal'];
const TYPES_V3 = [...TYPES, 'revoke'];
const CO_SIGNED = ['genesis', 'agreement', 'seal'];
const PARTY_KEYS = ['kid', 'name', 'pubkey', 'kind', 'platform', 'agent_card'];
const PARTY_KEYS_V2 = [...PARTY_KEYS, 'pq_alg', 'pq_pubkey'];
const SIG_KEYS = ['kid', 'alg', 'sig'];
const FORBIDDEN = ['rules', 'own_rules', 'exceptions', 'exception', 'rules_override', 'policy_override'];
const enc = new TextEncoder();
const PQ_CONTEXT = enc.encode('botvow/0.2');
const PQ_CONTEXT_V3 = enc.encode('botvow/0.3');
const REVOKE_EFFECT = 'from_this_entry_on_this_key_authorises_nothing';
const REF_KEYS = ['type', 'sha256', 'id', 'vct', 'media_type'];
const KID_V2_TAG = enc.encode('botvow/0.2-kid\u0000');

const isCanonObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const canonText = (v) => {
  if (v === null) return 'null';
  if (v === true) return 'true';
  if (v === false) return 'false';
  if (typeof v === 'string') return JSON.stringify(v);
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new Error('non-finite numbers are not allowed in canonical JSON');
    if (Object.is(v, -0)) return '0';
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return `[${v.map(canonText).join(',')}]`;
  if (isCanonObj(v)) {
    const keys = Object.keys(v).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonText(v[k])}`).join(',')}}`;
  }
  throw new Error('unsupported type in canonical JSON');
};
export const canon = (o) => enc.encode(canonText(o));
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
const ub64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4)), (c) => c.charCodeAt(0));
const sameSet = (a, b) => a.size === b.size && [...a].every((x) => b.has(x));
const isObj = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
const coverageOf = (log) => {
  const last = Array.isArray(log) && log.length && isObj(log[log.length - 1]) ? log[log.length - 1] : null;
  return {
    valid_through_seq: last && Number.isInteger(last.seq) ? last.seq : null,
    as_of_ts: last && typeof last.ts === 'string' ? last.ts : null,
    head_hash: last && typeof last.entry_hash === 'string' ? last.entry_hash : null,
  };
};
const body = (e) => { const { signatures, entry_hash, ...b } = e; return b; };
const concat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };

class Refused extends Error { constructor(code, detail) { super(code); this.code = code; this.detail = detail; } }
const bad = (detail) => { throw new Refused('invalid', detail); };

export async function kidV2(edRaw, pqRaw, subtle = globalThis.crypto.subtle) {
  return 'bv2:' + hex(await subtle.digest('SHA-256', concat(KID_V2_TAG, edRaw, pqRaw))).slice(0, 32);
}

let noblePromise = null;
const loadNoble = () => (noblePromise ||= import(NOBLE_PATH).then((m) => m.ml_dsa87));

// ML-DSA-87 verifier: native WebCrypto if this browser has it, else the embedded noble code.
// mode: 'auto' (default), 'webcrypto' (native only) or 'noble' (embedded only; used by tests).
async function pqVerifier(subtle, mode, sampleKey, context = PQ_CONTEXT) {
  if (mode !== 'noble') {
    try {
      await subtle.importKey('raw-public', sampleKey, { name: PQ_ALG }, false, ['verify']);
      return {
        name: 'webcrypto',
        importKey: (raw) => subtle.importKey('raw-public', raw, { name: PQ_ALG }, false, ['verify']),
        verify: (key, sig, msg) => subtle.verify({ name: PQ_ALG, context }, key, sig, msg),
      };
    } catch (err) {
      if (mode === 'webcrypto') throw new Refused('pq_unavailable', 'no native WebCrypto ML-DSA-87');
    }
  }
  let ml;
  try { ml = await loadNoble(); } catch (err) { throw new Refused('pq_unavailable', 'embedded ML-DSA code could not be loaded'); }
  return {
    name: 'noble',
    importKey: async (raw) => raw,
    verify: async (key, sig, msg) => { try { return ml.verify(sig, msg, key, { context }); } catch { return false; } },
  };
}

export async function verifyReceipt(log, subtle = globalThis.crypto.subtle, opts = {}) {
  const sha = async (bytes) => hex(await subtle.digest('SHA-256', bytes));
  try {
    if (!Array.isArray(log) || log.length === 0 || !log.every(isObj)) bad('not a list of entries');
    // 1. Versions and algorithms first, so the user gets a precise answer.
    for (const e of log) {
      if (!KNOWN_SPECS.includes(e.spec)) throw new Refused('unknown_spec', String(e.spec));
    }
    const spec = log[0].spec;
    if (log.some((e) => e.spec !== spec)) throw new Refused('mixed_spec', [...new Set(log.map((e) => e.spec))].join(' + '));
    const v2 = spec === 'botvow/0.2';
    const v3 = spec === 'botvow/0.3';
    const hybrid = v2 || v3;
    const g = log[0];
    const partiesIn = isObj(g.content) && Array.isArray(g.content.parties) ? g.content.parties : [];
    if (!hybrid && partiesIn.some((p) => isObj(p) && ('pq_pubkey' in p || 'pq_alg' in p))) {
      throw new Refused('downgrade', 'botvow/0.2 keys in a receipt labelled botvow/0.1');
    }
    for (const e of log) {
      if (!Array.isArray(e.signatures)) bad('signatures is not a list');
      for (const s of e.signatures) {
        if (!isObj(s)) bad('signature is not an object');
        if (!ALGS_BY_SPEC[spec].includes(s.alg)) throw new Refused('unknown_alg', String(s.alg));
      }
    }
    if (hybrid) {
      // Every signer of every entry must give both signatures (checked before any crypto, for a clear answer).
      for (const e of log) {
        const byKid = new Map();
        for (const s of e.signatures) {
          const set = byKid.get(s.kid) || new Set();
          if (set.has(s.alg)) bad('duplicate signature');
          set.add(s.alg); byKid.set(s.kid, set);
        }
        for (const set of byKid.values()) {
          for (const alg of ALGS_BY_SPEC[spec]) if (!set.has(alg)) throw new Refused('hybrid_incomplete', alg);
        }
      }
    }
    // 2. Same rules as tools/botvow.py verify().
    if (g.type !== 'genesis' || g.seq !== 0 || g.prev_hash !== '0'.repeat(64) || !isObj(g.content) || !Array.isArray(g.content.parties)) bad('entry 0 is not a valid genesis');
    const parties = g.content.parties, keys = {};
    if (parties.length < 2) bad('needs at least two parties');
    let pq = null;
    for (const p of parties) {
      if (!isObj(p) || Object.keys(p).some((k) => !(hybrid ? PARTY_KEYS_V2 : PARTY_KEYS).includes(k))) bad('party fields');
      if (p.kind !== undefined && !['bot', 'agent'].includes(p.kind)) bad('party kind');
      const raw = ub64u(p.pubkey);
      if (!hybrid) {
        if ('ed25519:' + (await sha(raw)).slice(0, 16) !== p.kid) bad('kid does not match pubkey');
        keys[p.kid] = { ed: await subtle.importKey('raw', raw, { name: 'Ed25519' }, false, ['verify']) };
        continue;
      }
      if (p.pq_alg !== PQ_ALG) throw new Refused('unknown_alg', String(p.pq_alg));
      if (typeof p.pq_pubkey !== 'string') bad('missing pq_pubkey');
      const pqRaw = ub64u(p.pq_pubkey);
      if (raw.length !== 32 || pqRaw.length !== 2592) bad('key length');
      if ((await kidV2(raw, pqRaw, subtle)) !== p.kid) bad('kid does not match its two public keys');
      if (keys[p.kid]) bad('duplicate party');
      pq ||= await pqVerifier(subtle, opts.pq || 'auto', pqRaw, v3 ? PQ_CONTEXT_V3 : PQ_CONTEXT);
      keys[p.kid] = { ed: await subtle.importKey('raw', raw, { name: 'Ed25519' }, false, ['verify']), pq: await pq.importKey(pqRaw) };
    }
    const all = new Set(Object.keys(keys));
    const revoked = new Set();
    const revocations = [];
    const refs = [];
    let sealAt = null;
    for (let i = 0; i < log.length; i++) {
      const e = log[i];
      const names = Object.keys(e);
      if (names.length !== ENTRY_KEYS.length || !ENTRY_KEYS.every((k) => names.includes(k))) bad('entry fields');
      if (!(v3 ? TYPES_V3 : TYPES).includes(e.type)) bad('entry type');
      if (e.chain_id !== g.chain_id) bad('chain_id mismatch');
      if (e.seq !== i) bad('seq');
      if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(String(e.ts))) bad('ts');
      if (i > 0 && e.prev_hash !== log[i - 1].entry_hash) bad('prev_hash');
      if (!v3 && i > 0 && log[i - 1].type === 'seal') bad('entry after seal');
      if (v3) {
        for (const s of e.signatures) if (isObj(s) && revoked.has(s.kid)) bad('signed by revoked key');
      }
      if (v3 && sealAt !== null && i > sealAt && e.type !== 'revoke') bad('only a revoke entry may follow a seal');
      if (!isObj(e.content)) bad('content');
      if (FORBIDDEN.some((k) => k in e.content)) bad('own rules or exceptions');
      if (v3 && e.type === 'revoke') {
        const ck = Object.keys(e.content);
        if (ck.length !== 2 || !ck.includes('revoked_kid') || !ck.includes('effect')) bad('revoke content');
        if (e.content.revoked_kid !== e.author || !all.has(e.content.revoked_kid)) bad('revoke author');
        if (e.content.effect !== REVOKE_EFFECT) bad('revoke effect');
      } else if (v3 && ('revoked_kid' in e.content || 'effect' in e.content)) bad('revoke fields');
      if (v3 && e.type !== 'revoke' && 'refs' in e.content) {
        if (!Array.isArray(e.content.refs)) bad('refs');
        for (const item of e.content.refs) {
          if (!isObj(item) || Object.keys(item).some((k) => !REF_KEYS.includes(k))) bad('refs fields');
          if (typeof item.type !== 'string' || item.type === '') bad('refs type');
          if (typeof item.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(item.sha256)) bad('refs sha256');
          for (const opt of ['id', 'vct', 'media_type']) {
            if (opt in item && (typeof item[opt] !== 'string' || item[opt] === '')) bad('refs ' + opt);
          }
          refs.push({ seq: e.seq, type: item.type, sha256: item.sha256, ...(item.id ? { id: item.id } : {}) });
        }
      }
      const { entry_hash, ...noHash } = e;
      if ((await sha(canon(noHash))) !== entry_hash) bad('entry_hash');
      const signed = new Set(), msg = canon(body(e));
      for (const s of e.signatures) {
        if (Object.keys(s).length !== SIG_KEYS.length || !SIG_KEYS.every((k) => k in s)) bad('signature fields');
        if (!keys[s.kid]) bad('signature');
        const ok = s.alg === PQ_ALG
          ? await pq.verify(keys[s.kid].pq, ub64u(s.sig), msg)
          : await subtle.verify({ name: 'Ed25519' }, keys[s.kid].ed, ub64u(s.sig), msg);
        if (!ok) bad(hybrid ? `${s.alg} signature` : 'signature');
        signed.add(s.kid);  // in a hybrid receipt every kid here has both algorithms (checked above), all valid
      }
      if (!signed.has(e.author)) bad('author did not sign');
      if (CO_SIGNED.includes(e.type) && !sameSet(signed, all)) bad('needs all parties');
      if (v3 && e.type === 'revoke' && !sameSet(signed, new Set([e.author]))) bad('revoke signers');
      if (e.content.summary !== undefined) {
        if (e.content.consent_to_publish_summary !== true) bad('summary without consent');
        if ((await sha(enc.encode(String(e.content.summary)))) !== e.content.summary_sha256) bad('summary hash');
      }
      if (e.type === 'seal') {
        if (sealAt !== null) bad('seal');
        sealAt = i;
      }
      if (v3 && e.type === 'revoke' && signed.has(e.author)) {
        revoked.add(e.author);
        revocations.push({ seq: e.seq, kid: e.author });
      }
    }
    const last = log[log.length - 1];
    if (v3) {
      if (sealAt === null || log[sealAt].content.entries !== sealAt) bad('seal');
      if (last.type !== 'seal' && last.type !== 'revoke') bad('seal');
      return { ok: true, pq: pq.name, revocations, refs, ...coverageOf(log) };
    }
    if (last.type !== 'seal' || last.content.entries !== log.length - 1) bad('seal');
    return v2 ? { ok: true, pq: pq.name, ...coverageOf(log) } : { ok: true, ...coverageOf(log) };
  } catch (err) {
    if (err instanceof Refused) return { ok: false, code: err.code, detail: err.detail };
    return { ok: false, code: 'invalid', detail: String(err && err.message || err) };
  }
}
