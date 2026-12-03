// BotVow — browser verifier for spec botvow/0.1 and botvow/0.2 (same rules as tools/botvow.py verify).
// Pure module: no DOM, no network. Used by /criar/ and by tests/verify_browser_unit.mjs (Node).
//
// botvow/0.1: Ed25519 only (unchanged).
// botvow/0.2: every signer signs with Ed25519 AND ML-DSA-87 (FIPS 204, context "botvow/0.2"); both must
//   verify (SPEC.md section 11). ML-DSA-87 is checked with the browser's own WebCrypto when it has it;
//   otherwise with @noble/post-quantum 0.7.1, embedded in ./vendor/ (no CDN, loaded only for 0.2 receipts).
//   That library says it has NOT been independently audited.
//
// Result: { ok: true } for 0.1; { ok: true, pq: 'webcrypto' | 'noble' } for 0.2 (which ML-DSA code ran);
// or { ok: false, code, detail } with code:
//   unknown_spec       version this page does not know
//   unknown_alg        signature algorithm not allowed for the receipt's version
//   mixed_spec         entries with different versions in one receipt
//   downgrade          a botvow/0.2 receipt (ML-DSA keys) relabelled as botvow/0.1
//   hybrid_incomplete  botvow/0.2 signer without both signatures (detail = the missing algorithm)
//   pq_unavailable     no ML-DSA-87 implementation could be loaded
//   invalid            anything else (altered, malformed or not a valid receipt)
export const KNOWN_SPECS = ['botvow/0.1', 'botvow/0.2'];
export const ALGS_BY_SPEC = { 'botvow/0.1': ['Ed25519'], 'botvow/0.2': ['Ed25519', 'ML-DSA-87'] };
export const KNOWN_ALGS = ['Ed25519', 'ML-DSA-87'];
export const PQ_ALG = 'ML-DSA-87';
export const NOBLE_PATH = './vendor/noble-post-quantum-0.7.1/post-quantum/ml-dsa.js';

const ENTRY_KEYS = ['spec', 'chain_id', 'seq', 'prev_hash', 'ts', 'type', 'author', 'content', 'signatures', 'entry_hash'];
const TYPES = ['genesis', 'proposal', 'counter', 'agreement', 'amendment', 'termination', 'seal'];
const CO_SIGNED = ['genesis', 'agreement', 'seal'];
const PARTY_KEYS = ['kid', 'name', 'pubkey', 'kind', 'platform', 'agent_card'];
const PARTY_KEYS_V2 = [...PARTY_KEYS, 'pq_alg', 'pq_pubkey'];
const SIG_KEYS = ['kid', 'alg', 'sig'];
const FORBIDDEN = ['rules', 'own_rules', 'exceptions', 'exception', 'rules_override', 'policy_override'];
const enc = new TextEncoder();
const PQ_CONTEXT = enc.encode('botvow/0.2');
const KID_V2_TAG = enc.encode('botvow/0.2-kid\u0000');

const sortKeys = (v) => Array.isArray(v) ? v.map(sortKeys)
  : (v && typeof v === 'object') ? Object.keys(v).sort().reduce((o, k) => (o[k] = sortKeys(v[k]), o), {}) : v;
export const canon = (o) => enc.encode(JSON.stringify(sortKeys(o)));
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
const ub64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4)), (c) => c.charCodeAt(0));
const sameSet = (a, b) => a.size === b.size && [...a].every((x) => b.has(x));
const isObj = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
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
async function pqVerifier(subtle, mode, sampleKey) {
  if (mode !== 'noble') {
    try {
      await subtle.importKey('raw-public', sampleKey, { name: PQ_ALG }, false, ['verify']);
      return {
        name: 'webcrypto',
        importKey: (raw) => subtle.importKey('raw-public', raw, { name: PQ_ALG }, false, ['verify']),
        verify: (key, sig, msg) => subtle.verify({ name: PQ_ALG, context: PQ_CONTEXT }, key, sig, msg),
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
    verify: async (key, sig, msg) => { try { return ml.verify(sig, msg, key, { context: PQ_CONTEXT }); } catch { return false; } },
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
    const g = log[0];
    const partiesIn = isObj(g.content) && Array.isArray(g.content.parties) ? g.content.parties : [];
    if (!v2 && partiesIn.some((p) => isObj(p) && ('pq_pubkey' in p || 'pq_alg' in p))) {
      throw new Refused('downgrade', 'botvow/0.2 keys in a receipt labelled botvow/0.1');
    }
    for (const e of log) {
      if (!Array.isArray(e.signatures)) bad('signatures is not a list');
      for (const s of e.signatures) {
        if (!isObj(s)) bad('signature is not an object');
        if (!ALGS_BY_SPEC[spec].includes(s.alg)) throw new Refused('unknown_alg', String(s.alg));
      }
    }
    if (v2) {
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
      if (!isObj(p) || Object.keys(p).some((k) => !(v2 ? PARTY_KEYS_V2 : PARTY_KEYS).includes(k))) bad('party fields');
      if (p.kind !== undefined && !['bot', 'agent'].includes(p.kind)) bad('party kind');
      const raw = ub64u(p.pubkey);
      if (!v2) {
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
      pq ||= await pqVerifier(subtle, opts.pq || 'auto', pqRaw);
      keys[p.kid] = { ed: await subtle.importKey('raw', raw, { name: 'Ed25519' }, false, ['verify']), pq: await pq.importKey(pqRaw) };
    }
    const all = new Set(Object.keys(keys));
    for (let i = 0; i < log.length; i++) {
      const e = log[i];
      const names = Object.keys(e);
      if (names.length !== ENTRY_KEYS.length || !ENTRY_KEYS.every((k) => names.includes(k))) bad('entry fields');
      if (!TYPES.includes(e.type)) bad('entry type');
      if (e.chain_id !== g.chain_id) bad('chain_id mismatch');
      if (e.seq !== i) bad('seq');
      if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(String(e.ts))) bad('ts');
      if (i > 0 && e.prev_hash !== log[i - 1].entry_hash) bad('prev_hash');
      if (i > 0 && log[i - 1].type === 'seal') bad('entry after seal');
      if (!isObj(e.content)) bad('content');
      if (FORBIDDEN.some((k) => k in e.content)) bad('own rules or exceptions');
      const { entry_hash, ...noHash } = e;
      if ((await sha(canon(noHash))) !== entry_hash) bad('entry_hash');
      const signed = new Set(), msg = canon(body(e));
      for (const s of e.signatures) {
        if (Object.keys(s).length !== SIG_KEYS.length || !SIG_KEYS.every((k) => k in s)) bad('signature fields');
        if (!keys[s.kid]) bad('signature');
        const ok = s.alg === PQ_ALG
          ? await pq.verify(keys[s.kid].pq, ub64u(s.sig), msg)
          : await subtle.verify({ name: 'Ed25519' }, keys[s.kid].ed, ub64u(s.sig), msg);
        if (!ok) bad(v2 ? `${s.alg} signature` : 'signature');
        signed.add(s.kid);  // in 0.2 every kid here has both algorithms (checked above), all valid
      }
      if (!signed.has(e.author)) bad('author did not sign');
      if (CO_SIGNED.includes(e.type) && !sameSet(signed, all)) bad('needs all parties');
      if (e.content.summary !== undefined) {
        if (e.content.consent_to_publish_summary !== true) bad('summary without consent');
        if ((await sha(enc.encode(String(e.content.summary)))) !== e.content.summary_sha256) bad('summary hash');
      }
    }
    const last = log[log.length - 1];
    if (last.type !== 'seal' || last.content.entries !== log.length - 1) bad('seal');
    return v2 ? { ok: true, pq: pq.name } : { ok: true };
  } catch (err) {
    if (err instanceof Refused) return { ok: false, code: err.code, detail: err.detail };
    return { ok: false, code: 'invalid', detail: String(err && err.message || err) };
  }
}
