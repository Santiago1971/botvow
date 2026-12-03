// BotVow — browser verifier for spec botvow/0.1 (same rules as tools/botvow.py verify).
// Pure module: no DOM, no network. Used by /criar/ and by tests/verify_browser_unit.mjs (Node).
// Unknown versions and unknown algorithms are refused with a specific reason code:
//   unknown_spec, unknown_alg  → shown to the user with a clear message
//   invalid                    → anything else (altered, malformed or not a valid receipt)
export const KNOWN_SPECS = ['botvow/0.1'];
export const KNOWN_ALGS = ['Ed25519'];

const ENTRY_KEYS = ['spec', 'chain_id', 'seq', 'prev_hash', 'ts', 'type', 'author', 'content', 'signatures', 'entry_hash'];
const TYPES = ['genesis', 'proposal', 'counter', 'agreement', 'amendment', 'termination', 'seal'];
const CO_SIGNED = ['genesis', 'agreement', 'seal'];
const PARTY_KEYS = ['kid', 'name', 'pubkey', 'kind', 'platform', 'agent_card'];
const SIG_KEYS = ['kid', 'alg', 'sig'];
const FORBIDDEN = ['rules', 'own_rules', 'exceptions', 'exception', 'rules_override', 'policy_override'];
const enc = new TextEncoder();

const sortKeys = (v) => Array.isArray(v) ? v.map(sortKeys)
  : (v && typeof v === 'object') ? Object.keys(v).sort().reduce((o, k) => (o[k] = sortKeys(v[k]), o), {}) : v;
export const canon = (o) => enc.encode(JSON.stringify(sortKeys(o)));
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
const ub64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4)), (c) => c.charCodeAt(0));
const sameSet = (a, b) => a.size === b.size && [...a].every((x) => b.has(x));
const isObj = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
const body = (e) => { const { signatures, entry_hash, ...b } = e; return b; };

class Refused extends Error { constructor(code, detail) { super(code); this.code = code; this.detail = detail; } }
const bad = (detail) => { throw new Refused('invalid', detail); };

export async function verifyReceipt(log, subtle = globalThis.crypto.subtle) {
  const sha = async (bytes) => hex(await subtle.digest('SHA-256', bytes));
  try {
    if (!Array.isArray(log) || log.length === 0 || !log.every(isObj)) bad('not a list of entries');
    // 1. Versions and algorithms first, so the user gets a precise answer.
    for (const e of log) {
      if (!KNOWN_SPECS.includes(e.spec)) throw new Refused('unknown_spec', String(e.spec));
    }
    for (const e of log) {
      if (!Array.isArray(e.signatures)) bad('signatures is not a list');
      for (const s of e.signatures) {
        if (!isObj(s)) bad('signature is not an object');
        if (!KNOWN_ALGS.includes(s.alg)) throw new Refused('unknown_alg', String(s.alg));
      }
    }
    // 2. Same rules as tools/botvow.py verify().
    const g = log[0];
    if (g.type !== 'genesis' || g.seq !== 0 || g.prev_hash !== '0'.repeat(64) || !isObj(g.content) || !Array.isArray(g.content.parties)) bad('entry 0 is not a valid genesis');
    const parties = g.content.parties, keys = {};
    if (parties.length < 2) bad('needs at least two parties');
    for (const p of parties) {
      if (!isObj(p) || Object.keys(p).some((k) => !PARTY_KEYS.includes(k))) bad('party fields');
      if (p.kind !== undefined && !['bot', 'agent'].includes(p.kind)) bad('party kind');
      const raw = ub64u(p.pubkey);
      if ('ed25519:' + (await sha(raw)).slice(0, 16) !== p.kid) bad('kid does not match pubkey');
      keys[p.kid] = await subtle.importKey('raw', raw, { name: 'Ed25519' }, false, ['verify']);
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
        if (!keys[s.kid] || !(await subtle.verify({ name: 'Ed25519' }, keys[s.kid], ub64u(s.sig), msg))) bad('signature');
        signed.add(s.kid);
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
    return { ok: true };
  } catch (err) {
    if (err instanceof Refused) return { ok: false, code: err.code, detail: err.detail };
    return { ok: false, code: 'invalid', detail: String(err && err.message || err) };
  }
}
