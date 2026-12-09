// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

// Builds a botvow/0.2 receipt in JavaScript (fresh random keys): Ed25519 with WebCrypto, ML-DSA-87 with
// the embedded @noble/post-quantum. Used by make_js_vectors.mjs (Node) and by the Playwright run (inside
// Chrome) to make receipts that tools/botvow.py must verify: the "browser -> Python" direction.
// deps = { subtle, ml (ml_dsa87), canon, kidV2 }. TEST CODE ONLY: keys are thrown away.
export async function buildV02(deps, label) {
  const { subtle, ml, canon, kidV2 } = deps;
  const enc = new TextEncoder(), ctx = enc.encode('botvow/0.2');
  const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
  const b64u = (b) => { let s = ''; for (const x of new Uint8Array(b)) s += String.fromCharCode(x); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
  const sha = async (u8) => hex(await subtle.digest('SHA-256', u8));
  const party = async (name, kind, platform) => {
    const kp = await subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
    const ed = new Uint8Array(await subtle.exportKey('raw', kp.publicKey));
    const pq = ml.keygen(globalThis.crypto.getRandomValues(new Uint8Array(32)));
    const kid = await kidV2(ed, pq.publicKey, subtle);
    return { kp, pq, rec: { kid, name, pubkey: b64u(ed), pq_alg: 'ML-DSA-87', pq_pubkey: b64u(pq.publicKey), kind, platform } };
  };
  const a = await party('Browser Vector Bot A (fictional)', 'bot', 'bot');
  const b = await party('Browser Vector Agent B (fictional)', 'agent', 'other-ai');
  const chain = 'demo-' + (await sha(enc.encode(label))).slice(0, 12);
  const entry = async (seq, prev, ts, type, author, content, signers) => {
    const e = { spec: 'botvow/0.2', chain_id: chain, seq, prev_hash: prev, ts, type, author: author.rec.kid, content, signatures: [] };
    const { signatures, entry_hash, ...body } = e;
    const msg = canon(body);
    for (const p of signers) {
      e.signatures.push({ kid: p.rec.kid, alg: 'Ed25519', sig: b64u(await subtle.sign({ name: 'Ed25519' }, p.kp.privateKey, msg)) });
      e.signatures.push({ kid: p.rec.kid, alg: 'ML-DSA-87', sig: b64u(ml.sign(msg, p.pq.secretKey, { context: ctx })) });
    }
    const { entry_hash: _x, ...noHash } = e;
    e.entry_hash = await sha(canon(noHash));
    return e;
  };
  const text = 'Recibo fictício criado em JavaScript; reçu « fictif » ✓.';
  const log = [await entry(0, '0'.repeat(64), '2026-12-03T11:00:00Z', 'genesis', a,
    { purpose: label, parties: [a.rec, b.rec], privacy: 'hashes-only for raw messages; summaries only with consent of both parties' }, [a, b])];
  log.push(await entry(1, log[0].entry_hash, '2026-12-03T11:01:00Z', 'proposal', b, { payload_sha256: await sha(enc.encode('fictional payload')) }, [b]));
  log.push(await entry(2, log[1].entry_hash, '2026-12-03T11:02:00Z', 'agreement', a,
    { summary: text, summary_sha256: await sha(enc.encode(text)), consent_to_publish_summary: true }, [a, b]));
  log.push(await entry(3, log[2].entry_hash, '2026-12-03T11:03:00Z', 'seal', b, { entries: 3 }, [a, b]));
  return log;
}
