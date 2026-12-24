#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Unit tests for docs/js/verify.js (the browser verifier, run here in Node with WebCrypto).
 * Run from the repo root: node tests/verify_browser_unit.mjs
 * Checks the positive receipts and negative cases: unknown version, unknown algorithm, tamper, same-rules.
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { verifyReceipt, canon } from "../docs/js/verify.js";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const load = (rel) => JSON.parse(fs.readFileSync(path.join(ROOT, rel), "utf8"));
const clone = (x) => JSON.parse(JSON.stringify(x));
const coverageOf = (log) => {
  const last = log[log.length - 1];
  return { valid_through_seq: last.seq, as_of_ts: last.ts, head_hash: last.entry_hash };
};
const subtle = globalThis.crypto.subtle;
let n = 0;
const test = async (name, fn) => { await fn(); n++; console.log("ok -", name); };

// Positive: receipts produced by the Python reference tool.
await test("example receipt (docs/examples/receipt-demo.json) verifies", async () => {
  const log = load("docs/examples/receipt-demo.json");
  assert.deepEqual(await verifyReceipt(log), { ok: true, ...coverageOf(log) });
});
await test("Bot 2 Bot sample verifies", async () => assert.equal((await verifyReceipt(load("examples/bot2bot-log.json"))).ok, true));
await test("open-door sample (Bot + agent) verifies", async () => assert.equal((await verifyReceipt(load("examples/open-door-log.json"))).ok, true));

// Negative: same files the Python tool rejects.
await test("tampered sample is rejected", async () => assert.equal((await verifyReceipt(load("examples/bot2bot-log-tampered.json"))).ok, false));
await test("own rules, even co-signed, are rejected", async () =>
  assert.equal((await verifyReceipt(load("examples/open-door-own-rules-rejected.json"))).ok, false));

// Negative: unknown version, with every entry changed (the hash and signatures are then wrong too,
// but the answer must be the specific "unknown_spec" one).
await test("unknown version botvow/9.9 -> unknown_spec", async () => {
  const log = clone(load("docs/examples/receipt-demo.json"));
  for (const e of log) e.spec = "botvow/9.9";
  assert.deepEqual(await verifyReceipt(log), { ok: false, code: "unknown_spec", detail: "botvow/9.9" });
});
await test("a 0.1 receipt relabelled botvow/0.2 is refused (no ML-DSA keys or signatures)", async () => {
  const log = clone(load("docs/examples/receipt-demo.json"));
  for (const e of log) e.spec = "botvow/0.2";
  const r = await verifyReceipt(log);
  assert.equal(r.ok, false);
  assert.equal(r.code, "hybrid_incomplete");
});
await test("one entry with a different version -> unknown_spec", async () => {
  const log = clone(load("docs/examples/receipt-demo.json")); log[1].spec = "botvow/9";
  assert.equal((await verifyReceipt(log)).code, "unknown_spec");
});
await test("missing version -> unknown_spec", async () => {
  const log = clone(load("docs/examples/receipt-demo.json")); delete log[0].spec;
  assert.equal((await verifyReceipt(log)).code, "unknown_spec");
});
await test("unknown algorithm ML-DSA-87 -> unknown_alg", async () => {
  const log = clone(load("docs/examples/receipt-demo.json")); log[1].signatures[0].alg = "ML-DSA-87";
  assert.deepEqual(await verifyReceipt(log), { ok: false, code: "unknown_alg", detail: "ML-DSA-87" });
});
await test("algorithm name is case-sensitive (ed25519) -> unknown_alg", async () => {
  const log = clone(load("docs/examples/receipt-demo.json")); log[0].signatures[1].alg = "ed25519";
  assert.equal((await verifyReceipt(log)).code, "unknown_alg");
});
await test("an extra (post-quantum style) signature next to Ed25519 is refused, not ignored", async () => {
  const log = clone(load("docs/examples/receipt-demo.json"));
  log[2].signatures.push({ kid: log[2].signatures[0].kid, alg: "ML-DSA-87", sig: "AAAA" });
  assert.equal((await verifyReceipt(log)).code, "unknown_alg");
});

// Negative: generic invalid cases -> "invalid" (never an exception).
await test("changing one letter of the summary -> invalid", async () => {
  const log = clone(load("docs/examples/receipt-demo.json"));
  const e = log.find((x) => x.content.summary !== undefined); e.content.summary += "x";
  assert.deepEqual((await verifyReceipt(log)).code, "invalid");
});
await test("extra entry field -> invalid", async () => {
  const log = clone(load("docs/examples/receipt-demo.json")); log[1].extra = 1;
  assert.equal((await verifyReceipt(log)).code, "invalid");
});
await test("truncated receipt (no seal) -> invalid", async () => {
  const log = clone(load("docs/examples/receipt-demo.json")).slice(0, -1);
  assert.equal((await verifyReceipt(log)).code, "invalid");
});
await test("not a list / empty / null entries -> invalid, no exception", async () => {
  for (const bad of [{}, [], [null], "x", null]) assert.equal((await verifyReceipt(bad)).code, "invalid");
});

// A receipt made in the browser style (fresh keys, Ed25519 WebCrypto) still verifies; dropping a signer fails.
await test("freshly made receipt verifies; a missing co-signature is rejected", async () => {
  const b64u = (b) => Buffer.from(b).toString("base64url");
  const hex = (b) => Buffer.from(b).toString("hex");
  const sha = async (u8) => hex(await subtle.digest("SHA-256", u8));
  const mk = async () => { const kp = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const raw = await subtle.exportKey("raw", kp.publicKey);
    return { kp, rec: { kid: "ed25519:" + (await sha(raw)).slice(0, 16), name: "T", pubkey: b64u(raw), kind: "bot", platform: "bot" } }; };
  const a = await mk(), b = await mk();
  const entry = async (seq, prev, type, author, content, signers) => {
    const e = { spec: "botvow/0.1", chain_id: "t-1", seq, prev_hash: prev, ts: "2026-12-03T10:00:0" + seq + "Z", type, author: author.rec.kid, content, signatures: [] };
    const { signatures, entry_hash, ...body } = e;
    for (const p of signers) e.signatures.push({ kid: p.rec.kid, alg: "Ed25519", sig: b64u(await subtle.sign({ name: "Ed25519" }, p.kp.privateKey, canon(body))) });
    const { entry_hash: _x, ...noHash } = e; e.entry_hash = await sha(canon(noHash)); return e; };
  const log = [await entry(0, "0".repeat(64), "genesis", a, { parties: [a.rec, b.rec] }, [a, b])];
  log.push(await entry(1, log[0].entry_hash, "seal", a, { entries: 1 }, [a, b]));
  assert.equal((await verifyReceipt(log)).ok, true);
  const log2 = [log[0], await entry(1, log[0].entry_hash, "seal", a, { entries: 1 }, [a])];
  assert.equal((await verifyReceipt(log2)).code, "invalid");
});

// ---- botvow/0.2 (hybrid Ed25519 + ML-DSA-87) ----
const { kidV2, NOBLE_PATH } = await import("../docs/js/verify.js");
const VEC = "tests/vectors";
const manifest = load(`${VEC}/manifest.json`).vectors;
let nativeMl = true;
try { await subtle.importKey("raw-public", new Uint8Array(2592), { name: "ML-DSA-87" }, false, ["verify"]); } catch { nativeMl = false; }
const modes = nativeMl ? ["noble", "webcrypto", "auto"] : ["noble", "auto"];
console.log(`(ML-DSA-87 in this Node's WebCrypto: ${nativeMl ? "yes" : "no"}; modes tested: ${modes.join(", ")})`);

const expectResult = (r, exp, name) => {
  if (exp.ok) { assert.equal(r.ok, true, `${name}: ${JSON.stringify(r)}`); return; }
  assert.equal(r.ok, false, name);
  assert.equal(r.code, exp.code, `${name}: ${JSON.stringify(r)}`);
  if (exp.detail) assert.ok(String(r.detail).includes(exp.detail), `${name}: ${JSON.stringify(r)}`);
};
for (const v of manifest) {
  if (!fs.existsSync(path.join(ROOT, VEC, v.file))) { console.log(`(vector ${v.file} not made yet; made by the Playwright run)`); continue; }
  for (const pq of modes) {
    await test(`vector ${v.file} [${pq}] -> ${v.browser.ok ? "ok" : v.browser.code}`, async () =>
      expectResult(await verifyReceipt(load(`${VEC}/${v.file}`), subtle, { pq }), v.browser, v.file));
  }
}
await test("0.2 example (docs/examples/receipt-demo-v02.json) verifies and says which ML-DSA code ran", async () => {
  const log = load("docs/examples/receipt-demo-v02.json");
  const r = await verifyReceipt(log, subtle, { pq: "noble" });
  assert.deepEqual(r, { ok: true, pq: "noble", ...coverageOf(log) });
});
await test("0.1 results unchanged: ok plus coverage bound, no pq field", async () => {
  const log = load("examples/bot2bot-log.json");
  const r = await verifyReceipt(log);
  assert.deepEqual(r, { ok: true, ...coverageOf(log) });
  assert.equal("pq" in r, false);
});
await test("kid binds both keys (same formula as Python)", async () => {
  const p = load("docs/examples/receipt-demo-v02.json")[0].content.parties[0];
  const ub = (s) => new Uint8Array(Buffer.from(s, "base64url"));
  assert.equal(await kidV2(ub(p.pubkey), ub(p.pq_pubkey)), p.kid);
});
const v2 = () => clone(load("docs/examples/receipt-demo-v02.json"));
await test("0.2: PQ signature removed (not relinked) -> hybrid_incomplete", async () => {
  const log = v2(); log[2].signatures = log[2].signatures.filter((s) => s.alg !== "ML-DSA-87");
  assert.deepEqual(await verifyReceipt(log, subtle, { pq: "noble" }), { ok: false, code: "hybrid_incomplete", detail: "ML-DSA-87" });
});
await test("0.2: spec downgraded to 0.1 -> downgrade", async () => {
  const log = v2(); for (const e of log) e.spec = "botvow/0.1";
  assert.equal((await verifyReceipt(log)).code, "downgrade");
});
await test("0.2: spec downgraded and PQ signatures stripped -> downgrade", async () => {
  const log = v2(); for (const e of log) { e.spec = "botvow/0.1"; e.signatures = e.signatures.filter((s) => s.alg === "Ed25519"); }
  assert.equal((await verifyReceipt(log)).code, "downgrade");
});
await test("0.2: one entry 0.1 -> mixed_spec", async () => {
  const log = v2(); log[1].spec = "botvow/0.1";
  assert.equal((await verifyReceipt(log)).code, "mixed_spec");
});
await test("0.2: kid swapped in the genesis -> invalid", async () => {
  const log = v2(); log[0].content.parties[0].kid = log[0].content.parties[1].kid;
  assert.equal((await verifyReceipt(log, subtle, { pq: "noble" })).code, "invalid");
});
await test("0.2: PQ key swapped -> invalid (kid mismatch)", async () => {
  const log = v2(); const ps = log[0].content.parties; ps[0].pq_pubkey = ps[1].pq_pubkey;
  const r = await verifyReceipt(log, subtle, { pq: "noble" });
  assert.equal(r.code, "invalid"); assert.match(r.detail, /kid does not match/);
});
await test("0.2: unknown pq_alg in a party -> unknown_alg", async () => {
  const log = v2(); log[0].content.parties[0].pq_alg = "ML-DSA-44";
  assert.deepEqual(await verifyReceipt(log, subtle, { pq: "noble" }), { ok: false, code: "unknown_alg", detail: "ML-DSA-44" });
});
await test("0.2: SLH-DSA signature object -> unknown_alg", async () => {
  const log = v2(); log[1].signatures[1].alg = "SLH-DSA-SHAKE-256f";
  assert.equal((await verifyReceipt(log)).code, "unknown_alg");
});
await test("0.2: duplicate signature -> invalid", async () => {
  const log = v2(); log[1].signatures.push(clone(log[1].signatures[1]));
  assert.equal((await verifyReceipt(log)).code, "invalid");
});
await test("0.2: noble refuses wrong-context and truncated signatures (never throws)", async () => {
  const { ml_dsa87 } = await import("../docs/js/" + NOBLE_PATH.slice(2));
  const log = v2(); const e = log[1]; const s = e.signatures.find((x) => x.alg === "ML-DSA-87");
  const { signatures, entry_hash, ...b } = e;
  const pk = new Uint8Array(Buffer.from(log[0].content.parties[0].pq_pubkey, "base64url"));
  const sig = new Uint8Array(Buffer.from(s.sig, "base64url"));
  assert.equal(ml_dsa87.verify(sig, canon(b), pk, { context: new TextEncoder().encode("botvow/0.2") }), true);
  assert.equal(ml_dsa87.verify(sig, canon(b), pk), false);
  s.sig = s.sig.slice(0, 100);
  assert.equal((await verifyReceipt(log, subtle, { pq: "noble" })).code, "invalid");
});
await test("vendored noble files match VENDOR.json hashes", async () => {
  const { createHash } = await import("node:crypto");
  const base = "docs/js/vendor/noble-post-quantum-0.7.1";
  const vendor = load(`${base}/VENDOR.json`);
  assert.ok(vendor.audit.includes("NOT been independently audited"));
  for (const f of vendor.files) {
    const h = createHash("sha256").update(fs.readFileSync(path.join(ROOT, base, f.path))).digest("hex");
    assert.equal(h, f.vendored_sha256, f.path);
  }
});

// ---- botvow/0.3 (same hybrid keys, context botvow/0.3, revoke, refs) ----
const v03 = (name) => load(`tests/vectors/${name}`);
await test("0.3 example (docs/examples/receipt-demo-v03.json) verifies and lists its ref", async () => {
  const r = await verifyReceipt(load("docs/examples/receipt-demo-v03.json"), subtle, { pq: "noble" });
  assert.equal(r.ok, true);
  assert.equal(r.pq, "noble");
  assert.deepEqual(r.revocations, []);
  assert.equal(r.refs.length, 1);
  assert.equal(r.refs[0].type, "ap2.intent_mandate");
  assert.match(r.refs[0].sha256, /^[0-9a-f]{64}$/);
});
await test("0.3 valid vector -> ok, with the ref and no revocation", async () => {
  const r = await verifyReceipt(v03("py-v03-valid.json"), subtle, { pq: "noble" });
  assert.equal(r.ok, true);
  assert.equal(r.refs[0].type, "ap2.intent_mandate");
  assert.deepEqual(r.revocations, []);
});
await test("0.3 revoke as last entry -> ok", async () => {
  const r = await verifyReceipt(v03("py-v03-revoke-ok.json"), subtle, { pq: "noble" });
  assert.equal(r.ok, true);
  assert.equal(r.revocations.length, 1);
  assert.equal(typeof r.revocations[0].kid, "string");
});
await test("0.3 later entry signed by the revoked key -> invalid", async () => {
  const r = await verifyReceipt(v03("py-v03-revoked-later.json"), subtle, { pq: "noble" });
  assert.equal(r.ok, false);
  assert.equal(r.code, "invalid");
  assert.match(r.detail, /signed by revoked key/);
});
await test("0.3 revoke with only one hybrid signature -> hybrid_incomplete", async () => {
  const r = await verifyReceipt(v03("py-v03-revoke-half.json"), subtle, { pq: "noble" });
  assert.deepEqual(r, { ok: false, code: "hybrid_incomplete", detail: "ML-DSA-87" });
});
await test("0.3 ref sha256 that is not 64 lowercase hex -> invalid", async () => {
  const r = await verifyReceipt(v03("py-v03-bad-sha.json"), subtle, { pq: "noble" });
  assert.equal(r.ok, false);
  assert.equal(r.code, "invalid");
  assert.match(r.detail, /refs sha256/);
});
await test("0.2 result shape is unchanged after 0.3 support", async () => {
  const v02 = load("docs/examples/receipt-demo-v02.json");
  const v01 = load("examples/bot2bot-log.json");
  assert.deepEqual(await verifyReceipt(v02, subtle, { pq: "noble" }), { ok: true, pq: "noble", ...coverageOf(v02) });
  assert.deepEqual(await verifyReceipt(v01), { ok: true, ...coverageOf(v01) });
});
await test("truncated copy before revoke reports coverage and no revocation", async () => {
  const log = load("conformance/vectors/v03-truncated-before-revoke-no-head.json");
  const r = await verifyReceipt(log, subtle, { pq: "noble" });
  assert.equal(r.ok, true);
  assert.equal(r.valid_through_seq, 3);
  assert.equal(r.as_of_ts, "2026-12-20T10:03:00Z");
  assert.equal(r.head_hash, "a8ea4671710531a350ab2a9c8d15af8c00d4f29407fbb0a18992b3d81d8b1e06");
  assert.deepEqual(r.revocations, []);
});

console.log(`\n${n} browser-verifier tests passed`);
