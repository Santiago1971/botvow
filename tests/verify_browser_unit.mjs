#!/usr/bin/env node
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
const subtle = globalThis.crypto.subtle;
let n = 0;
const test = async (name, fn) => { await fn(); n++; console.log("ok -", name); };

// Positive: receipts produced by the Python reference tool.
await test("example receipt (docs/examples/receipt-demo.json) verifies", async () => {
  assert.deepEqual(await verifyReceipt(load("docs/examples/receipt-demo.json")), { ok: true });
});
await test("Bot 2 Bot sample verifies", async () => assert.equal((await verifyReceipt(load("examples/bot2bot-log.json"))).ok, true));
await test("open-door sample (Bot + agent) verifies", async () => assert.equal((await verifyReceipt(load("examples/open-door-log.json"))).ok, true));

// Negative: same files the Python tool rejects.
await test("tampered sample is rejected", async () => assert.equal((await verifyReceipt(load("examples/bot2bot-log-tampered.json"))).ok, false));
await test("own rules, even co-signed, are rejected", async () =>
  assert.equal((await verifyReceipt(load("examples/open-door-own-rules-rejected.json"))).ok, false));

// Negative: unknown version, with every entry changed (the hash and signatures are then wrong too,
// but the answer must be the specific "unknown_spec" one).
await test("unknown version botvow/0.2 -> unknown_spec", async () => {
  const log = clone(load("docs/examples/receipt-demo.json"));
  for (const e of log) e.spec = "botvow/0.2";
  assert.deepEqual(await verifyReceipt(log), { ok: false, code: "unknown_spec", detail: "botvow/0.2" });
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

console.log(`\n${n} browser-verifier tests passed`);
