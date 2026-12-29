// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Node.js helpers to create and co-sign BotVow receipts.
 * Canonical JSON, kids and hashes reuse js/botvow-shared.mjs and js/botvow.mjs.
 * Verification stays in js/botvow.mjs. Needs Node 20+. No network.
 */

import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign as cryptoSign } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { ml_dsa87 } from "../docs/js/vendor/noble-post-quantum-0.7.1/post-quantum/ml-dsa.js";
import {
  GENESIS_PREV,
  PQ_ALG,
  PQ_CONTEXT,
  PQ_CONTEXT_V3,
  REVOKE_EFFECT,
  SPEC,
  SPEC_V2,
  SPEC_V3,
  canon,
  concatBytes,
  hex,
  utf8,
} from "./botvow-shared.mjs";
import { kidV2, sha256Hex, verifyReceipt } from "./botvow.mjs";

export { SPEC, SPEC_V2, SPEC_V3 };

function b64u(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

function ub64u(text) {
  return new Uint8Array(Buffer.from(text, "base64url"));
}

function kidOf(pubBytes) {
  return "ed25519:" + sha256Hex(pubBytes).slice(0, 16);
}

function utcNow() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

function bodyOf(entry) {
  const out = {};
  for (const [k, v] of Object.entries(entry)) {
    if (k !== "signatures" && k !== "entry_hash") out[k] = v;
  }
  return out;
}

function withoutHash(entry) {
  const out = {};
  for (const [k, v] of Object.entries(entry)) {
    if (k !== "entry_hash") out[k] = v;
  }
  return out;
}

function entryHash(entry) {
  return sha256Hex(canon(withoutHash(entry)));
}

function pqContextFor(spec) {
  return spec === SPEC_V3 ? PQ_CONTEXT_V3 : PQ_CONTEXT;
}

function ed25519FromSeed(seed) {
  const key = createPrivateKey({
    key: {
      kty: "OKP",
      crv: "Ed25519",
      d: Buffer.from(seed).toString("base64url"),
      x: Buffer.from(ed25519PublicFromSeed(seed)).toString("base64url"),
    },
    format: "jwk",
  });
  return key;
}

function ed25519PublicFromSeed(seed) {
  const key = createPrivateKey({
    key: {
      kty: "OKP",
      crv: "Ed25519",
      d: Buffer.from(seed).toString("base64url"),
      x: Buffer.alloc(32).toString("base64url"),
    },
    format: "jwk",
  });
  const pub = createPublicKey(key);
  const jwk = pub.export({ format: "jwk" });
  return new Uint8Array(Buffer.from(jwk.x, "base64url"));
}

function generateEd25519() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const privJwk = privateKey.export({ format: "jwk" });
  const pubJwk = publicKey.export({ format: "jwk" });
  return {
    seed: new Uint8Array(Buffer.from(privJwk.d, "base64url")),
    publicKey: new Uint8Array(Buffer.from(pubJwk.x, "base64url")),
    privateKey,
  };
}

function hybridFromSeeds(edSeed, pqSeed) {
  const ed = {
    seed: new Uint8Array(edSeed),
    publicKey: ed25519PublicFromSeed(edSeed),
    privateKey: ed25519FromSeed(edSeed),
  };
  const pq = ml_dsa87.keygen(new Uint8Array(pqSeed));
  return {
    hybrid: true,
    ed,
    pqSeed: new Uint8Array(pqSeed),
    pqSecret: pq.secretKey,
    pqPublic: pq.publicKey,
    kid: kidV2(ed.publicKey, pq.publicKey),
  };
}

function edOnlyFromSeed(edSeed) {
  const publicKey = ed25519PublicFromSeed(edSeed);
  return {
    hybrid: false,
    ed: {
      seed: new Uint8Array(edSeed),
      publicKey,
      privateKey: ed25519FromSeed(edSeed),
    },
    kid: kidOf(publicKey),
  };
}

export function generateParty(name, { pq = true, kind = "bot", platform = "bot" } = {}) {
  if (pq) {
    const keys = hybridFromSeeds(randomBytes(32), randomBytes(32));
    return partyRecord(keys, name, kind, platform, true);
  }
  const generated = generateEd25519();
  const keys = edOnlyFromSeed(generated.seed);
  return partyRecord(keys, name, kind, platform, true);
}

function partyRecord(keys, name, kind, platform, withPrivate) {
  const rec = {
    spec: keys.hybrid ? "botvow/0.2-key" : "botvow/0.1-key",
    kid: keys.kid,
    name,
    kind,
    platform,
    pubkey: b64u(keys.ed.publicKey),
  };
  if (keys.hybrid) {
    rec.pq_alg = PQ_ALG;
    rec.pq_pubkey = b64u(keys.pqPublic);
  }
  if (withPrivate) {
    rec.privkey = b64u(keys.ed.seed);
    if (keys.hybrid) rec.pq_privkey = b64u(keys.pqSeed);
    rec._keys = keys;
  }
  return rec;
}

export function publicParty(rec) {
  const party = { kid: rec.kid, name: rec.name, pubkey: rec.pubkey };
  if (rec.pq_pubkey) {
    party.pq_alg = rec.pq_alg || PQ_ALG;
    party.pq_pubkey = rec.pq_pubkey;
  }
  if (rec.kind) party.kind = rec.kind;
  if (rec.platform) party.platform = rec.platform;
  if (rec.agent_card) party.agent_card = rec.agent_card;
  return party;
}

export function loadPartyFile(path, needPrivate = false) {
  const rec = JSON.parse(readFileSync(path, "utf8"));
  if (!rec.pubkey || !rec.kid || !rec.name) {
    throw new Error(`${path}: not a BotVow key or party file (need kid, name, pubkey)`);
  }
  if (rec.pq_pubkey || rec.pq_privkey) {
    if (rec.pq_alg !== PQ_ALG) throw new Error(`${path}: pq_alg must be ${PQ_ALG}`);
    if (rec.kid !== kidV2(ub64u(rec.pubkey), ub64u(rec.pq_pubkey))) {
      throw new Error(`${path}: kid does not match the two public keys`);
    }
    if (rec.privkey || rec.pq_privkey) {
      if (!rec.privkey || !rec.pq_privkey) {
        throw new Error(`${path}: a hybrid key file needs both privkey and pq_privkey`);
      }
      const keys = hybridFromSeeds(ub64u(rec.privkey), ub64u(rec.pq_privkey));
      if (keys.kid !== rec.kid) throw new Error(`${path}: kid or public keys do not match the private keys`);
      rec._keys = keys;
    } else if (needPrivate) {
      throw new Error(`${path}: this file has no private key`);
    }
    return rec;
  }
  if (rec.privkey) {
    const keys = edOnlyFromSeed(ub64u(rec.privkey));
    if (rec.pubkey !== b64u(keys.ed.publicKey) || rec.kid !== keys.kid) {
      throw new Error(`${path}: kid or pubkey does not match the private key`);
    }
    rec._keys = keys;
  } else if (needPrivate) {
    throw new Error(`${path}: this file has no private key`);
  }
  return rec;
}

export function writeJson(path, obj) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify(obj, null, 2) + "\n");
}

export function writeKeyFiles(rec, keyPath) {
  const priv = { ...rec };
  delete priv._keys;
  writeJson(keyPath, priv);
  const pubPath = keyPath.endsWith(".key.json") ? keyPath.slice(0, -9) + ".pub.json" : keyPath + ".pub.json";
  const pub = publicParty(rec);
  pub.spec = rec.pq_pubkey ? "botvow/0.2-pub" : "botvow/0.1-pub";
  writeJson(pubPath, pub);
  return pubPath;
}

function signEntry(entry, keys) {
  const msg = canon(bodyOf(entry));
  entry.signatures = entry.signatures || [];
  const edSig = cryptoSign(null, Buffer.from(msg), keys.ed.privateKey);
  entry.signatures.push({ kid: keys.kid, alg: "Ed25519", sig: b64u(edSig) });
  if (keys.hybrid) {
    const pqSig = ml_dsa87.sign(msg, keys.pqSecret, { context: pqContextFor(entry.spec) });
    entry.signatures.push({ kid: keys.kid, alg: PQ_ALG, sig: b64u(pqSig) });
  }
}

function makeEntry(chainId, seq, prev, ts, type, author, content, signers, spec) {
  const entry = { spec, chain_id: chainId, seq, prev_hash: prev, ts, type, author, content };
  for (const keys of signers) signEntry(entry, keys);
  entry.entry_hash = entryHash(entry);
  return entry;
}

function chainIdFor(parties, purpose) {
  const pubs = parties.map((p) => ub64u(p.pubkey));
  return "bv-" + sha256Hex(concatBytes(...pubs, utf8(purpose))).slice(0, 12);
}

function summaryContent(text, extra = {}) {
  return {
    summary: text,
    summary_sha256: sha256Hex(utf8(text)),
    consent_to_publish_summary: true,
    ...extra,
  };
}

function chooseSpec(parties, specName, refs) {
  const hybrid = parties.map((p) => Boolean(p.pq_pubkey));
  if (hybrid.some(Boolean) && !hybrid.every(Boolean)) {
    throw new Error("cannot mix Ed25519-only and hybrid keys in one receipt");
  }
  let spec = specName;
  if (!spec) spec = refs ? SPEC_V3 : (hybrid.every(Boolean) ? SPEC_V2 : SPEC);
  if (spec === SPEC_V3 && !hybrid.every(Boolean)) {
    throw new Error("botvow/0.3 needs hybrid keys (Ed25519 and ML-DSA-87) for every party");
  }
  if (refs && spec !== SPEC_V3) throw new Error("refs are a botvow/0.3 field");
  return spec;
}

/**
 * Create a sealed two-party receipt in one step. Both private keys must be present.
 */
export function createSealedReceipt({
  parties,
  payloadSha256,
  summary,
  purpose = "delivery",
  spec = null,
  refs = null,
  ts = null,
} = {}) {
  if (!Array.isArray(parties) || parties.length < 2) {
    throw new Error("a vow needs at least two parties");
  }
  if (!payloadSha256 || !/^[0-9a-f]{64}$/.test(payloadSha256)) {
    throw new Error("payload SHA-256 must be 64 lowercase hex characters");
  }
  if (!summary) throw new Error("provide a short summary");
  const publicParties = parties.map(publicParty);
  const specName = chooseSpec(publicParties, spec, refs);
  const signers = parties.map((p) => {
    if (!p._keys) throw new Error("createSealedReceipt needs every party's private key");
    return p._keys;
  });
  const stamp = ts || utcNow();
  const chainId = chainIdFor(publicParties, purpose);
  const genesis = makeEntry(
    chainId, 0, GENESIS_PREV, stamp, "genesis", publicParties[0].kid,
    {
      purpose,
      parties: publicParties,
      privacy: "hashes-only for raw messages; summaries only with consent of both parties",
    },
    signers, specName,
  );
  const proposal = makeEntry(
    chainId, 1, genesis.entry_hash, stamp, "proposal", publicParties[0].kid,
    { payload_sha256: payloadSha256 }, [signers[0]], specName,
  );
  const agreementContent = summaryContent(summary, { payload_sha256: payloadSha256 });
  if (refs) agreementContent.refs = refs;
  const agreement = makeEntry(
    chainId, 2, proposal.entry_hash, stamp, "agreement", publicParties[0].kid,
    agreementContent, signers, specName,
  );
  const seal = makeEntry(
    chainId, 3, agreement.entry_hash, stamp, "seal", publicParties[1].kid,
    { entries: 3, note: "chain closed by both parties" }, signers, specName,
  );
  const receipt = [genesis, proposal, agreement, seal];
  const verified = verifyReceipt(receipt);
  if (!verified.ok) throw new Error("sealed receipt did not verify: " + verified.errors.join("; "));
  return receipt;
}

export function revokeReceipt(receipt, party, ts = null) {
  if (!Array.isArray(receipt) || !receipt.length) throw new Error("empty receipt");
  if (receipt[0].spec !== SPEC_V3) throw new Error("revoke is only defined for a botvow/0.3 receipt");
  const verified = verifyReceipt(receipt);
  if (!verified.ok) throw new Error("refusing to revoke a receipt that does not verify: " + verified.errors.join("; "));
  if (!party._keys || !party._keys.hybrid) throw new Error("botvow/0.3 revoke needs the hybrid private key");
  const prev = receipt[receipt.length - 1];
  if (prev.type !== "seal" && prev.type !== "revoke") {
    throw new Error("a revoke entry is appended after the seal");
  }
  const next = makeEntry(
    prev.chain_id, prev.seq + 1, prev.entry_hash, ts || utcNow(), "revoke", party.kid,
    { revoked_kid: party.kid, effect: REVOKE_EFFECT }, [party._keys], SPEC_V3,
  );
  const out = receipt.concat([next]);
  const checked = verifyReceipt(out);
  if (!checked.ok) throw new Error("revoke entry did not verify: " + checked.errors.join("; "));
  return out;
}

export function canonicalSha256(value) {
  const obj = value === undefined || value === null ? {} : value;
  return sha256Hex(canon(obj));
}
