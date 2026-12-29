// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Browser / isomorphic botvow/0.1 signer for the /verify playground.
 *
 * Uses WebCrypto Ed25519 when the runtime has it. Otherwise signs with the
 * local @noble/ed25519 copy (no CDN, no network). Canonical JSON and hashes
 * reuse js/botvow-shared.mjs. Private keys stay in memory and are never
 * written into a receipt.
 */

import {
  GENESIS_PREV,
  SPEC,
  bodyOf,
  canon,
  concatBytes,
  hex,
  utf8,
  withoutHash,
} from "./botvow-shared.mjs";

const subtleOf = () => globalThis.crypto && globalThis.crypto.subtle;

function b64u(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (typeof Buffer !== "undefined") return Buffer.from(u8).toString("base64url");
  let bin = "";
  for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function utcNow() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

let nobleReady = null;
async function loadNoble() {
  if (!nobleReady) {
    nobleReady = (async () => {
      const edCandidates = [
        new URL("../docs/vendor/noble-ed25519/index.js", import.meta.url),
        new URL("../vendor/noble-ed25519/index.js", import.meta.url),
      ];
      const hashCandidates = [
        new URL("../docs/vendor/noble-hashes/sha2.js", import.meta.url),
        new URL("../vendor/noble-hashes/sha2.js", import.meta.url),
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
      return { ed, sha256: sha2.sha256, sha512: sha2.sha512 };
    })();
  }
  return nobleReady;
}

export async function sha256Hex(bytes) {
  const subtle = subtleOf();
  if (subtle) {
    try {
      return hex(await subtle.digest("SHA-256", bytes));
    } catch { /* fall through */ }
  }
  const noble = await loadNoble();
  return hex(noble.sha256(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)));
}

export async function webCryptoEd25519Available() {
  const subtle = subtleOf();
  if (!subtle) return false;
  try {
    await subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
    return true;
  } catch {
    return false;
  }
}

async function kidOf(pubBytes) {
  return "ed25519:" + (await sha256Hex(pubBytes)).slice(0, 16);
}

async function entryHash(entry) {
  return sha256Hex(canon(withoutHash(entry)));
}

function chainIdFor(parties, purpose) {
  const pubs = parties.map((p) => {
    const raw = p._publicKey;
    return raw;
  });
  return sha256Hex(concatBytes(...pubs, utf8(purpose))).then((h) => "bv-" + h.slice(0, 12));
}

async function signBytes(party, message) {
  if (party._webPrivate) {
    const subtle = subtleOf();
    return new Uint8Array(await subtle.sign({ name: "Ed25519" }, party._webPrivate, message));
  }
  const noble = await loadNoble();
  return noble.ed.sign(message, party._seed);
}

/**
 * Generate one ephemeral botvow/0.1 party. The private material stays on the
 * returned object and is omitted from publicParty().
 */
export async function generateEphemeralParty(name, { kind = "bot", platform = "bot" } = {}) {
  const label = String(name || "Demo Bot").trim() || "Demo Bot";
  if (await webCryptoEd25519Available()) {
    const subtle = subtleOf();
    const kp = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const publicKey = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
    return {
      spec: "botvow/0.1-key",
      kid: await kidOf(publicKey),
      name: label,
      kind,
      platform,
      pubkey: b64u(publicKey),
      backend: "webcrypto",
      _publicKey: publicKey,
      _webPrivate: kp.privateKey,
    };
  }
  const noble = await loadNoble();
  const seed = noble.ed.utils.randomSecretKey();
  const publicKey = noble.ed.getPublicKey(seed);
  return {
    spec: "botvow/0.1-key",
    kid: await kidOf(publicKey),
    name: label,
    kind,
    platform,
    pubkey: b64u(publicKey),
    backend: "noble",
    _publicKey: publicKey,
    _seed: seed,
  };
}

export function publicParty(rec) {
  const party = { kid: rec.kid, name: rec.name, pubkey: rec.pubkey };
  if (rec.kind) party.kind = rec.kind;
  if (rec.platform) party.platform = rec.platform;
  return party;
}

async function signEntry(entry, parties) {
  const msg = canon(bodyOf(entry));
  entry.signatures = [];
  for (const party of parties) {
    const sig = await signBytes(party, msg);
    entry.signatures.push({ kid: party.kid, alg: "Ed25519", sig: b64u(sig) });
  }
}

async function makeEntry(chainId, seq, prev, ts, type, author, content, signers) {
  const entry = { spec: SPEC, chain_id: chainId, seq, prev_hash: prev, ts, type, author, content };
  await signEntry(entry, signers);
  entry.entry_hash = await entryHash(entry);
  return entry;
}

function summaryContent(text, extra = {}) {
  return {
    summary: text,
    summary_sha256: null,
    consent_to_publish_summary: true,
    ...extra,
  };
}

/**
 * Canonical JSON text (RFC 8785 subset) of a playground payload.
 */
export function canonicalPayloadText(payload) {
  return new TextDecoder().decode(canon(payload));
}

export async function payloadSha256(payload) {
  return sha256Hex(canon(payload));
}

/**
 * Create a sealed two-party botvow/0.1 receipt for a tool-call payload.
 * Both ephemeral private keys must be present. Format matches js/botvow-sign.mjs
 * createSealedReceipt() for spec botvow/0.1.
 */
export async function createPlaygroundReceipt({
  parties,
  payload,
  summary,
  purpose = "mcp-tool",
  ts = null,
} = {}) {
  if (!Array.isArray(parties) || parties.length < 2) {
    throw new Error("a vow needs at least two parties");
  }
  if (payload === undefined) throw new Error("provide a tool-call payload");
  const digest = await payloadSha256(payload);
  const text = summary || `Playground Demo Bot recorded tool ${payload && payload.tool ? payload.tool : "call"}.`;
  const publicParties = parties.map(publicParty);
  const stamp = ts || utcNow();
  const chainId = await chainIdFor(parties, purpose);
  const genesis = await makeEntry(
    chainId, 0, GENESIS_PREV, stamp, "genesis", publicParties[0].kid,
    {
      purpose,
      parties: publicParties,
      privacy: "hashes-only for raw messages; summaries only with consent of both parties",
    },
    parties,
  );
  const proposal = await makeEntry(
    chainId, 1, genesis.entry_hash, stamp, "proposal", publicParties[0].kid,
    { payload_sha256: digest }, [parties[0]],
  );
  const agreementBody = summaryContent(text, { payload_sha256: digest });
  agreementBody.summary_sha256 = await sha256Hex(utf8(text));
  const agreement = await makeEntry(
    chainId, 2, proposal.entry_hash, stamp, "agreement", publicParties[0].kid,
    agreementBody, parties,
  );
  const seal = await makeEntry(
    chainId, 3, agreement.entry_hash, stamp, "seal", publicParties[1].kid,
    { entries: 3, note: "chain closed by both parties" }, parties,
  );
  return {
    receipt: [genesis, proposal, agreement, seal],
    canonical: canonicalPayloadText(payload),
    payload_sha256: digest,
    spec: SPEC,
  };
}

export const DEFAULT_PLAYGROUND_PAYLOAD = {
  tool: "search_catalog",
  args: { q: "ceramic mug", limit: 3 },
  result: { hits: 2, skus: ["MUG-01", "MUG-02"] },
  agent: "Buyer Demo Bot (fictional)",
};
