// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Strict TypeScript consumer check for the BotVow JS package.
 * Run: tsc --noEmit -p tests/ts-consumer/tsconfig.json
 *
 * Imports the published type entry points (verifier, JCS helpers, signer, BotVowMCP).
 */

import {
  SPEC,
  SPEC_V3,
  canon,
  checkMandate,
  kidV2,
  sha256Hex,
  verifyReceipt,
  type BotVowReceipt,
  type VerifyResult,
} from "botvow";
import {
  GENESIS_PREV,
  canon as sharedCanon,
  hex,
  utf8,
} from "botvow/shared";
import {
  canonicalSha256,
  createSealedReceipt,
  generateParty,
  publicParty,
  type PartyRecord,
} from "botvow/sign";
import {
  BotVowMCP,
  agreementHashes,
  recordToolCall,
  toolCallRecord,
  type ToolCallRecord,
} from "botvow/middleware";

const payload: Record<string, unknown> = { q: "mug", hits: 1 };
const canonical: Uint8Array = canon(payload);
const sharedBytes: Uint8Array = sharedCanon(payload);
const digest: string = sha256Hex(canonical);
const sharedDigest: string = hex(sharedBytes);
const encoded: Uint8Array = utf8("botvow");

if (canonical.byteLength === 0 || digest.length !== 64 || sharedDigest.length !== 64 || encoded.byteLength === 0) {
  throw new Error("canonical JSON helpers returned an unexpected shape");
}
if (GENESIS_PREV.length !== 64) {
  throw new Error("GENESIS_PREV must be 64 hex characters");
}

const verified: VerifyResult = verifyReceipt([] as unknown);
const mandate = checkMandate([] as unknown);
if (typeof verified.ok !== "boolean" || typeof mandate.ok !== "boolean") {
  throw new Error("verifier results must expose ok");
}

const caller: PartyRecord = generateParty("Caller Demo Bot (fictional)", { pq: false });
const server: PartyRecord = generateParty("MCP Server Demo (fictional)", { pq: false });
const pub = publicParty(caller);
if (!pub.kid || !caller.privkey) {
  throw new Error("generateParty must return a named party with a local private key field");
}

const receipt: BotVowReceipt = createSealedReceipt({
  parties: [caller, server],
  payloadSha256: digest,
  summary: "Caller Demo Bot recorded a catalog lookup with MCP Server Demo.",
  purpose: "mcp-tool-call",
  spec: SPEC,
});
const sealed: VerifyResult = verifyReceipt(receipt);
if (!sealed.ok) {
  throw new Error("sealed receipt must type-check as a VerifyResult");
}

const record: ToolCallRecord = toolCallRecord("search_catalog", { q: "mug" }, { hits: 1 }, "ok");
const hashed: string = canonicalSha256(record);
if (hashed.length !== 64) {
  throw new Error("canonicalSha256 must return a SHA-256 hex digest");
}

declare const vow: BotVowMCP;
const constructed = new BotVowMCP({
  parties: [caller, server],
  spec: SPEC,
  purpose: "mcp-tool-call",
});
void constructed.call("search_catalog", { q: "mug" }, async () => ({ hits: 1 }));
void vow.wrap("search_catalog", async () => ({ hits: 1 }));
void recordToolCall("search_catalog", { q: "mug" }, async () => ({ hits: 1 }), {
  parties: [caller, server],
});
const hashes = agreementHashes(receipt);
if (SPEC_V3 !== "botvow/0.3") {
  throw new Error("SPEC_V3 must stay botvow/0.3");
}
void hashes.payload;
void kidV2(new Uint8Array(32), new Uint8Array(2592));
