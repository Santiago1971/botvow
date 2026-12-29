// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Drop-in wrapper that records MCP tool calls as BotVow receipts.
 * Reuses js/botvow-sign.mjs for sealing and js/botvow.mjs for verification.
 */

import { SPEC, SPEC_V3, canon, hasFloat } from "./botvow-shared.mjs";
import { sha256Hex, verifyReceipt } from "./botvow.mjs";
import {
  canonicalSha256,
  createSealedReceipt,
  loadPartyFile,
  writeJson,
} from "./botvow-sign.mjs";

export const REF_TYPE = "mcp.tool_call";
export const DEFAULT_PURPOSE = "mcp-tool-call";

function jsonSafe(value) {
  const obj = value === undefined || value === null ? {} : value;
  if (hasFloat(obj)) {
    throw new Error("MCP arguments and responses must not contain floating-point numbers");
  }
  try {
    canon(obj);
  } catch (err) {
    throw new Error("MCP arguments and responses must be JSON-serializable");
  }
  return obj;
}

export function toolCallRecord(toolName, args, response, outcome) {
  if (typeof toolName !== "string" || !toolName.trim()) {
    throw new Error("tool name must be a non-empty string");
  }
  const argumentsSha256 = canonicalSha256(jsonSafe(args));
  const responseSha256 = canonicalSha256(jsonSafe(response));
  const record = {
    tool: toolName,
    arguments_sha256: argumentsSha256,
    response_sha256: responseSha256,
    outcome,
  };
  record.payload_sha256 = canonicalSha256(record);
  return record;
}

function chooseSpec(parties, specName) {
  if (specName) return specName;
  return parties.every((p) => p.pq_pubkey) ? SPEC_V3 : SPEC;
}

export class BotVowMCP {
  constructor({
    keyPaths = [],
    peerPaths = [],
    parties = null,
    outPath = null,
    spec = null,
    purpose = DEFAULT_PURPOSE,
    summaryPrefix = null,
  } = {}) {
    this.outPath = outPath;
    this.purpose = purpose;
    this.summaryPrefix = summaryPrefix;
    if (parties) {
      this.parties = parties;
    } else {
      const keys = keyPaths.map((p) => loadPartyFile(p, true));
      const peers = peerPaths.map((p) => loadPartyFile(p, false));
      this.parties = keys.concat(peers);
    }
    if (this.parties.length < 2) {
      throw new Error("a BotVow receipt needs two parties");
    }
    this.spec = chooseSpec(this.parties, spec);
    this.receipts = [];
    this.lastReceipt = null;
    this.lastRecord = null;
    this.previousHead = null;
  }

  wrap(toolName, handler) {
    const wrapped = async (args) => this.call(toolName, args, handler);
    return wrapped;
  }

  async call(toolName, args, handler) {
    const arguments_ = args === undefined || args === null ? {} : args;
    let error = null;
    let response;
    let outcome = "ok";
    try {
      response = await handler(arguments_);
    } catch (err) {
      error = err;
      outcome = "error";
      response = { error: err?.name || "Error", message: String(err?.message || err) };
    }
    const record = toolCallRecord(toolName, arguments_, response, outcome);
    const receipt = this.#record(record);
    this.lastRecord = record;
    this.lastReceipt = receipt;
    this.receipts.push(receipt);
    if (error) throw error;
    return response;
  }

  #record(record) {
    const prefix = this.summaryPrefix || "MCP tool call";
    const summary = (
      `${prefix} ${record.tool}, arguments SHA-256 ${record.arguments_sha256}, `
      + `response SHA-256 ${record.response_sha256}, outcome ${record.outcome}.`
    );
    let refs = null;
    if (this.spec === SPEC_V3) {
      refs = [{
        type: REF_TYPE,
        sha256: record.payload_sha256,
        id: record.tool,
        media_type: "application/json",
      }];
      if (this.previousHead) {
        refs.push({
          type: "botvow.previous_head",
          sha256: this.previousHead,
          media_type: "application/json",
        });
      }
    }
    const receipt = createSealedReceipt({
      parties: this.parties,
      payloadSha256: record.payload_sha256,
      summary,
      purpose: this.purpose,
      spec: this.spec,
      refs,
    });
    if (this.outPath) {
      const path = this.#outPathFor(this.receipts.length + 1);
      writeJson(path, receipt);
    }
    const verified = verifyReceipt(receipt);
    if (!verified.ok) {
      throw new Error("recorded receipt did not verify: " + verified.errors.join("; "));
    }
    this.previousHead = receipt[receipt.length - 1].entry_hash;
    return receipt;
  }

  #outPathFor(index) {
    if (index <= 1 && this.receipts.length === 0) return this.outPath;
    const match = this.outPath.match(/^(.*)(\.[^./]+)$/);
    if (!match) return `${this.outPath}-${index}.json`;
    return `${match[1]}-${index}${match[2]}`;
  }
}

export async function recordToolCall(toolName, args, handler, options) {
  const recorder = new BotVowMCP(options);
  const result = await recorder.call(toolName, args, handler);
  return { result, receipt: recorder.lastReceipt, record: recorder.lastRecord };
}

export function agreementHashes(receipt) {
  let payload = null;
  const refs = [];
  for (const entry of receipt || []) {
    const content = entry && entry.content;
    if (!content || typeof content !== "object") continue;
    if (entry.type === "agreement" && content.payload_sha256) payload = content.payload_sha256;
    for (const ref of content.refs || []) {
      if (ref && ref.type === REF_TYPE) refs.push(ref);
    }
  }
  return { payload, refs };
}

export { canonicalSha256, sha256Hex };
