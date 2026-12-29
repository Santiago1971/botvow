// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

import type { BotVowReceipt } from "./botvow.js";
import type { PartyRecord } from "./botvow-sign.js";

export declare const REF_TYPE: "mcp.tool_call";
export declare const DEFAULT_PURPOSE: "mcp-tool-call";

export interface ToolCallRecord {
  tool: string;
  arguments_sha256: string;
  response_sha256: string;
  outcome: string;
  payload_sha256: string;
}

export interface BotVowMCPOptions {
  keyPaths?: string[];
  peerPaths?: string[];
  parties?: PartyRecord[] | null;
  outPath?: string | null;
  spec?: string | null;
  purpose?: string;
  summaryPrefix?: string | null;
}

export interface AgreementHashes {
  payload: string | null;
  refs: Array<Record<string, unknown>>;
}

export type ToolHandler = (args: unknown) => unknown | Promise<unknown>;

export declare function canonicalSha256(value: unknown): string;
export declare function sha256Hex(bytes: Uint8Array | ArrayBuffer | ArrayBufferView | string): string;
export declare function toolCallRecord(
  toolName: string,
  args: unknown,
  response: unknown,
  outcome: string,
): ToolCallRecord;

export declare class BotVowMCP {
  constructor(options?: BotVowMCPOptions);
  outPath: string | null;
  purpose: string;
  summaryPrefix: string | null;
  parties: PartyRecord[];
  spec: string;
  lastReceipt: BotVowReceipt | null;
  lastRecord: ToolCallRecord | null;
  receipts: BotVowReceipt[];
  previousHead: string | null;
  wrap(toolName: string, handler: ToolHandler): (args: unknown) => Promise<unknown>;
  call(toolName: string, args: unknown, handler: ToolHandler): Promise<unknown>;
}

export declare function recordToolCall(
  toolName: string,
  args: unknown,
  handler: ToolHandler,
  options: BotVowMCPOptions,
): Promise<{ result: unknown; receipt: BotVowReceipt; record: ToolCallRecord }>;

export declare function agreementHashes(receipt: unknown): AgreementHashes;
