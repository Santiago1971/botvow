// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

import type { BotVowReceipt } from "./botvow.d.ts";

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
  parties?: unknown[];
  outPath?: string | null;
  spec?: string | null;
  purpose?: string;
  summaryPrefix?: string | null;
}

export declare function canonicalSha256(value: unknown): string;
export declare function toolCallRecord(
  toolName: string,
  args: unknown,
  response: unknown,
  outcome: string,
): ToolCallRecord;

export declare class BotVowMCP {
  constructor(options?: BotVowMCPOptions);
  lastReceipt: BotVowReceipt | null;
  lastRecord: ToolCallRecord | null;
  receipts: BotVowReceipt[];
  wrap(toolName: string, handler: (args: unknown) => unknown): (args: unknown) => Promise<unknown>;
  call(toolName: string, args: unknown, handler: (args: unknown) => unknown): Promise<unknown>;
}

export declare function recordToolCall(
  toolName: string,
  args: unknown,
  handler: (args: unknown) => unknown,
  options: BotVowMCPOptions,
): Promise<{ result: unknown; receipt: BotVowReceipt; record: ToolCallRecord }>;
