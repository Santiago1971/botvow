#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Record one MCP SDK-style tool call as a co-signed BotVow receipt.
 * The adapter wraps registerTool / tool. This runner uses a duck-typed stub
 * so it works when @modelcontextprotocol/sdk is not installed.
 * Keys are generated in a temporary directory and deleted on exit.
 */

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { verifyReceipt } from "../../js/botvow.mjs";
import { generateParty, writeKeyFiles } from "../../js/botvow-sign.mjs";
import { BotVowMCP, StubMcpServer, recordTools } from "./node_adapter.mjs";

const dir = mkdtempSync(join(tmpdir(), "botvow-mcp-sdk-"));
try {
  const caller = generateParty("Caller Demo Bot (fictional)");
  const serverParty = generateParty("MCP Server Demo (fictional)");
  const callerPath = join(dir, "caller.key.json");
  const serverPath = join(dir, "server.key.json");
  const receiptPath = join(dir, "receipt.json");
  writeKeyFiles(caller, callerPath);
  writeKeyFiles(serverParty, serverPath);

  const server = new StubMcpServer("catalog");
  const vow = new BotVowMCP({ keyPaths: [callerPath, serverPath], outPath: receiptPath });
  recordTools(server, vow);

  server.registerTool(
    "search_catalog",
    { description: "Search a fictional catalog" },
    async (args) => ({ hits: 1, q: args.q, limit: args.limit ?? 1 }),
  );

  const result = await server.tools.search_catalog({ q: "mug", limit: 1 });
  if (result.hits !== 1 || result.q !== "mug") {
    throw new Error("tool result mismatch");
  }
  const verified = verifyReceipt(vow.lastReceipt);
  if (!verified.ok) {
    throw new Error("REJECTED: " + verified.errors.join("; "));
  }
  console.log("Node MCP SDK example (registerTool adapter)");
  console.log("VERIFY OK");
  console.log("head", vow.lastReceipt.at(-1).entry_hash);
  console.log("MCP server receipts example: VERIFY OK");
} finally {
  rmSync(dir, { recursive: true, force: true });
}
