// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Thin adapter that records MCP SDK tool callbacks as BotVow receipts.
 * Works with @modelcontextprotocol/sdk McpServer.registerTool / server.tool,
 * and with a duck-typed stub when that package is not installed.
 */

import { BotVowMCP } from "../../js/mcp-middleware.mjs";

function lastCallbackIndex(args) {
  for (let i = args.length - 1; i >= 0; i--) {
    if (typeof args[i] === "function") return i;
  }
  return -1;
}

export function wrapCallback(vow, toolName, callback) {
  return async (args, extra) => vow.call(toolName, args ?? {}, (recorded) => callback(recorded, extra));
}

export function recordTools(server, vow) {
  for (const method of ["registerTool", "tool"]) {
    if (typeof server[method] !== "function") continue;
    const original = server[method].bind(server);
    server[method] = (name, ...rest) => {
      const index = lastCallbackIndex(rest);
      if (index >= 0) {
        rest[index] = wrapCallback(vow, String(name), rest[index]);
      }
      return original(name, ...rest);
    };
  }
  server.botvow = vow;
  return server;
}

export class StubMcpServer {
  constructor(name = "botvow-demo") {
    this.name = name;
    this.tools = {};
  }

  registerTool(name, _config, callback) {
    this.tools[name] = callback;
    return this;
  }

  tool(name, ...rest) {
    const callback = rest[rest.length - 1];
    this.tools[name] = callback;
    return this;
  }
}

export async function makeMcpServer(name = "catalog") {
  try {
    const mod = await import("@modelcontextprotocol/sdk/server/mcp.js");
    const McpServer = mod.McpServer || mod.default;
    if (typeof McpServer === "function") {
      return { server: new McpServer({ name, version: "0.4.0" }), official: true };
    }
  } catch {
    // Optional SDK is not installed; the stub is enough for the example.
  }
  return { server: new StubMcpServer(name), official: false };
}

export { BotVowMCP };
