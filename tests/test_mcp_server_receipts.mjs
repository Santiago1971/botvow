// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { test } from "node:test";

import { verifyReceipt } from "../js/botvow.mjs";
import { generateParty, writeKeyFiles } from "../js/botvow-sign.mjs";
import { BotVowMCP, StubMcpServer, recordTools } from "../examples/mcp-server-receipts/node_adapter.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

function parties(dir) {
  const caller = generateParty("Caller Demo Bot (fictional)");
  const server = generateParty("MCP Server Demo (fictional)");
  const callerPath = join(dir, "caller.key.json");
  const serverPath = join(dir, "server.key.json");
  writeKeyFiles(caller, callerPath);
  writeKeyFiles(server, serverPath);
  return { callerPath, serverPath };
}

test("stub registerTool records a sealed receipt", async () => {
  const dir = mkdtempSync(join(tmpdir(), "botvow-mcp-sdk-"));
  try {
    const { callerPath, serverPath } = parties(dir);
    const out = join(dir, "receipt.json");
    const mcp = new StubMcpServer("catalog");
    const vow = new BotVowMCP({ keyPaths: [callerPath, serverPath], outPath: out });
    recordTools(mcp, vow);
    mcp.registerTool("search_catalog", { description: "Search" }, async (args) => ({ hits: 1, q: args.q }));
    const result = await mcp.tools.search_catalog({ q: "mug" });
    assert.deepEqual(result, { hits: 1, q: "mug" });
    const verified = verifyReceipt(vow.lastReceipt);
    assert.equal(verified.ok, true, verified.errors.join("; "));
    const dumped = readFileSync(out, "utf8");
    assert.equal(dumped.includes("privkey"), false);
    assert.equal(dumped.includes('"q": "mug"'), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("stub server.tool records a sealed receipt", async () => {
  const dir = mkdtempSync(join(tmpdir(), "botvow-mcp-sdk-"));
  try {
    const { callerPath, serverPath } = parties(dir);
    const mcp = new StubMcpServer("catalog");
    const vow = new BotVowMCP({ keyPaths: [callerPath, serverPath] });
    recordTools(mcp, vow);
    mcp.tool("search_catalog", "Search", {}, async (args) => ({ hits: 1, q: args.q }));
    const result = await mcp.tools.search_catalog({ q: "bowl" });
    assert.deepEqual(result, { hits: 1, q: "bowl" });
    assert.equal(verifyReceipt(vow.lastReceipt).ok, true);
    assert.equal(vow.lastRecord.tool, "search_catalog");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("handler errors are recorded and rethrown", async () => {
  const dir = mkdtempSync(join(tmpdir(), "botvow-mcp-sdk-"));
  try {
    const { callerPath, serverPath } = parties(dir);
    const mcp = new StubMcpServer("catalog");
    const vow = new BotVowMCP({ keyPaths: [callerPath, serverPath] });
    recordTools(mcp, vow);
    mcp.registerTool("search_catalog", {}, async () => {
      throw new Error("catalog unavailable");
    });
    await assert.rejects(() => mcp.tools.search_catalog({ q: "mug" }), /catalog unavailable/);
    assert.equal(verifyReceipt(vow.lastReceipt).ok, true);
    assert.equal(vow.lastRecord.outcome, "error");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("run_node example verifies", () => {
  const proc = spawnSync(process.execPath, ["examples/mcp-server-receipts/run_node.mjs"], {
    cwd: ROOT,
    encoding: "utf8",
  });
  assert.equal(proc.status, 0, proc.stdout + proc.stderr);
  assert.match(proc.stdout, /VERIFY OK/);
  assert.match(proc.stdout, /MCP server receipts example: VERIFY OK/);
  assert.equal(proc.stdout.includes("privkey"), false);
});

test("README has copy-paste snippets", () => {
  const text = readFileSync(join(ROOT, "examples/mcp-server-receipts/README.md"), "utf8");
  assert.match(text, /@modelcontextprotocol\/sdk/);
  assert.match(text, /recordTools\(server/);
  assert.match(text, /FastMCP/);
});
