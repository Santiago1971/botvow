// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { test } from "node:test";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
import { verifyReceipt } from "../js/botvow.mjs";
import { generateParty, writeKeyFiles } from "../js/botvow-sign.mjs";
import { BotVowMCP, canonicalSha256, toolCallRecord } from "../js/mcp-middleware.mjs";

function tmpDir() {
  return mkdtempSync(join(tmpdir(), "botvow-mcp-mw-"));
}

function parties(dir) {
  const caller = generateParty("Caller Demo Bot (fictional)");
  const server = generateParty("MCP Server Demo (fictional)");
  const callerPath = join(dir, "caller.key.json");
  const serverPath = join(dir, "server.key.json");
  writeKeyFiles(caller, callerPath);
  writeKeyFiles(server, serverPath);
  return { callerPath, serverPath };
}

function agreement(receipt) {
  return receipt.find((e) => e.type === "agreement");
}

test("records a sealed botvow/0.3 receipt that verifies", async () => {
  const dir = tmpDir();
  try {
    const { callerPath, serverPath } = parties(dir);
    const out = join(dir, "receipt.json");
    const vow = new BotVowMCP({ keyPaths: [callerPath, serverPath], outPath: out });
    const result = await vow.call("search_catalog", { q: "mug", limit: 1 }, async (a) => ({ hits: 1, q: a.q }));
    assert.deepEqual(result, { hits: 1, q: "mug" });
    const verified = verifyReceipt(vow.lastReceipt);
    assert.equal(verified.ok, true, verified.errors.join("; "));
    assert.equal(vow.lastReceipt[0].spec, "botvow/0.3");
    assert.equal(vow.lastReceipt.at(-1).type, "seal");
    const dumped = readFileSync(out, "utf8");
    assert.equal(dumped.includes("privkey"), false);
    assert.equal(dumped.includes('"q": "mug"'), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("hash chain prev_hash continuity and previous-head ref", async () => {
  const dir = tmpDir();
  try {
    const { callerPath, serverPath } = parties(dir);
    const vow = new BotVowMCP({ keyPaths: [callerPath, serverPath] });
    await vow.call("search_catalog", { q: "mug" }, async () => ({ ok: true }));
    const first = vow.lastReceipt;
    assert.equal(first[0].prev_hash, "0".repeat(64));
    for (let i = 1; i < first.length; i++) {
      assert.equal(first[i].seq, i);
      assert.equal(first[i].prev_hash, first[i - 1].entry_hash);
    }
    await vow.call("search_catalog", { q: "bowl" }, async () => ({ ok: true }));
    const second = vow.lastReceipt;
    assert.equal(verifyReceipt(second).ok, true);
    const refs = agreement(second).content.refs || [];
    const heads = refs.filter((r) => r.type === "botvow.previous_head").map((r) => r.sha256);
    assert.deepEqual(heads, [first.at(-1).entry_hash]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("binds argument and response SHA-256 values", async () => {
  const dir = tmpDir();
  try {
    const { callerPath, serverPath } = parties(dir);
    const vow = new BotVowMCP({ keyPaths: [callerPath, serverPath] });
    const args = { q: "ceramic mug", limit: 1 };
    const response = { hits: 1 };
    await vow.call("search_catalog", args, async () => response);
    const record = vow.lastRecord;
    assert.equal(record.arguments_sha256, canonicalSha256(args));
    assert.equal(record.response_sha256, canonicalSha256(response));
    const expected = toolCallRecord("search_catalog", args, response, "ok");
    assert.equal(record.payload_sha256, expected.payload_sha256);
    const agr = agreement(vow.lastReceipt).content;
    assert.equal(agr.payload_sha256, record.payload_sha256);
    assert.match(agr.summary, new RegExp(record.arguments_sha256));
    assert.match(agr.summary, new RegExp(record.response_sha256));
    const toolRef = (agr.refs || []).find((r) => r.type === "mcp.tool_call");
    assert.equal(toolRef.sha256, record.payload_sha256);
    assert.equal(toolRef.id, "search_catalog");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("records handler errors and rethrows", async () => {
  const dir = tmpDir();
  try {
    const { callerPath, serverPath } = parties(dir);
    const vow = new BotVowMCP({ keyPaths: [callerPath, serverPath] });
    await assert.rejects(
      () => vow.call("search_catalog", { q: "mug" }, async () => {
        throw new Error("catalog unavailable");
      }),
      /catalog unavailable/,
    );
    assert.equal(verifyReceipt(vow.lastReceipt).ok, true);
    assert.equal(vow.lastRecord.outcome, "error");
    assert.equal(
      vow.lastRecord.response_sha256,
      canonicalSha256({ error: "Error", message: "catalog unavailable" }),
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("rejects floating-point arguments", async () => {
  const dir = tmpDir();
  try {
    const { callerPath, serverPath } = parties(dir);
    const vow = new BotVowMCP({ keyPaths: [callerPath, serverPath] });
    await assert.rejects(
      () => vow.call("search_catalog", { price: 1.5 }, async () => ({ ok: true })),
      /floating-point/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("tampered receipt is rejected", async () => {
  const dir = tmpDir();
  try {
    const { callerPath, serverPath } = parties(dir);
    const vow = new BotVowMCP({ keyPaths: [callerPath, serverPath] });
    await vow.call("search_catalog", { q: "mug" }, async () => ({ hits: 1 }));
    const tampered = structuredClone(vow.lastReceipt);
    tampered[2].content.summary += "x";
    assert.equal(verifyReceipt(tampered).ok, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Python verifier accepts a Node middleware receipt", async () => {
  const dir = tmpDir();
  try {
    const { callerPath, serverPath } = parties(dir);
    const out = join(dir, "receipt.json");
    const vow = new BotVowMCP({ keyPaths: [callerPath, serverPath], outPath: out });
    await vow.call("search_catalog", { q: "mug" }, async () => ({ hits: 1 }));
    const proc = spawnSync("python3", ["tools/botvow.py", "verify", out], {
      cwd: ROOT,
      encoding: "utf8",
    });
    assert.equal(proc.status, 0, proc.stdout + proc.stderr);
    assert.match(proc.stdout, /VERIFY OK/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
