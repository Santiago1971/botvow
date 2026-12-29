#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Adversarial inputs must be rejected cleanly by the Node verifier.
 *   node --test tests/test_adversarial.mjs
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import { verifyReceipt } from "../js/botvow.mjs";
import { verifyReceipt as verifyBrowser } from "../js/botvow-browser.mjs";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const valid = JSON.parse(fs.readFileSync(path.join(ROOT, "examples", "bot2bot-log.json"), "utf8"));
const clone = (x) => JSON.parse(JSON.stringify(x));

function parseOrReject(raw) {
  try {
    return { value: JSON.parse(raw), parseError: null };
  } catch (err) {
    return { value: null, parseError: String(err && err.message || err) };
  }
}

async function rejectCleanly(input) {
  let value = input;
  if (typeof input === "string" || Buffer.isBuffer(input)) {
    const raw = Buffer.isBuffer(input) ? input.toString("utf8") : input;
    const parsed = parseOrReject(raw);
    if (parsed.parseError) {
      assert.ok(parsed.parseError);
      return;
    }
    value = parsed.value;
  }
  let nodeResult;
  try {
    nodeResult = verifyReceipt(value);
  } catch (err) {
    assert.fail(`Node verifier crashed: ${err}`);
  }
  assert.equal(nodeResult.ok, false);
  assert.ok(Array.isArray(nodeResult.errors) && nodeResult.errors.length);
  let browserResult;
  try {
    browserResult = await verifyBrowser(value);
  } catch (err) {
    assert.fail(`browser verifier crashed: ${err}`);
  }
  assert.equal(browserResult.ok, false);
}

describe("adversarial Node and browser rejection", () => {
  test("valid receipt still verifies", async () => {
    assert.equal(verifyReceipt(valid).ok, true);
    assert.equal((await verifyBrowser(valid)).ok, true);
  });

  test("malformed JSON is rejected before verify", async () => {
    for (const raw of ["", "{", "[", '{"a":', "[] trailing", "not json"]) {
      await rejectCleanly(raw);
    }
  });

  test("empty and wrong root types", async () => {
    for (const value of [null, 1, "x", {}, [], [null], [1.5], [{}]]) {
      await rejectCleanly(value);
    }
  });

  test("deep nesting does not crash", async () => {
    const raw = "[".repeat(400) + "0" + "]".repeat(400);
    await rejectCleanly(raw);
  });

  test("truncated signatures and keys", async () => {
    const a = clone(valid);
    a[0].signatures[0].sig = a[0].signatures[0].sig.slice(0, 8);
    await rejectCleanly(a);
    const b = clone(valid);
    b[0].content.parties[0].pubkey = "@@@@";
    await rejectCleanly(b);
    const c = clone(valid);
    c[0].content.parties[0].pubkey = "YQ";
    await rejectCleanly(c);
  });

  test("algorithm and format confusion", async () => {
    await rejectCleanly([{ spec: "botvow/9.9", content: {} }]);
    await rejectCleanly([{ spec: "botvow/0.3", content: { parties: [{ kid: "ed25519:00", name: "A", pubkey: "YQ" }] } }]);
    await rejectCleanly([{ spec: "botvow/0.1", content: { parties: [{ kid: "bv2:00", name: "A", pubkey: "YQ", pq_pubkey: "YQ" }] } }]);
    await rejectCleanly([{ spec: "botvow/0.2", content: { parties: [{ kid: "x", name: "A", pubkey: "YQ" }] } }]);
  });

  test("broken previous_head, missing fields, empty entries", async () => {
    const broken = clone(valid);
    broken[1].prev_hash = "11".repeat(32);
    await rejectCleanly(broken);
    const missing = clone(valid);
    delete missing[0].entry_hash;
    await rejectCleanly(missing);
    await rejectCleanly([{ spec: "botvow/0.1", seq: 1 }]);
    await rejectCleanly([]);
  });

  test("surrogates, floats, NaN, duplicate keys, control characters", async () => {
    await rejectCleanly('["\\uD800"]');
    await rejectCleanly("[1.25]");
    await rejectCleanly("[NaN]");
    await rejectCleanly("[Infinity]");
    await rejectCleanly('{"a":1,"a":2}');
    await rejectCleanly('["\\u0000"]');
    await rejectCleanly(Buffer.from([0xff, 0xfe, 0x7b]));
  });
});
