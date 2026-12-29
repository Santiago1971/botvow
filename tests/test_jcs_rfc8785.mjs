#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * RFC 8785 JCS edge cases for js/botvow-shared.mjs canon().
 * Run from the repo root: node --test tests/test_jcs_rfc8785.mjs
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import { canon, hasFloat } from "../js/botvow-shared.mjs";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const kit = JSON.parse(fs.readFileSync(path.join(ROOT, "tests/jcs_vectors.json"), "utf8"));
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

describe("RFC 8785 JCS canonical JSON", () => {
  test("valid vectors match canonical bytes and SHA-256", () => {
    assert.ok(kit.valid.length >= 20);
    for (const vec of kit.valid) {
      const value = JSON.parse(vec.json);
      const bytes = Buffer.from(canon(value));
      assert.equal(bytes.toString("utf8"), vec.canonical, vec.id);
      assert.equal(sha256(bytes), vec.sha256, vec.id);
    }
  });

  test("UTF-16 key order puts astral emoji before U+E000", () => {
    const value = JSON.parse('{"\\uE000":1,"\\uD83D\\uDE00":2}');
    const text = Buffer.from(canon(value)).toString("utf8");
    assert.equal(text, '{"😀":2,"\uE000":1}');
  });

  test("integer-like keys stay in lexicographic order", () => {
    const value = JSON.parse('{"2":"b","10":"a","b":"c"}');
    assert.equal(Buffer.from(canon(value)).toString("utf8"), '{"10":"a","2":"b","b":"c"}');
  });

  test("floats, NaN and Infinity are rejected or handled as SPEC.md requires", () => {
    for (const vec of kit.reject) {
      if (vec.reason === "nan" || vec.reason === "infinity") {
        assert.throws(() => JSON.parse(vec.json), vec.id);
        continue;
      }
      const value = JSON.parse(vec.json);
      if (vec.id === "float-one-point-zero" || vec.id === "float-exponent") {
        // JSON.parse cannot keep the original 1.0 / 1e2 literal; both become integers.
        assert.equal(Number.isInteger(value), true, vec.id);
        assert.equal(hasFloat(value), false, vec.id);
        assert.equal(Buffer.from(canon(value)).toString("utf8"), String(value), vec.id);
        continue;
      }
      assert.equal(hasFloat(value), true, vec.id);
    }
  });

  test("duplicate keys keep the last value", () => {
    const value = JSON.parse('{"a":1,"a":2}');
    assert.deepEqual(value, { a: 2 });
    assert.equal(Buffer.from(canon(value)).toString("utf8"), '{"a":2}');
  });

  test("canon(-0) is 0", () => {
    assert.equal(Buffer.from(canon(-0)).toString("utf8"), "0");
  });
});
