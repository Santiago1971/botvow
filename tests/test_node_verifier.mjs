#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Unit tests for the independent Node verifier in js/botvow.mjs.
 * Run from the repo root: node --test tests/test_node_verifier.mjs
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import { checkMandate, verifyReceipt } from "../js/botvow.mjs";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const load = (rel) => JSON.parse(fs.readFileSync(path.join(ROOT, rel), "utf8"));
const clone = (x) => JSON.parse(JSON.stringify(x));
const KIT = "conformance";

describe("verifyReceipt public API", () => {
  test("valid botvow/0.1 receipt verifies", () => {
    const r = verifyReceipt(load("examples/bot2bot-log.json"));
    assert.equal(r.ok, true);
    assert.deepEqual(r.errors, []);
    assert.equal(r.spec, "botvow/0.1");
    assert.match(r.head, /^[0-9a-f]{64}$/);
    assert.equal(r.head_hash, r.head);
    assert.equal(r.valid_through_seq, load("examples/bot2bot-log.json").at(-1).seq);
    assert.equal(r.as_of_ts, load("examples/bot2bot-log.json").at(-1).ts);
  });

  test("valid botvow/0.2 hybrid receipt verifies", () => {
    const r = verifyReceipt(load(`${KIT}/vectors/v02-valid-sealed.json`));
    assert.equal(r.ok, true, r.errors.join("; "));
    assert.equal(r.spec, "botvow/0.2");
  });

  test("valid botvow/0.3 receipt with refs verifies and lists the ref", () => {
    const r = verifyReceipt(load(`${KIT}/vectors/v03-valid-sealed-refs.json`));
    assert.equal(r.ok, true, r.errors.join("; "));
    assert.equal(r.spec, "botvow/0.3");
    assert.equal(r.refs.length >= 1, true);
    assert.equal(typeof r.refs[0].sha256, "string");
    assert.deepEqual(r.revocations, []);
  });

  test("tampered sample is rejected", () => {
    const r = verifyReceipt(load("examples/bot2bot-log-tampered.json"));
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => e.includes("entry_hash does not match")));
  });

  test("own rules, even co-signed, are rejected", () => {
    const r = verifyReceipt(load("examples/open-door-own-rules-rejected.json"));
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => e.includes("own rules or exceptions are not allowed")));
  });

  test("missing co-signature is rejected", () => {
    const r = verifyReceipt(load(`${KIT}/vectors/v01-missing-cosignature.json`));
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => e.includes("needs signatures of ALL parties")));
  });

  test("backdated ts still verifies: chain order is seq and prev_hash", () => {
    const r = verifyReceipt(load(`${KIT}/vectors/v01-backdated-ts-chain-order.json`));
    assert.equal(r.ok, true, r.errors.join("; "));
  });

  test("revoke after seal verifies and reports the revocation", () => {
    const r = verifyReceipt(load(`${KIT}/vectors/v03-revoke-after-seal.json`));
    assert.equal(r.ok, true, r.errors.join("; "));
    assert.equal(r.revocations.length, 1);
    assert.equal(typeof r.revocations[0].kid, "string");
  });

  test("later entry signed by the revoked key is rejected", () => {
    const r = verifyReceipt(load(`${KIT}/vectors/v03-revoked-key-later-entry.json`));
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => e.includes("signed by revoked key")));
  });

  test("backdated entry after revoke is rejected: chain position wins", () => {
    const r = verifyReceipt(load(`${KIT}/vectors/v03-backdated-entry-after-revoke.json`));
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => e.includes("signed by revoked key")));
  });

  test("entry before revoke still counts when its ts is later than the revoke ts", () => {
    const r = verifyReceipt(load(`${KIT}/vectors/v03-later-ts-before-revoke.json`));
    assert.equal(r.ok, true, r.errors.join("; "));
    assert.equal(r.revocations.length, 1);
  });

  test("truncated copy verifies alone and fails expectedHead of the longer log", () => {
    const log = load(`${KIT}/vectors/v03-truncated-copy.json`);
    const alone = verifyReceipt(log);
    assert.equal(alone.ok, true, alone.errors.join("; "));
    const head = "20db5f05871771763f161bc2dbdc4729bd6477a9b13cb76f2ceb76092dc6be0e";
    const checked = verifyReceipt(log, { expectedHead: head });
    assert.equal(checked.ok, false);
    assert.ok(checked.errors.some((e) => e.includes("head hash differs from the published head")));
    const alias = verifyReceipt(log, { head });
    assert.equal(alias.ok, false);
  });

  test("truncated copy without --head reports coverage and no revocation", () => {
    const log = load(`${KIT}/vectors/v03-truncated-before-revoke-no-head.json`);
    const r = verifyReceipt(log);
    assert.equal(r.ok, true, r.errors.join("; "));
    assert.equal(r.valid_through_seq, 3);
    assert.equal(r.as_of_ts, "2026-12-20T10:03:00Z");
    assert.equal(r.head_hash, "a8ea4671710531a350ab2a9c8d15af8c00d4f29407fbb0a18992b3d81d8b1e06");
    assert.equal(r.head, r.head_hash);
    assert.deepEqual(r.revocations, []);
  });

  test("matching expectedHead still verifies", () => {
    const log = load(`${KIT}/vectors/v01-valid-sealed.json`);
    const head = log[log.length - 1].entry_hash;
    const r = verifyReceipt(log, { expectedHead: head });
    assert.equal(r.ok, true, r.errors.join("; "));
  });

  test("private key field in a receipt is rejected", () => {
    const log = clone(load(`${KIT}/vectors/v01-valid-sealed.json`));
    log[0].content.parties[0].privkey = "not-a-real-key";
    const r = verifyReceipt(log);
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => e.includes("private key field")));
  });

  test("pq_privkey field in a receipt is rejected", () => {
    const log = clone(load(`${KIT}/vectors/v02-valid-sealed.json`));
    log[1].pq_privkey = "not-a-real-key";
    const r = verifyReceipt(log);
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => e.includes("pq_privkey")));
  });

  test("downgrade of a hybrid receipt to botvow/0.1 is rejected", () => {
    const r = verifyReceipt(load(`${KIT}/vectors/v02-spec-downgraded.json`));
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => e.includes("downgrade")));
  });

  test("hybrid signature missing ML-DSA-87 is rejected", () => {
    const r = verifyReceipt(load(`${KIT}/vectors/v03-invalid-hybrid-signature.json`));
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => e.includes("only half of the hybrid signature")));
  });

  test("empty, non-list and null receipts are rejected without throwing", () => {
    for (const bad of [{}, [], [null], "x", null]) {
      const r = verifyReceipt(bad);
      assert.equal(r.ok, false);
      assert.ok(r.errors.length > 0);
    }
  });
});

describe("checkMandate public API", () => {
  test("valid mandate and result print as a match", () => {
    const r = checkMandate(
      load(`${KIT}/vectors/mandate-valid.json`),
      load(`${KIT}/vectors/mandate-result-valid.json`),
    );
    assert.equal(r.ok, true, r.errors.join("; "));
  });

  test("amount over max_amount_minor is rejected", () => {
    const r = checkMandate(
      load(`${KIT}/vectors/mandate-over-limit.json`),
      load(`${KIT}/vectors/mandate-result-over-limit.json`),
    );
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => e.includes("amount_minor 6000 is greater than max_amount_minor 5000")));
  });

  test("wrong currency is rejected", () => {
    const r = checkMandate(
      load(`${KIT}/vectors/mandate-wrong-currency.json`),
      load(`${KIT}/vectors/mandate-result-wrong-currency.json`),
    );
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => e.includes("does not match mandate currency")));
  });

  test("merchant outside the allowlist is rejected", () => {
    const r = checkMandate(
      load(`${KIT}/vectors/mandate-disallowed-merchant.json`),
      load(`${KIT}/vectors/mandate-result-disallowed-merchant.json`),
    );
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => e.includes("is not in merchant_allowlist")));
  });

  test("MCC outside the allowlist is rejected", () => {
    const r = checkMandate(
      load(`${KIT}/vectors/mandate-disallowed-mcc.json`),
      load(`${KIT}/vectors/mandate-result-disallowed-mcc.json`),
    );
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => e.includes("is not in mcc_allowlist")));
  });

  test("wildcard allowlist is rejected", () => {
    const r = checkMandate(
      load(`${KIT}/vectors/mandate-wildcard-allowlist.json`),
      load(`${KIT}/vectors/mandate-result-wildcard-allowlist.json`),
    );
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => e.includes("must not contain a wildcard")));
  });

  test("purchase after expires is rejected", () => {
    const r = checkMandate(
      load(`${KIT}/vectors/mandate-outside-window.json`),
      load(`${KIT}/vectors/mandate-result-outside-window.json`),
    );
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => e.includes("is after expires")));
  });

  test("cancelled mandate is rejected from the mandate receipt alone", () => {
    const r = checkMandate(load(`${KIT}/vectors/mandate-cancelled.json`));
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => e.includes("is cancelled")));
  });

  test("floating-point amount_minor is rejected", () => {
    const r = checkMandate(
      load(`${KIT}/vectors/mandate-float-amount.json`),
      load(`${KIT}/vectors/mandate-result-float-amount.json`),
    );
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => e.includes("floats are rejected")));
  });

  test("mandate without a result is rejected", () => {
    const r = checkMandate(load(`${KIT}/vectors/mandate-valid.json`));
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => e.includes("no purchase result to check")));
  });
});

describe("conformance runner", () => {
  test("node conformance/run.mjs matches all 38 vectors", () => {
    const proc = spawnSync(process.execPath, ["conformance/run.mjs"], {
      cwd: ROOT,
      encoding: "utf8",
    });
    assert.equal(proc.status, 0, proc.stdout + proc.stderr);
    assert.match(proc.stdout, /38\/38 vectors matched/);
    assert.doesNotMatch(proc.stdout, /MISMATCH/);
  });
});
