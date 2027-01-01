#!/usr/bin/env node
// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from "node:fs";
import { verifyReceipt } from "./botvow.mjs";
import { formatError } from "./errors.mjs";

const file = process.argv[2];
if (!file) {
  console.error("usage: botvow-verify RECEIPT.json");
  process.exit(2);
}
const result = verifyReceipt(JSON.parse(readFileSync(file, "utf8")));
if (!result.ok) {
  console.log("REJECTED");
  for (const err of result.errors) console.log(" - " + formatError(err));
  process.exit(1);
}
console.log("VERIFY OK");
console.log("head " + result.head);
