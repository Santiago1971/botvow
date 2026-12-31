// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyReceipt, type VerifyResult } from "../../js/botvow.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const file = process.argv[2] ?? join(here, "../action/valid.json");
const receipt: unknown = JSON.parse(readFileSync(file, "utf8"));
const result: VerifyResult = verifyReceipt(receipt);
if (result.ok) {
  console.log("OK");
} else {
  console.log("REJECTED");
  process.exitCode = 1;
}
