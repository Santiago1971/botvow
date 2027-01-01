// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

export type {
  BotVowEntry,
  BotVowReceipt,
  VerifyOptions,
  RevocationReport,
  RefReport,
  VerifyResult,
} from "./botvow-shared.js";

import type { VerifyOptions, VerifyResult } from "./botvow-shared.js";

export interface CheckMandateResult {
  ok: boolean;
  errors: string[];
  /** First BV-* code when `ok` is false. `null` when verification passed. */
  code?: string | null;
  /** BV-* code for every reason in `errors`. Empty when verification passed. */
  codes?: string[];
}

export declare const SPEC: "botvow/0.1";
export declare const SPEC_V2: "botvow/0.2";
export declare const SPEC_V3: "botvow/0.3";
export declare const KNOWN_SPECS: readonly ["botvow/0.1", "botvow/0.2", "botvow/0.3"];
export declare const PQ_ALG: "ML-DSA-87";
export declare const PURCHASE_MANDATE_PROFILE: "botvow-purchase-mandate/0.1";
export declare const PURCHASE_RESULT_PROFILE: "botvow-purchase-result/0.1";

/** Canonical JSON bytes (RFC 8785 subset). Re-exported from botvow-shared. */
export declare function canon(obj: unknown): Uint8Array;
export declare function sha256Hex(bytes: Uint8Array | ArrayBuffer | ArrayBufferView | string): string;
export declare function kidV2(edRaw: Uint8Array | ArrayBufferView, pqRaw: Uint8Array | ArrayBufferView): string;

/**
 * Verify a receipt with the public keys listed in its genesis.
 * Supports botvow/0.1, botvow/0.2 and botvow/0.3. Needs no private keys.
 */
export declare function verifyReceipt(receipt: unknown, options?: VerifyOptions): VerifyResult;

/**
 * Verify the mandate receipt (and optional result receipt), then check the
 * purchase against the mandate. A cancelled mandate can be checked alone.
 */
export declare function checkMandate(
  mandateReceipt: unknown,
  options?: VerifyOptions,
): CheckMandateResult;
export declare function checkMandate(
  mandateReceipt: unknown,
  resultReceipt: unknown,
  options?: VerifyOptions,
): CheckMandateResult;
