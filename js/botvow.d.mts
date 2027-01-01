// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Type declarations for the Node.js verifier in `js/botvow.mjs`.
 * Runtime behaviour is unchanged; these types describe the existing exports.
 */

export type {
  BotVowEntry,
  BotVowReceipt,
  VerifyOptions,
  RevocationReport,
  RefReport,
  VerifyResult,
} from "./botvow-shared.js";

import type { VerifyOptions, VerifyResult } from "./botvow-shared.js";

/** Result of `checkMandate`. `ok` is true only when `errors` is empty. */
export interface CheckMandateResult {
  ok: boolean;
  errors: string[];
  /** First BV-* code when `ok` is false. `null` when verification passed. */
  code?: string | null;
  /** BV-* code for every reason in `errors`. Empty when verification passed. */
  codes?: string[];
}

/** Bytes accepted by Node `crypto` hashing and by `kidV2`. */
export type ByteInput = Uint8Array | ArrayBuffer | ArrayBufferView;

/** Receipt format label for botvow/0.1 (Ed25519). */
export declare const SPEC: "botvow/0.1";
/** Receipt format label for botvow/0.2 (Ed25519 + ML-DSA-87). */
export declare const SPEC_V2: "botvow/0.2";
/** Receipt format label for botvow/0.3 (hybrid, revoke, hash refs). */
export declare const SPEC_V3: "botvow/0.3";
/** Spec strings this verifier accepts. */
export declare const KNOWN_SPECS: readonly ["botvow/0.1", "botvow/0.2", "botvow/0.3"];
/** Hybrid post-quantum algorithm name required by botvow/0.2 and botvow/0.3. */
export declare const PQ_ALG: "ML-DSA-87";
/** Purchase-mandate profile stored on a botvow/0.3 agreement. */
export declare const PURCHASE_MANDATE_PROFILE: "botvow-purchase-mandate/0.1";
/** Purchase-result profile stored on a second botvow/0.3 chain. */
export declare const PURCHASE_RESULT_PROFILE: "botvow-purchase-result/0.1";

/**
 * Canonical JSON bytes (RFC 8785 subset used by BotVow).
 * Re-exported from `botvow-shared`.
 */
export declare function canon(obj: unknown): Uint8Array;

/**
 * SHA-256 hex digest of `bytes`. A string is hashed as UTF-8, matching Node `Hash.update`.
 */
export declare function sha256Hex(bytes: ByteInput | string): string;

/**
 * Hybrid key id `bv2:` plus the first 32 hex characters of
 * SHA-256(`botvow/0.2-kid\\0` || edRaw || pqRaw).
 */
export declare function kidV2(edRaw: ByteInput, pqRaw: ByteInput): string;

/**
 * Verify a receipt with the public keys listed in its genesis.
 * Supports botvow/0.1, botvow/0.2 and botvow/0.3. Needs no private keys.
 * `options.expectedHead` or `options.head` is the anti-truncation check
 * (same as `botvow verify --head`).
 */
export declare function verifyReceipt(receipt: unknown, options?: VerifyOptions): VerifyResult;

/**
 * Verify the mandate receipt (and optional result receipt), then check the
 * purchase against the mandate. A cancelled mandate can be checked alone.
 * When the second argument is a non-array object, it is treated as `options`.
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
