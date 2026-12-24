// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

/** botvow/0.1, botvow/0.2 or botvow/0.3 receipt entry. */
export interface BotVowEntry {
  spec: string;
  chain_id: string;
  seq: number;
  prev_hash: string;
  ts: string;
  type: string;
  author: string;
  content: Record<string, unknown>;
  signatures: Array<{ kid: string; alg: string; sig: string }>;
  entry_hash: string;
}

export type BotVowReceipt = BotVowEntry[];

export interface VerifyOptions {
  /** Expected last entry_hash. Same check as `botvow verify FILE --head HEX`. */
  expectedHead?: string;
  /** Alias of expectedHead. */
  head?: string;
}

export interface RevocationReport {
  seq: number;
  kid: string;
  effect?: string;
}

export interface RefReport {
  seq: number;
  type: string;
  sha256: string;
  id?: string;
  vct?: string;
  media_type?: string;
}

export interface VerifyResult {
  ok: boolean;
  errors: string[];
  head: string | null;
  spec: string | null;
  revocations: RevocationReport[];
  refs: RefReport[];
  /** seq of the last verified entry in this copy. */
  valid_through_seq: number | null;
  /** ts of the last verified entry in this copy. */
  as_of_ts: string | null;
  /** entry_hash of the last verified entry in this copy. Same value as `head`. */
  head_hash: string | null;
}

export interface CheckMandateResult {
  ok: boolean;
  errors: string[];
}

export declare const SPEC: "botvow/0.1";
export declare const SPEC_V2: "botvow/0.2";
export declare const SPEC_V3: "botvow/0.3";
export declare const KNOWN_SPECS: readonly string[];
export declare const PQ_ALG: "ML-DSA-87";
export declare const PURCHASE_MANDATE_PROFILE: "botvow-purchase-mandate/0.1";
export declare const PURCHASE_RESULT_PROFILE: "botvow-purchase-result/0.1";

export declare function canon(obj: unknown): Uint8Array;
export declare function sha256Hex(bytes: Uint8Array | Buffer | string): string;
export declare function kidV2(edRaw: Uint8Array | Buffer, pqRaw: Uint8Array | Buffer): string;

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
  resultReceipt?: unknown,
  options?: VerifyOptions,
): CheckMandateResult;
