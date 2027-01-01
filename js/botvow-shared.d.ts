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
  /** First BV-* code when `ok` is false. `null` when verification passed. */
  code?: string | null;
  /** BV-* code for every reason in `errors`. Empty when verification passed. */
  codes?: string[];
}

export interface CoverageBound {
  valid_through_seq: number | null;
  as_of_ts: string | null;
  head_hash: string | null;
}

export declare const SPEC: "botvow/0.1";
export declare const SPEC_V2: "botvow/0.2";
export declare const SPEC_V3: "botvow/0.3";
export declare const KNOWN_SPECS: readonly ["botvow/0.1", "botvow/0.2", "botvow/0.3"];
export declare const PQ_ALG: "ML-DSA-87";
export declare const PURCHASE_MANDATE_PROFILE: "botvow-purchase-mandate/0.1";
export declare const PURCHASE_RESULT_PROFILE: "botvow-purchase-result/0.1";
export declare const PQ_CONTEXT: Uint8Array;
export declare const PQ_CONTEXT_V3: Uint8Array;
export declare const KID_V2_TAG: Uint8Array;
export declare const REVOKE_EFFECT: "from_this_entry_on_this_key_authorises_nothing";
export declare const GENESIS_PREV: string;
export declare const ENTRY_KEYS: readonly string[];
export declare const TYPES: readonly string[];
export declare const TYPES_V3: readonly string[];
export declare const CO_SIGNED: ReadonlySet<string>;
export declare const PARTY_KEYS: ReadonlySet<string>;
export declare const PARTY_KEYS_V2: ReadonlySet<string>;
export declare const PARTY_KINDS: ReadonlySet<string>;
export declare const FORBIDDEN: ReadonlySet<string>;
export declare const SIG_KEYS: ReadonlySet<string>;
export declare const REF_KEYS: ReadonlySet<string>;
export declare const PURCHASE_STATUSES: ReadonlySet<string>;
export declare const PURCHASE_COUNTED: ReadonlySet<string>;
export declare const PURCHASE_SECRETS: ReadonlySet<string>;
export declare const TS_UTC: RegExp;
export declare const HEX64: RegExp;
export declare const ISO4217: RegExp;
export declare const ED25519_PUB_LEN: 32;
export declare const MLDSA87_PUB_LEN: 2592;
export declare const ED25519_SIG_LEN: 64;
export declare const MLDSA87_SIG_LEN: 4627;

export declare function utf8(s: unknown): Uint8Array;
export declare function isObj(x: unknown): x is Record<string, unknown>;
export declare function sameSet(a: ReadonlySet<unknown>, b: ReadonlySet<unknown>): boolean;
export declare function sorted(xs: Iterable<string>): string[];
export declare function pyList(xs: Iterable<string>): string;
export declare function pyRepr(v: unknown): string;
export declare function sortKeys(v: unknown): unknown;

/**
 * Canonical JSON (RFC 8785 subset used by BotVow): UTF-16 sorted keys, no spaces, UTF-8.
 * Same rules as `tools/botvow.py` `canon()`.
 */
export declare function canon(obj: unknown): Uint8Array;

export declare function hex(bytes: ArrayBuffer | ArrayBufferView | Iterable<number>): string;
export declare function concatBytes(...parts: Array<Uint8Array | ArrayBuffer | ArrayBufferView>): Uint8Array;
export declare function ub64u(s: string): Uint8Array;
export declare function bodyOf(e: Record<string, unknown>): Record<string, unknown>;
export declare function withoutHash(e: Record<string, unknown>): Record<string, unknown>;
export declare function hasFloat(x: unknown): boolean;
export declare function extraKeys(obj: Record<string, unknown>, allowed: ReadonlySet<string>): string[];
export declare function keysEqual(obj: Record<string, unknown>, allowed: ReadonlySet<string>): boolean;
export declare function privateKeyFieldErrors(obj: unknown): string[];
export declare function expectedHeadOf(options?: VerifyOptions | null): string | null;
export declare function collectReport(log: unknown): { revocations: RevocationReport[]; refs: RefReport[] };
export declare function coverageOf(log: unknown): CoverageBound;
export declare function formatCoverageLine(log: unknown): string | null;
export declare function finishVerify(log: unknown, errors: string[], options?: VerifyOptions): VerifyResult;
export declare function unique(items: string[]): string[];
export declare function coerceLogs(mandateReceipt: unknown, resultReceipt?: unknown): unknown[];
export declare function mandateRuleErrors(logs: unknown[]): string[];
export declare function mandateDetails(logs: unknown[]): Record<string, unknown> | null;
