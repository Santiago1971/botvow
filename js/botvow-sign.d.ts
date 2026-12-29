// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

import type { BotVowReceipt } from "./botvow.js";

export declare const SPEC: "botvow/0.1";
export declare const SPEC_V2: "botvow/0.2";
export declare const SPEC_V3: "botvow/0.3";

export interface GeneratePartyOptions {
  /** When true (default), generate a hybrid Ed25519 + ML-DSA-87 key. */
  pq?: boolean;
  kind?: string;
  platform?: string;
}

export interface PartyRecord {
  spec: string;
  kid: string;
  name: string;
  kind?: string;
  platform?: string;
  agent_card?: string;
  pubkey: string;
  pq_alg?: string;
  pq_pubkey?: string;
  privkey?: string;
  pq_privkey?: string;
}

export interface PublicParty {
  kid: string;
  name: string;
  pubkey: string;
  pq_alg?: string;
  pq_pubkey?: string;
  kind?: string;
  platform?: string;
  agent_card?: string;
  spec?: string;
}

export interface HashRef {
  type: string;
  sha256: string;
  id?: string;
  vct?: string;
  media_type?: string;
}

export interface CreateSealedReceiptOptions {
  parties: PartyRecord[];
  payloadSha256: string;
  summary: string;
  purpose?: string;
  spec?: string | null;
  refs?: HashRef[] | null;
  ts?: string | null;
}

export declare function generateParty(name: string, options?: GeneratePartyOptions): PartyRecord;
export declare function publicParty(rec: PartyRecord): PublicParty;
export declare function loadPartyFile(path: string, needPrivate?: boolean): PartyRecord;
export declare function writeJson(path: string, obj: unknown): void;
export declare function writeKeyFiles(rec: PartyRecord, keyPath: string): string;

/**
 * Create a sealed two-party receipt in one step. Both private keys must be present.
 */
export declare function createSealedReceipt(options: CreateSealedReceiptOptions): BotVowReceipt;

export declare function revokeReceipt(
  receipt: BotVowReceipt,
  party: PartyRecord,
  ts?: string | null,
): BotVowReceipt;

export declare function canonicalSha256(value: unknown): string;
