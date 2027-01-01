// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

//! Independent BotVow implementation: RFC 8785 canonical JSON, native
//! botvow/0.1 and botvow/0.3 signing, receipt verification, chain audit,
//! purchase-mandate checks, and an additive trust-store policy.

mod chain;
mod errors;
mod jcs;
mod json;
mod mandate;
mod sign;
mod trust;
mod verify;

pub use chain::{
    audit_chain, collect_receipt_paths, verify_chain_files, verify_chain_files_with_trust_store,
    ChainReceipt, ChainReport,
};
pub use errors::{
    classify, codes_for, error_codes, format_error, hint_for, meaning_for, primary_code,
};
pub use jcs::{canonicalize_json, has_float};
pub use json::parse_json;
pub use mandate::{check_mandate, MandateResult};
pub use sign::{
    create_sealed_receipt, generate_key_pair, load_key_file, payload_sha256_file, write_key_files,
    write_receipt, KeyPair, ReceiptOptions,
};
pub use trust::{
    load_trust_store, load_trust_store_json, public_key_fingerprint, receipt_trust_error,
    TrustStore, KEY_EXPIRED, KEY_NOT_YET_VALID, KEY_REVOKED, UNTRUSTED_KEY,
};
pub use verify::{
    verify_chain, verify_chain_head, verify_with_options, verify_with_trust_store, Ref, Revocation,
    VerifyOptions, VerifyResult,
};

pub mod cli;
