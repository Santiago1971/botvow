// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

//! Independent offline BotVow verifier: RFC 8785 canonical JSON, receipt
//! verification for botvow/0.1, botvow/0.2 and botvow/0.3, purchase-mandate
//! checks, and an additive trust-store policy.

mod jcs;
mod json;
mod mandate;
mod trust;
mod verify;

pub use jcs::{canonicalize_json, has_float};
pub use json::parse_json;
pub use mandate::{check_mandate, MandateResult};
pub use trust::{
    load_trust_store, public_key_fingerprint, receipt_trust_error, TrustStore, KEY_EXPIRED,
    KEY_NOT_YET_VALID, KEY_REVOKED, UNTRUSTED_KEY,
};
pub use verify::{
    verify_chain, verify_chain_head, verify_with_options, verify_with_trust_store, Ref, Revocation,
    VerifyOptions, VerifyResult,
};

pub mod cli;
