// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

//! Thin wasm-bindgen wrapper around the pure-Rust BotVow verifier.
//! Verification does not draw randomness and does not use the network.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use botvow::{
    canonicalize_json, check_mandate as check_mandate_inner, has_float, load_trust_store_json,
    parse_json, public_key_fingerprint, receipt_trust_error, verify_with_options, MandateResult,
    VerifyOptions, VerifyResult,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;

fn decode_b64u(text: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text).unwrap_or_default()
}

fn fail(message: impl Into<String>) -> String {
    let message = message.into();
    json!({
        "ok": false,
        "protocol": "",
        "spec": "",
        "error": message,
        "errors": [message],
        "head": "",
        "head_hash": "",
        "valid_through_seq": 0,
        "as_of_ts": "",
        "revocations": [],
        "refs": [],
        "fingerprints": [],
    })
    .to_string()
}

fn party_fingerprints(receipt_json: &str) -> Vec<Value> {
    let Ok(value) = parse_json(receipt_json.as_bytes()) else {
        return Vec::new();
    };
    let Some(log) = value.as_array() else {
        return Vec::new();
    };
    let Some(first) = log.first().and_then(Value::as_object) else {
        return Vec::new();
    };
    let Some(parties) = first
        .get("content")
        .and_then(Value::as_object)
        .and_then(|c| c.get("parties"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for party in parties {
        let Some(obj) = party.as_object() else {
            continue;
        };
        let kid = obj.get("kid").and_then(Value::as_str).unwrap_or("");
        let ed = obj
            .get("pubkey")
            .and_then(Value::as_str)
            .map(decode_b64u)
            .unwrap_or_default();
        let pq = obj
            .get("pq_pubkey")
            .and_then(Value::as_str)
            .map(decode_b64u)
            .unwrap_or_default();
        let fingerprint = if ed.is_empty() {
            String::new()
        } else {
            public_key_fingerprint(&ed, &pq).unwrap_or_default()
        };
        out.push(json!({
            "kid": kid,
            "fingerprint": fingerprint,
        }));
    }
    out
}

fn verify_payload(result: VerifyResult, receipt_json: &str) -> String {
    let error = receipt_trust_error(&result.errors);
    let error = if error.is_empty() {
        result.errors.first().cloned().unwrap_or_default()
    } else {
        error
    };
    json!({
        "ok": result.ok,
        "protocol": result.spec,
        "spec": result.spec,
        "error": if result.ok { String::new() } else { error },
        "errors": result.errors,
        "head": result.head,
        "head_hash": result.head_hash,
        "valid_through_seq": result.valid_through_seq,
        "as_of_ts": result.as_of_ts,
        "revocations": result.revocations.iter().map(|r| json!({
            "seq": r.seq,
            "kid": r.kid,
            "effect": r.effect,
        })).collect::<Vec<_>>(),
        "refs": result.refs.iter().map(|r| json!({
            "seq": r.seq,
            "type": r.typ,
            "sha256": r.sha256,
            "id": r.id,
            "vct": r.vct,
            "media_type": r.media_type,
        })).collect::<Vec<_>>(),
        "fingerprints": party_fingerprints(receipt_json),
    })
    .to_string()
}

fn mandate_payload(result: MandateResult) -> String {
    json!({
        "ok": result.ok,
        "errors": result.errors,
        "error": result.errors.first().cloned().unwrap_or_default(),
    })
    .to_string()
}

/// Verify a receipt JSON document. Optional `trusted_keys_json` applies the
/// additive Trust Store policy (`untrusted_key`, `key_not_yet_valid`,
/// `key_expired`, `key_revoked`). Optional `expected_head` is the published
/// head hash (same as `verify --head`). Returns a JSON object as a string.
#[wasm_bindgen]
pub fn verify(
    receipt_json: &str,
    trusted_keys_json: Option<String>,
    expected_head: Option<String>,
) -> String {
    let data = receipt_json.as_bytes();
    let head = expected_head.unwrap_or_default();
    let store = match trusted_keys_json
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(trust) => match load_trust_store_json(trust.as_bytes()) {
            Ok(store) => Some(store),
            Err(err) => return fail(err),
        },
        None => None,
    };
    match verify_with_options(
        data,
        VerifyOptions {
            trust_store: store.as_ref(),
            expected_head: head,
        },
    ) {
        Ok(result) => verify_payload(result, receipt_json),
        Err(err) => fail(err),
    }
}

/// RFC 8785 canonical JSON. Rejects non-JSON and floating-point numbers.
/// Returns the canonical UTF-8 text. Throws a JS error string on rejection.
#[wasm_bindgen]
pub fn jcs(json: &str) -> Result<String, String> {
    let value = parse_json(json.as_bytes())?;
    if has_float(&value) {
        return Err("floating-point numbers are not allowed (canonical form)".into());
    }
    let bytes = canonicalize_json(json.as_bytes())?;
    String::from_utf8(bytes).map_err(|e| e.to_string())
}

/// SHA-256 hex of the RFC 8785 canonical form. Used by the JCS parity test.
#[wasm_bindgen]
pub fn jcs_sha256(json: &str) -> Result<String, String> {
    let canonical = jcs(json)?;
    Ok(hex::encode(Sha256::digest(canonical.as_bytes())))
}

/// Purchase-mandate check. `result_json` may be empty for a cancelled mandate.
#[wasm_bindgen]
pub fn check_mandate(mandate_json: &str, result_json: Option<String>) -> String {
    let result = result_json.unwrap_or_default();
    match check_mandate_inner(mandate_json.as_bytes(), result.as_bytes()) {
        Ok(checked) => mandate_payload(checked),
        Err(err) => json!({
            "ok": false,
            "errors": [err.clone()],
            "error": err,
        })
        .to_string(),
    }
}
