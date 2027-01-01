// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

use crate::json::{as_list, as_obj, parse_json};
use crate::verify::{sha256_hex, ub64u, VerifyResult};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

pub const UNTRUSTED_KEY: &str = "untrusted_key";
pub const KEY_NOT_YET_VALID: &str = "key_not_yet_valid";
pub const KEY_EXPIRED: &str = "key_expired";
pub const KEY_REVOKED: &str = "key_revoked";

fn iso8601_utc() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$").unwrap()
    })
}

#[derive(Clone, Debug, Default)]
struct TrustEntry {
    fingerprints: HashSet<String>,
    prefixes: HashSet<String>,
    keys: HashSet<Vec<u8>>,
    #[allow(dead_code)]
    label: String,
    not_before: Option<OffsetDateTime>,
    not_after: Option<OffsetDateTime>,
    revoked_at: Option<OffsetDateTime>,
    revoked: bool,
}

#[derive(Clone, Debug, Default)]
pub struct TrustStore {
    entries: Vec<TrustEntry>,
}

fn decode_key_bytes(value: &str) -> Option<Vec<u8>> {
    let text = value.trim();
    if text.is_empty() {
        return None;
    }
    if text.len() % 2 == 0 {
        if let Ok(raw) = hex::decode(text) {
            if !raw.is_empty() {
                return Some(raw);
            }
        }
    }
    let trimmed = text.trim_end_matches('=');
    if let Ok(raw) = URL_SAFE_NO_PAD.decode(trimmed) {
        if !raw.is_empty() {
            return Some(raw);
        }
    }
    if let Ok(raw) = URL_SAFE.decode(pad_b64(text)) {
        if !raw.is_empty() {
            return Some(raw);
        }
    }
    if let Ok(raw) = STANDARD.decode(pad_b64(text)) {
        if !raw.is_empty() {
            return Some(raw);
        }
    }
    if let Ok(raw) = STANDARD_NO_PAD.decode(trimmed) {
        if !raw.is_empty() {
            return Some(raw);
        }
    }
    None
}

fn pad_b64(text: &str) -> String {
    let m = text.len() % 4;
    if m == 0 {
        text.to_string()
    } else {
        format!("{text}{}", "=".repeat(4 - m))
    }
}

pub fn public_key_fingerprint(ed_raw: &[u8], pq_raw: &[u8]) -> Result<String, String> {
    if ed_raw.is_empty() {
        return Err("public key fingerprint needs Ed25519 public key bytes".into());
    }
    let mut material = ed_raw.to_vec();
    if !pq_raw.is_empty() {
        material.extend_from_slice(pq_raw);
    }
    Ok(format!("sha256:{}", hex::encode(Sha256::digest(&material))))
}

fn fingerprint_hex(value: &str) -> String {
    let text = value.trim().to_ascii_lowercase();
    text.strip_prefix("sha256:").unwrap_or(&text).to_string()
}

fn parse_iso8601_utc(value: &str, field: &str) -> Result<OffsetDateTime, String> {
    let text = value.trim();
    if text.is_empty() || !iso8601_utc().is_match(text) {
        return Err(format!(
            "trust store {field} is not a parseable ISO-8601 UTC timestamp: {value}"
        ));
    }
    OffsetDateTime::parse(text, &Rfc3339).map_err(|_| {
        format!("trust store {field} is not a parseable ISO-8601 UTC timestamp: {value}")
    })
}

fn parse_receipt_ts(value: &str) -> Option<OffsetDateTime> {
    parse_iso8601_utc(value, "ts").ok()
}

impl TrustEntry {
    fn add_fingerprint(&mut self, value: &str) {
        let text = fingerprint_hex(value);
        if text.is_empty() || hex::decode(&text).is_err() {
            return;
        }
        match text.len() {
            64 => {
                self.fingerprints.insert(text);
            }
            16 => {
                self.prefixes.insert(text);
            }
            _ => {}
        }
    }

    fn add_key_bytes(&mut self, raw: &[u8]) {
        if raw.is_empty() {
            return;
        }
        self.keys.insert(raw.to_vec());
        let digest = sha256_hex(raw);
        self.prefixes.insert(digest[..16].to_string());
        self.fingerprints.insert(digest);
    }

    fn add_party(&mut self, party: &serde_json::Map<String, Value>) {
        let ed = party_ed25519(party);
        let pq = party_mldsa87(party);
        if let Some(ed) = &ed {
            self.add_key_bytes(ed);
        }
        if let Some(pq) = &pq {
            self.add_key_bytes(pq);
        }
        if let Some(ed) = &ed {
            if let Ok(fp) = public_key_fingerprint(ed, pq.as_deref().unwrap_or(&[])) {
                self.add_fingerprint(&fp);
            }
        }
        if let Some(fp) = party.get("fingerprint").and_then(|v| v.as_str()) {
            self.add_fingerprint(fp);
        }
    }

    fn matches_party(&self, party: &serde_json::Map<String, Value>) -> bool {
        let ed = party_ed25519(party);
        let pq = party_mldsa87(party);
        let mut keys = Vec::new();
        let mut fps = Vec::new();
        if let Some(ed) = &ed {
            keys.push(ed.clone());
            fps.push(sha256_hex(ed));
            if let Ok(fp) = public_key_fingerprint(ed, pq.as_deref().unwrap_or(&[])) {
                fps.push(fingerprint_hex(&fp));
            }
        }
        if let Some(pq) = &pq {
            keys.push(pq.clone());
            fps.push(sha256_hex(pq));
        }
        if let Some(fp) = party.get("fingerprint").and_then(|v| v.as_str()) {
            fps.push(fingerprint_hex(fp));
        }
        for key in &keys {
            if self.keys.contains(key) {
                return true;
            }
        }
        for digest in fps {
            let digest = digest.to_ascii_lowercase();
            if self.fingerprints.contains(&digest) {
                return true;
            }
            if digest.len() >= 16 && self.prefixes.contains(&digest[..16]) {
                return true;
            }
        }
        false
    }

    fn policy_error(&self, receipt_ts: Option<&OffsetDateTime>) -> &'static str {
        let Some(ts) = receipt_ts else {
            return "";
        };
        if self.revoked && self.revoked_at.is_none() {
            return KEY_REVOKED;
        }
        if let Some(revoked_at) = self.revoked_at {
            if *ts >= revoked_at {
                return KEY_REVOKED;
            }
        }
        if let Some(not_before) = self.not_before {
            if *ts < not_before {
                return KEY_NOT_YET_VALID;
            }
        }
        if let Some(not_after) = self.not_after {
            if *ts > not_after {
                return KEY_EXPIRED;
            }
        }
        ""
    }
}

fn party_ed25519(party: &serde_json::Map<String, Value>) -> Option<Vec<u8>> {
    for field in ["pubkey", "ed25519_public_key", "public_key", "ed25519"] {
        if let Some(text) = party.get(field).and_then(|v| v.as_str()) {
            if let Some(raw) = decode_key_bytes(text) {
                if raw.len() == 32 {
                    return Some(raw);
                }
            }
            if let Ok(raw) = ub64u(text) {
                if raw.len() == 32 {
                    return Some(raw);
                }
            }
        }
    }
    None
}

fn party_mldsa87(party: &serde_json::Map<String, Value>) -> Option<Vec<u8>> {
    for field in ["pq_pubkey", "mldsa87_public_key", "pq_public_key"] {
        if let Some(text) = party.get(field).and_then(|v| v.as_str()) {
            if let Some(raw) = decode_key_bytes(text) {
                if raw.len() == 2592 {
                    return Some(raw);
                }
            }
            if let Ok(raw) = ub64u(text) {
                if raw.len() == 2592 {
                    return Some(raw);
                }
            }
        }
    }
    None
}

fn apply_lifecycle(
    entry: &mut TrustEntry,
    source: &serde_json::Map<String, Value>,
) -> Result<(), String> {
    if let Some(raw) = source.get("label") {
        if !raw.is_null() {
            let Some(text) = raw.as_str() else {
                return Err("trust store label must be a string".into());
            };
            entry.label = text.to_string();
        }
    }
    for field in ["not_before", "not_after", "revoked_at"] {
        let Some(raw) = source.get(field) else {
            continue;
        };
        if raw.is_null() {
            continue;
        }
        let Some(text) = raw.as_str() else {
            return Err(format!(
                "trust store {field} is not a parseable ISO-8601 UTC timestamp"
            ));
        };
        let parsed = parse_iso8601_utc(text, field)?;
        match field {
            "not_before" => entry.not_before = Some(parsed),
            "not_after" => entry.not_after = Some(parsed),
            "revoked_at" => entry.revoked_at = Some(parsed),
            _ => {}
        }
    }
    if let Some(raw) = source.get("revoked") {
        if !raw.is_null() {
            let Some(flag) = raw.as_bool() else {
                return Err("trust store revoked must be a boolean".into());
            };
            entry.revoked = flag;
        }
    }
    Ok(())
}

fn is_hex(text: &str) -> bool {
    !text.is_empty() && hex::decode(text).is_ok()
}

fn ingest_entry(store: &mut TrustStore, entry: &Value) -> Result<(), String> {
    match entry {
        Value::String(v) => {
            let text = v.trim();
            let mut item = TrustEntry::default();
            let hex_text = fingerprint_hex(text);
            if (text.to_ascii_lowercase().starts_with("sha256:")
                || hex_text.len() == 16
                || hex_text.len() == 64)
                && is_hex(&hex_text)
            {
                item.add_fingerprint(text);
                if hex_text.len() == 64 {
                    if let Ok(raw) = hex::decode(&hex_text) {
                        if raw.len() == 32 {
                            item.add_key_bytes(&raw);
                        }
                    }
                }
                if !item.fingerprints.is_empty()
                    || !item.prefixes.is_empty()
                    || !item.keys.is_empty()
                {
                    store.entries.push(item);
                }
                return Ok(());
            }
            if let Some(raw) = decode_key_bytes(text) {
                item.add_key_bytes(&raw);
                store.entries.push(item);
            }
            Ok(())
        }
        Value::Object(v) => {
            let mut cleaned = serde_json::Map::new();
            for (k, val) in v {
                if matches!(
                    k.as_str(),
                    "privkey" | "pq_privkey" | "private_key" | "secret_key"
                ) {
                    continue;
                }
                cleaned.insert(k.clone(), val.clone());
            }
            let mut item = TrustEntry::default();
            apply_lifecycle(&mut item, &cleaned)?;
            item.add_party(&cleaned);
            if !item.fingerprints.is_empty() || !item.prefixes.is_empty() || !item.keys.is_empty() {
                store.entries.push(item);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn trust_store_looks_like_receipt(value: &Value) -> bool {
    let Some(list) = value.as_array() else {
        return false;
    };
    if list.is_empty() {
        return false;
    }
    let Some(first) = list[0].as_object() else {
        return false;
    };
    if let Some(spec) = first.get("spec").and_then(|v| v.as_str()) {
        if spec.starts_with("botvow/") {
            return true;
        }
    }
    first.contains_key("chain_id") && first.contains_key("seq") && first.contains_key("entry_hash")
}

fn ingest_json_value(store: &mut TrustStore, value: &Value) -> Result<(), String> {
    if let Some(list) = as_list(value) {
        if trust_store_looks_like_receipt(value) {
            return Ok(());
        }
        for item in list {
            ingest_entry(store, item)?;
        }
        return Ok(());
    }
    let Some(obj) = as_obj(value) else {
        return Ok(());
    };
    if let Some(list) = obj.get("trusted_keys").and_then(as_list) {
        for item in list {
            ingest_entry(store, item)?;
        }
        return Ok(());
    }
    if let Some(list) = obj.get("keys").and_then(as_list) {
        for item in list {
            ingest_entry(store, item)?;
        }
        return Ok(());
    }
    ingest_entry(store, value)
}

fn is_key_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".json") || lower.ends_with(".pub") || lower.ends_with(".pub.json")
}

fn walk_dir(path: &Path, store: &mut TrustStore) -> Result<(), String> {
    let entries = fs::read_dir(path).map_err(|e| e.to_string())?;
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let full = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.is_dir() {
            if name == ".git" || name == "__pycache__" || name == "node_modules" {
                continue;
            }
            walk_dir(&full, store)?;
            continue;
        }
        if !is_key_filename(&name) {
            continue;
        }
        let raw = match fs::read(&full) {
            Ok(b) => b,
            Err(_) => continue,
        };
        match parse_json(&raw) {
            Ok(value) => ingest_json_value(store, &value)?,
            Err(_) => {
                let text = String::from_utf8_lossy(&raw).trim().to_string();
                if !text.is_empty() {
                    ingest_entry(store, &Value::String(text))?;
                }
            }
        }
    }
    Ok(())
}

/// Parse a trust-store JSON document. Used by the WASM verifier, which has no filesystem.
pub fn load_trust_store_json(raw: &[u8]) -> Result<TrustStore, String> {
    let value = parse_json(raw).map_err(|e| format!("trusted-keys JSON: {e}"))?;
    let mut store = TrustStore::default();
    ingest_json_value(&mut store, &value)?;
    Ok(store)
}

pub fn load_trust_store(path: &str) -> Result<TrustStore, String> {
    if path.trim().is_empty() {
        return Err("trusted-keys path is empty".into());
    }
    let p = PathBuf::from(path);
    let info = fs::metadata(&p).map_err(|_| format!("trusted-keys path not found: {path}"))?;
    let mut store = TrustStore::default();
    if info.is_dir() {
        walk_dir(&p, &mut store)?;
        return Ok(store);
    }
    let raw = fs::read(&p).map_err(|e| e.to_string())?;
    let value = parse_json(&raw).map_err(|e| format!("trusted-keys JSON: {e}"))?;
    ingest_json_value(&mut store, &value)?;
    Ok(store)
}

fn receipt_parties(log: &[Value]) -> Vec<serde_json::Map<String, Value>> {
    let Some(first) = log.first().and_then(as_obj) else {
        return Vec::new();
    };
    let Some(content) = first.get("content").and_then(as_obj) else {
        return Vec::new();
    };
    let mut parties = Vec::new();
    if let Some(list) = content.get("parties").and_then(as_list) {
        for item in list {
            if let Some(party) = as_obj(item) {
                parties.push(party.clone());
            }
        }
    }
    parties
}

fn receipt_timestamps(log: &[Value]) -> Vec<Option<OffsetDateTime>> {
    let mut stamps = Vec::new();
    for item in log {
        let Some(entry) = as_obj(item) else { continue };
        if let Some(text) = entry.get("ts").and_then(|v| v.as_str()) {
            if let Some(parsed) = parse_receipt_ts(text) {
                stamps.push(Some(parsed));
            }
        }
    }
    stamps
}

fn party_fingerprint(party: &serde_json::Map<String, Value>) -> (String, String) {
    let mut kid = party
        .get("kid")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if kid.is_empty() {
        kid = "(unknown kid)".into();
    }
    let ed = party_ed25519(party);
    let pq = party_mldsa87(party);
    let mut fp = String::new();
    if let Some(ed) = ed {
        if let Ok(value) = public_key_fingerprint(&ed, pq.as_deref().unwrap_or(&[])) {
            fp = value;
        }
    }
    (kid, fp)
}

impl TrustStore {
    fn matching_entries(&self, party: &serde_json::Map<String, Value>) -> Vec<&TrustEntry> {
        self.entries
            .iter()
            .filter(|e| e.matches_party(party))
            .collect()
    }

    pub fn matches_party(&self, party: &serde_json::Map<String, Value>) -> bool {
        !self.matching_entries(party).is_empty()
    }
}

fn entry_allows(matches: &[&TrustEntry], stamp: Option<&OffsetDateTime>) -> &'static str {
    let mut first = "";
    for entry in matches {
        let err = entry.policy_error(stamp);
        if err.is_empty() {
            return "";
        }
        if first.is_empty() {
            first = err;
        }
    }
    first
}

fn trust_policy_errors(log: &[Value], store: &TrustStore) -> (String, Vec<String>) {
    let mut errors = Vec::new();
    let parties = receipt_parties(log);
    for party in &parties {
        if store.matches_party(party) {
            continue;
        }
        let (kid, fp) = party_fingerprint(party);
        let mut detail = format!("{UNTRUSTED_KEY}: signer {kid} is not in the trust store");
        if !fp.is_empty() {
            detail.push_str(&format!(" (fingerprint {fp})"));
        }
        errors.push(detail);
    }
    if !errors.is_empty() {
        return (UNTRUSTED_KEY.into(), errors);
    }
    let mut stamps = receipt_timestamps(log);
    if stamps.is_empty() {
        stamps.push(None);
    }
    let mut code = String::new();
    for party in &parties {
        let matches = store.matching_entries(party);
        let (kid, fp) = party_fingerprint(party);
        for stamp in &stamps {
            let policy = entry_allows(&matches, stamp.as_ref());
            if policy.is_empty() {
                continue;
            }
            if code.is_empty() {
                code = policy.to_string();
            }
            let when = match stamp {
                Some(ts) => ts
                    .to_offset(time::UtcOffset::UTC)
                    .format(&Rfc3339)
                    .unwrap_or_else(|_| "(missing ts)".into()),
                None => "(missing ts)".into(),
            };
            // Match Go's 2006-01-02T15:04:05Z formatting when possible.
            let when = if when.ends_with('Z') && when.len() >= 20 {
                when[..19].to_string() + "Z"
            } else {
                when
            };
            let mut detail = format!("{policy}: signer {kid} at {when}");
            if !fp.is_empty() {
                detail.push_str(&format!(" (fingerprint {fp})"));
            }
            errors.push(detail);
            break;
        }
    }
    (code, errors)
}

pub fn apply_trust_store(
    result: VerifyResult,
    log: &[Value],
    store: Option<&TrustStore>,
) -> VerifyResult {
    let Some(store) = store else {
        return result;
    };
    if !result.ok {
        return result;
    }
    let (_code, errors) = trust_policy_errors(log, store);
    if errors.is_empty() {
        return result;
    }
    let mut out = result;
    out.ok = false;
    out.errors.extend(errors);
    crate::errors::attach_verify_codes(&mut out);
    out
}

pub fn receipt_trust_error(errors: &[String]) -> String {
    let codes = [UNTRUSTED_KEY, KEY_REVOKED, KEY_NOT_YET_VALID, KEY_EXPIRED];
    for err in errors {
        for code in codes {
            if err.contains(code) {
                return code.to_string();
            }
        }
    }
    String::new()
}
