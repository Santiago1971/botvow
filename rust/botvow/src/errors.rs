// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

//! Stable BV-* verification codes. The table is generated from
//! tools/botvow/errors.py into rust/botvow/errors.json.

use regex::Regex;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::OnceLock;

const TABLE_JSON: &str = include_str!("../errors.json");

#[derive(Debug, Deserialize)]
struct TableFile {
    doc_url: String,
    fallback: String,
    codes: BTreeMap<String, CodeInfo>,
    rules: Vec<RuleFile>,
}

#[derive(Debug, Deserialize, Clone)]
struct CodeInfo {
    meaning: String,
    hint: String,
    anchor: String,
}

#[derive(Debug, Deserialize)]
struct RuleFile {
    code: String,
    pattern: String,
    flags: String,
}

struct CompiledRule {
    code: String,
    re: Regex,
}

struct LoadedTable {
    doc_url: String,
    fallback: String,
    codes: BTreeMap<String, CodeInfo>,
    rules: Vec<CompiledRule>,
}

fn table() -> &'static LoadedTable {
    static TABLE: OnceLock<LoadedTable> = OnceLock::new();
    TABLE.get_or_init(|| {
        let raw: TableFile = serde_json::from_str(TABLE_JSON).expect("embedded errors.json");
        let mut rules = Vec::with_capacity(raw.rules.len());
        for rule in raw.rules {
            let pattern = if rule.flags.contains('i') {
                format!("(?i){}", rule.pattern)
            } else {
                rule.pattern
            };
            let re = Regex::new(&pattern).unwrap_or_else(|err| {
                panic!("errors.json rule {}: {err}", rule.code);
            });
            rules.push(CompiledRule {
                code: rule.code,
                re,
            });
        }
        LoadedTable {
            doc_url: if raw.doc_url.is_empty() {
                "https://github.com/Santiago1971/botvow/blob/main/docs/errors.md".into()
            } else {
                raw.doc_url
            },
            fallback: if raw.fallback.is_empty() {
                "BV-REJECTED".into()
            } else {
                raw.fallback
            },
            codes: raw.codes,
            rules,
        }
    })
}

fn strip_receipt_prefix(message: &str) -> &str {
    let Some(rest) = message.strip_prefix("receipt ") else {
        return message;
    };
    let Some((digits, tail)) = rest.split_once(':') else {
        return message;
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return message;
    }
    tail.trim_start()
}

/// Return the stable BV-* code for one verifier reason string.
pub fn classify(reason: &str) -> String {
    let table = table();
    let text = strip_receipt_prefix(reason);
    for rule in &table.rules {
        if rule.re.is_match(text) {
            return rule.code.clone();
        }
    }
    table.fallback.clone()
}

/// Documented BV-* codes from the generated table.
pub fn error_codes() -> Vec<String> {
    table().codes.keys().cloned().collect()
}

/// One-line fix hint for a documented code.
pub fn hint_for(code: &str) -> String {
    let table = table();
    table
        .codes
        .get(code)
        .or_else(|| table.codes.get(&table.fallback))
        .map(|info| info.hint.clone())
        .unwrap_or_default()
}

fn doc_href(code: &str) -> String {
    let table = table();
    let anchor = table
        .codes
        .get(code)
        .map(|info| info.anchor.clone())
        .filter(|anchor| !anchor.is_empty())
        .unwrap_or_else(|| code.to_ascii_lowercase());
    format!("{}#{anchor}", table.doc_url)
}

/// Human verification line: [BV-*] code, original reason, hint and absolute docs link.
pub fn format_error(reason: &str) -> String {
    let code = classify(reason);
    format!(
        "error [{code}]: {reason}. Hint: {} See {}",
        hint_for(&code),
        doc_href(&code)
    )
}

/// Stable code for every verifier reason.
pub fn codes_for(errors: &[String]) -> Vec<String> {
    errors.iter().map(|item| classify(item)).collect()
}

/// First stable code, or empty when there are no errors.
pub fn primary_code(errors: &[String]) -> String {
    errors
        .first()
        .map(|item| classify(item))
        .unwrap_or_default()
}

pub fn attach_verify_codes(result: &mut crate::verify::VerifyResult) {
    if result.ok || result.errors.is_empty() {
        result.code.clear();
        result.codes.clear();
        return;
    }
    result.codes = codes_for(&result.errors);
    result.code = result.codes.first().cloned().unwrap_or_default();
}

pub fn attach_mandate_codes(result: &mut crate::mandate::MandateResult) {
    if result.ok || result.errors.is_empty() {
        result.code.clear();
        result.codes.clear();
        return;
    }
    result.codes = codes_for(&result.errors);
    result.code = result.codes.first().cloned().unwrap_or_default();
}

/// Documented meaning for a code, used by tests and callers that want the table row.
pub fn meaning_for(code: &str) -> String {
    let table = table();
    table
        .codes
        .get(code)
        .or_else(|| table.codes.get(&table.fallback))
        .map(|info| info.meaning.clone())
        .unwrap_or_default()
}
