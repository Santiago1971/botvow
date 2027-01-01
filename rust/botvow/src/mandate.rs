// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

use crate::json::{
    as_bigint_text, as_i64, as_list, as_obj, as_str, is_float_number, parse_json, py_list, py_repr,
    unique_keep,
};
use crate::verify::verify_value;
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;

const PURCHASE_MANDATE_PROFILE: &str = "botvow-purchase-mandate/0.1";
const PURCHASE_RESULT_PROFILE: &str = "botvow-purchase-result/0.1";
const FORBIDDEN: &[&str] = &[
    "rules",
    "own_rules",
    "exceptions",
    "exception",
    "rules_override",
    "policy_override",
];

fn ts_utc() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$").unwrap())
}

fn hex64() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-f]{64}$").unwrap())
}

fn iso4217() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Z]{3}$").unwrap())
}

fn purchase_secrets() -> HashSet<&'static str> {
    [
        "pan",
        "cvv",
        "cvc",
        "card_number",
        "primary_account_number",
        "account_number",
    ]
    .into_iter()
    .collect()
}

#[derive(Clone, Debug, Default)]
pub struct MandateResult {
    pub ok: bool,
    pub errors: Vec<String>,
    pub code: String,
    pub codes: Vec<String>,
}

fn coerce_logs(values: &[Value]) -> Vec<Vec<Value>> {
    let mut logs = Vec::new();
    for value in values {
        let Some(list) = value.as_array() else {
            continue;
        };
        if list.is_empty() {
            continue;
        }
        if list[0].is_object() {
            logs.push(list.clone());
            continue;
        }
        if list[0].is_array() {
            for item in list {
                if let Some(log) = item.as_array() {
                    logs.push(log.clone());
                }
            }
        }
    }
    logs
}

fn purchase_walk(v: &Value, where_: &str, errors: &mut Vec<String>) {
    match v {
        Value::Object(map) => {
            let mut bad = Vec::new();
            for k in FORBIDDEN {
                if map.contains_key(*k) {
                    bad.push((*k).to_string());
                }
            }
            if !bad.is_empty() {
                errors.push(format!(
                    "{where_}: own rules or exceptions are not allowed ({})",
                    py_list(&bad)
                ));
            }
            let secrets = purchase_secrets();
            let mut found = Vec::new();
            for k in map.keys() {
                let lower = k.to_ascii_lowercase();
                if secrets.contains(lower.as_str()) {
                    found.push(lower);
                }
            }
            if !found.is_empty() {
                errors.push(format!(
                    "{where_}: payment secrets are not allowed ({})",
                    py_list(&found)
                ));
            }
            for child in map.values() {
                purchase_walk(child, where_, errors);
            }
        }
        Value::Array(items) => {
            for child in items {
                purchase_walk(child, where_, errors);
            }
        }
        _ => {}
    }
}

fn minor_error(value: Option<&Value>, name: &str) -> String {
    let Some(value) = value else {
        return format!("{name} must be an integer");
    };
    if let Value::Number(n) = value {
        if is_float_number(n) {
            return format!("{name} must be an integer (floats are rejected)");
        }
    }
    let Some(text) = as_bigint_text(value) else {
        return format!("{name} must be an integer");
    };
    if text.starts_with('-') {
        return format!("{name} must be zero or greater");
    }
    String::new()
}

fn cmp_int(a: &str, b: &str) -> std::cmp::Ordering {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');
    let a = if a.is_empty() { "0" } else { a };
    let b = if b.is_empty() { "0" } else { b };
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn allowlist(
    mandate: &serde_json::Map<String, Value>,
    key: &str,
    where_: &str,
    errors: &mut Vec<String>,
) -> (Vec<String>, bool, bool) {
    let Some(raw) = mandate.get(key) else {
        return (Vec::new(), false, true);
    };
    let Some(list) = raw.as_array() else {
        errors.push(format!("{where_}: {key} must be a non-empty list"));
        return (Vec::new(), true, false);
    };
    if list.is_empty() {
        errors.push(format!("{where_}: {key} must be a non-empty list"));
        return (Vec::new(), true, false);
    }
    let mut good = true;
    let mut out = Vec::new();
    for item in list {
        match item.as_str() {
            Some(s) if s.contains('*') => {
                errors.push(format!("{where_}: {key} must not contain a wildcard"));
                good = false;
            }
            Some(s) if !s.is_empty() => out.push(s.to_string()),
            _ => {
                errors.push(format!("{where_}: {key} entries must be non-empty strings"));
                good = false;
            }
        }
    }
    if !good {
        return (Vec::new(), true, false);
    }
    (out, true, true)
}

fn entry_refs(entry: &serde_json::Map<String, Value>) -> Vec<serde_json::Map<String, Value>> {
    let Some(content) = entry.get("content").and_then(as_obj) else {
        return Vec::new();
    };
    let mut refs = Vec::new();
    if let Some(list) = content.get("refs").and_then(as_list) {
        for raw in list {
            if let Some(item) = as_obj(raw) {
                refs.push(item.clone());
            }
        }
    }
    refs
}

fn ref_type_errors(
    entry: &serde_json::Map<String, Value>,
    type_name: &str,
    sha: Option<&str>,
) -> Vec<String> {
    let mut hits = Vec::new();
    for rf in entry_refs(entry) {
        if rf.get("type").and_then(as_str) == Some(type_name) {
            hits.push(rf);
        }
    }
    if hits.is_empty() {
        return vec![format!("missing ref {type_name}")];
    }
    let mut errors = Vec::new();
    for rf in &hits {
        match rf.get("sha256").and_then(as_str) {
            Some(s) if hex64().is_match(s) => {}
            _ => errors.push(format!(
                "ref {type_name} sha256 must be 64 lowercase hex characters"
            )),
        }
    }
    if let Some(want) = sha {
        let matched = hits
            .iter()
            .any(|rf| rf.get("sha256").and_then(as_str) == Some(want));
        if !matched {
            errors.push(format!("ref {type_name} sha256 does not match"));
        }
    }
    errors
}

#[derive(Clone)]
struct MandateInfo {
    id: String,
    entry_hash: String,
    ok: bool,
    max_amount_minor: Option<String>,
    currency: String,
    merchants: Vec<String>,
    mccs: Vec<String>,
    has_merchants: bool,
    has_mccs: bool,
    not_before: String,
    expires: String,
    max_purchases: Option<String>,
    cancelled: bool,
}

struct ResultInfo {
    id: String,
    mandate_entry_hash: String,
    body: serde_json::Map<String, Value>,
    entry: serde_json::Map<String, Value>,
}

struct CancelInfo {
    id: String,
    entry_hash: String,
}

fn mandate_shape(
    entry: &serde_json::Map<String, Value>,
    mandate: &Value,
) -> (Option<MandateInfo>, Vec<String>) {
    let where_ = "purchase_mandate";
    let mut errors = Vec::new();
    let Some(m) = as_obj(mandate) else {
        return (None, vec![format!("{where_} must be an object")]);
    };
    purchase_walk(mandate, where_, &mut errors);
    let profile = m.get("profile").and_then(as_str).unwrap_or("");
    if profile != PURCHASE_MANDATE_PROFILE {
        errors.push(format!(
            "{where_}: profile must be {}",
            py_repr(Some(&Value::String(PURCHASE_MANDATE_PROFILE.into())))
        ));
    }
    let mandate_id = m.get("mandate_id").and_then(as_str).unwrap_or("");
    let id_ok = !mandate_id.is_empty();
    if !id_ok {
        errors.push(format!("{where_}: mandate_id must be a non-empty string"));
    }
    let amount_error = minor_error(
        m.get("max_amount_minor"),
        &format!("{where_}: max_amount_minor"),
    );
    if !amount_error.is_empty() {
        errors.push(amount_error.clone());
    }
    let currency = m.get("currency").and_then(as_str).unwrap_or("");
    let cur_ok = iso4217().is_match(currency);
    if !cur_ok {
        errors.push(format!(
            "{where_}: currency must be a 3-letter ISO 4217 code"
        ));
    }
    let (merchants, merch_present, merch_ok) =
        allowlist(m, "merchant_allowlist", where_, &mut errors);
    let (mccs, mcc_present, mcc_ok) = allowlist(m, "mcc_allowlist", where_, &mut errors);
    if !merch_present && !mcc_present {
        errors.push(format!(
            "{where_}: merchant_allowlist or mcc_allowlist is required"
        ));
    }
    let not_before = m.get("not_before").and_then(as_str).unwrap_or("");
    let expires = m.get("expires").and_then(as_str).unwrap_or("");
    let nb_ok = ts_utc().is_match(not_before);
    let ex_ok = ts_utc().is_match(expires);
    if !nb_ok {
        errors.push(format!("{where_}: not_before must be RFC 3339 UTC (…Z)"));
    }
    if !ex_ok {
        errors.push(format!("{where_}: expires must be RFC 3339 UTC (…Z)"));
    }
    if nb_ok && ex_ok && not_before > expires {
        errors.push(format!("{where_}: not_before is after expires"));
    }
    let purpose = m.get("purpose").and_then(as_str).unwrap_or("");
    if purpose.trim().is_empty() || purpose.len() > 200 {
        errors.push(format!(
            "{where_}: purpose must be a short non-empty string"
        ));
    }
    let instrument = m.get("payment_instrument").and_then(as_obj);
    if instrument.is_none()
        || !crate::json::keys_equal(instrument.unwrap(), &["provider", "kind", "ref_sha256"])
    {
        errors.push(format!(
            "{where_}: payment_instrument must contain only provider, kind and ref_sha256"
        ));
    } else {
        let instrument = instrument.unwrap();
        let provider = instrument.get("provider").and_then(as_str).unwrap_or("");
        let kind = instrument.get("kind").and_then(as_str).unwrap_or("");
        if provider.is_empty() {
            errors.push(format!(
                "{where_}: payment_instrument.provider must be a non-empty string"
            ));
        }
        if kind.is_empty() {
            errors.push(format!(
                "{where_}: payment_instrument.kind must be a non-empty string"
            ));
        }
        let ref_sha = instrument.get("ref_sha256").and_then(as_str).unwrap_or("");
        if !hex64().is_match(ref_sha) {
            errors.push(format!(
                "{where_}: payment_instrument.ref_sha256 must be 64 lowercase hex characters"
            ));
        } else if provider == "stripe" && kind == "shared_payment_token" {
            errors.extend(ref_type_errors(
                entry,
                "stripe.shared_payment_token",
                Some(ref_sha),
            ));
        } else {
            let found = entry_refs(entry)
                .iter()
                .any(|rf| rf.get("sha256").and_then(as_str) == Some(ref_sha));
            if !found {
                errors.push(format!(
                    "{where_}: payment_instrument.ref_sha256 is not in content.refs"
                ));
            }
        }
    }
    let purchases = m.get("max_purchases");
    let purchase_error = minor_error(purchases, &format!("{where_}: max_purchases"));
    if !purchase_error.is_empty() {
        errors.push(purchase_error);
    } else if let Some(text) = purchases.and_then(as_bigint_text) {
        if cmp_int(&text, "1") == std::cmp::Ordering::Less {
            errors.push(format!("{where_}: max_purchases must be at least 1"));
        }
    }
    errors.extend(ref_type_errors(entry, "botvow.purchase_mandate", None));
    let entry_hash = entry.get("entry_hash").and_then(as_str).unwrap_or("");
    let hash_ok = hex64().is_match(entry_hash);
    if !hash_ok {
        errors.push(format!(
            "{where_}: entry_hash must be 64 lowercase hex characters"
        ));
    }
    if !id_ok || !hash_ok {
        return (None, errors);
    }
    let max_amount = m.get("max_amount_minor").and_then(as_bigint_text);
    let max_purchases = purchases.and_then(as_bigint_text);
    let purch_ok = max_purchases
        .as_ref()
        .map(|t| cmp_int(t, "1") != std::cmp::Ordering::Less)
        .unwrap_or(false);
    let comparable = amount_error.is_empty()
        && cur_ok
        && nb_ok
        && ex_ok
        && not_before <= expires
        && ((merch_present && merch_ok) || (mcc_present && mcc_ok))
        && purch_ok;
    let mut info = MandateInfo {
        id: mandate_id.to_string(),
        entry_hash: entry_hash.to_string(),
        ok: comparable,
        max_amount_minor: max_amount,
        currency: currency.to_string(),
        merchants: Vec::new(),
        mccs: Vec::new(),
        has_merchants: false,
        has_mccs: false,
        not_before: not_before.to_string(),
        expires: expires.to_string(),
        max_purchases,
        cancelled: false,
    };
    if merch_present && merch_ok {
        info.merchants = merchants;
        info.has_merchants = true;
    }
    if mcc_present && mcc_ok {
        info.mccs = mccs;
        info.has_mccs = true;
    }
    (Some(info), errors)
}

fn result_shape(result: &Value) -> (Option<ResultInfo>, Vec<String>) {
    let mut errors = Vec::new();
    let Some(m) = as_obj(result) else {
        return (None, vec!["purchase_result must be an object".into()]);
    };
    purchase_walk(result, "purchase_result", &mut errors);
    let profile = m.get("profile").and_then(as_str).unwrap_or("");
    if profile != PURCHASE_RESULT_PROFILE {
        errors.push(format!(
            "purchase_result: profile must be {}",
            py_repr(Some(&Value::String(PURCHASE_RESULT_PROFILE.into())))
        ));
    }
    let mandate_id = m.get("mandate_id").and_then(as_str).unwrap_or("");
    if mandate_id.is_empty() {
        errors.push("purchase_result: mandate_id must be a non-empty string".into());
    }
    let mandate_hash = m.get("mandate_entry_hash").and_then(as_str).unwrap_or("");
    if !hex64().is_match(mandate_hash) {
        errors
            .push("purchase_result: mandate_entry_hash must be 64 lowercase hex characters".into());
    }
    (
        Some(ResultInfo {
            id: mandate_id.to_string(),
            mandate_entry_hash: mandate_hash.to_string(),
            body: m.clone(),
            entry: serde_json::Map::new(),
        }),
        errors,
    )
}

fn collect_purchase(
    logs: &[Vec<Value>],
) -> (
    Vec<MandateInfo>,
    Vec<ResultInfo>,
    Vec<CancelInfo>,
    Vec<String>,
) {
    let mut mandates = Vec::new();
    let mut results = Vec::new();
    let mut cancels = Vec::new();
    let mut shape_errors = Vec::new();
    for log in logs {
        for raw in log {
            let Some(entry) = as_obj(raw) else { continue };
            let Some(content) = entry.get("content").and_then(as_obj) else {
                continue;
            };
            if let Some(mandate) = content.get("purchase_mandate") {
                let (info, errors) = mandate_shape(entry, mandate);
                shape_errors.extend(errors);
                if let Some(info) = info {
                    mandates.push(info);
                }
            }
            if let Some(result) = content.get("purchase_result") {
                let (info, errors) = result_shape(result);
                shape_errors.extend(errors);
                if let Some(mut info) = info {
                    info.entry = entry.clone();
                    results.push(info);
                }
            }
            let Some(cancel_raw) = content.get("purchase_mandate_cancel") else {
                continue;
            };
            let typ = entry.get("type").and_then(as_str).unwrap_or("");
            if typ != "termination" {
                shape_errors
                    .push("purchase_mandate_cancel is only valid on a termination entry".into());
                continue;
            }
            let Some(cancel) = as_obj(cancel_raw) else {
                shape_errors.push("purchase_mandate_cancel must be an object".into());
                continue;
            };
            purchase_walk(cancel_raw, "purchase_mandate_cancel", &mut shape_errors);
            let mandate_id = cancel.get("mandate_id").and_then(as_str).unwrap_or("");
            if mandate_id.is_empty() {
                shape_errors
                    .push("purchase_mandate_cancel: mandate_id must be a non-empty string".into());
                continue;
            }
            let mandate_hash = cancel
                .get("mandate_entry_hash")
                .and_then(as_str)
                .unwrap_or("");
            if !hex64().is_match(mandate_hash) {
                shape_errors.push(
                    "purchase_mandate_cancel: mandate_entry_hash must be 64 lowercase hex characters"
                        .into(),
                );
                continue;
            }
            cancels.push(CancelInfo {
                id: mandate_id.to_string(),
                entry_hash: mandate_hash.to_string(),
            });
        }
    }
    (mandates, results, cancels, shape_errors)
}

fn mandate_rule_errors(logs: &[Vec<Value>]) -> Vec<String> {
    if logs.is_empty() {
        return vec!["no receipt".into()];
    }
    let (mut mandates, results, cancels, mut errors) = collect_purchase(logs);
    let mut id_count: BTreeMap<String, usize> = BTreeMap::new();
    for item in &mandates {
        *id_count.entry(item.id.clone()).or_insert(0) += 1;
    }
    for (id, count) in &id_count {
        if *count > 1 {
            errors.push(format!(
                "duplicate mandate_id {}",
                py_repr(Some(&Value::String(id.clone())))
            ));
        }
    }
    let mut by_id: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_hash: BTreeMap<String, usize> = BTreeMap::new();
    for (i, item) in mandates.iter().enumerate() {
        by_hash.insert(item.entry_hash.clone(), i);
        if id_count.get(&item.id) == Some(&1) {
            by_id.insert(item.id.clone(), i);
        }
    }
    for cancel in &cancels {
        let Some(&idx) = by_id.get(&cancel.id) else {
            errors.push(format!(
                "purchase_mandate_cancel names unknown mandate_id {}",
                py_repr(Some(&Value::String(cancel.id.clone())))
            ));
            continue;
        };
        if cancel.entry_hash != mandates[idx].entry_hash {
            errors.push(format!(
                "purchase_mandate_cancel mandate_entry_hash does not match mandate {}",
                cancel.id
            ));
        }
        mandates[idx].cancelled = true;
    }
    if mandates.is_empty() {
        errors.push("no purchase mandate".into());
    }
    let mut cancelled_any = false;
    for item in &mandates {
        if item.cancelled {
            cancelled_any = true;
            errors.push(format!("mandate {} is cancelled", item.id));
        }
    }
    if results.is_empty() {
        if !mandates.is_empty() && !cancelled_any {
            errors.push("no purchase result to check".into());
        }
        return unique_keep(errors);
    }
    let mut counts: BTreeMap<String, i64> = BTreeMap::new();
    for item in &mandates {
        counts.insert(item.entry_hash.clone(), 0);
    }
    for result in &results {
        let body = &result.body;
        let mut linked: Option<usize> = None;
        if !result.id.is_empty() && !result.mandate_entry_hash.is_empty() {
            let by_hash_hit = by_hash.get(&result.mandate_entry_hash).copied();
            let by_id_hit = by_id.get(&result.id).copied();
            if by_hash_hit.is_none() && by_id_hit.is_none() {
                errors.push(format!(
                    "mandate_id {} does not match a purchase mandate",
                    py_repr(Some(&Value::String(result.id.clone())))
                ));
            } else if by_hash_hit.is_none() || by_id_hit.is_none() || by_hash_hit != by_id_hit {
                if by_id_hit.is_some() && (by_hash_hit.is_none() || by_hash_hit != by_id_hit) {
                    errors.push("mandate_entry_hash does not match the mandate entry".into());
                } else {
                    errors.push(format!(
                        "mandate_id {} does not match the mandate entry",
                        py_repr(Some(&Value::String(result.id.clone())))
                    ));
                }
            } else {
                linked = by_hash_hit;
            }
        }
        let Some(idx) = linked else { continue };
        if !mandates[idx].ok {
            continue;
        }
        let linked_m = &mandates[idx];
        let amount_error = minor_error(body.get("amount_minor"), "amount_minor");
        if !amount_error.is_empty() {
            errors.push(amount_error);
        } else if let (Some(amount), Some(max)) = (
            body.get("amount_minor").and_then(as_bigint_text),
            linked_m.max_amount_minor.as_ref(),
        ) {
            if cmp_int(&amount, max) == std::cmp::Ordering::Greater {
                errors.push(format!(
                    "amount_minor {amount} is greater than max_amount_minor {max}"
                ));
            }
        }
        let currency = body.get("currency");
        let cur_str = currency.and_then(as_str).unwrap_or("");
        if !linked_m.currency.is_empty() && cur_str != linked_m.currency {
            errors.push(format!(
                "currency {} does not match mandate currency {}",
                py_repr(currency),
                py_repr(Some(&Value::String(linked_m.currency.clone())))
            ));
        }
        if linked_m.has_merchants {
            let merchant = body.get("merchant").and_then(as_str).unwrap_or("");
            if !linked_m.merchants.iter().any(|m| m == merchant) {
                errors.push(format!(
                    "merchant {} is not in merchant_allowlist",
                    py_repr(body.get("merchant"))
                ));
            }
        }
        if linked_m.has_mccs {
            let mcc = body.get("mcc").and_then(as_str).unwrap_or("");
            if !linked_m.mccs.iter().any(|m| m == mcc) {
                errors.push(format!(
                    "mcc {} is not in mcc_allowlist",
                    py_repr(body.get("mcc"))
                ));
            }
        }
        let purchased_at = body.get("purchased_at").and_then(as_str).unwrap_or("");
        if !ts_utc().is_match(purchased_at) {
            errors.push("purchased_at must be RFC 3339 UTC (…Z)".into());
        } else if !linked_m.not_before.is_empty() && purchased_at < linked_m.not_before.as_str() {
            errors.push(format!(
                "purchased_at {purchased_at} is before not_before {}",
                linked_m.not_before
            ));
        } else if !linked_m.expires.is_empty() && purchased_at > linked_m.expires.as_str() {
            errors.push(format!(
                "purchased_at {purchased_at} is after expires {}",
                linked_m.expires
            ));
        }
        let status = body.get("status").and_then(as_str).unwrap_or("");
        if !matches!(status, "captured" | "declined" | "refunded" | "failed") {
            errors.push(format!(
                "status {} is not one of captured, declined, refunded, failed",
                py_repr(body.get("status"))
            ));
        } else if matches!(status, "captured" | "refunded") {
            *counts.entry(linked_m.entry_hash.clone()).or_insert(0) += 1;
        }
        let sha = result.mandate_entry_hash.clone();
        errors.extend(ref_type_errors(
            &result.entry,
            "botvow.purchase_mandate",
            Some(&sha),
        ));
        errors.extend(ref_type_errors(&result.entry, "payment.receipt", None));
    }
    for item in &mandates {
        if !item.ok {
            continue;
        }
        let Some(max) = &item.max_purchases else {
            continue;
        };
        let count = *counts.get(&item.entry_hash).unwrap_or(&0);
        if cmp_int(&count.to_string(), max) == std::cmp::Ordering::Greater {
            errors.push(format!("max_purchases {max} exceeded ({count} purchases)"));
        }
    }
    unique_keep(errors)
}

fn check_mandate_values(values: &[Value]) -> MandateResult {
    let logs = coerce_logs(values);
    if logs.is_empty() {
        let mut result = MandateResult {
            ok: false,
            errors: vec!["no receipt".into()],
            ..MandateResult::default()
        };
        crate::errors::attach_mandate_codes(&mut result);
        return result;
    }
    let mut errors = Vec::new();
    let multi = logs.len() > 1;
    for (i, log) in logs.iter().enumerate() {
        let prefix = if multi {
            format!("receipt {}: ", i + 1)
        } else {
            String::new()
        };
        let verified = verify_value(&Value::Array(log.clone()), "");
        for err in verified.errors {
            errors.push(format!("{prefix}{err}"));
        }
    }
    errors.extend(mandate_rule_errors(&logs));
    errors = unique_keep(errors);
    let mut result = MandateResult {
        ok: errors.is_empty(),
        errors,
        ..MandateResult::default()
    };
    crate::errors::attach_mandate_codes(&mut result);
    result
}

pub fn check_mandate(mandate_data: &[u8], result_data: &[u8]) -> Result<MandateResult, String> {
    let mandate = parse_json(mandate_data)?;
    let mut logs = vec![mandate];
    if !result_data.is_empty() {
        logs.push(parse_json(result_data)?);
    }
    Ok(check_mandate_values(&logs))
}

#[allow(dead_code)]
fn _keep_as_i64(v: &Value) -> Option<i64> {
    as_i64(v)
}
