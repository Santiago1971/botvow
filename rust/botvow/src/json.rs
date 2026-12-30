// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

use serde::Deserialize;
use serde_json::{Number, Value};
use std::collections::BTreeSet;

pub fn parse_json(data: &[u8]) -> Result<Value, String> {
    let mut de = serde_json::Deserializer::from_slice(data);
    let value = Value::deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(value)
}

pub fn as_obj(v: &Value) -> Option<&serde_json::Map<String, Value>> {
    v.as_object()
}

pub fn as_list(v: &Value) -> Option<&Vec<Value>> {
    v.as_array()
}

pub fn as_str(v: &Value) -> Option<&str> {
    v.as_str()
}

pub fn is_float_number(n: &Number) -> bool {
    let s = n.to_string();
    s.contains('.') || s.contains('e') || s.contains('E')
}

pub fn as_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => {
            if is_float_number(n) {
                return None;
            }
            n.to_string().parse::<i64>().ok()
        }
        _ => None,
    }
}

pub fn as_bigint_text(v: &Value) -> Option<String> {
    match v {
        Value::Number(n) => {
            if is_float_number(n) {
                return None;
            }
            let s = n.to_string();
            if s.parse::<i128>().is_ok() || s.chars().all(|c| c == '-' || c.is_ascii_digit()) {
                let trimmed = if let Some(rest) = s.strip_prefix('-') {
                    let digits = rest.trim_start_matches('0');
                    if digits.is_empty() {
                        "0".to_string()
                    } else {
                        format!("-{digits}")
                    }
                } else {
                    let digits = s.trim_start_matches('0');
                    if digits.is_empty() {
                        "0".to_string()
                    } else {
                        digits.to_string()
                    }
                };
                Some(trimmed)
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn has_float(v: &Value) -> bool {
    match v {
        Value::Number(n) => is_float_number(n),
        Value::Array(items) => items.iter().any(has_float),
        Value::Object(map) => map.values().any(has_float),
        _ => false,
    }
}

pub fn keys_equal(map: &serde_json::Map<String, Value>, allowed: &[&str]) -> bool {
    if map.len() != allowed.len() {
        return false;
    }
    allowed.iter().all(|k| map.contains_key(*k))
}

pub fn extra_keys(map: &serde_json::Map<String, Value>, allowed: &BTreeSet<&str>) -> Vec<String> {
    let mut extra: Vec<String> = map
        .keys()
        .filter(|k| !allowed.contains(k.as_str()))
        .cloned()
        .collect();
    extra.sort();
    extra
}

pub fn py_repr(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "None".to_string(),
        Some(Value::String(s)) => format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'")),
        Some(Value::Bool(true)) => "True".to_string(),
        Some(Value::Bool(false)) => "False".to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(other) => other.to_string(),
    }
}

pub fn py_list(xs: &[String]) -> String {
    let mut cp = xs.to_vec();
    cp.sort();
    let parts: Vec<String> = cp
        .iter()
        .map(|x| py_repr(Some(&Value::String(x.clone()))))
        .collect();
    format!("[{}]", parts.join(", "))
}

pub fn body_of(entry: &serde_json::Map<String, Value>) -> Value {
    let mut out = serde_json::Map::new();
    for (k, v) in entry {
        if k != "signatures" && k != "entry_hash" {
            out.insert(k.clone(), v.clone());
        }
    }
    Value::Object(out)
}

pub fn without_hash(entry: &serde_json::Map<String, Value>) -> Value {
    let mut out = serde_json::Map::new();
    for (k, v) in entry {
        if k != "entry_hash" {
            out.insert(k.clone(), v.clone());
        }
    }
    Value::Object(out)
}

pub fn private_key_field_errors(v: &Value) -> Vec<String> {
    let mut found = Vec::new();
    fn walk(node: &Value, found: &mut Vec<String>) {
        match node {
            Value::Object(map) => {
                for (k, child) in map {
                    if k == "privkey" || k == "pq_privkey" {
                        found.push(k.clone());
                    }
                    walk(child, found);
                }
            }
            Value::Array(items) => {
                for child in items {
                    walk(child, found);
                }
            }
            _ => {}
        }
    }
    walk(v, &mut found);
    if found.is_empty() {
        return Vec::new();
    }
    found.sort();
    found.dedup();
    vec![format!(
        "receipt contains a private key field ({}); refuse to treat this as a BotVow receipt",
        found.join(", ")
    )]
}

pub fn unique_keep(items: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in items {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

pub fn value_display(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "<nil>".to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(other) => other.to_string(),
    }
}
