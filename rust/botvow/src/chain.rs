// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

//! Chain audit with the same rules as Python `botvow chain` and Go `AuditChain`.

use crate::json::{as_i64, as_list, as_obj, parse_json};
use crate::trust::{receipt_trust_error, TrustStore};
use crate::verify::{verify_with_options, VerifyOptions};
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const GENESIS_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn previous_head_summary() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"previous head ([0-9a-f]{64})").unwrap())
}

/// One receipt in an [`audit_chain`] report.
#[derive(Clone, Debug, Serialize)]
pub struct ChainReceipt {
    pub file: String,
    pub spec: String,
    pub entries: usize,
    pub head: String,
    pub previous_head: Option<String>,
    pub ts_start: Option<String>,
    pub ts_end: Option<String>,
    pub ok: bool,
    pub errors: Vec<String>,
}

/// Outcome of [`audit_chain`] / [`verify_chain_files`].
#[derive(Clone, Debug, Serialize)]
pub struct ChainReport {
    pub ok: bool,
    pub status: String,
    pub count: usize,
    pub roots: Vec<String>,
    pub heads: Vec<String>,
    pub formats: Vec<String>,
    pub receipts: Vec<ChainReceipt>,
    pub errors: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(skip)]
    pub skipped: Vec<String>,
}

#[derive(Clone)]
struct LoadedReceipt {
    row: ChainReceipt,
}

fn looks_like_receipt(v: &Value) -> bool {
    let Some(list) = as_list(v) else {
        return false;
    };
    if list.is_empty() {
        return false;
    }
    let Some(first) = as_obj(&list[0]) else {
        return false;
    };
    if let Some(spec) = first.get("spec").and_then(Value::as_str) {
        if spec.starts_with("botvow/") {
            return true;
        }
    }
    first.contains_key("chain_id") && first.contains_key("seq") && first.contains_key("entry_hash")
}

fn is_receipt_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".key.json") || lower.ends_with(".pub.json") {
        return false;
    }
    lower.ends_with(".json") || lower.ends_with(".botvow.json")
}

fn previous_head_ref(log: &[Value]) -> String {
    for raw in log {
        let Some(entry) = as_obj(raw) else {
            continue;
        };
        let Some(content) = entry.get("content").and_then(as_obj) else {
            continue;
        };
        if let Some(refs) = content.get("refs").and_then(as_list) {
            for item in refs {
                let Some(refer) = as_obj(item) else {
                    continue;
                };
                if refer.get("type").and_then(Value::as_str) == Some("botvow.previous_head") {
                    if let Some(sha) = refer.get("sha256").and_then(Value::as_str) {
                        return sha.to_string();
                    }
                }
            }
        }
    }
    String::new()
}

fn previous_head_of(log: &[Value]) -> String {
    let found = previous_head_ref(log);
    if !found.is_empty() {
        return found;
    }
    for raw in log {
        let Some(entry) = as_obj(raw) else {
            continue;
        };
        let Some(content) = entry.get("content").and_then(as_obj) else {
            continue;
        };
        if let Some(summary) = content.get("summary").and_then(Value::as_str) {
            if let Some(caps) = previous_head_summary().captures(summary) {
                return caps[1].to_string();
            }
        }
    }
    String::new()
}

fn receipt_bounds(log: &[Value]) -> (String, String) {
    let mut stamps = Vec::new();
    for raw in log {
        if let Some(entry) = as_obj(raw) {
            if let Some(ts) = entry.get("ts").and_then(Value::as_str) {
                stamps.push(ts.to_string());
            }
        }
    }
    if stamps.is_empty() {
        return (String::new(), String::new());
    }
    (stamps[0].clone(), stamps[stamps.len() - 1].clone())
}

fn unique_strings(items: &[String]) -> HashSet<String> {
    items.iter().cloned().collect()
}

fn entry_chain_errors(log: &[Value], path: &str) -> Vec<String> {
    let mut errors = Vec::new();
    if log.is_empty() {
        return vec![format!("{path}: empty or unreadable receipt")];
    }
    let mut seen_seq: HashMap<String, usize> = HashMap::new();
    let mut seen_hash: HashMap<String, usize> = HashMap::new();
    let mut prev: Option<&MapRef> = None;
    let mut prev_entry: Option<&Value> = None;
    let mut prev_ts = String::new();
    for (i, raw) in log.iter().enumerate() {
        let tag = format!("{path}: entry {i}");
        let Some(entry) = as_obj(raw) else {
            errors.push(format!("{tag} is not an object"));
            prev = None;
            prev_entry = None;
            continue;
        };
        let seq_key = entry
            .get("seq")
            .map(|v| v.to_string())
            .unwrap_or_else(|| "null".into());
        if let Some(prev_idx) = seen_seq.get(&seq_key) {
            errors.push(format!(
                "{tag}: duplicate seq {} (also entry {prev_idx})",
                entry
                    .get("seq")
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "null".into())
            ));
        } else {
            seen_seq.insert(seq_key, i);
        }
        match entry.get("seq").and_then(as_i64) {
            Some(seq) if seq == i as i64 => {}
            other => {
                errors.push(format!(
                    "{tag}: seq {} != position {i} (gap or reorder)",
                    other
                        .map(|n| n.to_string())
                        .or_else(|| entry.get("seq").map(|v| v.to_string()))
                        .unwrap_or_else(|| "null".into())
                ));
            }
        }
        if let Some(entry_hash) = entry.get("entry_hash").and_then(Value::as_str) {
            if seen_hash.contains_key(entry_hash) {
                errors.push(format!("{tag}: duplicate entry_hash {entry_hash}"));
            } else {
                seen_hash.insert(entry_hash.to_string(), i);
            }
        }
        if i == 0 {
            if entry.get("prev_hash").and_then(Value::as_str) != Some(GENESIS_PREV) {
                errors.push(format!("{tag}: genesis prev_hash is not the zero hash"));
            }
        } else if let Some(prev_e) = prev_entry.and_then(as_obj) {
            if entry.get("prev_hash") != prev_e.get("entry_hash") {
                errors.push(format!(
                    "{tag}: prev_hash does not match entry {} (broken chain)",
                    i - 1
                ));
            }
        }
        let ts = entry.get("ts").and_then(Value::as_str).unwrap_or("");
        if !ts.is_empty() && !prev_ts.is_empty() && ts < prev_ts.as_str() {
            errors.push(format!(
                "{tag}: timestamp {ts} is before previous timestamp {prev_ts}"
            ));
        }
        if !ts.is_empty() {
            prev_ts = ts.to_string();
        }
        prev = Some(entry);
        prev_entry = Some(raw);
    }
    let _ = prev;
    let mut hashes = Vec::new();
    for raw in log {
        let Some(entry) = as_obj(raw) else {
            continue;
        };
        if entry.get("seq").and_then(as_i64) == Some(0) {
            continue;
        }
        if let Some(prev_hash) = entry.get("prev_hash").and_then(Value::as_str) {
            hashes.push(prev_hash.to_string());
        }
    }
    if hashes.len() != unique_strings(&hashes).len() {
        errors.push(format!(
            "{path}: two entries share the same prev_hash (fork inside the receipt)"
        ));
    }
    errors
}

type MapRef = serde_json::Map<String, Value>;

fn load_chain_receipt(path: &str, store: Option<&TrustStore>) -> LoadedReceipt {
    let mut row = ChainReceipt {
        file: path.to_string(),
        spec: String::new(),
        entries: 0,
        head: String::new(),
        previous_head: None,
        ts_start: None,
        ts_end: None,
        ok: false,
        errors: Vec::new(),
    };
    let raw = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            row.errors = vec![e.to_string()];
            return LoadedReceipt { row };
        }
    };
    let parsed = match parse_json(&raw) {
        Ok(v) => v,
        Err(e) => {
            row.errors = vec![e];
            return LoadedReceipt { row };
        }
    };
    let log = as_list(&parsed).cloned().unwrap_or_default();
    let result = match verify_with_options(
        &raw,
        VerifyOptions {
            trust_store: store,
            expected_head: String::new(),
        },
    ) {
        Ok(r) => r,
        Err(e) => {
            row.errors = vec![e];
            return LoadedReceipt { row };
        }
    };
    row.ok = result.ok;
    row.errors = result.errors;
    row.spec = result.spec;
    row.head = if !result.head.is_empty() {
        result.head
    } else {
        result.head_hash
    };
    if !log.is_empty() {
        row.entries = log.len();
        if row.head.is_empty() {
            if let Some(last) = log.last().and_then(as_obj) {
                if let Some(head) = last.get("entry_hash").and_then(Value::as_str) {
                    row.head = head.to_string();
                }
            }
        }
        if row.spec.is_empty() {
            if let Some(first) = log.first().and_then(as_obj) {
                if let Some(spec) = first.get("spec").and_then(Value::as_str) {
                    row.spec = spec.to_string();
                }
            }
        }
        let (start, end) = receipt_bounds(&log);
        if !start.is_empty() {
            row.ts_start = Some(start);
        }
        if !end.is_empty() {
            row.ts_end = Some(end);
        }
        let prev = previous_head_of(&log);
        if !prev.is_empty() {
            row.previous_head = Some(prev);
        }
        row.errors.extend(entry_chain_errors(&log, path));
    }
    if !row.errors.is_empty() {
        row.ok = false;
    }
    LoadedReceipt { row }
}

fn walk_dir(dir: &Path, files: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut names: Vec<_> = entries.filter_map(|e| e.ok()).collect();
    names.sort_by_key(|e| e.path());
    for entry in names {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if path.is_dir() {
            if name.starts_with('.') {
                continue;
            }
            walk_dir(&path, files);
            continue;
        }
        if is_receipt_filename(&name) {
            files.push(path);
        }
    }
}

/// Discover receipt files. Directories are walked recursively.
pub fn collect_receipt_paths(inputs: &[String]) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut paths = Vec::new();
    let mut skipped = Vec::new();
    let mut problems = Vec::new();
    let mut seen = HashSet::new();

    fn add_file(
        path: &str,
        named: bool,
        seen: &mut HashSet<String>,
        paths: &mut Vec<String>,
        skipped: &mut Vec<String>,
        problems: &mut Vec<String>,
    ) {
        let real = fs::canonicalize(path)
            .unwrap_or_else(|_| PathBuf::from(path))
            .to_string_lossy()
            .to_string();
        if !seen.insert(real) {
            return;
        }
        if !Path::new(path).is_file() {
            problems.push(format!("{path}: not found"));
            return;
        }
        let raw = match fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                problems.push(format!("{path}: malformed receipt ({e})"));
                return;
            }
        };
        let parsed = match parse_json(&raw) {
            Ok(v) => v,
            Err(e) => {
                problems.push(format!("{path}: malformed receipt ({e})"));
                return;
            }
        };
        if looks_like_receipt(&parsed) {
            paths.push(path.to_string());
            return;
        }
        if named {
            problems.push(format!("{path}: not a BotVow receipt"));
        } else {
            skipped.push(path.to_string());
        }
    }

    for item in inputs {
        let p = Path::new(item);
        if p.is_dir() {
            let mut found = Vec::new();
            walk_dir(p, &mut found);
            if found.is_empty() {
                problems.push(format!("{item}: no .json or .botvow.json files"));
            }
            for file in found {
                add_file(
                    &file.to_string_lossy(),
                    false,
                    &mut seen,
                    &mut paths,
                    &mut skipped,
                    &mut problems,
                );
            }
            continue;
        }
        add_file(
            item,
            true,
            &mut seen,
            &mut paths,
            &mut skipped,
            &mut problems,
        );
    }
    (paths, skipped, problems)
}

fn uniq_keep(items: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        if item.is_empty() {
            continue;
        }
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

/// Verify receipts and check previous_head linkage, forks, duplicates and time order.
pub fn audit_chain(
    paths: &[String],
    problems: &[String],
    store: Option<&TrustStore>,
) -> ChainReport {
    let mut errors = problems.to_vec();
    let mut loaded = Vec::new();
    for path in paths {
        loaded.push(load_chain_receipt(path, store));
    }
    for item in &loaded {
        if item.row.ok {
            continue;
        }
        for err in &item.row.errors {
            if err.starts_with(&item.row.file) {
                errors.push(err.clone());
            } else {
                errors.push(format!("{}: {err}", item.row.file));
            }
        }
    }

    let mut by_head: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, item) in loaded.iter().enumerate() {
        if item.row.head.is_empty() {
            continue;
        }
        by_head.entry(item.row.head.clone()).or_default().push(i);
    }
    for (head, group) in &by_head {
        if group.len() > 1 {
            let files: Vec<&str> = group.iter().map(|i| loaded[*i].row.file.as_str()).collect();
            errors.push(format!(
                "duplicate receipt head {head}: {}",
                files.join(", ")
            ));
        }
    }

    let mut children: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut roots = Vec::new();
    let mut heads = Vec::new();
    for (i, item) in loaded.iter().enumerate() {
        if !item.row.head.is_empty() {
            heads.push(item.row.head.clone());
        }
        let parent = item.row.previous_head.clone().unwrap_or_default();
        if parent.is_empty() {
            if !item.row.head.is_empty() {
                roots.push(item.row.head.clone());
            }
            continue;
        }
        children.entry(parent.clone()).or_default().push(i);
        if !by_head.contains_key(&parent) {
            errors.push(format!(
                "{}: missing link, previous_head {parent} is not among the given receipts",
                item.row.file
            ));
        }
    }

    for (parent, group) in &children {
        if group.len() > 1 {
            let files: Vec<&str> = group.iter().map(|i| loaded[*i].row.file.as_str()).collect();
            errors.push(format!(
                "fork: {} receipts claim previous_head {parent}: {}",
                group.len(),
                files.join(", ")
            ));
        }
    }
    for (parent, group) in &children {
        let Some(parents) = by_head.get(parent) else {
            continue;
        };
        if parents.is_empty() {
            continue;
        }
        let parent_row = &loaded[parents[0]].row;
        let parent_end = parent_row.ts_end.clone().unwrap_or_default();
        for child_i in group {
            let child = &loaded[*child_i].row;
            let child_start = child.ts_start.clone().unwrap_or_default();
            if !parent_end.is_empty() && !child_start.is_empty() && child_start < parent_end {
                errors.push(format!(
                    "{}: timestamp {child_start} is before parent {} timestamp {parent_end}",
                    child.file, parent_row.file
                ));
            }
        }
    }

    let mut format_set = BTreeSet::new();
    let mut formats = Vec::new();
    let mut public = Vec::new();
    for item in loaded {
        if !item.row.spec.is_empty() && format_set.insert(item.row.spec.clone()) {
            formats.push(item.row.spec.clone());
        }
        public.push(item.row);
    }
    formats.sort();

    let mut ok = errors.is_empty() && !public.is_empty();
    if public.is_empty() && errors.is_empty() {
        errors.push("no receipt files to audit".into());
        ok = false;
    }
    let status = if ok { "CHAIN OK" } else { "CHAIN FAILED" }.to_string();
    let code = receipt_trust_error(&errors);
    ChainReport {
        ok,
        status,
        count: public.len(),
        roots: uniq_keep(roots),
        heads: uniq_keep(heads),
        formats,
        receipts: public,
        errors,
        error: code.clone(),
        reason: code,
        skipped: Vec::new(),
    }
}

/// Audit one or more receipt files or directories.
pub fn verify_chain_files(inputs: &[String]) -> ChainReport {
    verify_chain_files_with_trust_store(inputs, None)
}

/// Audit receipts and reject untrusted or lifecycle-invalid signers.
pub fn verify_chain_files_with_trust_store(
    inputs: &[String],
    store: Option<&TrustStore>,
) -> ChainReport {
    if inputs.is_empty() {
        return ChainReport {
            ok: false,
            status: "CHAIN FAILED".into(),
            count: 0,
            roots: Vec::new(),
            heads: Vec::new(),
            formats: Vec::new(),
            receipts: Vec::new(),
            errors: vec!["no receipt files to audit".into()],
            error: String::new(),
            reason: String::new(),
            skipped: Vec::new(),
        };
    }
    let (paths, skipped, problems) = collect_receipt_paths(inputs);
    let mut report = audit_chain(&paths, &problems, store);
    report.skipped = skipped;
    report
}
