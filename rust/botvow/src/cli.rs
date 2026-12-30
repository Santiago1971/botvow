// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

use crate::mandate::check_mandate;
use crate::trust::{load_trust_store, receipt_trust_error, TrustStore};
use crate::verify::{verify_chain_head, verify_with_options, VerifyOptions};
use serde_json::json;
use std::env;
use std::fs;
use std::path::Path;
use std::time::Instant;

pub fn run() -> i32 {
    let args: Vec<String> = env::args().skip(1).collect();
    run_with(&args)
}

pub fn run_with(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("usage: botvow-verify verify <file> [--trusted-keys <path>] [--json] [--head HEX]");
        eprintln!("       botvow-verify check-mandate <mandate.json> [result.json]");
        return 2;
    }
    match args[0].as_str() {
        "verify" => cmd_verify(&args[1..]),
        "check-mandate" => cmd_check_mandate(&args[1..]),
        "--help" | "-h" | "help" => {
            println!("usage: botvow-verify verify <file> [--trusted-keys <path>] [--json]");
            0
        }
        other => {
            eprintln!("unknown command {other:?}");
            2
        }
    }
}

fn cmd_check_mandate(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("usage: botvow-verify check-mandate <mandate.json> [result.json]");
        return 2;
    }
    let mandate = match fs::read(&args[0]) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let result = if args.len() > 1 {
        match fs::read(&args[1]) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("error: {e}");
                return 1;
            }
        }
    } else {
        Vec::new()
    };
    match check_mandate(&mandate, &result) {
        Ok(checked) => {
            if checked.ok {
                println!("MANDATE OK");
                0
            } else {
                println!("REJECTED");
                for err in checked.errors {
                    println!(" - {err}");
                }
                1
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn cmd_verify(args: &[String]) -> i32 {
    let mut json_out = false;
    let mut head = String::new();
    let mut trusted: Option<String> = None;
    let mut paths = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_out = true,
            "--head" => {
                if i + 1 >= args.len() {
                    eprintln!("usage: botvow-verify verify <file> [--head HEX]");
                    return 2;
                }
                head = args[i + 1].clone();
                i += 1;
            }
            "--trusted-keys" => {
                if i + 1 >= args.len() {
                    eprintln!("usage: --trusted-keys PATH");
                    return 2;
                }
                trusted = Some(args[i + 1].clone());
                i += 1;
            }
            flag if flag.starts_with('-') => {
                eprintln!("unknown flag {flag:?}");
                return 2;
            }
            path => paths.push(path.to_string()),
        }
        i += 1;
    }
    if paths.is_empty() {
        eprintln!("usage: botvow-verify verify <file> [--trusted-keys <path>] [--json]");
        return 2;
    }
    let store = match trusted {
        Some(path) => match load_trust_store(&path) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("{e}");
                return 1;
            }
        },
        None => None,
    };
    let batch = paths.len() > 1 || Path::new(&paths[0]).is_dir();
    if batch {
        if !head.is_empty() {
            eprintln!("error: --head applies to a single receipt file");
            return 1;
        }
        return cmd_verify_batch(&paths, json_out, store.as_ref());
    }
    cmd_verify_one(&paths[0], &head, json_out, store.as_ref())
}

fn cmd_verify_one(path: &str, head: &str, json_out: bool, store: Option<&TrustStore>) -> i32 {
    let data = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let result = match verify_with_options(
        &data,
        VerifyOptions {
            trust_store: store,
            expected_head: head.to_string(),
        },
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let trust_error = receipt_trust_error(&result.errors);
    if json_out {
        let mut payload = json!({
            "ok": result.ok,
            "errors": result.errors,
            "head": result.head,
            "head_hash": result.head_hash,
            "valid_through_seq": result.valid_through_seq,
            "as_of_ts": result.as_of_ts,
            "spec": result.spec,
        });
        if !trust_error.is_empty() {
            payload["error"] = json!(trust_error);
            payload["reason"] = json!(trust_error);
        }
        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
        return if result.ok { 0 } else { 1 };
    }
    if result.ok {
        println!("VERIFY OK");
        println!("head {}", result.head);
        if !result.as_of_ts.is_empty() {
            let short = if result.head.len() >= 12 {
                &result.head[..12]
            } else {
                &result.head
            };
            println!(
                "valid through seq {} (as of {}, head {short})",
                result.valid_through_seq, result.as_of_ts
            );
        }
        0
    } else {
        println!("REJECTED");
        if !trust_error.is_empty() {
            println!("{trust_error}");
        }
        for err in result.errors {
            println!(" - {err}");
        }
        1
    }
}

fn collect_json_files(path: &str, out: &mut Vec<String>) {
    let p = Path::new(path);
    if p.is_dir() {
        if let Ok(entries) = fs::read_dir(p) {
            let mut names: Vec<_> = entries.filter_map(|e| e.ok()).collect();
            names.sort_by_key(|e| e.path());
            for entry in names {
                collect_json_files(&entry.path().to_string_lossy(), out);
            }
        }
        return;
    }
    if path.ends_with(".json") {
        out.push(path.to_string());
    }
}

fn cmd_verify_batch(paths: &[String], json_out: bool, store: Option<&TrustStore>) -> i32 {
    let started = Instant::now();
    let mut files = Vec::new();
    for path in paths {
        collect_json_files(path, &mut files);
    }
    files.sort();
    files.dedup();
    let mut results = Vec::new();
    for file in &files {
        let data = match fs::read(file) {
            Ok(b) => b,
            Err(e) => {
                results.push(json!({
                    "file": file,
                    "ok": false,
                    "errors": [e.to_string()],
                }));
                continue;
            }
        };
        match verify_with_options(
            &data,
            VerifyOptions {
                trust_store: store,
                expected_head: String::new(),
            },
        ) {
            Ok(result) => {
                let trust_error = receipt_trust_error(&result.errors);
                let mut row = json!({
                    "file": file,
                    "ok": result.ok,
                    "errors": result.errors,
                    "head": result.head,
                    "spec": result.spec,
                });
                if !trust_error.is_empty() {
                    row["error"] = json!(trust_error);
                    row["reason"] = json!(trust_error);
                }
                results.push(row);
            }
            Err(e) => results.push(json!({
                "file": file,
                "ok": false,
                "errors": [e],
            })),
        }
    }
    let valid = results.iter().filter(|r| r["ok"] == true).count();
    let rejected = results.len() - valid;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    if json_out {
        let payload = json!({
            "total": results.len(),
            "valid": valid,
            "rejected": rejected,
            "elapsed_ms": (elapsed_ms * 1000.0).round() / 1000.0,
            "results": results,
        });
        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
    } else {
        println!(
            "BATCH {} files: {valid} valid, {rejected} rejected ({elapsed_ms:.3} ms)",
            results.len()
        );
        for row in &results {
            if row["ok"] == true {
                println!("VERIFY OK  {}", row["file"].as_str().unwrap_or(""));
            } else {
                println!("REJECTED   {}", row["file"].as_str().unwrap_or(""));
            }
        }
    }
    if results.is_empty() || rejected > 0 {
        1
    } else {
        0
    }
}

#[allow(dead_code)]
fn _keep_verify_chain_head(data: &[u8], head: &str) {
    let _ = verify_chain_head(data, head);
}
