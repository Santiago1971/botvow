// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

use crate::chain::verify_chain_files_with_trust_store;
use crate::errors::format_error;
use crate::mandate::check_mandate;
use crate::sign::{
    create_sealed_receipt, generate_key_pair, load_key_file, payload_sha256_file, write_key_files,
    write_receipt, ReceiptOptions,
};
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

fn print_usage() {
    eprintln!("usage: botvow verify <file> [--trusted-keys <path>] [--json] [--head HEX]");
    eprintln!("       botvow chain <files_or_dirs...> [--json] [--trusted-keys PATH]");
    eprintln!("       botvow check-mandate <mandate.json> [result.json]");
    eprintln!("       botvow keygen --name NAME --out FILE [--pq]");
    eprintln!("       botvow create --key A.key.json --key B.key.json --payload-sha256 HEX --summary TEXT --out FILE [--spec botvow/0.1|botvow/0.3]");
}

pub fn run_with(args: &[String]) -> i32 {
    if args.is_empty() {
        print_usage();
        return 2;
    }
    match args[0].as_str() {
        "verify" => cmd_verify(&args[1..]),
        "chain" => cmd_chain(&args[1..]),
        "check-mandate" => cmd_check_mandate(&args[1..]),
        "keygen" => cmd_keygen(&args[1..]),
        "create" => cmd_create(&args[1..]),
        "--help" | "-h" | "help" => {
            print_usage();
            0
        }
        other => {
            eprintln!("unknown command {other:?}");
            2
        }
    }
}

fn cmd_check_mandate(args: &[String]) -> i32 {
    let mut json_out = false;
    let mut paths = Vec::new();
    for arg in args {
        if arg == "--json" {
            json_out = true;
            continue;
        }
        if arg.starts_with('-') {
            eprintln!("unknown flag {arg:?}");
            return 2;
        }
        paths.push(arg.clone());
    }
    if paths.is_empty() || paths.len() > 2 {
        eprintln!("usage: botvow-verify check-mandate <mandate.json> [result.json]");
        return 2;
    }
    let mandate = match fs::read(&paths[0]) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let result = if paths.len() > 1 {
        match fs::read(&paths[1]) {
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
            if json_out {
                let payload = json!({
                    "ok": checked.ok,
                    "errors": checked.errors,
                    "code": if checked.ok { serde_json::Value::Null } else { json!(checked.code) },
                    "codes": if checked.ok { json!([]) } else { json!(checked.codes) },
                });
                println!("{}", serde_json::to_string_pretty(&payload).unwrap());
                return if checked.ok { 0 } else { 1 };
            }
            if checked.ok {
                println!("MANDATE OK");
                0
            } else {
                println!("REJECTED");
                for err in checked.errors {
                    println!(" - {}", format_error(&err));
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
            "code": if result.ok { serde_json::Value::Null } else { json!(result.code) },
            "codes": if result.ok { json!([]) } else { json!(result.codes) },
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
            println!(" - {}", format_error(&err));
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
                    "code": if result.ok { serde_json::Value::Null } else { json!(result.code) },
                    "codes": if result.ok { json!([]) } else { json!(result.codes) },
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

fn cmd_chain(args: &[String]) -> i32 {
    let mut json_out = false;
    let mut trusted: Option<String> = None;
    let mut paths = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_out = true,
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
        eprintln!("error: chain needs a receipt file, a list of files, or a directory");
        return 1;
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
    let report = verify_chain_files_with_trust_store(&paths, store.as_ref());
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        return if report.ok { 0 } else { 1 };
    }
    for path in &report.skipped {
        eprintln!("skipped {path} (not a BotVow receipt)");
    }
    println!("{}", report.status);
    println!("receipts {}", report.count);
    if !report.formats.is_empty() {
        println!("formats {}", report.formats.join(", "));
    }
    for head in &report.roots {
        println!("root {head}");
    }
    for head in &report.heads {
        println!("head {head}");
    }
    for row in &report.receipts {
        let link = row.previous_head.as_deref().unwrap_or("-");
        println!(
            "  {}  {}  entries={}  head={}  previous_head={link}",
            row.file, row.spec, row.entries, row.head
        );
    }
    for err in &report.errors {
        println!(" - {}", format_error(err));
    }
    if !report.ok && !report.error.is_empty() {
        println!("{}", report.error);
    }
    if report.ok {
        0
    } else {
        1
    }
}

fn cmd_keygen(args: &[String]) -> i32 {
    let mut name = String::new();
    let mut out = String::new();
    let mut pq = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--name" => {
                if i + 1 >= args.len() {
                    eprintln!("usage: botvow keygen --name NAME --out FILE [--pq]");
                    return 2;
                }
                name = args[i + 1].clone();
                i += 1;
            }
            "--out" => {
                if i + 1 >= args.len() {
                    eprintln!("usage: botvow keygen --name NAME --out FILE [--pq]");
                    return 2;
                }
                out = args[i + 1].clone();
                i += 1;
            }
            "--pq" => pq = true,
            flag => {
                eprintln!("unknown flag {flag:?}");
                return 2;
            }
        }
        i += 1;
    }
    if name.is_empty() || out.is_empty() {
        eprintln!("usage: botvow keygen --name NAME --out FILE [--pq]");
        return 2;
    }
    let key = match generate_key_pair(&name, pq) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    match write_key_files(&key, &out) {
        Ok(pub_path) => {
            println!("wrote {out}");
            println!("public {pub_path}");
            println!("kid {}", key.kid);
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn cmd_create(args: &[String]) -> i32 {
    let mut keys = Vec::new();
    let mut payload = String::new();
    let mut payload_file = String::new();
    let mut summary = String::new();
    let mut out = String::new();
    let mut spec = String::new();
    let mut purpose = "delivery".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--key" => {
                if i + 1 >= args.len() {
                    return 2;
                }
                keys.push(args[i + 1].clone());
                i += 1;
            }
            "--payload-sha256" => {
                if i + 1 >= args.len() {
                    return 2;
                }
                payload = args[i + 1].clone();
                i += 1;
            }
            "--payload" => {
                if i + 1 >= args.len() {
                    return 2;
                }
                payload_file = args[i + 1].clone();
                i += 1;
            }
            "--summary" => {
                if i + 1 >= args.len() {
                    return 2;
                }
                summary = args[i + 1].clone();
                i += 1;
            }
            "--out" => {
                if i + 1 >= args.len() {
                    return 2;
                }
                out = args[i + 1].clone();
                i += 1;
            }
            "--spec" => {
                if i + 1 >= args.len() {
                    return 2;
                }
                spec = args[i + 1].clone();
                i += 1;
            }
            "--purpose" => {
                if i + 1 >= args.len() {
                    return 2;
                }
                purpose = args[i + 1].clone();
                i += 1;
            }
            flag => {
                eprintln!("unknown flag {flag:?}");
                return 2;
            }
        }
        i += 1;
    }
    if keys.len() < 2
        || summary.is_empty()
        || out.is_empty()
        || (payload.is_empty() && payload_file.is_empty())
    {
        eprintln!("usage: botvow create --key A.key.json --key B.key.json --payload-sha256 HEX --summary TEXT --out FILE [--spec botvow/0.1|botvow/0.3]");
        return 2;
    }
    if payload.is_empty() {
        match payload_sha256_file(&payload_file) {
            Ok(hex) => payload = hex,
            Err(e) => {
                eprintln!("error: {e}");
                return 1;
            }
        }
    }
    let mut parties = Vec::new();
    for path in &keys {
        match load_key_file(path, true) {
            Ok(k) => parties.push(k),
            Err(e) => {
                eprintln!("error: {e}");
                return 1;
            }
        }
    }
    let receipt = match create_sealed_receipt(
        &parties,
        &ReceiptOptions {
            payload_sha256: payload,
            summary,
            purpose,
            spec,
            timestamp: String::new(),
        },
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    if let Err(e) = write_receipt(&out, &receipt) {
        eprintln!("error: {e}");
        return 1;
    }
    println!("receipt written to {out} ({} entries).", receipt.len());
    println!("VERIFY OK");
    if let Some(head) = receipt
        .last()
        .and_then(|e| e.get("entry_hash"))
        .and_then(|v| v.as_str())
    {
        println!("head {head}");
    }
    0
}

#[allow(dead_code)]
fn _keep_verify_chain_head(data: &[u8], head: &str) {
    let _ = verify_chain_head(data, head);
}
