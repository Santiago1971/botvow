// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

use botvow::{
    create_sealed_receipt, generate_key_pair, load_trust_store, verify_chain_files,
    verify_chain_files_with_trust_store, write_receipt, ReceiptOptions,
};
use serde_json::json;
use std::fs;
use std::path::PathBuf;

fn opts(summary: &str, ts: &str) -> ReceiptOptions {
    ReceiptOptions {
        payload_sha256: "cd".repeat(32),
        summary: summary.to_string(),
        purpose: "delivery".into(),
        spec: "botvow/0.1".into(),
        timestamp: ts.to_string(),
    }
}

#[test]
fn audit_single_valid_receipt() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/bot2bot-log.json");
    let report = verify_chain_files(&[path.to_string_lossy().to_string()]);
    assert!(report.ok, "expected CHAIN OK: {:?}", report.errors);
    assert_eq!(report.count, 1);
}

#[test]
fn audit_missing_link_and_tamper() {
    let dir = tempfile::tempdir().unwrap();
    let a = generate_key_pair("Chain Bot A (fictional)", false).unwrap();
    let b = generate_key_pair("Chain Bot B (fictional)", false).unwrap();
    let first = create_sealed_receipt(
        &[a.clone(), b.clone()],
        &opts("First fictional delivery.", "2026-12-30T00:00:00Z"),
    )
    .unwrap();
    let head = first.last().unwrap()["entry_hash"]
        .as_str()
        .unwrap()
        .to_string();
    let second = create_sealed_receipt(
        &[a, b],
        &opts(
            &format!("Second fictional delivery. previous head {head}."),
            "2026-12-30T00:01:00Z",
        ),
    )
    .unwrap();
    let p1 = dir.path().join("one.json");
    let p2 = dir.path().join("two.json");
    write_receipt(p1.to_str().unwrap(), &first).unwrap();
    write_receipt(p2.to_str().unwrap(), &second).unwrap();
    let ok = verify_chain_files(&[
        p1.to_string_lossy().to_string(),
        p2.to_string_lossy().to_string(),
    ]);
    assert!(ok.ok, "linked chain failed: {:?}", ok.errors);

    let missing = verify_chain_files(&[p2.to_string_lossy().to_string()]);
    assert!(!missing.ok, "missing parent should fail");

    let mut tampered = second.clone();
    tampered[2]["content"]["summary"] = json!("tampered");
    write_receipt(p2.to_str().unwrap(), &tampered).unwrap();
    let bad = verify_chain_files(&[
        p1.to_string_lossy().to_string(),
        p2.to_string_lossy().to_string(),
    ]);
    assert!(!bad.ok, "tampered receipt should fail chain audit");
}

#[test]
fn audit_duplicate_fork_and_trust_store() {
    let dir = tempfile::tempdir().unwrap();
    let a = generate_key_pair("Audit Bot A (fictional)", false).unwrap();
    let b = generate_key_pair("Audit Bot B (fictional)", false).unwrap();
    let receipt = create_sealed_receipt(
        &[a.clone(), b.clone()],
        &opts("Audit fictional delivery.", "2026-12-30T00:00:00Z"),
    )
    .unwrap();
    let p1 = dir.path().join("one.json");
    let p2 = dir.path().join("copy.json");
    write_receipt(p1.to_str().unwrap(), &receipt).unwrap();
    write_receipt(p2.to_str().unwrap(), &receipt).unwrap();
    let dup = verify_chain_files(&[
        p1.to_string_lossy().to_string(),
        p2.to_string_lossy().to_string(),
    ]);
    assert!(!dup.ok);
    assert!(
        dup.errors
            .iter()
            .any(|e| e.contains("duplicate receipt head")),
        "{:?}",
        dup.errors
    );

    let store_path = dir.path().join("trust.json");
    let genesis = &receipt[0]["content"]["parties"];
    fs::write(
        &store_path,
        serde_json::to_vec(&json!({"trusted_keys": genesis})).unwrap(),
    )
    .unwrap();
    let store = load_trust_store(store_path.to_str().unwrap()).unwrap();
    let trusted =
        verify_chain_files_with_trust_store(&[p1.to_string_lossy().to_string()], Some(&store));
    assert!(trusted.ok, "{:?}", trusted.errors);

    let other = dir.path().join("other.json");
    fs::write(
        &other,
        br#"{"trusted_keys":["sha256:0000000000000000000000000000000000000000000000000000000000000000"]}"#,
    )
    .unwrap();
    let untrusted_store = load_trust_store(other.to_str().unwrap()).unwrap();
    let untrusted = verify_chain_files_with_trust_store(
        &[p1.to_string_lossy().to_string()],
        Some(&untrusted_store),
    );
    assert!(!untrusted.ok);
    assert_eq!(untrusted.error, "untrusted_key");
}
