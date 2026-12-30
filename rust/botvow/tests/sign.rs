// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

use botvow::{
    create_sealed_receipt, generate_key_pair, load_key_file, verify_chain, write_key_files,
    write_receipt, ReceiptOptions,
};
use std::fs;

fn opts(spec: &str, summary: &str) -> ReceiptOptions {
    ReceiptOptions {
        payload_sha256: "ab".repeat(32),
        summary: summary.to_string(),
        purpose: "delivery".into(),
        spec: spec.to_string(),
        timestamp: "2026-12-30T00:00:00Z".into(),
    }
}

#[test]
fn native_v01_and_v03_sign_and_verify() {
    let a01 = generate_key_pair("Rust Demo Bot A (fictional)", false).unwrap();
    let b01 = generate_key_pair("Rust Demo Bot B (fictional)", false).unwrap();
    let receipt01 = create_sealed_receipt(
        &[a01, b01],
        &opts(
            "botvow/0.1",
            "Rust Demo Bot A delivered a fictional payload to Rust Demo Bot B.",
        ),
    )
    .unwrap();
    let raw01 = serde_json::to_vec(&receipt01).unwrap();
    let got01 = verify_chain(&raw01).unwrap();
    assert!(got01.ok, "botvow/0.1 receipt rejected: {:?}", got01.errors);
    assert_eq!(receipt01[0]["spec"], "botvow/0.1");

    let a03 = generate_key_pair("Rust Hybrid Bot A (fictional)", true).unwrap();
    let b03 = generate_key_pair("Rust Hybrid Bot B (fictional)", true).unwrap();
    let receipt03 = create_sealed_receipt(
        &[a03, b03],
        &opts(
            "botvow/0.3",
            "Rust Hybrid Bot A delivered a fictional payload to Rust Hybrid Bot B.",
        ),
    )
    .unwrap();
    let raw03 = serde_json::to_vec(&receipt03).unwrap();
    let got03 = verify_chain(&raw03).unwrap();
    assert!(got03.ok, "botvow/0.3 receipt rejected: {:?}", got03.errors);
    assert_eq!(receipt03[0]["spec"], "botvow/0.3");

    let mut tampered = receipt03.clone();
    let summary = tampered[2]["content"]["summary"]
        .as_str()
        .unwrap()
        .to_string();
    let last = summary.chars().last().unwrap();
    let flipped = if last == 'X' { 'Y' } else { 'X' };
    tampered[2]["content"]["summary"] =
        serde_json::json!(format!("{}{flipped}", &summary[..summary.len() - 1]));
    let bad = verify_chain(&serde_json::to_vec(&tampered).unwrap()).unwrap();
    assert!(!bad.ok, "tampered botvow/0.3 receipt verified");
}

#[test]
fn key_files_round_trip_without_receipt_private_fields() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("party.key.json");
    let key = generate_key_pair("Rust Keyfile Bot (fictional)", true).unwrap();
    write_key_files(&key, path.to_str().unwrap()).unwrap();
    let loaded = load_key_file(path.to_str().unwrap(), true).unwrap();
    assert_eq!(loaded.kid, key.kid);
    let receipt = create_sealed_receipt(
        &[
            loaded,
            generate_key_pair("Rust Keyfile Peer (fictional)", true).unwrap(),
        ],
        &opts("botvow/0.3", "Rust key-file round trip."),
    )
    .unwrap();
    let out = dir.path().join("receipt.json");
    write_receipt(out.to_str().unwrap(), &receipt).unwrap();
    let blob = fs::read_to_string(&out).unwrap();
    assert!(!blob.contains("privkey"));
    assert!(!blob.contains("pq_privkey"));
    let verified = verify_chain(blob.as_bytes()).unwrap();
    assert!(verified.ok, "{:?}", verified.errors);
}
