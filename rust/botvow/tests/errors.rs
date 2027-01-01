// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

use botvow::{
    check_mandate, classify, error_codes, format_error, primary_code, verify_chain,
    verify_chain_head,
};
use serde::Deserialize;
use std::fs;
use std::path::PathBuf;

#[derive(Deserialize)]
struct Manifest {
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    id: String,
    file: Option<String>,
    category: String,
    expect: String,
    head: Option<String>,
    files: Option<Vec<String>>,
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance")
}

#[test]
fn classify_sample_reasons() {
    let samples = [
        (
            "entry 2 (agreement): prev_hash does not match hash of entry 1 (broken chain)",
            "BV-CHAIN-HASH",
        ),
        (
            "entry 2 (agreement): entry_hash does not match content (entry was modified)",
            "BV-ENTRY-HASH",
        ),
        (
            "amount_minor 6000 is greater than max_amount_minor 5000",
            "BV-MANDATE-OVER-LIMIT",
        ),
        ("malformed JSON", "BV-JSON"),
        ("empty log", "BV-EMPTY"),
        ("receipt 1: empty log", "BV-EMPTY"),
        ("untrusted_key", "BV-TRUST-UNKNOWN-KEY"),
    ];
    for (reason, code) in samples {
        assert_eq!(classify(reason), code, "{reason}");
        let line = format_error(reason);
        assert!(line.contains(reason), "{line}");
        assert!(line.contains(&format!("[{code}]")), "{line}");
        assert!(line.contains("Hint:"), "{line}");
        assert!(
            line.contains("https://github.com/Santiago1971/botvow/blob/main/docs/errors.md#"),
            "{line}"
        );
    }
    assert!(error_codes().iter().any(|code| code == "BV-CHAIN-HASH"));
}

#[test]
fn rejected_vectors_have_primary_codes() {
    let raw = fs::read_to_string(root().join("manifest.json")).unwrap();
    let man: Manifest = serde_json::from_str(&raw).unwrap();
    assert_eq!(man.vectors.len(), 38);
    let mut rejected = 0;
    for vec in &man.vectors {
        let files = vec
            .files
            .clone()
            .unwrap_or_else(|| vec.file.clone().map(|f| vec![f]).unwrap_or_default());
        let blobs: Vec<Vec<u8>> = files
            .iter()
            .map(|name| fs::read(root().join(name)).unwrap())
            .collect();
        let (ok, errors) = if vec.category == "check-mandate" {
            let result = if blobs.len() > 1 {
                blobs[1].as_slice()
            } else {
                &[]
            };
            let checked = check_mandate(&blobs[0], result).unwrap();
            (checked.ok, checked.errors)
        } else {
            let head = vec.head.clone().unwrap_or_default();
            let verified = if head.is_empty() {
                verify_chain(&blobs[0]).unwrap()
            } else {
                verify_chain_head(&blobs[0], &head).unwrap()
            };
            (verified.ok, verified.errors)
        };
        let expect_pass = vec.expect == "pass";
        assert_eq!(ok, expect_pass, "{} outcome mismatch {errors:?}", vec.id);
        if expect_pass {
            continue;
        }
        rejected += 1;
        let code = primary_code(&errors);
        assert!(
            !code.is_empty() && code != "BV-REJECTED",
            "{} primary code {code:?} {errors:?}",
            vec.id
        );
        assert!(format_error(&errors[0]).contains(&errors[0]));
    }
    assert!(rejected >= 20);
}
