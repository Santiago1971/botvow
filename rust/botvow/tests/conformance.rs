// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

use botvow::{check_mandate, verify_chain, verify_chain_head};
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
    python_contains: Option<String>,
    expect_revocation: Option<bool>,
    expect_coverage: Option<bool>,
    valid_through_seq: Option<i64>,
    as_of_ts: Option<String>,
    head_hash: Option<String>,
    expect_no_revocation: Option<bool>,
    files: Option<Vec<String>>,
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance")
}

#[test]
fn conformance_kit_38_vectors() {
    let raw = fs::read_to_string(root().join("manifest.json")).unwrap();
    let man: Manifest = serde_json::from_str(&raw).unwrap();
    assert_eq!(man.vectors.len(), 38);
    let mut verify_n = 0;
    let mut mandate_n = 0;
    for vec in &man.vectors {
        let (ok, errors) = run_vector(vec);
        let expect_pass = vec.expect == "pass";
        assert_eq!(
            ok, expect_pass,
            "{} outcome mismatch errors={errors:?}",
            vec.id
        );
        if !expect_pass {
            if let Some(needle) = &vec.python_contains {
                let joined = errors.join("\n");
                assert!(
                    joined.contains(needle),
                    "{} missing reason {needle:?} in {errors:?}",
                    vec.id
                );
            }
        }
        if vec.category == "verify" {
            verify_n += 1;
        } else if vec.category == "check-mandate" {
            mandate_n += 1;
        }
    }
    assert_eq!(verify_n, 28);
    assert_eq!(mandate_n, 10);
}

fn run_vector(vec: &Vector) -> (bool, Vec<String>) {
    let files = vec
        .files
        .clone()
        .unwrap_or_else(|| vec.file.clone().map(|f| vec![f]).unwrap_or_default());
    let blobs: Vec<Vec<u8>> = files
        .iter()
        .map(|name| fs::read(root().join(name)).unwrap())
        .collect();
    if vec.category == "check-mandate" {
        let result = if blobs.len() > 1 {
            blobs[1].as_slice()
        } else {
            &[]
        };
        let checked = check_mandate(&blobs[0], result).unwrap();
        return (checked.ok, checked.errors);
    }
    let head = vec.head.clone().unwrap_or_default();
    let verified = if head.is_empty() {
        verify_chain(&blobs[0]).unwrap()
    } else {
        verify_chain_head(&blobs[0], &head).unwrap()
    };
    if verified.ok && vec.expect_revocation.unwrap_or(false) {
        assert!(
            !verified.revocations.is_empty(),
            "{} expected revocation",
            vec.id
        );
    }
    if verified.ok && vec.expect_coverage.unwrap_or(false) {
        assert_eq!(verified.valid_through_seq, vec.valid_through_seq.unwrap());
        assert_eq!(verified.as_of_ts, vec.as_of_ts.clone().unwrap());
        assert_eq!(verified.head_hash, vec.head_hash.clone().unwrap());
        if vec.expect_no_revocation.unwrap_or(false) {
            assert!(verified.revocations.is_empty());
        }
    }
    (verified.ok, verified.errors)
}
