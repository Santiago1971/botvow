// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

use botvow::{
    load_trust_store, load_trust_store_json, receipt_trust_error, verify_with_trust_store,
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

#[derive(Deserialize)]
struct VectorFile {
    receipts: HashMap<String, Value>,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    receipt: String,
    trust_store: Value,
    expect: String,
    error: Option<String>,
}

#[test]
fn trust_store_vectors_parity() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/trust_store_vectors.json");
    let raw = fs::read_to_string(&path).unwrap();
    assert!(!raw.contains("privkey") && !raw.contains("pq_privkey"));
    let vectors: VectorFile = serde_json::from_str(&raw).unwrap();
    assert!(vectors.cases.len() >= 9);
    for case in vectors.cases {
        let receipt = vectors.receipts.get(&case.receipt).expect("receipt");
        let dir = tempfile::tempdir().unwrap();
        let store_path = dir.path().join("trust.json");
        fs::write(&store_path, serde_json::to_vec(&case.trust_store).unwrap()).unwrap();
        let store = load_trust_store(store_path.to_str().unwrap()).unwrap();
        let receipt_bytes = serde_json::to_vec(receipt).unwrap();
        let result = verify_with_trust_store(&receipt_bytes, &store).unwrap();
        if case.expect == "pass" {
            assert!(
                result.ok,
                "{} expected pass, errors {:?}",
                case.id, result.errors
            );
            continue;
        }
        assert!(!result.ok, "{} expected fail {:?}", case.id, case.error);
        let want = case.error.unwrap_or_default();
        let got = receipt_trust_error(&result.errors);
        assert_eq!(got, want, "{} errors {:?}", case.id, result.errors);
    }
}

#[test]
fn load_trust_store_json_matches_file_loader() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/trust_store_vectors.json");
    let raw = fs::read_to_string(&path).unwrap();
    let vectors: VectorFile = serde_json::from_str(&raw).unwrap();
    let case = &vectors.cases[0];
    let receipt = vectors.receipts.get(&case.receipt).expect("receipt");
    let store_bytes = serde_json::to_vec(&case.trust_store).unwrap();
    let store = load_trust_store_json(&store_bytes).unwrap();
    let receipt_bytes = serde_json::to_vec(receipt).unwrap();
    let result = verify_with_trust_store(&receipt_bytes, &store).unwrap();
    if case.expect == "pass" {
        assert!(
            result.ok,
            "json loader expected pass, errors {:?}",
            result.errors
        );
    } else {
        assert!(!result.ok, "json loader expected fail");
        assert_eq!(
            receipt_trust_error(&result.errors),
            case.error.clone().unwrap_or_default()
        );
    }
}

#[test]
fn unparseable_lifecycle_timestamp_fails_on_load() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bad.json");
    fs::write(
        &path,
        br#"{"trusted_keys":[{"fingerprint":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","revoked_at":"not-a-timestamp"}]}"#,
    )
    .unwrap();
    assert!(load_trust_store(path.to_str().unwrap()).is_err());
}
