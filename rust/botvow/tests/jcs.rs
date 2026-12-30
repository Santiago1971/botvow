// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

use botvow::{canonicalize_json, has_float, parse_json};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;

#[derive(Deserialize)]
struct Kit {
    valid: Vec<Vector>,
    reject: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    id: String,
    json: String,
    canonical: Option<String>,
    sha256: Option<String>,
    reason: Option<String>,
}

fn kit() -> Kit {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/jcs_vectors.json");
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn jcs_valid_vectors_match_canonical_bytes_and_sha256() {
    let kit = kit();
    assert!(kit.valid.len() >= 25, "expected 25 valid JCS vectors");
    for vec in kit.valid {
        let got =
            canonicalize_json(vec.json.as_bytes()).unwrap_or_else(|e| panic!("{}: {e}", vec.id));
        let want = vec.canonical.expect("canonical");
        assert_eq!(String::from_utf8(got.clone()).unwrap(), want, "{}", vec.id);
        let digest = hex::encode(Sha256::digest(&got));
        assert_eq!(digest, vec.sha256.expect("sha256"), "{}", vec.id);
    }
}

#[test]
fn jcs_reject_vectors() {
    let kit = kit();
    assert_eq!(kit.reject.len(), 7, "expected 7 invalid/non-JSON cases");
    for vec in kit.reject {
        let reason = vec.reason.unwrap_or_default();
        if reason == "nan" || reason == "infinity" {
            assert!(
                parse_json(vec.json.as_bytes()).is_err(),
                "{} should reject non-JSON",
                vec.id
            );
            continue;
        }
        let value = parse_json(vec.json.as_bytes()).unwrap_or_else(|e| panic!("{}: {e}", vec.id));
        assert!(has_float(&value), "{} expected float rejection", vec.id);
    }
}
