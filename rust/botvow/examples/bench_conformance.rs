// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

use botvow::{check_mandate, verify_chain_head};
use serde::Deserialize;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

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

fn main() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance");
    let man: Manifest =
        serde_json::from_str(&fs::read_to_string(root.join("manifest.json")).unwrap()).unwrap();
    // Warmup pass, matching docs/BENCHMARKS.md.
    run_all(&root, &man);
    let started = Instant::now();
    let (passed, total) = run_all(&root, &man);
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    println!(
        "Rust conformance {passed}/{total}  total_elapsed_ms={elapsed_ms:.3}  mean_ms_per_vector={:.3}",
        elapsed_ms / total as f64
    );
    if passed != total {
        std::process::exit(1);
    }
}

fn run_all(root: &PathBuf, man: &Manifest) -> (usize, usize) {
    let mut passed = 0;
    for vec in &man.vectors {
        let files = vec
            .files
            .clone()
            .unwrap_or_else(|| vec.file.clone().map(|f| vec![f]).unwrap_or_default());
        let blobs: Vec<Vec<u8>> = files
            .iter()
            .map(|name| fs::read(root.join(name)).unwrap())
            .collect();
        let ok = if vec.category == "check-mandate" {
            let result = if blobs.len() > 1 {
                blobs[1].as_slice()
            } else {
                &[]
            };
            check_mandate(&blobs[0], result).unwrap().ok
        } else {
            let head = vec.head.clone().unwrap_or_default();
            verify_chain_head(&blobs[0], &head).unwrap().ok
        };
        let expect_pass = vec.expect == "pass";
        if ok == expect_pass {
            passed += 1;
        } else {
            eprintln!("mismatch {}", vec.id);
        }
    }
    (passed, man.vectors.len())
}
