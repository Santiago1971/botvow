// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust key generation and receipt signing for botvow/0.1 (Ed25519)
//! and botvow/0.3 (Ed25519 + ML-DSA-87). Private seeds stay in the key
//! file or this process. They are never written into a receipt.

use crate::jcs::canon;
use crate::json::{as_obj, body_of, parse_json};
use crate::trust::public_key_fingerprint;
use crate::verify::{b64u, entry_hash_of, kid_of, kid_v2, sha256_hex, ub64u, verify_chain};
use ed25519_dalek::{Signer, SigningKey};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen, SerDes, Signer as PqSigner};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use time::OffsetDateTime;

const SPEC_V1: &str = "botvow/0.1";
const SPEC_V3: &str = "botvow/0.3";
const PQ_ALG: &str = "ML-DSA-87";
const GENESIS_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const ED25519_PUB_LEN: usize = 32;
const ED25519_SEED_LEN: usize = 32;
const MLDSA87_PUB_LEN: usize = 2592;
const MLDSA87_SEED_LEN: usize = 32;
const PQ_CONTEXT_V3: &[u8] = b"botvow/0.3";

/// Local BotVow signing identity. Private seeds are omitted from receipts.
#[derive(Clone, Debug)]
pub struct KeyPair {
    pub spec: String,
    pub kid: String,
    pub name: String,
    pub kind: String,
    pub platform: String,
    pub agent_card: Option<String>,
    pub pubkey: String,
    pub pq_alg: Option<String>,
    pub pq_pubkey: Option<String>,
    pub privkey: Option<String>,
    pub pq_privkey: Option<String>,
    ed_seed: Vec<u8>,
    pq_seed: Vec<u8>,
    ed_pub: Vec<u8>,
    pq_pub: Vec<u8>,
    hybrid: bool,
}

/// Options for [`create_sealed_receipt`].
#[derive(Clone, Debug, Default)]
pub struct ReceiptOptions {
    pub payload_sha256: String,
    pub summary: String,
    pub purpose: String,
    pub spec: String,
    pub timestamp: String,
}

fn utc_now() -> String {
    let now = OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    getrandom::getrandom(buf).map_err(|e| format!("CSPRNG failed: {e}"))
}

fn equal_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut v = 0u8;
    for i in 0..a.len() {
        v |= a[i] ^ b[i];
    }
    v == 0
}

fn mldsa87_from_seed(seed: &[u8]) -> Result<(Vec<u8>, ml_dsa_87::PrivateKey), String> {
    if seed.len() != MLDSA87_SEED_LEN {
        return Err("invalid ML-DSA-87 seed".into());
    }
    let xi: [u8; 32] = seed.try_into().unwrap();
    let (pk, sk) = ml_dsa_87::KG::keygen_from_seed(&xi);
    Ok((pk.clone().into_bytes().to_vec(), sk))
}

fn fill_key_material(k: &mut KeyPair) -> Result<(), String> {
    if k.pubkey.is_empty() || k.kid.is_empty() || k.name.is_empty() {
        return Err("key file needs kid, name and pubkey".into());
    }
    let ed_pub = ub64u(&k.pubkey).map_err(|_| "invalid Ed25519 public key".to_string())?;
    if ed_pub.len() != ED25519_PUB_LEN {
        return Err("invalid Ed25519 public key".into());
    }
    k.ed_pub = ed_pub.clone();
    let pq_pub_s = k.pq_pubkey.clone().unwrap_or_default();
    let pq_priv_s = k.pq_privkey.clone().unwrap_or_default();
    if !pq_pub_s.is_empty() || !pq_priv_s.is_empty() {
        if let Some(alg) = &k.pq_alg {
            if !alg.is_empty() && alg != PQ_ALG {
                return Err(format!("pq_alg must be {PQ_ALG}"));
            }
        }
        let pq_pub = ub64u(&pq_pub_s).map_err(|_| "invalid ML-DSA-87 public key".to_string())?;
        if pq_pub.len() != MLDSA87_PUB_LEN {
            return Err("invalid ML-DSA-87 public key".into());
        }
        if k.kid != kid_v2(&ed_pub, &pq_pub) {
            return Err("kid does not match the two public keys".into());
        }
        k.pq_pub = pq_pub;
        k.hybrid = true;
        k.pq_alg = Some(PQ_ALG.to_string());
    } else if k.kid != kid_of(&ed_pub) {
        return Err("kid does not match the public key".into());
    }
    if let Some(priv_s) = &k.privkey {
        if !priv_s.is_empty() {
            let seed = ub64u(priv_s).map_err(|_| "invalid Ed25519 private seed".to_string())?;
            if seed.len() != ED25519_SEED_LEN {
                return Err("invalid Ed25519 private seed".into());
            }
            let sk = SigningKey::from_bytes(seed.as_slice().try_into().unwrap());
            if !equal_bytes(sk.verifying_key().as_bytes(), &ed_pub) {
                return Err("kid or pubkey does not match the private key".into());
            }
            k.ed_seed = seed;
        }
    }
    if !pq_priv_s.is_empty() {
        let seed = ub64u(&pq_priv_s).map_err(|_| "invalid ML-DSA-87 seed".to_string())?;
        if seed.len() != MLDSA87_SEED_LEN {
            return Err("invalid ML-DSA-87 seed".into());
        }
        let (derived, _) = mldsa87_from_seed(&seed)?;
        if !equal_bytes(&derived, &k.pq_pub) {
            return Err("pq_pubkey does not match pq_privkey".into());
        }
        k.pq_seed = seed;
    }
    if k.kind.is_empty() {
        k.kind = "bot".into();
    }
    if k.platform.is_empty() {
        k.platform = "bot".into();
    }
    Ok(())
}

fn new_key_pair(name: &str, kind: &str, platform: &str, hybrid: bool) -> Result<KeyPair, String> {
    if name.is_empty() {
        return Err("name is required".into());
    }
    let kind = if kind.is_empty() { "bot" } else { kind };
    let platform = if platform.is_empty() { "bot" } else { platform };
    let mut ed_seed = [0u8; 32];
    fill_random(&mut ed_seed)?;
    let sk = SigningKey::from_bytes(&ed_seed);
    let ed_pub = sk.verifying_key().as_bytes().to_vec();
    let mut k = KeyPair {
        spec: "botvow/0.1-key".into(),
        kid: kid_of(&ed_pub),
        name: name.to_string(),
        kind: kind.to_string(),
        platform: platform.to_string(),
        agent_card: None,
        pubkey: b64u(&ed_pub),
        pq_alg: None,
        pq_pubkey: None,
        privkey: Some(b64u(&ed_seed)),
        pq_privkey: None,
        ed_seed: ed_seed.to_vec(),
        pq_seed: Vec::new(),
        ed_pub,
        pq_pub: Vec::new(),
        hybrid: false,
    };
    if !hybrid {
        return Ok(k);
    }
    let mut pq_seed = [0u8; 32];
    fill_random(&mut pq_seed)?;
    let (pq_pub, _) = mldsa87_from_seed(&pq_seed)?;
    k.spec = "botvow/0.2-key".into();
    k.pq_alg = Some(PQ_ALG.into());
    k.pq_pubkey = Some(b64u(&pq_pub));
    k.pq_privkey = Some(b64u(&pq_seed));
    k.kid = kid_v2(&k.ed_pub, &pq_pub);
    k.pq_seed = pq_seed.to_vec();
    k.pq_pub = pq_pub;
    k.hybrid = true;
    Ok(k)
}

/// Generate a signing identity. `pq=true` selects hybrid Ed25519 + ML-DSA-87.
pub fn generate_key_pair(name: &str, pq: bool) -> Result<KeyPair, String> {
    new_key_pair(name, "bot", "bot", pq)
}

fn json_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

/// Load a `.key.json` or `.pub.json` party file.
pub fn load_key_file(path: &str, need_private: bool) -> Result<KeyPair, String> {
    let raw = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let v = parse_json(&raw).map_err(|e| format!("{path}: {e}"))?;
    let obj = v
        .as_object()
        .ok_or_else(|| format!("{path}: key file must be a JSON object"))?;
    let mut k = KeyPair {
        spec: json_str(&v, "spec").unwrap_or("").to_string(),
        kid: json_str(&v, "kid").unwrap_or("").to_string(),
        name: json_str(&v, "name").unwrap_or("").to_string(),
        kind: json_str(&v, "kind").unwrap_or("").to_string(),
        platform: json_str(&v, "platform").unwrap_or("").to_string(),
        agent_card: json_str(&v, "agent_card").map(|s| s.to_string()),
        pubkey: json_str(&v, "pubkey")
            .or_else(|| json_str(&v, "ed25519_public_key"))
            .unwrap_or("")
            .to_string(),
        pq_alg: json_str(&v, "pq_alg").map(|s| s.to_string()),
        pq_pubkey: json_str(&v, "pq_pubkey")
            .or_else(|| json_str(&v, "mldsa87_public_key"))
            .map(|s| s.to_string()),
        privkey: json_str(&v, "privkey").map(|s| s.to_string()),
        pq_privkey: json_str(&v, "pq_privkey").map(|s| s.to_string()),
        ed_seed: Vec::new(),
        pq_seed: Vec::new(),
        ed_pub: Vec::new(),
        pq_pub: Vec::new(),
        hybrid: false,
    };
    let _ = obj;
    fill_key_material(&mut k).map_err(|e| format!("{path}: {e}"))?;
    if need_private {
        if k.ed_seed.is_empty() {
            return Err(format!("{path}: this file has no private key"));
        }
        if k.hybrid && k.pq_seed.is_empty() {
            return Err(format!(
                "{path}: a hybrid key file needs both privkey and pq_privkey"
            ));
        }
    }
    Ok(k)
}

fn write_json_file(path: &str, obj: &Value, mode: u32) -> Result<(), String> {
    if let Some(dir) = Path::new(path).parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
    }
    let mut raw = serde_json::to_vec_pretty(obj).map_err(|e| e.to_string())?;
    raw.push(b'\n');
    let tmp = format!("{path}.tmp");
    fs::write(&tmp, &raw).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

fn public_party_value(k: &KeyPair) -> Value {
    let mut party = Map::new();
    party.insert("kid".into(), json!(k.kid));
    party.insert("name".into(), json!(k.name));
    party.insert("pubkey".into(), json!(k.pubkey));
    if !k.kind.is_empty() {
        party.insert("kind".into(), json!(k.kind));
    }
    if !k.platform.is_empty() {
        party.insert("platform".into(), json!(k.platform));
    }
    if let Some(card) = &k.agent_card {
        if !card.is_empty() {
            party.insert("agent_card".into(), json!(card));
        }
    }
    if k.hybrid {
        party.insert("pq_alg".into(), json!(PQ_ALG));
        party.insert(
            "pq_pubkey".into(),
            json!(k.pq_pubkey.clone().unwrap_or_default()),
        );
    }
    Value::Object(party)
}

/// Write the private `.key.json` (mode 600) and a matching `.pub.json`.
pub fn write_key_files(k: &KeyPair, key_path: &str) -> Result<String, String> {
    let mut priv_doc = Map::new();
    priv_doc.insert("spec".into(), json!(k.spec));
    priv_doc.insert("kid".into(), json!(k.kid));
    priv_doc.insert("name".into(), json!(k.name));
    priv_doc.insert("kind".into(), json!(k.kind));
    priv_doc.insert("platform".into(), json!(k.platform));
    if let Some(card) = &k.agent_card {
        priv_doc.insert("agent_card".into(), json!(card));
    }
    priv_doc.insert("pubkey".into(), json!(k.pubkey));
    if k.hybrid {
        priv_doc.insert("pq_alg".into(), json!(PQ_ALG));
        priv_doc.insert(
            "pq_pubkey".into(),
            json!(k.pq_pubkey.clone().unwrap_or_default()),
        );
    }
    if let Some(privkey) = &k.privkey {
        priv_doc.insert("privkey".into(), json!(privkey));
    }
    if k.hybrid {
        if let Some(pq_priv) = &k.pq_privkey {
            priv_doc.insert("pq_privkey".into(), json!(pq_priv));
        }
    }
    write_json_file(key_path, &Value::Object(priv_doc), 0o600)?;

    let pub_path = if let Some(stripped) = key_path.strip_suffix(".key.json") {
        format!("{stripped}.pub.json")
    } else {
        format!("{key_path}.pub.json")
    };
    let mut pub_doc = public_party_value(k);
    if let Some(map) = pub_doc.as_object_mut() {
        map.insert(
            "spec".into(),
            json!(if k.hybrid {
                "botvow/0.2-pub"
            } else {
                "botvow/0.1-pub"
            }),
        );
        let pq = if k.hybrid { k.pq_pub.as_slice() } else { &[] };
        if let Ok(fp) = public_key_fingerprint(&k.ed_pub, pq) {
            map.insert("fingerprint".into(), json!(fp));
        }
        map.insert("ed25519_public_key".into(), json!(k.pubkey));
        if k.hybrid {
            map.insert(
                "mldsa87_public_key".into(),
                json!(k.pq_pubkey.clone().unwrap_or_default()),
            );
        }
    }
    write_json_file(&pub_path, &pub_doc, 0o644)?;
    Ok(pub_path)
}

fn choose_spec(parties: &[KeyPair], spec_name: &str) -> Result<String, String> {
    let hybrid = parties.iter().filter(|p| p.hybrid).count();
    if hybrid != 0 && hybrid != parties.len() {
        return Err("cannot mix botvow/0.1 (Ed25519 only) and hybrid keys in one receipt".into());
    }
    let spec = if spec_name.is_empty() {
        if hybrid == parties.len() {
            SPEC_V3.to_string()
        } else {
            SPEC_V1.to_string()
        }
    } else {
        spec_name.to_string()
    };
    if spec == SPEC_V3 && hybrid != parties.len() {
        return Err("botvow/0.3 needs hybrid keys (Ed25519 and ML-DSA-87) for every party".into());
    }
    if spec == SPEC_V1 && hybrid != 0 {
        return Err("botvow/0.1 receipts use Ed25519-only keys".into());
    }
    if spec != SPEC_V1 && spec != SPEC_V3 {
        return Err("Rust signer writes botvow/0.1 or botvow/0.3".into());
    }
    Ok(spec)
}

fn chain_id_for(parties: &[KeyPair], purpose: &str) -> String {
    let mut blob = Vec::new();
    for p in parties {
        blob.extend_from_slice(&p.ed_pub);
    }
    blob.extend_from_slice(purpose.as_bytes());
    format!("bv-{}", &sha256_hex(&blob)[..12])
}

fn sign_entry(entry: &mut Map<String, Value>, k: &KeyPair) -> Result<(), String> {
    if k.ed_seed.is_empty() {
        return Err(format!("missing private key for {}", k.kid));
    }
    let msg = canon(&body_of(entry));
    let seed: [u8; 32] = k
        .ed_seed
        .as_slice()
        .try_into()
        .map_err(|_| "invalid Ed25519 private seed".to_string())?;
    let sk = SigningKey::from_bytes(&seed);
    let ed_sig = sk.sign(&msg);
    let mut sigs = entry
        .get("signatures")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    sigs.push(json!({"kid": k.kid, "alg": "Ed25519", "sig": b64u(&ed_sig.to_bytes())}));
    if k.hybrid {
        if k.pq_seed.is_empty() {
            return Err(format!("missing ML-DSA-87 seed for {}", k.kid));
        }
        let spec = entry.get("spec").and_then(Value::as_str).unwrap_or("");
        let ctx = if spec == SPEC_V3 {
            PQ_CONTEXT_V3
        } else {
            b"botvow/0.2".as_slice()
        };
        let (_, pq_sk) = mldsa87_from_seed(&k.pq_seed)?;
        let mut rnd = [0u8; 32];
        fill_random(&mut rnd)?;
        let pq_sig = pq_sk
            .try_sign_with_seed(&rnd, &msg, ctx)
            .map_err(|e| format!("ML-DSA-87 sign failed: {e}"))?;
        sigs.push(json!({"kid": k.kid, "alg": PQ_ALG, "sig": b64u(&pq_sig)}));
    }
    entry.insert("signatures".into(), Value::Array(sigs));
    Ok(())
}

fn make_entry(
    chain: &str,
    seq: i64,
    prev: &str,
    ts: &str,
    etype: &str,
    author: &str,
    content: Value,
    signers: &[&KeyPair],
    spec: &str,
) -> Result<Value, String> {
    let mut entry = Map::new();
    entry.insert("spec".into(), json!(spec));
    entry.insert("chain_id".into(), json!(chain));
    entry.insert("seq".into(), json!(seq));
    entry.insert("prev_hash".into(), json!(prev));
    entry.insert("ts".into(), json!(ts));
    entry.insert("type".into(), json!(etype));
    entry.insert("author".into(), json!(author));
    entry.insert("content".into(), content);
    for signer in signers {
        sign_entry(&mut entry, signer)?;
    }
    let hash = entry_hash_of(&entry);
    entry.insert("entry_hash".into(), json!(hash));
    Ok(Value::Object(entry))
}

fn summary_content(text: &str, payload: &str) -> Value {
    json!({
        "summary": text,
        "summary_sha256": sha256_hex(text.as_bytes()),
        "consent_to_publish_summary": true,
        "payload_sha256": payload,
    })
}

fn hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Create a complete two-party sealed receipt. Every private key must be present.
pub fn create_sealed_receipt(
    parties: &[KeyPair],
    opt: &ReceiptOptions,
) -> Result<Vec<Value>, String> {
    if parties.len() < 2 {
        return Err("a vow needs at least two parties".into());
    }
    if !hex64(&opt.payload_sha256) {
        return Err("payload SHA-256 must be 64 lowercase hex characters".into());
    }
    if opt.summary.is_empty() {
        return Err("provide a short summary".into());
    }
    for p in parties {
        if p.ed_seed.is_empty() {
            return Err("create_sealed_receipt needs every party's private key".into());
        }
    }
    let spec = choose_spec(parties, &opt.spec)?;
    let purpose = if opt.purpose.is_empty() {
        "delivery"
    } else {
        opt.purpose.as_str()
    };
    let ts = if opt.timestamp.is_empty() {
        utc_now()
    } else {
        opt.timestamp.clone()
    };
    let party_maps: Vec<Value> = parties.iter().map(public_party_value).collect();
    let chain = chain_id_for(parties, purpose);
    let all: Vec<&KeyPair> = parties.iter().collect();
    let genesis = make_entry(
        &chain,
        0,
        GENESIS_PREV,
        &ts,
        "genesis",
        &parties[0].kid,
        json!({
            "purpose": purpose,
            "parties": party_maps,
            "privacy": "hashes-only for raw messages; summaries only with consent of both parties",
        }),
        &all,
        &spec,
    )?;
    let genesis_hash = genesis
        .get("entry_hash")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let proposal = make_entry(
        &chain,
        1,
        &genesis_hash,
        &ts,
        "proposal",
        &parties[0].kid,
        json!({"payload_sha256": opt.payload_sha256}),
        &[&parties[0]],
        &spec,
    )?;
    let proposal_hash = proposal
        .get("entry_hash")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let agreement = make_entry(
        &chain,
        2,
        &proposal_hash,
        &ts,
        "agreement",
        &parties[0].kid,
        summary_content(&opt.summary, &opt.payload_sha256),
        &all,
        &spec,
    )?;
    let agreement_hash = agreement
        .get("entry_hash")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let seal = make_entry(
        &chain,
        3,
        &agreement_hash,
        &ts,
        "seal",
        &parties[1].kid,
        json!({"entries": 3, "note": "chain closed by both parties"}),
        &all,
        &spec,
    )?;
    let receipt = vec![genesis, proposal, agreement, seal];
    let raw = serde_json::to_vec(&receipt).map_err(|e| e.to_string())?;
    let checked = verify_chain(&raw)?;
    if !checked.ok {
        return Err(format!(
            "sealed receipt did not verify: {}",
            checked.errors.join("; ")
        ));
    }
    Ok(receipt)
}

/// Write a receipt JSON document.
pub fn write_receipt(path: &str, receipt: &[Value]) -> Result<(), String> {
    write_json_file(path, &Value::Array(receipt.to_vec()), 0o644)
}

/// SHA-256 of a payload file, lowercase hex.
pub fn payload_sha256_file(path: &str) -> Result<String, String> {
    let raw = fs::read(path).map_err(|e| e.to_string())?;
    Ok(hex::encode(Sha256::digest(&raw)))
}

#[allow(dead_code)]
fn _keep_as_obj(v: &Value) {
    let _ = as_obj(v);
}
