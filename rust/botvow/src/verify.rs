// Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
// SPDX-License-Identifier: Apache-2.0

use crate::jcs::canon;
use crate::json::{
    as_i64, as_list, as_obj, as_str, body_of, extra_keys, has_float, keys_equal, parse_json,
    private_key_field_errors, py_list, py_repr, value_display, without_hash,
};
use crate::trust::{apply_trust_store, TrustStore};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature as EdSignature, Verifier, VerifyingKey};
use fips204::ml_dsa_87;
use fips204::traits::{SerDes, Verifier as PqVerifier};
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

const SPEC_V1: &str = "botvow/0.1";
const SPEC_V2: &str = "botvow/0.2";
const SPEC_V3: &str = "botvow/0.3";
const PQ_ALG: &str = "ML-DSA-87";
const REVOKE_EFFECT: &str = "from_this_entry_on_this_key_authorises_nothing";
const GENESIS_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const ED25519_PUB_LEN: usize = 32;
const MLDSA87_PUB_LEN: usize = 2592;
const ED25519_SIG_LEN: usize = 64;
const PQ_CONTEXT: &[u8] = b"botvow/0.2";
const PQ_CONTEXT_V3: &[u8] = b"botvow/0.3";
const KID_V2_TAG: &[u8] = b"botvow/0.2-kid\x00";

const ENTRY_KEYS: &[&str] = &[
    "spec",
    "chain_id",
    "seq",
    "prev_hash",
    "ts",
    "type",
    "author",
    "content",
    "signatures",
    "entry_hash",
];
const TYPES_V1: &[&str] = &[
    "genesis",
    "proposal",
    "counter",
    "agreement",
    "amendment",
    "termination",
    "seal",
];
const TYPES_V3: &[&str] = &[
    "genesis",
    "proposal",
    "counter",
    "agreement",
    "amendment",
    "termination",
    "seal",
    "revoke",
];
const FORBIDDEN: &[&str] = &[
    "rules",
    "own_rules",
    "exceptions",
    "exception",
    "rules_override",
    "policy_override",
];
const SIG_KEYS: &[&str] = &["kid", "alg", "sig"];

fn ts_utc() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$").unwrap())
}

fn hex64() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-f]{64}$").unwrap())
}

pub fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

pub fn ub64u(s: &str) -> Result<Vec<u8>, ()> {
    URL_SAFE_NO_PAD.decode(s).map_err(|_| ())
}

pub fn b64u(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

pub(crate) fn kid_of(pub_raw: &[u8]) -> String {
    format!("ed25519:{}", &sha256_hex(pub_raw)[..16])
}

pub(crate) fn kid_v2(ed_raw: &[u8], pq_raw: &[u8]) -> String {
    let mut buf = Vec::with_capacity(KID_V2_TAG.len() + ed_raw.len() + pq_raw.len());
    buf.extend_from_slice(KID_V2_TAG);
    buf.extend_from_slice(ed_raw);
    buf.extend_from_slice(pq_raw);
    format!("bv2:{}", &sha256_hex(&buf)[..32])
}

pub(crate) fn entry_hash_of(e: &serde_json::Map<String, Value>) -> String {
    sha256_hex(&canon(&without_hash(e)))
}

fn ed25519_verify(pub_raw: &[u8], sig: &[u8], msg: &[u8]) -> bool {
    if pub_raw.len() != ED25519_PUB_LEN || sig.len() != ED25519_SIG_LEN {
        return false;
    }
    let Ok(key) = VerifyingKey::from_bytes(pub_raw.try_into().unwrap()) else {
        return false;
    };
    let Ok(signature) = EdSignature::from_slice(sig) else {
        return false;
    };
    key.verify(msg, &signature).is_ok()
}

fn prepare_mldsa(pq_raw: &[u8]) -> Option<ml_dsa_87::PublicKey> {
    if pq_raw.len() != MLDSA87_PUB_LEN {
        return None;
    }
    let arr: [u8; ml_dsa_87::PK_LEN] = pq_raw.try_into().ok()?;
    ml_dsa_87::PublicKey::try_from_bytes(arr).ok()
}

fn mldsa87_verify(pk: &ml_dsa_87::PublicKey, sig: &[u8], msg: &[u8], ctx: &[u8]) -> bool {
    if sig.len() != ml_dsa_87::SIG_LEN {
        return false;
    }
    let arr: [u8; ml_dsa_87::SIG_LEN] = match sig.try_into() {
        Ok(a) => a,
        Err(_) => return false,
    };
    pk.verify(msg, &arr, ctx)
}

fn contains(list: &[&str], want: &str) -> bool {
    list.iter().any(|item| *item == want)
}

fn same_string_set(a: &HashSet<String>, b: &HashSet<String>) -> bool {
    a == b
}

fn party_keys() -> BTreeSet<&'static str> {
    ["kid", "name", "pubkey", "kind", "platform", "agent_card"]
        .into_iter()
        .collect()
}

fn party_keys_v2() -> BTreeSet<&'static str> {
    [
        "kid",
        "name",
        "pubkey",
        "kind",
        "platform",
        "agent_card",
        "pq_alg",
        "pq_pubkey",
    ]
    .into_iter()
    .collect()
}

fn party_kinds() -> HashSet<&'static str> {
    ["bot", "agent"].into_iter().collect()
}

fn co_signed(typ: &str) -> bool {
    matches!(typ, "genesis" | "agreement" | "seal")
}

fn ref_keys() -> BTreeSet<&'static str> {
    ["type", "sha256", "id", "vct", "media_type"]
        .into_iter()
        .collect()
}

#[derive(Clone, Debug, Default)]
pub struct Revocation {
    pub seq: i64,
    pub kid: String,
    pub effect: String,
}

#[derive(Clone, Debug, Default)]
pub struct Ref {
    pub seq: i64,
    pub typ: String,
    pub sha256: String,
    pub id: String,
    pub vct: String,
    pub media_type: String,
}

#[derive(Clone, Debug, Default)]
pub struct VerifyResult {
    pub ok: bool,
    pub errors: Vec<String>,
    pub code: String,
    pub codes: Vec<String>,
    pub head: String,
    pub spec: String,
    pub revocations: Vec<Revocation>,
    pub refs: Vec<Ref>,
    pub valid_through_seq: i64,
    pub as_of_ts: String,
    pub head_hash: String,
}

#[derive(Clone, Default)]
pub struct VerifyOptions<'a> {
    pub trust_store: Option<&'a TrustStore>,
    pub expected_head: String,
}

fn collect_report(log: &[Value]) -> (Vec<Revocation>, Vec<Ref>) {
    let mut revocations = Vec::new();
    let mut refs = Vec::new();
    for raw in log {
        let Some(e) = as_obj(raw) else { continue };
        let empty = serde_json::Map::new();
        let c = e.get("content").and_then(as_obj).unwrap_or(&empty);
        if as_str(e.get("type").unwrap_or(&Value::Null)) == Some("revoke") {
            revocations.push(Revocation {
                seq: e.get("seq").and_then(as_i64).unwrap_or(0),
                kid: c
                    .get("revoked_kid")
                    .and_then(as_str)
                    .unwrap_or("")
                    .to_string(),
                effect: c.get("effect").and_then(as_str).unwrap_or("").to_string(),
            });
        }
        if let Some(items) = c.get("refs").and_then(as_list) {
            for item in items {
                let Some(rf) = as_obj(item) else { continue };
                refs.push(Ref {
                    seq: e.get("seq").and_then(as_i64).unwrap_or(0),
                    typ: rf.get("type").and_then(as_str).unwrap_or("").to_string(),
                    sha256: rf.get("sha256").and_then(as_str).unwrap_or("").to_string(),
                    id: rf.get("id").and_then(as_str).unwrap_or("").to_string(),
                    vct: rf.get("vct").and_then(as_str).unwrap_or("").to_string(),
                    media_type: rf
                        .get("media_type")
                        .and_then(as_str)
                        .unwrap_or("")
                        .to_string(),
                });
            }
        }
    }
    (revocations, refs)
}

fn finish_verify(log: &[Value], mut errors: Vec<String>, expected_head: &str) -> VerifyResult {
    if !expected_head.is_empty() && !log.is_empty() {
        let last = as_obj(&log[log.len() - 1]);
        let head = last
            .and_then(|m| m.get("entry_hash"))
            .and_then(as_str)
            .unwrap_or("");
        if last.is_none() || head != expected_head {
            errors.push("head hash differs from the published head (truncation or fork)".into());
        }
    }
    let mut res = VerifyResult {
        ok: errors.is_empty(),
        errors,
        ..VerifyResult::default()
    };
    if !log.is_empty() {
        if let Some(last) = as_obj(&log[log.len() - 1]) {
            res.head = last
                .get("entry_hash")
                .and_then(as_str)
                .unwrap_or("")
                .to_string();
            res.head_hash = res.head.clone();
            res.as_of_ts = last.get("ts").and_then(as_str).unwrap_or("").to_string();
            if let Some(seq) = last.get("seq").and_then(as_i64) {
                res.valid_through_seq = seq;
            }
        }
        if let Some(first) = as_obj(&log[0]) {
            res.spec = first.get("spec").and_then(as_str).unwrap_or("").to_string();
        }
    }
    if res.spec == SPEC_V3 {
        let (rev, refs) = collect_report(log);
        res.revocations = rev;
        res.refs = refs;
    }
    crate::errors::attach_verify_codes(&mut res);
    res
}

pub fn verify_value(v: &Value, expected_head: &str) -> VerifyResult {
    let leaked = private_key_field_errors(v);
    if !leaked.is_empty() {
        return finish_verify(&[], leaked, expected_head);
    }
    let Some(log) = v.as_array() else {
        return finish_verify(&[], vec!["empty log".into()], expected_head);
    };
    if log.is_empty() {
        return finish_verify(&[], vec!["empty log".into()], expected_head);
    }
    let spec = as_obj(&log[0])
        .and_then(|g| g.get("spec"))
        .and_then(as_str)
        .unwrap_or("");
    match spec {
        SPEC_V2 => verify_hybrid(log, SPEC_V2, expected_head),
        SPEC_V3 => verify_hybrid(log, SPEC_V3, expected_head),
        _ => verify_v1(log, expected_head),
    }
}

fn field_str<'a>(m: Option<&'a serde_json::Map<String, Value>>, key: &str) -> Option<&'a str> {
    m.and_then(|o| o.get(key)).and_then(as_str)
}

fn verify_v1(log: &[Value], expected_head: &str) -> VerifyResult {
    let leaked = private_key_field_errors(&Value::Array(log.to_vec()));
    if !leaked.is_empty() {
        return finish_verify(log, leaked, expected_head);
    }
    let mut errors = Vec::new();
    let g = as_obj(&log[0]);
    if let Some(g) = g {
        if let Some(content) = g.get("content").and_then(as_obj) {
            if let Some(parties) = content.get("parties").and_then(as_list) {
                for p in parties {
                    let Some(party) = as_obj(p) else { continue };
                    if party.contains_key("pq_pubkey") || party.contains_key("pq_alg") {
                        errors.push(
                            "downgrade: botvow/0.2 keys (pq_pubkey) in a receipt labelled botvow/0.1; refused"
                                .into(),
                        );
                        break;
                    }
                }
            }
        }
    }
    let seq0 = g.and_then(|m| m.get("seq")).and_then(as_i64);
    let g_type = field_str(g, "type").unwrap_or("");
    let g_prev = field_str(g, "prev_hash").unwrap_or("");
    if g.is_none() || g_type != "genesis" || seq0 != Some(0) || g_prev != GENESIS_PREV {
        errors.push("entry 0 is not a valid genesis".into());
    }
    let mut keys: HashMap<String, Vec<u8>> = HashMap::new();
    let parties_in = g
        .and_then(|m| m.get("content"))
        .and_then(as_obj)
        .and_then(|c| c.get("parties"))
        .and_then(as_list)
        .cloned()
        .unwrap_or_default();
    let allowed_party = party_keys();
    let kinds = party_kinds();
    for raw in &parties_in {
        let Some(p) = as_obj(raw) else {
            errors.push("genesis: invalid party key".into());
            continue;
        };
        let extra = extra_keys(p, &allowed_party);
        if !extra.is_empty() {
            let name = p.get("name").and_then(as_str).unwrap_or("");
            errors.push(format!(
                "genesis: party {name} has fields outside the BotVow rules: {}",
                py_list(&extra)
            ));
        }
        let kind = if p.contains_key("kind") {
            p.get("kind").and_then(as_str).unwrap_or("")
        } else {
            "bot"
        };
        if !kinds.contains(kind) {
            errors.push(format!(
                "genesis: party kind {} not allowed",
                py_repr(p.get("kind"))
            ));
        }
        let pub_str = p.get("pubkey").and_then(as_str).unwrap_or("");
        let kid = p.get("kid").and_then(as_str).unwrap_or("");
        let Ok(raw_pub) = ub64u(pub_str) else {
            errors.push("genesis: invalid party key".into());
            continue;
        };
        if kid_of(&raw_pub) != kid {
            errors.push(format!("genesis: kid {kid} does not match its pubkey"));
        }
        keys.insert(kid.to_string(), raw_pub);
    }
    if keys.len() < 2 {
        errors.push("genesis: needs at least two parties".into());
    }
    let parties: HashSet<String> = keys.keys().cloned().collect();
    let mut prev: Option<&serde_json::Map<String, Value>> = None;
    let chain_id = g.and_then(|m| m.get("chain_id")).cloned();
    for (i, raw) in log.iter().enumerate() {
        let Some(e) = as_obj(raw) else {
            errors.push(format!("entry {i}: fields differ from the BotVow rules"));
            prev = None;
            continue;
        };
        let typ = e.get("type").and_then(as_str).unwrap_or("");
        let tag = format!("entry {i} ({typ})");
        if !keys_equal(e, ENTRY_KEYS) {
            let extra = extra_keys(e, &ENTRY_KEYS.iter().copied().collect());
            let missing: Vec<String> = ENTRY_KEYS
                .iter()
                .filter(|k| !e.contains_key(**k))
                .map(|k| (*k).to_string())
                .collect();
            errors.push(format!(
                "{tag}: fields differ from the BotVow rules (extra: {}, missing: {})",
                py_list(&extra),
                py_list(&missing)
            ));
        }
        if e.get("spec").and_then(as_str) != Some(SPEC_V1) {
            errors.push(format!("{tag}: unknown spec {}", py_repr(e.get("spec"))));
        }
        if !contains(TYPES_V1, typ) {
            errors.push(format!("{tag}: entry type not allowed by the BotVow rules"));
        }
        if e.get("chain_id") != chain_id.as_ref() {
            errors.push(format!("{tag}: chain_id mismatch (splice?)"));
        }
        let seq = e.get("seq").and_then(as_i64);
        if seq != Some(i as i64) {
            errors.push(format!(
                "{tag}: seq {} != position {i} (deleted/reordered entry)",
                value_display(e.get("seq"))
            ));
        }
        let ts = match e.get("ts") {
            Some(Value::String(s)) => s.clone(),
            None => String::new(),
            Some(other) => value_display(Some(other)),
        };
        if !ts_utc().is_match(&ts) {
            errors.push(format!("{tag}: ts must be RFC 3339 UTC (…Z)"));
        }
        if i > 0 {
            if let Some(prev_e) = prev {
                let prev_hash = prev_e.get("entry_hash").and_then(as_str).unwrap_or("");
                let cur_prev = e.get("prev_hash").and_then(as_str).unwrap_or("");
                if cur_prev != prev_hash {
                    errors.push(format!(
                        "{tag}: prev_hash does not match hash of entry {} (broken chain)",
                        i - 1
                    ));
                }
            }
        }
        let want_hash = e.get("entry_hash").and_then(as_str).unwrap_or("");
        if entry_hash_of(e) != want_hash {
            errors.push(format!(
                "{tag}: entry_hash does not match content (entry was modified)"
            ));
        }
        let empty = serde_json::Map::new();
        let mut c = e.get("content").and_then(as_obj);
        if c.is_none() {
            errors.push(format!("{tag}: content must be an object"));
            c = Some(&empty);
        }
        let c = c.unwrap();
        let mut bad = Vec::new();
        for k in FORBIDDEN {
            if c.contains_key(*k) {
                bad.push((*k).to_string());
            }
        }
        if !bad.is_empty() {
            errors.push(format!(
                "{tag}: own rules or exceptions are not allowed ({}) - every party follows the same BotVow rules",
                py_list(&bad)
            ));
        }
        if has_float(&Value::Object(e.clone())) {
            errors.push(format!(
                "{tag}: floating-point numbers are not allowed (canonical form)"
            ));
        }
        let mut signed_by = HashSet::new();
        let msg = canon(&body_of(e));
        if let Some(sigs) = e.get("signatures").and_then(as_list) {
            for raw_sig in sigs {
                let s = as_obj(raw_sig);
                if s.is_none() || !keys_equal(s.unwrap(), SIG_KEYS) {
                    errors.push(format!("{tag}: signature fields differ from the rules"));
                }
                let kid = field_str(s, "kid").unwrap_or("");
                let alg = field_str(s, "alg").unwrap_or("");
                let raw_pub = keys.get(kid);
                if raw_pub.is_none() || alg != "Ed25519" {
                    errors.push(format!(
                        "{tag}: signature by unknown key or algorithm {kid}"
                    ));
                    continue;
                }
                let sig_str = s.and_then(|m| m.get("sig")).and_then(as_str).unwrap_or("");
                let ok = ub64u(sig_str)
                    .ok()
                    .map(|sig| ed25519_verify(raw_pub.unwrap(), &sig, &msg))
                    .unwrap_or(false);
                if !ok {
                    errors.push(format!("{tag}: INVALID signature by {kid}"));
                    continue;
                }
                signed_by.insert(kid.to_string());
            }
        }
        let author = e.get("author").and_then(as_str).unwrap_or("");
        if !signed_by.contains(author) {
            errors.push(format!("{tag}: author did not sign"));
        }
        if co_signed(typ) && !same_string_set(&signed_by, &parties) {
            errors.push(format!("{tag}: needs signatures of ALL parties"));
        }
        if c.contains_key("summary") {
            if c.get("consent_to_publish_summary") != Some(&Value::Bool(true)) {
                errors.push(format!("{tag}: summary without consent of both parties"));
            }
            let summary = match c.get("summary") {
                Some(Value::String(s)) => s.clone(),
                Some(other) => other.to_string(),
                None => String::new(),
            };
            let sum_hash = c.get("summary_sha256").and_then(as_str).unwrap_or("");
            if sha256_hex(summary.as_bytes()) != sum_hash {
                errors.push(format!("{tag}: summary does not match summary_sha256"));
            }
        }
        if i > 0 {
            if let Some(prev_e) = prev {
                if prev_e.get("type").and_then(as_str) == Some("seal") {
                    errors.push(format!("{tag}: nothing may follow a seal"));
                }
            }
        }
        prev = Some(e);
    }
    let last = as_obj(&log[log.len() - 1]);
    let last_type = field_str(last, "type").unwrap_or("");
    if last.is_none() || last_type != "seal" {
        errors.push("last entry is not a seal (log may be truncated)".into());
    } else {
        let c = last.and_then(|m| m.get("content")).and_then(as_obj);
        let entries = c.and_then(|m| m.get("entries")).and_then(as_i64);
        if c.is_none() || entries != Some((log.len() as i64) - 1) {
            errors.push("seal entry count does not match".into());
        }
    }
    finish_verify(log, errors, expected_head)
}

struct HybridKeys {
    ed: Vec<u8>,
    pq: ml_dsa_87::PublicKey,
}

fn load_hybrid_keys(
    log: &[Value],
    spec: &str,
    errors: &mut Vec<String>,
) -> HashMap<String, HybridKeys> {
    let g = as_obj(&log[0]);
    let seq0 = g.and_then(|m| m.get("seq")).and_then(as_i64);
    let g_type = field_str(g, "type").unwrap_or("");
    let g_prev = field_str(g, "prev_hash").unwrap_or("");
    if g.is_none() || g_type != "genesis" || seq0 != Some(0) || g_prev != GENESIS_PREV {
        errors.push("entry 0 is not a valid genesis".into());
    }
    let mut keys = HashMap::new();
    let parties_raw = g
        .and_then(|m| m.get("content"))
        .and_then(as_obj)
        .and_then(|c| c.get("parties"))
        .and_then(as_list)
        .cloned()
        .unwrap_or_default();
    let allowed = party_keys_v2();
    let kinds = party_kinds();
    for raw in &parties_raw {
        let Some(p) = as_obj(raw) else {
            errors.push("genesis: party must be an object".into());
            continue;
        };
        let extra = extra_keys(p, &allowed);
        if !extra.is_empty() {
            let name = p.get("name").and_then(as_str).unwrap_or("");
            errors.push(format!(
                "genesis: party {name} has fields outside the BotVow rules: {}",
                py_list(&extra)
            ));
        }
        let kind = if p.contains_key("kind") {
            p.get("kind").and_then(as_str).unwrap_or("")
        } else {
            "bot"
        };
        if !kinds.contains(kind) {
            errors.push(format!(
                "genesis: party kind {} not allowed",
                py_repr(p.get("kind"))
            ));
        }
        let pq_alg_got = p.get("pq_alg").and_then(as_str).unwrap_or("");
        if pq_alg_got != PQ_ALG {
            let suffix = if spec == SPEC_V3 {
                "; botvow/0.3 is hybrid-only"
            } else {
                ""
            };
            let name = p.get("name").and_then(as_str).unwrap_or("");
            errors.push(format!(
                "genesis: party {name} pq_alg must be {} (got {}){suffix}",
                py_repr(Some(&Value::String(PQ_ALG.into()))),
                py_repr(p.get("pq_alg"))
            ));
            continue;
        }
        let ed_str = p.get("pubkey").and_then(as_str).unwrap_or("");
        let pq_str = p.get("pq_pubkey").and_then(as_str).unwrap_or("");
        let ed_raw = ub64u(ed_str);
        let pq_raw = ub64u(pq_str);
        match (ed_raw, pq_raw) {
            (Ok(ed), Ok(pq)) if ed.len() == ED25519_PUB_LEN && pq.len() == MLDSA87_PUB_LEN => {
                let kid = p.get("kid").and_then(as_str).unwrap_or("");
                if kid_v2(&ed, &pq) != kid {
                    errors.push(format!(
                        "genesis: kid {kid} does not match its two public keys"
                    ));
                    continue;
                }
                if keys.contains_key(kid) {
                    errors.push(format!("genesis: duplicate party {kid}"));
                    continue;
                }
                let Some(prepared) = prepare_mldsa(&pq) else {
                    errors.push("genesis: invalid party key".into());
                    continue;
                };
                keys.insert(kid.to_string(), HybridKeys { ed, pq: prepared });
            }
            _ => errors.push("genesis: invalid party key".into()),
        }
    }
    if keys.len() < 2 {
        errors.push("genesis: needs at least two parties".into());
    }
    keys
}

fn hybrid_signed_by(
    e: &serde_json::Map<String, Value>,
    keys: &HashMap<String, HybridKeys>,
    msg: &[u8],
    spec: &str,
    tag: &str,
    errors: &mut Vec<String>,
    revoked: Option<&HashSet<String>>,
) -> HashSet<String> {
    let mut seen: HashMap<String, HashMap<String, bool>> = HashMap::new();
    let sigs = match e.get("signatures").and_then(as_list) {
        Some(list) => list.clone(),
        None => {
            errors.push(format!("{tag}: signatures must be a list"));
            Vec::new()
        }
    };
    let ctx = if spec == SPEC_V3 {
        PQ_CONTEXT_V3
    } else {
        PQ_CONTEXT
    };
    for raw in &sigs {
        let Some(s) = as_obj(raw) else {
            errors.push(format!("{tag}: signature fields differ from the rules"));
            continue;
        };
        if !keys_equal(s, SIG_KEYS) {
            errors.push(format!("{tag}: signature fields differ from the rules"));
            continue;
        }
        let kid = s.get("kid").and_then(as_str).unwrap_or("");
        let alg = s.get("alg").and_then(as_str).unwrap_or("");
        if let Some(rev) = revoked {
            if rev.contains(kid) {
                errors.push(format!("{tag}: signed by revoked key {kid}"));
            }
        }
        if alg != "Ed25519" && alg != PQ_ALG {
            errors.push(format!(
                "{tag}: unknown algorithm {} ({spec} allows only Ed25519 + {PQ_ALG})",
                py_repr(s.get("alg"))
            ));
            continue;
        }
        let Some(pair) = keys.get(kid) else {
            errors.push(format!("{tag}: signature by unknown key {kid}"));
            continue;
        };
        if let Some(algs) = seen.get(kid) {
            if algs.contains_key(alg) {
                errors.push(format!("{tag}: duplicate {alg} signature by {kid}"));
                continue;
            }
        }
        let sig_str = s.get("sig").and_then(as_str).unwrap_or("");
        let ok_sig = match ub64u(sig_str) {
            Ok(sig) => {
                if alg == "Ed25519" {
                    ed25519_verify(&pair.ed, &sig, msg)
                } else {
                    mldsa87_verify(&pair.pq, &sig, msg, ctx)
                }
            }
            Err(_) => false,
        };
        seen.entry(kid.to_string())
            .or_default()
            .insert(alg.to_string(), ok_sig);
        if !ok_sig {
            errors.push(format!("{tag}: INVALID {alg} signature by {kid}"));
        }
    }
    let mut signed_by = HashSet::new();
    for (kid, algs) in &seen {
        let ed_ok = algs.get("Ed25519") == Some(&true);
        let pq_ok = algs.get(PQ_ALG) == Some(&true);
        if ed_ok && pq_ok {
            signed_by.insert(kid.clone());
            continue;
        }
        if !algs.contains_key("Ed25519") || !algs.contains_key(PQ_ALG) {
            let mut missing = Vec::new();
            if !algs.contains_key("Ed25519") {
                missing.push("Ed25519");
            }
            if !algs.contains_key(PQ_ALG) {
                missing.push(PQ_ALG);
            }
            errors.push(format!(
                "{tag}: {kid} gave only half of the hybrid signature (missing: {})",
                missing.join(", ")
            ));
        }
    }
    signed_by
}

fn ref_errors(content: &serde_json::Map<String, Value>, tag: &str) -> Vec<String> {
    let Some(raw) = content.get("refs") else {
        return Vec::new();
    };
    let Some(refs) = raw.as_array() else {
        return vec![format!("{tag}: refs must be an array")];
    };
    let mut errors = Vec::new();
    let allowed = ref_keys();
    for (i, item) in refs.iter().enumerate() {
        let where_ = format!("{tag}: refs[{i}]");
        let Some(obj) = as_obj(item) else {
            errors.push(format!("{where_} must be an object"));
            continue;
        };
        let extra = extra_keys(obj, &allowed);
        if !extra.is_empty() {
            errors.push(format!(
                "{where_} has fields outside the rules: {}",
                py_list(&extra)
            ));
        }
        let has_type = obj.contains_key("type");
        let has_sha = obj.contains_key("sha256");
        if !has_type || !has_sha {
            errors.push(format!("{where_} needs type and sha256"));
        }
        if has_type {
            match obj.get("type").and_then(as_str) {
                Some(t) if !t.is_empty() => {}
                _ => errors.push(format!("{where_} type must be a non-empty string")),
            }
        }
        if has_sha {
            match obj.get("sha256").and_then(as_str) {
                Some(s) if hex64().is_match(s) => {}
                _ => errors.push(format!(
                    "{where_} sha256 must be 64 lowercase hex characters"
                )),
            }
        }
        for opt in ["id", "vct", "media_type"] {
            if obj.contains_key(opt) {
                match obj.get(opt).and_then(as_str) {
                    Some(s) if !s.is_empty() => {}
                    _ => errors.push(format!("{where_} {opt} must be a non-empty string")),
                }
            }
        }
    }
    errors
}

fn verify_hybrid(log: &[Value], spec: &str, expected_head: &str) -> VerifyResult {
    let leaked = private_key_field_errors(&Value::Array(log.to_vec()));
    if !leaked.is_empty() {
        return finish_verify(log, leaked, expected_head);
    }
    let mut errors = Vec::new();
    for raw in log {
        if as_obj(raw).is_none() {
            return finish_verify(
                log,
                vec!["entries must be JSON objects".into()],
                expected_head,
            );
        }
    }
    let keys = load_hybrid_keys(log, spec, &mut errors);
    let parties: HashSet<String> = keys.keys().cloned().collect();
    let g = as_obj(&log[0]);
    let v3 = spec == SPEC_V3;
    let mut prev: Option<&serde_json::Map<String, Value>> = None;
    let mut revoked: HashSet<String> = HashSet::new();
    let mut seal_at: i32 = -1;
    let allowed_types = if v3 { TYPES_V3 } else { TYPES_V1 };
    for (i, raw) in log.iter().enumerate() {
        let e = as_obj(raw).unwrap();
        let typ = e.get("type").and_then(as_str).unwrap_or("");
        let tag = format!("entry {i} ({typ})");
        if !keys_equal(e, ENTRY_KEYS) {
            let extra = extra_keys(e, &ENTRY_KEYS.iter().copied().collect());
            let missing: Vec<String> = ENTRY_KEYS
                .iter()
                .filter(|k| !e.contains_key(**k))
                .map(|k| (*k).to_string())
                .collect();
            errors.push(format!(
                "{tag}: fields differ from the BotVow rules (extra: {}, missing: {})",
                py_list(&extra),
                py_list(&missing)
            ));
        }
        if e.get("spec").and_then(as_str) != Some(spec) {
            errors.push(format!(
                "{tag}: spec {} in a {spec} receipt (mixed or downgraded versions are not allowed)",
                py_repr(e.get("spec"))
            ));
        }
        if !contains(allowed_types, typ) {
            errors.push(format!("{tag}: entry type not allowed by the BotVow rules"));
        }
        if g.is_none() || e.get("chain_id") != g.and_then(|m| m.get("chain_id")) {
            errors.push(format!("{tag}: chain_id mismatch (splice?)"));
        }
        let seq = e.get("seq").and_then(as_i64);
        if seq != Some(i as i64) {
            errors.push(format!(
                "{tag}: seq {} != position {i} (deleted/reordered entry)",
                value_display(e.get("seq"))
            ));
        }
        let ts = match e.get("ts") {
            Some(Value::String(s)) => s.clone(),
            None => String::new(),
            Some(other) => value_display(Some(other)),
        };
        if !ts_utc().is_match(&ts) {
            errors.push(format!("{tag}: ts must be RFC 3339 UTC (…Z)"));
        }
        if i > 0 {
            if let Some(prev_e) = prev {
                let prev_hash = prev_e.get("entry_hash").and_then(as_str).unwrap_or("");
                let cur_prev = e.get("prev_hash").and_then(as_str).unwrap_or("");
                if cur_prev != prev_hash {
                    errors.push(format!(
                        "{tag}: prev_hash does not match hash of entry {} (broken chain)",
                        i - 1
                    ));
                }
            }
        }
        let want_hash = e.get("entry_hash").and_then(as_str).unwrap_or("");
        if entry_hash_of(e) != want_hash {
            errors.push(format!(
                "{tag}: entry_hash does not match content (entry was modified)"
            ));
        }
        let empty = serde_json::Map::new();
        let mut c = e.get("content").and_then(as_obj);
        if c.is_none() {
            errors.push(format!("{tag}: content must be an object"));
            c = Some(&empty);
        }
        let c = c.unwrap();
        let mut bad = Vec::new();
        for k in FORBIDDEN {
            if c.contains_key(*k) {
                bad.push((*k).to_string());
            }
        }
        if !bad.is_empty() {
            errors.push(format!(
                "{tag}: own rules or exceptions are not allowed ({}) - every party follows the same BotVow rules",
                py_list(&bad)
            ));
        }
        if has_float(&Value::Object(e.clone())) {
            errors.push(format!(
                "{tag}: floating-point numbers are not allowed (canonical form)"
            ));
        }
        if v3 && typ == "revoke" {
            if !keys_equal(c, &["revoked_kid", "effect"]) {
                errors.push(format!(
                    "{tag}: a revoke entry's content must be exactly revoked_kid and effect"
                ));
            }
            let revoked_kid = c.get("revoked_kid").and_then(as_str).unwrap_or("");
            let author = e.get("author").and_then(as_str).unwrap_or("");
            if revoked_kid != author {
                errors.push(format!("{tag}: author must be the revoked key"));
            }
            if !parties.contains(revoked_kid) {
                errors.push(format!("{tag}: revoked_kid is not a party in this log"));
            }
            let effect = c.get("effect").and_then(as_str).unwrap_or("");
            if effect != REVOKE_EFFECT {
                errors.push(format!(
                    "{tag}: effect must be {}",
                    py_repr(Some(&Value::String(REVOKE_EFFECT.into())))
                ));
            }
        } else if v3 {
            if c.contains_key("revoked_kid") || c.contains_key("effect") {
                errors.push(format!(
                    "{tag}: revoked_kid and effect are only allowed on a revoke entry"
                ));
            }
            errors.extend(ref_errors(c, &tag));
        }
        let msg = canon(&body_of(e));
        let revoked_arg = if v3 { Some(&revoked) } else { None };
        let signed_by = hybrid_signed_by(e, &keys, &msg, spec, &tag, &mut errors, revoked_arg);
        let author = e.get("author").and_then(as_str).unwrap_or("");
        if !signed_by.contains(author) {
            errors.push(format!(
                "{tag}: author did not sign (both Ed25519 and {PQ_ALG} are required)"
            ));
        }
        if co_signed(typ) && !same_string_set(&signed_by, &parties) {
            errors.push(format!(
                "{tag}: needs signatures of ALL parties (both algorithms each)"
            ));
        }
        if v3 && typ == "revoke" {
            let only: HashSet<String> = [author.to_string()].into_iter().collect();
            if !same_string_set(&signed_by, &only) {
                errors.push(format!(
                    "{tag}: a revoke entry is signed only by the revoked key"
                ));
            }
        }
        if c.contains_key("summary") {
            if c.get("consent_to_publish_summary") != Some(&Value::Bool(true)) {
                errors.push(format!("{tag}: summary without consent of both parties"));
            }
            let summary = match c.get("summary") {
                Some(Value::String(s)) => s.clone(),
                Some(other) => other.to_string(),
                None => String::new(),
            };
            let sum_hash = c.get("summary_sha256").and_then(as_str).unwrap_or("");
            if sha256_hex(summary.as_bytes()) != sum_hash {
                errors.push(format!("{tag}: summary does not match summary_sha256"));
            }
        }
        if !v3 && i > 0 {
            if let Some(prev_e) = prev {
                if prev_e.get("type").and_then(as_str) == Some("seal") {
                    errors.push(format!("{tag}: nothing may follow a seal"));
                }
            }
        }
        if v3 && seal_at >= 0 && (i as i32) > seal_at && typ != "revoke" {
            errors.push(format!("{tag}: only a revoke entry may follow a seal"));
        }
        if typ == "seal" {
            if seal_at >= 0 {
                errors.push(format!("{tag}: a log has one seal"));
            }
            seal_at = i as i32;
        }
        if v3 && typ == "revoke" {
            let effect = c.get("effect").and_then(as_str).unwrap_or("");
            if parties.contains(author) && effect == REVOKE_EFFECT && signed_by.contains(author) {
                revoked.insert(author.to_string());
            }
        }
        prev = Some(e);
    }
    let last = as_obj(&log[log.len() - 1]);
    let last_type = field_str(last, "type").unwrap_or("");
    if !v3 {
        if last_type != "seal" {
            errors.push("last entry is not a seal (log may be truncated)".into());
        } else {
            let c = last.and_then(|m| m.get("content")).and_then(as_obj);
            let entries = c.and_then(|m| m.get("entries")).and_then(as_i64);
            if c.is_none() || entries != Some((log.len() as i64) - 1) {
                errors.push("seal entry count does not match".into());
            }
        }
    } else if seal_at < 0 {
        errors.push("log has no seal".into());
    } else {
        let seal = as_obj(&log[seal_at as usize]);
        let c = seal.and_then(|m| m.get("content")).and_then(as_obj);
        let entries = c.and_then(|m| m.get("entries")).and_then(as_i64);
        if c.is_none() || entries != Some(seal_at as i64) {
            errors.push("seal entry count does not match".into());
        }
        if last_type != "seal" && last_type != "revoke" {
            errors.push("last entry is not a seal or a revoke (log may be truncated)".into());
        }
    }
    finish_verify(log, errors, expected_head)
}

pub fn verify_chain(data: &[u8]) -> Result<VerifyResult, String> {
    verify_chain_head(data, "")
}

pub fn verify_chain_head(data: &[u8], expected_head: &str) -> Result<VerifyResult, String> {
    let v = parse_json(data)?;
    Ok(verify_value(&v, expected_head))
}

pub fn verify_with_trust_store(data: &[u8], store: &TrustStore) -> Result<VerifyResult, String> {
    verify_with_options(
        data,
        VerifyOptions {
            trust_store: Some(store),
            expected_head: String::new(),
        },
    )
}

pub fn verify_with_options(data: &[u8], opts: VerifyOptions<'_>) -> Result<VerifyResult, String> {
    let v = parse_json(data)?;
    let result = verify_value(&v, &opts.expected_head);
    let log = v.as_array().map(|a| a.as_slice()).unwrap_or(&[]);
    Ok(apply_trust_store(result, log, opts.trust_store))
}
