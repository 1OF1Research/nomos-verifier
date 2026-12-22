//! Slice 5: the Act verifier (NOMOS-SPEC-008 0.7.0), built
//! clean-room from the specification prose — SPEC-008 itself,
//! NOMOS-SPEC-001 (rule language §4, decision and outcome shapes
//! §4.2/§4.3, escalations §3.7) with amendments 2.3.0 (step 5b)
//! and 2.4.0 (an unquoted right-hand identifier is a field
//! reference) — on top of slices 1–4. The reference code and its
//! checkers are never read; the contract is the texts plus each
//! vector file's own `_readme`.
//!
//! The §6 steps run in the specification's order and stop at the
//! first failure. Readings the texts leave open are marked
//! READING where they are made; the published vectors and mutants
//! are the arbitrators of record for each.

use crate::chain::{self, ChainInput, OrderRule, Purpose, Revision};
use crate::{jcs, suites};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// The relying party's own configuration for one verification,
/// assembled by the harness from the vector file's top level and
/// the case's own overrides.
pub struct ActConfig {
    pub root_pem: String,
    pub relying_party_id: String,
    pub local_facts: Value,
    pub currency_policy: String,
    /// The relying party's in-force record: artifact_id → seal hash.
    pub record: Map<String, Value>,
    pub revoked_artifacts: Vec<String>,
}

fn s<'a>(v: &'a Value, field: &str) -> Option<&'a str> {
    v.get(field).and_then(Value::as_str)
}

fn result(decision: &str) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("decision".into(), json!(decision));
    m
}

fn finish(mut m: Map<String, Value>) -> Value {
    // commit is derivable from the verdict; the vector files name
    // it on most terminal verdicts, so it is always reported.
    let commit = m.get("decision").and_then(Value::as_str) == Some("AUTHORIZED");
    m.entry("commit".to_string()).or_insert(json!(commit));
    Value::Object(m)
}

/// SHA-256 hex of the canonical form of a value.
fn sha256_hex(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

/// The binding digest (§4.3): fixes the exact change, the exact
/// rules, the exact facts, the audience and the nonce.
pub fn binding_digest(act: &Value, artifact_hash: &str) -> String {
    let testimony = act
        .get("testimony")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut keyed: Vec<(String, Value)> = testimony
        .iter()
        .map(|st| (jcs::canonicalize(st), st.clone()))
        .collect();
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    let sorted: Vec<Value> = keyed.into_iter().map(|(_, v)| v).collect();
    let testimony_digest = sha256_hex(&jcs::canonicalize(&Value::Array(sorted)));
    let core = json!({
        "act_version": act.get("act_version").cloned().unwrap_or(Value::Null),
        "act_id": act.get("act_id").cloned().unwrap_or(Value::Null),
        "nonce": act.get("nonce").cloned().unwrap_or(Value::Null),
        "issued_at": act.get("issued_at").cloned().unwrap_or(Value::Null),
        "expires_at": act.get("expires_at").cloned().unwrap_or(Value::Null),
        "relying_party": act.get("relying_party").cloned().unwrap_or(Value::Null),
        "action": act.get("action").cloned().unwrap_or(Value::Null),
        "artifact_hash": artifact_hash,
        "testimony_digest": testimony_digest,
    });
    sha256_hex(&jcs::canonicalize(&core))
}

/// Scan JSON text for non-finite number tokens (NaN, Infinity,
/// -Infinity) outside string literals. serde_json cannot carry
/// such a value, so an Act arriving as text is scanned before it
/// is parsed (§6 step 1: an Act containing a non-finite number
/// is MALFORMED).
pub fn text_has_non_finite(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => {
                in_string = true;
                i += 1;
            }
            b'N' if text[i..].starts_with("NaN") => return true,
            b'I' if text[i..].starts_with("Infinity") => return true,
            b'-' if text[i..].starts_with("-Infinity") => return true,
            _ => i += 1,
        }
    }
    false
}

/// Verify an Act presented as JSON text.
pub fn verify_act_text(
    text: &str,
    cfg: &ActConfig,
    now: i64,
    seen_nonces: &[String],
) -> Value {
    if text_has_non_finite(text) {
        let mut m = result("MALFORMED");
        m.insert("reason_code".into(), json!("bad_envelope"));
        return finish(m);
    }
    match serde_json::from_str::<Value>(text) {
        Ok(act) => verify_act(&act, cfg, now, seen_nonces),
        Err(_) => {
            let mut m = result("MALFORMED");
            m.insert("reason_code".into(), json!("bad_envelope"));
            finish(m)
        }
    }
}

fn chain_input<'a>(
    cfg: &'a ActConfig,
    certs: &'a [Value],
    now: i64,
    empty: &'a [String],
    empty_certs: &'a [Value],
) -> ChainInput<'a> {
    ChainInput {
        revision: Revision::Rev19,
        order: OrderRule::LeafFpAsc,
        root_pem: &cfg.root_pem,
        now,
        certs,
        revoked_kids: empty,
        revoked_certs: empty,
        staples: empty_certs,
    }
}

/// The public key PEM certifying `kid` in the presented pool, or
/// the pinned root's own PEM when `kid` is the root.
fn leaf_pem(cfg: &ActConfig, certs: &[Value], kid: &str) -> Option<String> {
    for cert in certs {
        if s(cert, "child_kid") == Some(kid) {
            return s(cert, "child_public_key_pem").map(str::to_string);
        }
    }
    let root_der = crate::keys::pem_to_der(&cfg.root_pem)?;
    if crate::keys::compute_kid(&root_der) == kid {
        return Some(cfg.root_pem.clone());
    }
    None
}

/// Verify one Act (already parsed, all numbers finite).
pub fn verify_act(act: &Value, cfg: &ActConfig, now: i64, seen_nonces: &[String]) -> Value {
    let empty_strings: Vec<String> = Vec::new();
    let empty_values: Vec<Value> = Vec::new();

    // ---- §6 step 1: the envelope.
    if !act.is_object() {
        {
                let mut m = result("MALFORMED");
                m.insert("reason_code".into(), json!("bad_envelope"));
                return finish(m);
            }
    }
    if s(act, "act_version") != Some("1") {
        {
                let mut m = result("MALFORMED");
                m.insert("reason_code".into(), json!("bad_envelope"));
                return finish(m);
            }
    }
    for field in ["act_id", "nonce", "issued_at", "expires_at", "relying_party"] {
        if s(act, field).is_none() {
            {
                let mut m = result("MALFORMED");
                m.insert("reason_code".into(), json!("bad_envelope"));
                return finish(m);
            }
        }
    }
    let action = match act.get("action") {
        Some(a) if a.is_object() && s(a, "type").is_some() => a.clone(),
        _ => return finish(result("MALFORMED")),
    };
    if !action.get("params").map(Value::is_object).unwrap_or(false) {
        {
                let mut m = result("MALFORMED");
                m.insert("reason_code".into(), json!("bad_envelope"));
                return finish(m);
            }
    }
    let authority = match act.get("authority") {
        Some(a) if a.is_object() => a.clone(),
        _ => return finish(result("MALFORMED")),
    };
    let artifact = match authority.get("artifact") {
        Some(a) if a.is_object() => a.clone(),
        _ => return finish(result("MALFORMED")),
    };
    let seal = artifact.get("seal").cloned().unwrap_or(Value::Null);
    if s(&seal, "status") != Some("sealed")
        || s(&seal, "hash").is_none()
        || s(&seal, "signature").is_none()
        || s(&seal, "kid").is_none()
    {
        {
                let mut m = result("MALFORMED");
                m.insert("reason_code".into(), json!("bad_envelope"));
                return finish(m);
            }
    }
    let mut certs: Vec<Value> = authority
        .get("key_certs")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    // The Act generator writes an unrestricted certificate's
    // scope as JSON null, where the chain files omit the field.
    // Scope is neither signed (the §3.2 payload) nor fingerprinted
    // (§5.4), and a null scope reads as no terms everywhere else
    // in resolution, so the Act layer presents the pool with a
    // null scope field removed — the only place the difference
    // could bite is the well-formedness gate's string check.
    for cert in certs.iter_mut() {
        if let Some(obj) = cert.as_object_mut() {
            if obj.get("scope").map(Value::is_null).unwrap_or(false) {
                obj.remove("scope");
            }
        }
    }
    if authority.get("key_certs").map(|c| !c.is_array()).unwrap_or(true) || certs.len() > 20 {
        {
                let mut m = result("MALFORMED");
                m.insert("reason_code".into(), json!("bad_envelope"));
                return finish(m);
            }
    }
    let testimony: Vec<Value> = act
        .get("testimony")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if act.get("testimony").map(|t| !t.is_array()).unwrap_or(false) {
        {
                let mut m = result("MALFORMED");
                m.insert("reason_code".into(), json!("bad_envelope"));
                return finish(m);
            }
    }
    for st in &testimony {
        match s(st, "algorithm") {
            Some("Ed25519") | Some("ES256") => {}
            _ => {
                let mut m = result("MALFORMED");
                m.insert("reason_code".into(), json!("bad_envelope"));
                return finish(m);
            }
        }
    }
    let consents: Vec<Value> = act
        .get("consents")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if act.get("consents").map(|c| !c.is_array()).unwrap_or(false) {
        {
                let mut m = result("MALFORMED");
                m.insert("reason_code".into(), json!("bad_envelope"));
                return finish(m);
            }
    }
    for c in &consents {
        let bad = match s(c, "algorithm") {
            Some("Ed25519") | Some("ES256") => false,
            Some("WebAuthn-ES256") => {
                !(s(c, "authenticator_data").is_some()
                    && s(c, "client_data_json").is_some()
                    && s(c, "signature").is_some())
            }
            _ => true,
        };
        if bad {
            let mut m = result("MALFORMED");
            m.insert("reason_code".into(), json!("bad_envelope"));
            return finish(m);
        }
    }
    let issued_at = match s(act, "issued_at").and_then(chain::parse_iso8601) {
        Some(t) => t,
        None => return finish(result("MALFORMED")),
    };
    let expires_at = match s(act, "expires_at").and_then(chain::parse_iso8601) {
        Some(t) => t,
        None => return finish(result("MALFORMED")),
    };
    if expires_at <= issued_at {
        {
                let mut m = result("MALFORMED");
                m.insert("reason_code".into(), json!("bad_envelope"));
                return finish(m);
            }
    }

    let artifact_hash = s(&seal, "hash").unwrap_or("").to_string();
    let digest = binding_digest(act, &artifact_hash);

    // ---- §6 step 2: audience.
    if s(act, "relying_party") != Some(cfg.relying_party_id.as_str()) {
        let mut m = result("WRONG_RELYING_PARTY");
        m.insert("act_digest".into(), json!(digest));
        return finish(m);
    }
    // ---- §6 step 3: window.
    if now < issued_at {
        let mut m = result("NOT_YET_VALID");
        m.insert("act_digest".into(), json!(digest));
        return finish(m);
    }
    if now > expires_at {
        let mut m = result("EXPIRED");
        m.insert("act_digest".into(), json!(digest));
        return finish(m);
    }
    // ---- §6 step 4: replay.
    let nonce = s(act, "nonce").unwrap_or("");
    if seen_nonces.iter().any(|n| n == nonce) {
        let mut m = result("REPLAYED");
        m.insert("act_digest".into(), json!(digest));
        return finish(m);
    }

    let meta = artifact.get("meta").cloned().unwrap_or(json!({}));
    let artifact_id = s(&meta, "artifact_id").unwrap_or("").to_string();

    // ---- §6 step 5: the sealing key resolves, then the seal.
    {
        let input = chain_input(cfg, &certs, now, &empty_strings, &empty_values);
        let res = chain::resolve(&input, &Purpose::Artifact { artifact: &artifact });
        if res.decision != "ALLOWED" {
            let mut m = result(&res.decision);
            if let Some(rc) = &res.reason_code {
                m.insert("reason_code".into(), json!(rc));
            }
            if let Some(d) = &res.dimension {
                m.insert("dimension".into(), json!(d));
            }
            m.insert("act_digest".into(), json!(digest));
            return finish(m);
        }
    }

    // ---- §6 step 5a: revocation and currency (§5.4, §5.5).
    if cfg.revoked_artifacts.iter().any(|h| h == &artifact_hash) {
        let mut m = result("ARTIFACT_REVOKED");
        m.insert("artifact_id".into(), json!(artifact_id));
        m.insert("act_digest".into(), json!(digest));
        return finish(m);
    }
    let in_force_source: &'static str;
    match cfg.currency_policy.as_str() {
        "record" => match cfg.record.get(&artifact_id) {
            Some(h) if h.as_str() == Some(artifact_hash.as_str()) => {
                in_force_source = "record";
            }
            Some(h) => {
                let mut m = result("SUPERSEDED");
                m.insert("artifact_id".into(), json!(artifact_id));
                m.insert("in_force_seal_hash".into(), h.clone());
                m.insert("act_digest".into(), json!(digest));
                return finish(m);
            }
            None => {
                let mut m = result("VERSION_UNVERIFIED");
                m.insert("reason_code".into(), json!("not_in_record"));
                m.insert("artifact_id".into(), json!(artifact_id));
                m.insert("act_digest".into(), json!(digest));
                return finish(m);
            }
        },
        _ => {
            // record_or_statement (the only other declared policy).
            if let Some(h) = cfg.record.get(&artifact_id) {
                if h.as_str() == Some(artifact_hash.as_str()) {
                    in_force_source = "record";
                } else {
                    let mut m = result("SUPERSEDED");
                    m.insert("artifact_id".into(), json!(artifact_id));
                    m.insert("in_force_seal_hash".into(), h.clone());
                    m.insert("act_digest".into(), json!(digest));
                    return finish(m);
                }
            } else {
                match verify_in_force_statement(act, cfg, &certs, &artifact, &seal, now) {
                    Ok(()) => {
                        in_force_source = "statement";
                    }
                    Err(reason) => {
                        let mut m = result("VERSION_UNVERIFIED");
                        m.insert("reason_code".into(), json!(reason));
                        m.insert("artifact_id".into(), json!(artifact_id));
                        m.insert("act_digest".into(), json!(digest));
                        return finish(m);
                    }
                }
            }
        }
    }

    // ---- §6 step 5b and §6.0: artifact-shape refusals.
    let decisions: Vec<Value> = artifact
        .get("logic")
        .and_then(|l| l.get("decisions"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    {
        let mut escalates: Vec<(i64, String)> = Vec::new();
        for d in &decisions {
            if let Some(first) = first_outcome(d) {
                if s(&first, "type") == Some("escalate") {
                    escalates.push((
                        d.get("priority").and_then(Value::as_i64).unwrap_or(0),
                        s(&first, "escalation_id").unwrap_or("").to_string(),
                    ));
                }
            }
        }
        for i in 0..escalates.len() {
            for j in (i + 1)..escalates.len() {
                if escalates[i].0 == escalates[j].0 && escalates[i].1 != escalates[j].1 {
                    let mut m = result("MALFORMED");
                    m.insert("reason_code".into(), json!("ambiguous_escalation"));
                    m.insert("act_digest".into(), json!(digest));
                    return finish(m);
                }
            }
        }
    }

    // ---- §6 step 6: testimony (§3.3, in the text's order).
    for st in &testimony {
        let claim = s(st, "claim").unwrap_or("");
        let kid = s(st, "kid").unwrap_or("");
        let algorithm = s(st, "algorithm").unwrap_or("");
        let input = chain_input(cfg, &certs, now, &empty_strings, &empty_values);
        let purpose = Purpose::Statement {
            kind: "claim",
            name: claim,
            kid,
            suite: algorithm,
            meta: &meta,
        };
        let res = chain::resolve(&input, &purpose);
        if res.decision == "OUT_OF_SCOPE" {
            let mut m = result("TESTIMONY_OUT_OF_SCOPE");
            m.insert("claim".into(), json!(claim));
            if let Some(d) = &res.dimension {
                m.insert("dimension".into(), json!(d));
            }
            m.insert("act_digest".into(), json!(digest));
            return finish(m);
        }
        if res.decision != "RESOLVED" {
            let mut m = result("TESTIMONY_INVALID");
            m.insert("claim".into(), json!(claim));
            // The Act layer names a witness whose key does not
            // resolve with its own reason (the mutants arbitrated
            // it); other resolution failures carry the chain's.
            let reason = if res.decision == "ISSUER_NOT_RECOGNIZED" {
                "witness_issuer_not_recognized"
            } else {
                res.reason_code.as_deref().unwrap_or("unresolvable")
            };
            m.insert("reason_code".into(), json!(reason));
            m.insert("act_digest".into(), json!(digest));
            return finish(m);
        }
        let pem = match leaf_pem(cfg, &certs, kid) {
            Some(p) => p,
            None => {
                let mut m = result("TESTIMONY_INVALID");
                m.insert("claim".into(), json!(claim));
                m.insert("reason_code".into(), json!("unresolvable"));
                m.insert("act_digest".into(), json!(digest));
                return finish(m);
            }
        };
        let payload = jcs::canonicalize(&json!({
            "claim": st.get("claim").cloned().unwrap_or(Value::Null),
            "value": st.get("value").cloned().unwrap_or(Value::Null),
            "about": st.get("about").cloned().unwrap_or(Value::Null),
            "as_of": st.get("as_of").cloned().unwrap_or(Value::Null),
            "valid_until": st.get("valid_until").cloned().unwrap_or(Value::Null),
            "kid": st.get("kid").cloned().unwrap_or(Value::Null),
        }));
        let proof = json!({ "signature": s(st, "signature").unwrap_or("") });
        let verdict = suites::verify(algorithm, &pem, payload.as_bytes(), &proof);
        if !verdict.ok {
            let mut m = result("TESTIMONY_INVALID");
            m.insert("claim".into(), json!(claim));
            m.insert(
                "reason_code".into(),
                json!(verdict.reason.unwrap_or("bad_signature")),
            );
            m.insert("act_digest".into(), json!(digest));
            return finish(m);
        }
        let as_of = s(st, "as_of").and_then(chain::parse_iso8601);
        let valid_until = s(st, "valid_until").and_then(chain::parse_iso8601);
        match (as_of, valid_until) {
            (Some(a), Some(u)) if a <= now && now <= u => {}
            _ => {
                let mut m = result("TESTIMONY_INVALID");
                m.insert("claim".into(), json!(claim));
                m.insert("reason_code".into(), json!("stale"));
                m.insert("act_digest".into(), json!(digest));
                return finish(m);
            }
        }
        if let Some(about) = s(st, "about") {
            if s(&action, "subject") != Some(about) {
                let mut m = result("TESTIMONY_INVALID");
                m.insert("claim".into(), json!(claim));
                m.insert("reason_code".into(), json!("wrong_subject"));
                m.insert("act_digest".into(), json!(digest));
                return finish(m);
            }
        }
    }

    // ---- §6 step 7: fact channels (§7) and types (§7.1).
    let inputs: Map<String, Value> = artifact
        .get("data_contract")
        .and_then(|d| d.get("inputs"))
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    // Supplied facts per channel, in the order the channels are
    // examined: action, testimony, relying_party, presenter.
    let mut supplied: Vec<(String, Value, &'static str)> = Vec::new();
    if let Some(params) = action.get("params").and_then(Value::as_object) {
        for (k, v) in params {
            supplied.push((k.clone(), v.clone(), "action"));
        }
    }
    if inputs.contains_key("action_type") {
        supplied.push((
            "action_type".into(),
            json!(s(&action, "type").unwrap_or("")),
            "action",
        ));
    }
    for st in &testimony {
        if let Some(claim) = s(st, "claim") {
            supplied.push((
                claim.to_string(),
                st.get("value").cloned().unwrap_or(Value::Null),
                "testimony",
            ));
        }
    }
    if let Some(local) = cfg.local_facts.as_object() {
        for (k, v) in local {
            supplied.push((k.clone(), v.clone(), "relying_party"));
        }
    }
    if let Some(pf) = act.get("presenter_facts").and_then(Value::as_object) {
        for (k, v) in pf {
            supplied.push((k.clone(), v.clone(), "presenter"));
        }
    }
    // READING: the §7 violations are stated over declared inputs —
    // a fact supplied for an input that declares no source, one
    // arriving through another channel than its input declares,
    // and one name arriving through more than one channel. A
    // supplied name no input declares is not a fact the rules can
    // read; it is not counted here. The mutants arbitrate.
    let mut facts: BTreeMap<String, Value> = BTreeMap::new();
    let mut channels: HashMap<String, &'static str> = HashMap::new();
    for (name, value, channel) in &supplied {
        let input = match inputs.get(name) {
            Some(i) => i,
            None => continue,
        };
        if channels.contains_key(name) {
            // One name through more than one channel: the
            // reference names this shape with reason `duplicate`
            // (the mutants arbitrated it).
            let mut m = result("FACT_SOURCE_VIOLATION");
            m.insert("field".into(), json!(name));
            m.insert("reason_code".into(), json!("duplicate"));
            m.insert("act_digest".into(), json!(digest));
            return finish(m);
        }
        channels.insert(name.clone(), channel);
        match s(input, "source") {
            Some(declared) if declared == *channel => {}
            declared => {
                let mut m = result("FACT_SOURCE_VIOLATION");
                m.insert("field".into(), json!(name));
                m.insert(
                    "declared".into(),
                    declared.map(|d| json!(d)).unwrap_or(Value::Null),
                );
                m.insert("supplied_via".into(), json!(channel));
                m.insert("act_digest".into(), json!(digest));
                return finish(m);
            }
        }
        if !value.is_null() {
            facts.insert(name.clone(), value.clone());
        }
    }
    for (name, value, channel) in &supplied {
        if value.is_null() {
            continue;
        }
        let input = match inputs.get(name) {
            Some(i) => i,
            None => continue,
        };
        let declared = s(input, "type").unwrap_or("");
        if !type_accepts(declared, input, value) {
            let mut m = result("FACT_TYPE_VIOLATION");
            m.insert("field".into(), json!(name));
            m.insert("declared".into(), json!(declared));
            m.insert("supplied_via".into(), json!(channel));
            m.insert("act_digest".into(), json!(digest));
            return finish(m);
        }
    }

    // ---- §6.0, applied where evaluation begins: a decision
    // whose first outcome is `set`, an `action` the artifact does
    // not declare, or a type SPEC-001 does not define makes the
    // artifact unevaluable. The mutants place this refusal after
    // testimony and after the fact checks (a tampered statement
    // or a mis-channelled fact on such an artifact is reported
    // first), unlike step 5b's ambiguous-escalation refusal,
    // which stays at 5b.
    {
        let declared_actions: Vec<String> = artifact
            .get("execution")
            .and_then(|e| e.get("actions"))
            .and_then(Value::as_object)
            .map(|o| o.keys().cloned().collect())
            .unwrap_or_default();
        for d in &decisions {
            if let Some(first) = first_outcome(d) {
                let ty = s(&first, "type").unwrap_or("");
                let unevaluable = match ty {
                    "set" => true,
                    "action" => {
                        let name = s(&first, "action_name").unwrap_or("");
                        !declared_actions.iter().any(|a| a == name)
                    }
                    "allow" | "block" | "escalate" | "emit" => false,
                    _ => true,
                };
                if unevaluable {
                    let mut m = result("MALFORMED");
                    m.insert("reason_code".into(), json!("unevaluable_rules"));
                    m.insert("act_digest".into(), json!(digest));
                    return finish(m);
                }
            }
        }
    }

    // ---- §6 step 8: three-valued evaluation (§6.2) and
    // resolution (NOMOS-SPEC-001 §4 over the TRUE decisions).
    let declared_actions: Vec<String> = artifact
        .get("execution")
        .and_then(|e| e.get("actions"))
        .and_then(Value::as_object)
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    let ctx = EvalCtx {
        facts: &facts,
        inputs: &inputs,
    };
    struct Evaluated {
        idx: usize,
        id: String,
        priority: i64,
        outcome: String,
        escalation_id: Option<String>,
        tri: Tri,
        open: BTreeSet<String>,
        obligation: bool,
    }
    let mut evaluated: Vec<Evaluated> = Vec::new();
    for (idx, d) in decisions.iter().enumerate() {
        let first = first_outcome(d);
        let outcome = first
            .as_ref()
            .and_then(|f| s(f, "type"))
            .unwrap_or("")
            .to_string();
        let obligation = outcome == "emit"
            || (outcome == "action"
                && first
                    .as_ref()
                    .and_then(|f| s(f, "action_name"))
                    .map(|n| declared_actions.iter().any(|a| a == n))
                    .unwrap_or(false));
        let (tri, open) = match d.get("when").and_then(Value::as_str) {
            Some(w) => match parse_expr(w) {
                Some(e) => eval_expr(&e, &ctx),
                None => {
                    let mut m = result("MALFORMED");
                    m.insert("reason_code".into(), json!("unevaluable_rules"));
                    m.insert("act_digest".into(), json!(digest));
                    return finish(m);
                }
            },
            None => (Tri::False, BTreeSet::new()),
        };
        evaluated.push(Evaluated {
            idx,
            id: s(d, "id").unwrap_or("").to_string(),
            priority: d.get("priority").and_then(Value::as_i64).unwrap_or(0),
            escalation_id: first
                .as_ref()
                .and_then(|f| s(f, "escalation_id"))
                .map(str::to_string),
            outcome,
            tri,
            open,
            obligation,
        });
    }
    let tie_breaker = artifact
        .get("logic")
        .and_then(|l| l.get("resolution"))
        .and_then(|r| s(r, "tie_breaker"))
        .unwrap_or("")
        .to_string();
    let rank = |outcome: &str| -> i64 {
        match (tie_breaker.as_str(), outcome) {
            ("deny_wins", "block") => 3,
            ("deny_wins", "escalate") => 2,
            ("deny_wins", "allow") => 1,
            ("allow_wins", "allow") => 3,
            ("allow_wins", "escalate") => 2,
            ("allow_wins", "block") => 1,
            ("escalate_wins", "escalate") => 3,
            ("escalate_wins", "block") => 2,
            ("escalate_wins", "allow") => 1,
            _ => 0,
        }
    };
    let deciding: Option<&Evaluated> = evaluated
        .iter()
        .filter(|e| !e.obligation && e.tri == Tri::True)
        .max_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then(rank(&a.outcome).cmp(&rank(&b.outcome)))
                .then(b.idx.cmp(&a.idx))
        });
    let (outcome, deciding_rule): (String, Option<String>) = match deciding {
        Some(d) => (d.outcome.clone(), Some(d.id.clone())),
        None => {
            let default = artifact
                .get("logic")
                .and_then(|l| l.get("resolution"))
                .and_then(|r| s(r, "default_outcome"))
                .unwrap_or("block")
                .to_string();
            (default, None)
        }
    };
    // §6.2: an allow or escalate outcome stands only if no block
    // or escalate decision that outranks it (or ties it under
    // clause (ii)) is undecided.
    if outcome == "allow" || outcome == "escalate" {
        let mut open_rules: Vec<&Evaluated> = Vec::new();
        for e in evaluated.iter().filter(|e| !e.obligation && e.tri == Tri::Undecided) {
            if e.outcome != "block" && e.outcome != "escalate" {
                continue;
            }
            let holds = match deciding {
                None => true,
                Some(d) => {
                    e.priority > d.priority
                        || (e.priority == d.priority
                            && rank(&e.outcome) > rank(&d.outcome))
                        || (e.priority == d.priority
                            && e.outcome == "escalate"
                            && d.outcome == "escalate"
                            && e.escalation_id != d.escalation_id)
                }
            };
            if holds {
                open_rules.push(e);
            }
        }
        if !open_rules.is_empty() {
            open_rules.sort_by(|a, b| b.priority.cmp(&a.priority).then(a.idx.cmp(&b.idx)));
            let mut open_facts: BTreeSet<String> = BTreeSet::new();
            for e in &open_rules {
                open_facts.extend(e.open.iter().cloned());
            }
            let mut m = result("INCOMPLETE");
            m.insert("reason_code".into(), json!("undecided_rules"));
            m.insert(
                "rule".into(),
                deciding_rule.clone().map(|id| json!(id)).unwrap_or(Value::Null),
            );
            m.insert("in_force_source".into(), json!(in_force_source));
            m.insert(
                "currency_policy".into(),
                json!(cfg.currency_policy.clone()),
            );
            m.insert(
                "open_rules".into(),
                json!(open_rules.iter().map(|e| e.id.clone()).collect::<Vec<_>>()),
            );
            m.insert(
                "open_facts".into(),
                json!(open_facts.into_iter().collect::<Vec<_>>()),
            );
            m.insert("act_digest".into(), json!(digest));
            return finish(m);
        }
    }

    let mut m = result(match outcome.as_str() {
        "allow" => "AUTHORIZED",
        "escalate" => "ESCALATED",
        _ => "DENIED",
    });
    m.insert("act_digest".into(), json!(digest));
    m.insert("in_force_source".into(), json!(in_force_source));
    m.insert(
        "currency_policy".into(),
        json!(cfg.currency_policy.clone()),
    );
    match &deciding_rule {
        Some(id) => {
            m.insert("rule".into(), json!(id));
        }
        None => {
            m.insert("rule".into(), Value::Null);
            if outcome == "block" {
                m.insert("reason_code".into(), json!("no_matching_rule"));
            }
        }
    }

    // ---- §6 step 9: count consents (§4.4) for an escalation.
    if outcome == "escalate" {
        let esc_id = deciding
            .and_then(|d| d.escalation_id.clone())
            .unwrap_or_default();
        let escalation = artifact
            .get("governance")
            .and_then(|g| g.get("escalations"))
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|e| s(e, "id") == Some(esc_id.as_str()))
                    .cloned()
            })
            .unwrap_or(Value::Null);
        let role_required = s(&escalation, "role_required").unwrap_or("").to_string();
        let required = escalation
            .get("required_consents")
            .and_then(Value::as_i64)
            .unwrap_or(1);
        m.insert("escalation_id".into(), json!(esc_id));
        match count_consents(act, cfg, &certs, now, &meta, &digest, &role_required) {
            Ok(approvers) => {
                let valid = approvers.len() as i64;
                m.insert("consents_valid".into(), json!(valid));
                m.insert("consents_required".into(), json!(required));
                if valid >= required {
                    m.insert("decision".into(), json!("AUTHORIZED"));
                    m.insert("by_consent".into(), json!(true));
                    m.insert("commit".into(), json!(true));
                }
                return finish(m);
            }
            Err(failure) => {
                let mut fm = result(&failure.0);
                for (k, v) in failure.1 {
                    fm.insert(k, v);
                }
                fm.insert("act_digest".into(), json!(digest));
                return finish(fm);
            }
        }
    }
    finish(m)
}

fn first_outcome(decision: &Value) -> Option<Value> {
    decision
        .get("then")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .cloned()
}

/// §5.4 source 2: an issuer-signed in-force statement carried by
/// the Act. Ok(()) when it establishes this artifact as in force;
/// Err(reason_code) otherwise.
fn verify_in_force_statement(
    act: &Value,
    cfg: &ActConfig,
    certs: &[Value],
    artifact: &Value,
    seal: &Value,
    now: i64,
) -> Result<(), &'static str> {
    let stmt = match act
        .get("authority")
        .and_then(|a| a.get("in_force"))
    {
        Some(v) if v.is_object() => v.clone(),
        _ => return Err("no_in_force_evidence"),
    };
    let meta = artifact.get("meta").cloned().unwrap_or(json!({}));
    let fields = ["artifact_id", "version", "seal_hash", "as_of", "valid_until", "kid", "algorithm", "signature"];
    for f in fields {
        if s(&stmt, f).is_none() {
            return Err("bad_statement");
        }
    }
    if s(&stmt, "artifact_id") != s(&meta, "artifact_id")
        || s(&stmt, "version") != s(&meta, "version")
        || s(&stmt, "seal_hash") != s(seal, "hash")
        || s(&stmt, "kid") != s(seal, "kid")
    {
        return Err("statement_mismatch");
    }
    let as_of = chain::parse_iso8601(s(&stmt, "as_of").unwrap_or(""));
    let valid_until = chain::parse_iso8601(s(&stmt, "valid_until").unwrap_or(""));
    let (as_of, valid_until) = match (as_of, valid_until) {
        (Some(a), Some(u)) => (a, u),
        _ => return Err("bad_statement"),
    };
    if valid_until - as_of > 86_400 || valid_until <= as_of {
        return Err("statement_window");
    }
    let algorithm = s(&stmt, "algorithm").unwrap_or("");
    if algorithm != "Ed25519" && algorithm != "ES256" {
        return Err("bad_statement");
    }
    let pem = match leaf_pem(cfg, certs, s(&stmt, "kid").unwrap_or("")) {
        Some(p) => p,
        None => return Err("bad_signature"),
    };
    let payload = jcs::canonicalize(&json!({
        "artifact_id": stmt.get("artifact_id").cloned().unwrap_or(Value::Null),
        "version": stmt.get("version").cloned().unwrap_or(Value::Null),
        "seal_hash": stmt.get("seal_hash").cloned().unwrap_or(Value::Null),
        "as_of": stmt.get("as_of").cloned().unwrap_or(Value::Null),
        "valid_until": stmt.get("valid_until").cloned().unwrap_or(Value::Null),
        "kid": stmt.get("kid").cloned().unwrap_or(Value::Null),
    }));
    let proof = json!({ "signature": s(&stmt, "signature").unwrap_or("") });
    let verdict = suites::verify(algorithm, &pem, payload.as_bytes(), &proof);
    if !verdict.ok {
        return Err("bad_signature");
    }
    if now < as_of || now > valid_until {
        return Err("stale");
    }
    Ok(())
}

/// §4.4 consent counting. Returns the distinct approvers whose
/// consents count, or the rejecting verdict (decision, fields).
/// READING (arbitrated by the role_consent mutants): every
/// consent is checked in full — resolution against its own
/// stated role, binding, signature — and a failure anywhere
/// rejects the Act; only then do the valid consents whose role
/// is the required one and whose decision is approve count,
/// which is what "a valid consent for a different role is
/// ignored" leaves standing. Checks run in the order
/// resolve → binding → signature.
fn count_consents(
    act: &Value,
    cfg: &ActConfig,
    certs: &[Value],
    now: i64,
    meta: &Value,
    digest: &str,
    role_required: &str,
) -> Result<BTreeSet<String>, (String, Map<String, Value>)> {
    let empty_strings: Vec<String> = Vec::new();
    let empty_values: Vec<Value> = Vec::new();
    let consents: Vec<Value> = act
        .get("consents")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut approvers: BTreeSet<String> = BTreeSet::new();
    for c in &consents {
        let role = s(c, "role").unwrap_or("");
        let kid = s(c, "kid").unwrap_or("");
        let algorithm = s(c, "algorithm").unwrap_or("");
        // Resolve every candidate path (§4.4 path independence).
        let input = chain_input(cfg, certs, now, &empty_strings, &empty_values);
        let paths = chain::consent_paths(&input, kid, role, algorithm, meta);
        let person: String = if !paths.admitted_approvers.is_empty() {
            let first = paths.admitted_approvers[0].clone();
            if paths.admitted_approvers.iter().any(|a| a != &first) {
                let mut fields = Map::new();
                fields.insert("reason_code".into(), json!("approver_ambiguous"));
                return Err(("CONSENT_INVALID".into(), fields));
            }
            first
        } else if paths.saw_unpersoned_path {
            let mut fields = Map::new();
            fields.insert("role".into(), json!(role));
            fields.insert("dimension".into(), json!("approver"));
            return Err(("CONSENT_OUT_OF_SCOPE".into(), fields));
        } else {
            match &paths.first_failure {
                Some(f) if f.decision == "OUT_OF_SCOPE" => {
                    let mut fields = Map::new();
                    fields.insert("role".into(), json!(role));
                    if let Some(d) = &f.dimension {
                        fields.insert("dimension".into(), json!(d));
                    }
                    return Err(("CONSENT_OUT_OF_SCOPE".into(), fields));
                }
                Some(f) => {
                    let mut fields = Map::new();
                    // A consent whose key does not resolve is
                    // named for the approver, as a testimony
                    // failure is named for the witness (the
                    // mutants arbitrated both).
                    let reason = if f.decision == "ISSUER_NOT_RECOGNIZED" {
                        "approver_issuer_not_recognized"
                    } else {
                        f.reason_code.as_deref().unwrap_or("unresolvable")
                    };
                    fields.insert("reason_code".into(), json!(reason));
                    return Err(("CONSENT_INVALID".into(), fields));
                }
                None => {
                    let mut fields = Map::new();
                    fields.insert("reason_code".into(), json!("unresolvable"));
                    return Err(("CONSENT_INVALID".into(), fields));
                }
            }
        };
        // The binding digest must be this Act's.
        if s(c, "binding_digest") != Some(digest) {
            let mut fields = Map::new();
            fields.insert("reason_code".into(), json!("binding_mismatch"));
            return Err(("CONSENT_INVALID".into(), fields));
        }
        // The signature over the §4.2 payload (for a passkey,
        // through the §4.5 challenge).
        let pem = match leaf_pem(cfg, certs, kid) {
            Some(p) => p,
            None => {
                let mut fields = Map::new();
                fields.insert("reason_code".into(), json!("unresolvable"));
                return Err(("CONSENT_INVALID".into(), fields));
            }
        };
        let payload = jcs::canonicalize(&json!({
            "binding_digest": c.get("binding_digest").cloned().unwrap_or(Value::Null),
            "role": c.get("role").cloned().unwrap_or(Value::Null),
            "decision": c.get("decision").cloned().unwrap_or(Value::Null),
            "signed_at": c.get("signed_at").cloned().unwrap_or(Value::Null),
            "kid": c.get("kid").cloned().unwrap_or(Value::Null),
        }));
        let proof = if algorithm == "WebAuthn-ES256" {
            json!({
                "authenticator_data": s(c, "authenticator_data").unwrap_or(""),
                "client_data_json": s(c, "client_data_json").unwrap_or(""),
                "signature": s(c, "signature").unwrap_or(""),
            })
        } else {
            json!({ "signature": s(c, "signature").unwrap_or("") })
        };
        let verdict = suites::verify(algorithm, &pem, payload.as_bytes(), &proof);
        if !verdict.ok {
            let mut fields = Map::new();
            fields.insert(
                "reason_code".into(),
                json!(verdict.reason.unwrap_or("bad_signature")),
            );
            return Err(("CONSENT_INVALID".into(), fields));
        }
        if s(c, "decision") == Some("approve") && role == role_required {
            approvers.insert(person);
        }
    }
    Ok(approvers)
}

// ------------------------------------------------------------ types

/// §7.1's type table.
fn type_accepts(declared: &str, input: &Value, value: &Value) -> bool {
    match declared {
        "string" => value.is_string(),
        "number" => value.is_number(),
        "integer" => value
            .as_f64()
            .map(|f| f.fract() == 0.0 && f.is_finite())
            .unwrap_or(false),
        "boolean" => value.is_boolean(),
        "date" => value
            .as_str()
            .map(|t| valid_full_date(t))
            .unwrap_or(false),
        "datetime" => value
            .as_str()
            .map(|t| chain::parse_iso8601(t).is_some())
            .unwrap_or(false),
        "enum" => {
            let v = match value.as_str() {
                Some(v) => v,
                None => return false,
            };
            input
                .get("enum")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().any(|e| e.as_str() == Some(v)))
                .unwrap_or(false)
        }
        "object" => value.is_object(),
        "array" => value.is_array(),
        _ => false,
    }
}

fn valid_full_date(t: &str) -> bool {
    let b = t.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let digits = |lo: usize, hi: usize| -> Option<i64> {
        let mut n: i64 = 0;
        for i in lo..hi {
            if !b[i].is_ascii_digit() {
                return None;
            }
            n = n * 10 + (b[i] - b'0') as i64;
        }
        Some(n)
    };
    match (digits(0, 4), digits(5, 7), digits(8, 10)) {
        (Some(_), Some(m), Some(d)) => (1..=12).contains(&m) && (1..=31).contains(&d),
        _ => false,
    }
}

// ------------------------------------------------- Nomos-Expr v1

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Tri {
    True,
    False,
    Undecided,
}

#[derive(Clone, Debug)]
enum Operand {
    Field(String),
    Lit(Value),
}

#[derive(Clone, Copy, Debug)]
enum CmpOp {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
}

#[derive(Clone, Debug)]
enum Expr {
    Or(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Cmp(CmpOp, Operand, Operand),
    In(Operand, String),
    Contains(Operand, String),
    Between(Operand, String),
    Exists(String),
    Matches(String, String),
    Bare(Operand),
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Str(String),
    Num(f64),
    Op(&'static str),
    LParen,
    RParen,
    Comma,
}

fn tokenize(input: &str) -> Option<Vec<Tok>> {
    let b = input.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i] as char;
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        match b[i] {
            b'(' => {
                toks.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                toks.push(Tok::RParen);
                i += 1;
            }
            b',' => {
                toks.push(Tok::Comma);
                i += 1;
            }
            b'"' | b'\'' => {
                let quote = b[i];
                let mut j = i + 1;
                let mut raw = String::new();
                let mut closed = false;
                while j < b.len() {
                    if b[j] == b'\\' && j + 1 < b.len() {
                        raw.push(b[j] as char);
                        raw.push(b[j + 1] as char);
                        j += 2;
                        continue;
                    }
                    if b[j] == quote {
                        closed = true;
                        break;
                    }
                    raw.push(b[j] as char);
                    j += 1;
                }
                if !closed {
                    return None;
                }
                if quote == b'"' {
                    let wrapped = format!("\"{raw}\"");
                    let parsed: String = serde_json::from_str(&wrapped).ok()?;
                    toks.push(Tok::Str(parsed));
                } else {
                    toks.push(Tok::Str(raw.replace("\\'", "'").replace("\\\\", "\\")));
                }
                i = j + 1;
            }
            b'=' | b'!' | b'>' | b'<' => {
                let two = if i + 1 < b.len() { &input[i..i + 2] } else { "" };
                match two {
                    "==" => {
                        toks.push(Tok::Op("=="));
                        i += 2;
                    }
                    "!=" => {
                        toks.push(Tok::Op("!="));
                        i += 2;
                    }
                    ">=" => {
                        toks.push(Tok::Op(">="));
                        i += 2;
                    }
                    "<=" => {
                        toks.push(Tok::Op("<="));
                        i += 2;
                    }
                    _ if b[i] == b'>' => {
                        toks.push(Tok::Op(">"));
                        i += 1;
                    }
                    _ if b[i] == b'<' => {
                        toks.push(Tok::Op("<"));
                        i += 1;
                    }
                    _ => return None,
                }
            }
            _ => {
                if c.is_ascii_alphabetic() || c == '_' {
                    let mut j = i;
                    while j < b.len()
                        && ((b[j] as char).is_ascii_alphanumeric()
                            || b[j] == b'_'
                            || b[j] == b'.')
                    {
                        j += 1;
                    }
                    toks.push(Tok::Ident(input[i..j].to_string()));
                    i = j;
                } else if c.is_ascii_digit()
                    || (c == '-' && i + 1 < b.len() && (b[i + 1] as char).is_ascii_digit())
                {
                    let mut j = i;
                    if b[j] == b'-' {
                        j += 1;
                    }
                    while j < b.len()
                        && ((b[j] as char).is_ascii_digit()
                            || b[j] == b'.'
                            || b[j] == b'e'
                            || b[j] == b'E'
                            || ((b[j] == b'+' || b[j] == b'-')
                                && j > i
                                && (b[j - 1] == b'e' || b[j - 1] == b'E')))
                    {
                        j += 1;
                    }
                    let n: f64 = input[i..j].parse().ok()?;
                    toks.push(Tok::Num(n));
                    i = j;
                } else {
                    return None;
                }
            }
        }
    }
    Some(toks)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }
    fn peek_keyword(&self, kw: &str) -> bool {
        matches!(self.peek(), Some(Tok::Ident(s)) if s == kw)
    }

    fn parse_or(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_and()?;
        while self.peek_keyword("or") {
            self.next();
            let rhs = self.parse_and()?;
            lhs = Expr::Or(Box::new(lhs), Box::new(rhs));
        }
        Some(lhs)
    }
    fn parse_and(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_unary()?;
        while self.peek_keyword("and") {
            self.next();
            let rhs = self.parse_unary()?;
            lhs = Expr::And(Box::new(lhs), Box::new(rhs));
        }
        Some(lhs)
    }
    fn parse_unary(&mut self) -> Option<Expr> {
        if self.peek_keyword("not") {
            self.next();
            return Some(Expr::Not(Box::new(self.parse_unary()?)));
        }
        if matches!(self.peek(), Some(Tok::LParen)) {
            self.next();
            let e = self.parse_or()?;
            if !matches!(self.next(), Some(Tok::RParen)) {
                return None;
            }
            return Some(e);
        }
        self.parse_cmp()
    }
    fn parse_cmp(&mut self) -> Option<Expr> {
        // Functions first: exists(field), matches(field, "re").
        if let Some(Tok::Ident(name)) = self.peek().cloned() {
            if (name == "exists" || name == "matches")
                && matches!(self.toks.get(self.pos + 1), Some(Tok::LParen))
            {
                self.next();
                self.next();
                let field = match self.next() {
                    Some(Tok::Ident(f)) => f,
                    _ => return None,
                };
                if name == "exists" {
                    if !matches!(self.next(), Some(Tok::RParen)) {
                        return None;
                    }
                    return Some(Expr::Exists(field));
                }
                if !matches!(self.next(), Some(Tok::Comma)) {
                    return None;
                }
                let pattern = match self.next() {
                    Some(Tok::Str(p)) => p,
                    _ => return None,
                };
                if !matches!(self.next(), Some(Tok::RParen)) {
                    return None;
                }
                return Some(Expr::Matches(field, pattern));
            }
        }
        let lhs = self.parse_operand()?;
        match self.peek().cloned() {
            Some(Tok::Op(op)) => {
                self.next();
                let rhs = self.parse_operand()?;
                let op = match op {
                    "==" => CmpOp::Eq,
                    "!=" => CmpOp::Ne,
                    ">" => CmpOp::Gt,
                    ">=" => CmpOp::Ge,
                    "<" => CmpOp::Lt,
                    "<=" => CmpOp::Le,
                    _ => return None,
                };
                Some(Expr::Cmp(op, lhs, rhs))
            }
            Some(Tok::Ident(kw)) if kw == "in" || kw == "contains" || kw == "between" => {
                self.next();
                let rhs = match self.next() {
                    Some(Tok::Str(v)) => v,
                    _ => return None,
                };
                match kw.as_str() {
                    "in" => Some(Expr::In(lhs, rhs)),
                    "contains" => Some(Expr::Contains(lhs, rhs)),
                    _ => Some(Expr::Between(lhs, rhs)),
                }
            }
            _ => Some(Expr::Bare(lhs)),
        }
    }
    fn parse_operand(&mut self) -> Option<Operand> {
        match self.next()? {
            Tok::Ident(name) => match name.as_str() {
                "true" => Some(Operand::Lit(json!(true))),
                "false" => Some(Operand::Lit(json!(false))),
                "null" => Some(Operand::Lit(Value::Null)),
                _ => Some(Operand::Field(name)),
            },
            Tok::Str(v) => Some(Operand::Lit(json!(v))),
            Tok::Num(n) => Some(Operand::Lit(json!(n))),
            _ => None,
        }
    }
}

fn parse_expr(text: &str) -> Option<Expr> {
    let toks = tokenize(text)?;
    let mut p = Parser { toks, pos: 0 };
    let e = p.parse_or()?;
    if p.pos != p.toks.len() {
        return None;
    }
    Some(e)
}

struct EvalCtx<'a> {
    facts: &'a BTreeMap<String, Value>,
    inputs: &'a Map<String, Value>,
}

impl EvalCtx<'_> {
    /// A field path read: the root segment names a fact; the rest
    /// navigates object values (§4.4 field paths). Absent when any
    /// hop is missing or the value is null (§6.2 rule 1).
    fn read(&self, path: &str) -> Option<Value> {
        let mut parts = path.splitn(2, '.');
        let root = parts.next()?;
        let mut cur = self.facts.get(root)?.clone();
        if let Some(rest) = parts.next() {
            for seg in rest.split('.') {
                cur = cur.get(seg)?.clone();
            }
        }
        if cur.is_null() {
            None
        } else {
            Some(cur)
        }
    }
    fn declared_source(&self, path: &str) -> Option<&str> {
        let root = path.split('.').next()?;
        self.inputs.get(root).and_then(|i| s(i, "source"))
    }
}

fn operand_value(o: &Operand, ctx: &EvalCtx) -> (Option<Value>, Option<String>) {
    match o {
        Operand::Field(path) => (ctx.read(path), Some(path.clone())),
        Operand::Lit(v) => (Some(v.clone()), None),
    }
}

fn json_type(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn value_eq(a: &Value, b: &Value) -> bool {
    if let (Some(x), Some(y)) = (a.as_f64(), b.as_f64()) {
        if a.is_number() && b.is_number() {
            return x == y;
        }
    }
    a == b
}

fn undecided() -> (Tri, BTreeSet<String>) {
    (Tri::Undecided, BTreeSet::new())
}

fn eval_expr(e: &Expr, ctx: &EvalCtx) -> (Tri, BTreeSet<String>) {
    match e {
        Expr::Or(a, b) => {
            let (ta, oa) = eval_expr(a, ctx);
            let (tb, ob) = eval_expr(b, ctx);
            if ta == Tri::True || tb == Tri::True {
                return (Tri::True, BTreeSet::new());
            }
            if ta == Tri::False && tb == Tri::False {
                return (Tri::False, BTreeSet::new());
            }
            let mut open = BTreeSet::new();
            if ta == Tri::Undecided {
                open.extend(oa);
            }
            if tb == Tri::Undecided {
                open.extend(ob);
            }
            (Tri::Undecided, open)
        }
        Expr::And(a, b) => {
            let (ta, oa) = eval_expr(a, ctx);
            let (tb, ob) = eval_expr(b, ctx);
            if ta == Tri::False || tb == Tri::False {
                return (Tri::False, BTreeSet::new());
            }
            if ta == Tri::True && tb == Tri::True {
                return (Tri::True, BTreeSet::new());
            }
            let mut open = BTreeSet::new();
            if ta == Tri::Undecided {
                open.extend(oa);
            }
            if tb == Tri::Undecided {
                open.extend(ob);
            }
            (Tri::Undecided, open)
        }
        Expr::Not(a) => {
            let (t, o) = eval_expr(a, ctx);
            match t {
                Tri::True => (Tri::False, BTreeSet::new()),
                Tri::False => (Tri::True, BTreeSet::new()),
                Tri::Undecided => (Tri::Undecided, o),
            }
        }
        Expr::Cmp(op, l, r) => eval_cmp(*op, l, r, ctx),
        Expr::In(l, list) => {
            let (v, field) = operand_value(l, ctx);
            let v = match v {
                Some(v) => v,
                None => {
                    let mut o = BTreeSet::new();
                    if let Some(f) = field {
                        o.insert(f);
                    }
                    return (Tri::Undecided, o);
                }
            };
            let parts: Vec<&str> = list.split(',').collect();
            let hit = match &v {
                Value::String(text) => parts.iter().any(|p| *p == text.as_str()),
                Value::Number(n) => parts
                    .iter()
                    .any(|p| p.trim().parse::<f64>().map(|x| Some(x) == n.as_f64()).unwrap_or(false)),
                Value::Bool(b) => parts.iter().any(|p| *p == if *b { "true" } else { "false" }),
                _ => {
                    let mut o = BTreeSet::new();
                    if let Some(f) = field {
                        o.insert(f);
                    }
                    return (Tri::Undecided, o);
                }
            };
            (if hit { Tri::True } else { Tri::False }, BTreeSet::new())
        }
        Expr::Contains(l, needle) => {
            let (v, field) = operand_value(l, ctx);
            let v = match v {
                Some(v) => v,
                None => {
                    let mut o = BTreeSet::new();
                    if let Some(f) = field {
                        o.insert(f);
                    }
                    return (Tri::Undecided, o);
                }
            };
            match v.as_str() {
                Some(text) => (
                    if text.to_lowercase().contains(&needle.to_lowercase()) {
                        Tri::True
                    } else {
                        Tri::False
                    },
                    BTreeSet::new(),
                ),
                None => {
                    let mut o = BTreeSet::new();
                    if let Some(f) = field {
                        o.insert(f);
                    }
                    (Tri::Undecided, o)
                }
            }
        }
        Expr::Between(l, range) => {
            let (v, field) = operand_value(l, ctx);
            let v = match v {
                Some(v) => v,
                None => {
                    let mut o = BTreeSet::new();
                    if let Some(f) = field {
                        o.insert(f);
                    }
                    return (Tri::Undecided, o);
                }
            };
            let bounds: Vec<f64> = range
                .split(',')
                .filter_map(|p| p.trim().parse::<f64>().ok())
                .collect();
            match (v.as_f64().filter(|_| v.is_number()), bounds.as_slice()) {
                (Some(x), [lo, hi]) => (
                    if x >= *lo && x <= *hi {
                        Tri::True
                    } else {
                        Tri::False
                    },
                    BTreeSet::new(),
                ),
                _ => {
                    let mut o = BTreeSet::new();
                    if let Some(f) = field {
                        o.insert(f);
                    }
                    (Tri::Undecided, o)
                }
            }
        }
        Expr::Exists(path) => match ctx.read(path) {
            Some(_) => (Tri::True, BTreeSet::new()),
            None => match ctx.declared_source(path) {
                Some("action") | Some("relying_party") => (Tri::False, BTreeSet::new()),
                _ => {
                    let mut o = BTreeSet::new();
                    o.insert(path.clone());
                    (Tri::Undecided, o)
                }
            },
        },
        Expr::Matches(path, pattern) => {
            match ctx.read(path) {
                Some(v) => match v.as_str() {
                    Some(text) => match regex::Regex::new(pattern) {
                        Ok(re) => (
                            if re.is_match(text) { Tri::True } else { Tri::False },
                            BTreeSet::new(),
                        ),
                        Err(_) => undecided(),
                    },
                    None => {
                        let mut o = BTreeSet::new();
                        o.insert(path.clone());
                        (Tri::Undecided, o)
                    }
                },
                None => {
                    let mut o = BTreeSet::new();
                    o.insert(path.clone());
                    (Tri::Undecided, o)
                }
            }
        }
        Expr::Bare(o) => {
            let (v, field) = operand_value(o, ctx);
            match v {
                Some(Value::Bool(b)) => (
                    if b { Tri::True } else { Tri::False },
                    BTreeSet::new(),
                ),
                _ => {
                    let mut open = BTreeSet::new();
                    if let Some(f) = field {
                        open.insert(f);
                    }
                    (Tri::Undecided, open)
                }
            }
        }
    }
}

fn eval_cmp(op: CmpOp, l: &Operand, r: &Operand, ctx: &EvalCtx) -> (Tri, BTreeSet<String>) {
    let (lv, lf) = operand_value(l, ctx);
    let (rv, rf) = operand_value(r, ctx);
    let mut open = BTreeSet::new();
    if lv.is_none() {
        if let Some(f) = &lf {
            open.insert(f.clone());
        }
    }
    if rv.is_none() {
        if let Some(f) = &rf {
            open.insert(f.clone());
        }
    }
    let (lv, rv) = match (lv, rv) {
        (Some(a), Some(b)) => (a, b),
        _ => return (Tri::Undecided, open),
    };
    match op {
        CmpOp::Eq | CmpOp::Ne => {
            if json_type(&lv) != json_type(&rv) {
                // §6.2 rule 3: operands of different JSON types are
                // outside the primitive's domain; the field operands
                // are the ones that left it undecided.
                if let Some(f) = &lf {
                    open.insert(f.clone());
                }
                if let Some(f) = &rf {
                    open.insert(f.clone());
                }
                return (Tri::Undecided, open);
            }
            let eq = value_eq(&lv, &rv);
            (
                if eq == matches!(op, CmpOp::Eq) {
                    Tri::True
                } else {
                    Tri::False
                },
                BTreeSet::new(),
            )
        }
        CmpOp::Gt | CmpOp::Ge | CmpOp::Lt | CmpOp::Le => {
            let ord: Option<std::cmp::Ordering> = match (&lv, &rv) {
                (Value::Number(a), Value::Number(b)) => {
                    a.as_f64().zip(b.as_f64()).and_then(|(x, y)| x.partial_cmp(&y))
                }
                (Value::String(a), Value::String(b)) => Some(a.cmp(b)),
                _ => None,
            };
            match ord {
                Some(o) => {
                    let hit = match op {
                        CmpOp::Gt => o == std::cmp::Ordering::Greater,
                        CmpOp::Ge => o != std::cmp::Ordering::Less,
                        CmpOp::Lt => o == std::cmp::Ordering::Less,
                        CmpOp::Le => o != std::cmp::Ordering::Greater,
                        _ => unreachable!(),
                    };
                    (if hit { Tri::True } else { Tri::False }, BTreeSet::new())
                }
                None => {
                    if let Some(f) = &lf {
                        open.insert(f.clone());
                    }
                    if let Some(f) = &rf {
                        open.insert(f.clone());
                    }
                    (Tri::Undecided, open)
                }
            }
        }
    }
}
