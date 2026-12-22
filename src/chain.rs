//! NOMOS-SPEC-007 chain-of-trust resolution, slice 3.
//!
//! The contract is the specification text (base 1.7.0 plus the
//! 1.8.0, 1.9.0 and 1.11.0 revision drafts) and each vector file's
//! own `_readme`. Nothing from the authors' reference code or
//! checkers was read.
//!
//! Resolution is target-first (§4.2a): candidate paths from the
//! target key toward the pinned root are enumerated over the
//! unordered certificate set, tried in a deterministic order (see
//! `ORDER` below), and validated root-first with the §3.3 check
//! order of rev. 1.9 — canonical child key, kid binding, suite
//! permission, signature (carried by the slice-2 suite verifier),
//! validity window, certificate revocation, key revocation, scope
//! parse, narrowing. The first candidate that validates and whose
//! effective scope the purpose admits resolves the key; if none
//! does, the first candidate's failure is reported. For an
//! artifact, the seal (NOMOS-SPEC-001 §8) is checked once, after
//! the path is chosen (§4.7): the hash over the JCS canonical form
//! of the artifact without its seal, then the signature over
//! JCS({hash, signed_by}) under the resolved key.
//!
//! Candidate order: the texts say candidates are tried in
//! certificate-fingerprint order, but the published vectors pin
//! the rule more precisely than the prose does — see SLICE-3.md
//! for the measured rule and the case that discriminates it.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::jcs;
use crate::keys::{compute_kid, is_canonical_chain_key, parse_spki_pem, pem_to_der};
use crate::suites;

/// Which revision's rules a vector file exercises.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Revision {
    Base17,
    Rev19,
    Rev111,
}

/// How candidate paths are ordered. The variants exist so the
/// published vectors themselves can arbitrate between the readings
/// the texts admit; `MEASURED` names the one the vectors choose.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OrderRule {
    /// Fingerprints of the path's certificates, leaf-first,
    /// ascending (a depth-first walk sorting each level the same
    /// way produces exactly this order).
    LeafFpAsc,
    /// The same sequence, descending.
    LeafFpDesc,
    /// Fingerprints root-first, ascending.
    RootFpAsc,
    /// Fingerprints root-first, descending.
    RootFpDesc,
    /// The largest fingerprint on the path, ascending.
    MaxFpAsc,
    /// The smallest fingerprint on the path, ascending.
    MinFpAsc,
    /// The leaf-adjacent certificate's fingerprint, ascending.
    LeafCertFpAsc,
    /// The leaf-adjacent certificate's fingerprint, descending.
    LeafCertFpDesc,
    /// The root-adjacent certificate's fingerprint, ascending.
    RootCertFpAsc,
    /// The root-adjacent certificate's fingerprint, descending.
    RootCertFpDesc,
    /// Parent kids along the path, leaf-first, ascending.
    ParentKidAsc,
}

/// The rule the published vectors measure out to (SLICE-3.md).
pub const MEASURED_ORDER: OrderRule = OrderRule::LeafFpAsc;

// ------------------------------------------------------------ results

/// A chain-resolution outcome in the vector files' own field shape.
/// Absent fields stay absent: the 1.9/1.11 `_readme` requires a
/// field absent from `expected` to be absent from the result.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ChainResult {
    pub decision: String,
    pub reason_code: Option<String>,
    pub dimension: Option<String>,
    pub revoked_kid: Option<String>,
    pub revoked_fingerprint: Option<String>,
    pub leaf_kid: Option<String>,
    pub path: Option<Vec<String>>,
    pub effective_scope: Option<String>,
    pub revocation_checked: Option<String>,
}

impl ChainResult {
    fn malformed(reason: &str) -> Self {
        ChainResult {
            decision: "MALFORMED".into(),
            reason_code: Some(reason.into()),
            ..Default::default()
        }
    }
    fn fail(
        decision: &str,
        reason_code: Option<&str>,
        dimension: Option<&str>,
        revoked_kid: Option<&str>,
        revoked_fingerprint: Option<&str>,
    ) -> Self {
        ChainResult {
            decision: decision.into(),
            reason_code: reason_code.map(str::to_string),
            dimension: dimension.map(str::to_string),
            revoked_kid: revoked_kid.map(str::to_string),
            revoked_fingerprint: revoked_fingerprint.map(str::to_string),
            ..Default::default()
        }
    }
    /// The result as a JSON object carrying exactly the fields
    /// that are present, for comparison against `expected`.
    pub fn to_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("decision".into(), json!(self.decision));
        if let Some(r) = &self.reason_code {
            obj.insert("reason_code".into(), json!(r));
        }
        if let Some(d) = &self.dimension {
            obj.insert("dimension".into(), json!(d));
        }
        if let Some(k) = &self.revoked_kid {
            obj.insert("revoked_kid".into(), json!(k));
        }
        if let Some(f) = &self.revoked_fingerprint {
            obj.insert("revoked_fingerprint".into(), json!(f));
        }
        if let Some(k) = &self.leaf_kid {
            obj.insert("leaf_kid".into(), json!(k));
        }
        if let Some(p) = &self.path {
            obj.insert("path".into(), json!(p));
        }
        if let Some(s) = &self.effective_scope {
            obj.insert("effective_scope".into(), json!(s));
        }
        if let Some(r) = &self.revocation_checked {
            obj.insert("revocation_checked".into(), json!(r));
        }
        Value::Object(obj)
    }
}

// -------------------------------------------------------------- times

/// Parse the ISO 8601 UTC timestamps the fixtures use
/// (`YYYY-MM-DDTHH:MM:SS[.fff][Z|±HH:MM]`) to epoch seconds.
/// Fractional seconds are dropped: every fixture time is whole.
pub fn parse_iso8601(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20 {
        return None;
    }
    let num = |from: usize, len: usize| -> Option<i64> {
        let mut v: i64 = 0;
        for i in from..from + len {
            let c = *b.get(i)?;
            if !c.is_ascii_digit() {
                return None;
            }
            v = v * 10 + (c - b'0') as i64;
        }
        Some(v)
    };
    if b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (year, month, day) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (hour, min, sec) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    let mut idx = 19;
    if b.get(idx) == Some(&b'.') {
        idx += 1;
        while b.get(idx).map(|c| c.is_ascii_digit()) == Some(true) {
            idx += 1;
        }
    }
    let offset: i64 = match b.get(idx) {
        Some(b'Z') => 0,
        Some(&sign @ (b'+' | b'-')) => {
            let oh = num(idx + 1, 2)?;
            let om = num(idx + 4, 2)?;
            let v = oh * 3600 + om * 60;
            if sign == b'+' {
                v
            } else {
                -v
            }
        }
        _ => return None,
    };
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3600 + min * 60 + sec - offset)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

// -------------------------------------------------------------- scope

#[derive(Clone, PartialEq, Debug)]
enum ScopeValue {
    Single(String),
    Set(Vec<String>),
}

#[derive(Clone, PartialEq, Debug)]
struct Term {
    dim: String,
    value: ScopeValue,
}

/// An accumulated effective scope: terms in first-appearance
/// order along the path, root first (§3.8 of rev. 1.9).
#[derive(Clone, Default, Debug)]
struct EffScope {
    terms: Vec<Term>,
}

const SUITE_REGISTRY: [&str; 3] = ["Ed25519", "ES256", "WebAuthn-ES256"];

/// Parse one certificate's scope string. `Err(())` is the texts'
/// malformed scope: a term without a colon, a dimension repeated,
/// a suite set naming an unregistered suite, naming one twice, or
/// joining WebAuthn-ES256 with another suite, an approver value
/// naming more than one person, or an empty name in a set.
fn parse_scope(scope: &str) -> Result<Vec<Term>, ()> {
    let mut terms: Vec<Term> = Vec::new();
    if scope.trim().is_empty() {
        return Ok(terms);
    }
    for raw in scope.split_whitespace() {
        let (dim, value) = raw.split_once(':').ok_or(())?;
        if dim.is_empty() || value.is_empty() {
            return Err(());
        }
        if terms.iter().any(|t| t.dim == dim) {
            return Err(());
        }
        let parsed = match dim {
            "suite" => {
                let mut set: Vec<String> = Vec::new();
                for name in value.split(',') {
                    if !SUITE_REGISTRY.contains(&name) || set.iter().any(|s| s == name) {
                        return Err(());
                    }
                    set.push(name.to_string());
                }
                if set.len() > 1 && set.iter().any(|s| s == "WebAuthn-ES256") {
                    return Err(());
                }
                ScopeValue::Set(set)
            }
            "claim" | "consent" => {
                let mut set: Vec<String> = Vec::new();
                for name in value.split(',') {
                    if name.is_empty() {
                        return Err(());
                    }
                    if !set.iter().any(|s| s == name) {
                        set.push(name.to_string());
                    }
                }
                ScopeValue::Set(set)
            }
            "approver" => {
                if value.contains(',') {
                    return Err(());
                }
                ScopeValue::Single(value.to_string())
            }
            _ => ScopeValue::Single(value.to_string()),
        };
        terms.push(Term {
            dim: dim.to_string(),
            value: parsed,
        });
    }
    Ok(terms)
}

impl EffScope {
    fn get(&self, dim: &str) -> Option<&ScopeValue> {
        self.terms.iter().find(|t| t.dim == dim).map(|t| &t.value)
    }

    /// Whether this scope permits signing under `algorithm`
    /// (§3.3 check 3): a suite term decides; without one, any
    /// suite a key may hold is permitted except WebAuthn-ES256,
    /// which must always be named.
    fn permits_suite(&self, algorithm: &str) -> bool {
        match self.get("suite") {
            Some(ScopeValue::Set(set)) => set.iter().any(|s| s == algorithm),
            _ => algorithm != "WebAuthn-ES256",
        }
    }

    /// Accumulate one certificate's scope over this one. The
    /// caller has already proven the certificate narrows.
    fn narrowed_by(&self, cert_terms: &[Term]) -> EffScope {
        let mut out = self.clone();
        for term in cert_terms {
            if let Some(existing) = out.terms.iter_mut().find(|t| t.dim == term.dim) {
                existing.value = term.value.clone();
            } else {
                out.terms.push(term.clone());
            }
        }
        out
    }

    fn render(&self) -> Option<String> {
        if self.terms.is_empty() {
            return None;
        }
        let parts: Vec<String> = self
            .terms
            .iter()
            .map(|t| match &t.value {
                ScopeValue::Single(v) => format!("{}:{}", t.dim, v),
                ScopeValue::Set(set) => format!("{}:{}", t.dim, set.join(",")),
            })
            .collect();
        Some(parts.join(" "))
    }
}

fn industry_contains(scope_value: &str, declared: &str) -> bool {
    declared == scope_value
        || declared
            .strip_prefix(scope_value)
            .map(|rest| rest.starts_with('/'))
            .unwrap_or(false)
}

fn jurisdiction_well_formed(code: &str) -> bool {
    let b = code.as_bytes();
    if b.len() < 2 || !b[0].is_ascii_uppercase() || !b[1].is_ascii_uppercase() {
        return false;
    }
    if b.len() == 2 {
        return true;
    }
    if b[2] != b'-' || b.len() < 4 || b.len() > 5 {
        return false;
    }
    b[3..]
        .iter()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

fn jurisdiction_contains(scope_value: &str, code: &str) -> bool {
    code == scope_value
        || code
            .strip_prefix(scope_value)
            .map(|rest| rest.starts_with('-'))
            .unwrap_or(false)
}

/// Whether `child` narrows `parent` on one dimension (§3.4):
/// equality for exact dimensions, segment-boundary containment
/// for industry, subdivision containment for jurisdiction, subset
/// for the set dimensions. Introducing a dimension the parent
/// leaves unconstrained always narrows; the caller handles the
/// presence cases.
fn narrows(dim: &str, parent: &ScopeValue, child: &ScopeValue) -> bool {
    match (dim, parent, child) {
        ("industry", ScopeValue::Single(p), ScopeValue::Single(c)) => {
            industry_contains(p, c)
        }
        ("jurisdiction", ScopeValue::Single(p), ScopeValue::Single(c)) => {
            jurisdiction_contains(p, c)
        }
        (_, ScopeValue::Set(p), ScopeValue::Set(c)) => {
            c.iter().all(|name| p.iter().any(|held| held == name))
        }
        (_, ScopeValue::Single(p), ScopeValue::Single(c)) => p == c,
        _ => false,
    }
}

/// The artifact-matching dimensions against an artifact's `meta`,
/// shared by both purposes. Returns the refusing dimension.
fn meta_refusal(dim: &str, value: &ScopeValue, meta: &Value) -> Option<String> {
    match (dim, value) {
        ("artifact", ScopeValue::Single(want)) => {
            if meta.get("artifact_id").and_then(Value::as_str) == Some(want.as_str()) {
                None
            } else {
                Some("artifact".into())
            }
        }
        ("industry", ScopeValue::Single(want)) => {
            match meta.get("industry").and_then(Value::as_str) {
                Some(declared) if industry_contains(want, declared) => None,
                _ => Some("industry".into()),
            }
        }
        ("jurisdiction", ScopeValue::Single(want)) => {
            let codes = meta.get("jurisdiction_codes").and_then(Value::as_array);
            match codes {
                Some(list) if !list.is_empty() => {
                    let all_in = list.iter().all(|c| match c.as_str() {
                        Some(code) => {
                            jurisdiction_well_formed(code) && jurisdiction_contains(want, code)
                        }
                        None => false,
                    });
                    if all_in {
                        None
                    } else {
                        Some("jurisdiction".into())
                    }
                }
                _ => Some("jurisdiction".into()),
            }
        }
        _ => None,
    }
}

/// Admission for an artifact sealed under `seal_suite` (§3.8):
/// the first term that refuses, in effective-scope order.
fn admit_artifact(eff: &EffScope, meta: &Value, seal_suite: &str) -> Option<String> {
    for term in &eff.terms {
        match term.dim.as_str() {
            "artifact" | "industry" | "jurisdiction" => {
                if let Some(d) = meta_refusal(&term.dim, &term.value, meta) {
                    return Some(d);
                }
            }
            "suite" => {
                if let ScopeValue::Set(set) = &term.value {
                    if !set.iter().any(|s| s == seal_suite) {
                        return Some("suite".into());
                    }
                }
            }
            // claim, consent, approver and every unknown dimension
            // refuse an artifact: a statement key cannot seal.
            other => return Some(other.to_string()),
        }
    }
    if eff.get("suite").is_none() && seal_suite == "WebAuthn-ES256" {
        return Some("suite".into());
    }
    None
}

/// Admission for a statement of kind `kind` about `name`, signed
/// under `suite`, against the act's authority `meta` (§3.8).
fn admit_statement(
    eff: &EffScope,
    kind: &str,
    name: &str,
    suite: &str,
    meta: &Value,
) -> Option<String> {
    match eff.get(kind) {
        Some(ScopeValue::Set(set)) if set.iter().any(|n| n == name) => {}
        _ => return Some(kind.to_string()),
    }
    for term in &eff.terms {
        if term.dim == kind {
            continue;
        }
        match term.dim.as_str() {
            "artifact" | "industry" | "jurisdiction" => {
                if let Some(d) = meta_refusal(&term.dim, &term.value, meta) {
                    return Some(d);
                }
            }
            "suite" => {
                if let ScopeValue::Set(set) = &term.value {
                    if !set.iter().any(|s| s == suite) {
                        return Some("suite".into());
                    }
                }
            }
            "approver" => {
                if kind != "consent" {
                    return Some("approver".into());
                }
            }
            other => return Some(other.to_string()),
        }
    }
    if eff.get("suite").is_none() && suite == "WebAuthn-ES256" {
        return Some("suite".into());
    }
    None
}

// --------------------------------------------------------- resolution

/// What a resolution is for: an artifact's seal, or a statement
/// key (the vector files' `statement` object — resolution only;
/// the statement's own signature is the Act layer's check).
pub enum Purpose<'a> {
    Artifact { artifact: &'a Value },
    Statement {
        kind: &'a str,
        name: &'a str,
        kid: &'a str,
        suite: &'a str,
        meta: &'a Value,
    },
    /// Slice 4 (SPEC-007 rev. 1.10 §5.1a rule 3 and §5.3a
    /// step 4): a key acting by signing — a revocation parent or
    /// a list signer. The key resolves if some candidate path
    /// validates and the target's effective scope permits
    /// `suite` (§3.6); no other dimension refuses, because the
    /// texts name suite permission as this purpose.
    Signing { kid: &'a str, suite: &'a str },
}

/// One presented case's chain material.
pub struct ChainInput<'a> {
    pub revision: Revision,
    pub order: OrderRule,
    pub root_pem: &'a str,
    pub now: i64,
    pub certs: &'a [Value],
    pub revoked_kids: &'a [String],
    pub revoked_certs: &'a [String],
    pub staples: &'a [Value],
}

/// Precomputed per-certificate facts: the §3.2 signed payload's
/// canonical bytes (for the signature check) and its §5.4
/// fingerprint.
struct CertInfo {
    parent_kid: String,
    child_kid: String,
    fingerprint: String,
    signature: String,
}

pub fn cert_payload(cert: &Value) -> Value {
    json!({
        "parent_kid": cert.get("parent_kid").cloned().unwrap_or(Value::Null),
        "child_kid": cert.get("child_kid").cloned().unwrap_or(Value::Null),
        "child_public_key_pem": cert
            .get("child_public_key_pem")
            .cloned()
            .unwrap_or(Value::Null),
        "scope": cert.get("scope").cloned().unwrap_or(Value::Null),
        "issued_at": cert.get("issued_at").cloned().unwrap_or(Value::Null),
        "expires_at": cert.get("expires_at").cloned().unwrap_or(Value::Null),
    })
}

pub fn cert_fingerprint(cert: &Value) -> String {
    let canonical = jcs::canonicalize(&cert_payload(cert));
    format!("{:x}", Sha256::digest(canonical.as_bytes()))
}

pub fn str_field<'a>(v: &'a Value, field: &str) -> Option<&'a str> {
    v.get(field).and_then(Value::as_str)
}

/// One certificate's shape, as the §4.4 gate checks it: an
/// object whose seven named fields are non-empty strings, an
/// algorithm of Ed25519 or ES256, and a string scope when one is
/// present. Shared by the gate and by slice 4's pool filter.
pub fn cert_well_formed(cert: &Value) -> bool {
    if !cert.is_object() {
        return false;
    }
    for field in [
        "parent_kid",
        "child_kid",
        "child_public_key_pem",
        "issued_at",
        "expires_at",
        "algorithm",
        "signature",
    ] {
        match str_field(cert, field) {
            Some(s) if !s.is_empty() => {}
            _ => return false,
        }
    }
    match str_field(cert, "algorithm") {
        Some("Ed25519") | Some("ES256") => {}
        _ => return false,
    }
    if let Some(scope) = cert.get("scope") {
        if !scope.is_string() {
            return false;
        }
    }
    true
}

/// The MALFORMED gates (§4.4 of rev. 1.9), in their order: the
/// certificate set, then the artifact and its seal, then the
/// staples. Returns the reason code when a gate fires.
fn malformed_gate(input: &ChainInput, purpose: &Purpose) -> Option<&'static str> {
    if input.certs.len() > 20 {
        return Some("chain_over_length_cap");
    }
    for cert in input.certs {
        if !cert_well_formed(cert) {
            return Some("bad_certificate");
        }
    }
    if let Purpose::Artifact { artifact } = purpose {
        let seal = artifact.get("seal");
        let sealed = seal
            .and_then(|s| str_field(s, "status"))
            .map(|s| s == "sealed")
            .unwrap_or(false);
        if !artifact.is_object() || !sealed {
            return Some("unsealed_artifact");
        }
        let seal = seal.expect("sealed seal exists");
        match str_field(seal, "signature_algorithm") {
            Some("Ed25519") | Some("ES256") => {}
            _ => return Some("seal_algorithm"),
        }
        for field in ["hash", "signature", "kid"] {
            match str_field(seal, field) {
                Some(s) if !s.is_empty() => {}
                _ => return Some("bad_artifact"),
            }
        }
        match seal.get("signed_by") {
            Some(v) if !v.is_null() => {}
            _ => return Some("bad_artifact"),
        }
    }
    for staple in input.staples {
        if !staple.is_object() {
            return Some("bad_staple");
        }
        for field in ["child_kid", "parent_kid", "as_of", "valid_until", "algorithm", "signature"] {
            match str_field(staple, field) {
                Some(s) if !s.is_empty() => {}
                _ => return Some("bad_staple"),
            }
        }
        match str_field(staple, "algorithm") {
            Some("Ed25519") | Some("ES256") => {}
            _ => return Some("bad_staple"),
        }
    }
    None
}

/// Enumerate the structural candidate paths from the target to
/// the root: certificate indices, leaf-first. A key already on
/// the path is never revisited (cycle), and no path runs longer
/// than 20 certificates.
fn enumerate_paths(infos: &[CertInfo], target: &str, root_kid: &str) -> Vec<Vec<usize>> {
    fn walk(
        infos: &[CertInfo],
        kid: &str,
        root_kid: &str,
        chain_kids: &mut Vec<String>,
        out: &mut Vec<Vec<usize>>,
        current: &mut Vec<usize>,
    ) {
        if kid == root_kid {
            out.push(current.clone());
            return;
        }
        if current.len() >= 20 {
            return;
        }
        for (idx, info) in infos.iter().enumerate() {
            if info.child_kid != kid {
                continue;
            }
            let parent = info.parent_kid.as_str();
            if parent != root_kid && chain_kids.iter().any(|k| k == parent) {
                continue; // cycle
            }
            current.push(idx);
            let pushed = parent != root_kid;
            if pushed {
                chain_kids.push(parent.to_string());
            }
            walk(infos, parent, root_kid, chain_kids, out, current);
            if pushed {
                chain_kids.pop();
            }
            current.pop();
        }
    }
    let mut out = Vec::new();
    let mut chain_kids = vec![target.to_string()];
    let mut current = Vec::new();
    walk(infos, target, root_kid, &mut chain_kids, &mut out, &mut current);
    out
}

/// The ordering key of one enumerated path under a rule.
fn order_key(infos: &[CertInfo], path: &[usize], rule: OrderRule) -> Vec<String> {
    let fps: Vec<String> = path.iter().map(|&i| infos[i].fingerprint.clone()).collect();
    let sigs: Vec<String> = path.iter().map(|&i| infos[i].signature.clone()).collect();
    let mut key: Vec<String> = match rule {
        OrderRule::LeafFpAsc | OrderRule::LeafFpDesc => fps.clone(),
        OrderRule::RootFpAsc | OrderRule::RootFpDesc => fps.iter().rev().cloned().collect(),
        OrderRule::MaxFpAsc => vec![fps.iter().max().cloned().unwrap_or_default()],
        OrderRule::MinFpAsc => vec![fps.iter().min().cloned().unwrap_or_default()],
        OrderRule::LeafCertFpAsc | OrderRule::LeafCertFpDesc => {
            vec![fps.first().cloned().unwrap_or_default()]
        }
        OrderRule::RootCertFpAsc | OrderRule::RootCertFpDesc => {
            vec![fps.last().cloned().unwrap_or_default()]
        }
        OrderRule::ParentKidAsc => path
            .iter()
            .map(|&i| infos[i].parent_kid.clone())
            .collect(),
    };
    // Rev. 1.11 §4.2a: certificates with the same fingerprint are
    // ordered by their signature string, ascending — the final
    // tie-break, so the reported failure never depends on the
    // order the certificates arrived in.
    key.extend(sigs);
    key
}

struct Validated {
    path_kids: Vec<String>,
    eff: EffScope,
    /// (certificate index, parent PEM) per hop, root-first — the
    /// staple check needs each hop's certifying parent key.
    hops: Vec<(usize, String)>,
    leaf_pem: String,
}

/// Validate one candidate path root-first (§3.3 order), then
/// apply the purpose's admission to the target's effective scope.
fn validate_path(
    input: &ChainInput,
    infos: &[CertInfo],
    path: &[usize], // leaf-first
    root_kid: &str,
    purpose: &Purpose,
) -> Result<Validated, ChainResult> {
    let inr = |reason: &str| {
        ChainResult::fail("ISSUER_NOT_RECOGNIZED", Some(reason), None, None, None)
    };
    let mut parent_kid = root_kid.to_string();
    let mut parent_pem = input.root_pem.to_string();
    let mut parent_eff = EffScope::default();
    let mut path_kids = vec![root_kid.to_string()];
    let mut hops: Vec<(usize, String)> = Vec::new();

    for &idx in path.iter().rev() {
        let cert = &input.certs[idx];
        let info = &infos[idx];
        let child_pem = str_field(cert, "child_public_key_pem").expect("gated");
        // 1. The child key is a canonical Ed25519 or P-256 key.
        let child_key = match parse_spki_pem(child_pem) {
            Some(k) if is_canonical_chain_key(&k) => k,
            _ => return Err(inr("invalid_key")),
        };
        let _ = child_key;
        // 2. The kid binds to the key material in this certificate.
        let child_der = pem_to_der(child_pem).expect("pem gated by parse");
        if compute_kid(&child_der) != info.child_kid {
            return Err(inr("kid_mismatch"));
        }
        // 3. The parent's effective scope permits this suite.
        let algorithm = str_field(cert, "algorithm").expect("gated");
        if !parent_eff.permits_suite(algorithm) {
            return Err(ChainResult::fail(
                "OUT_OF_SCOPE",
                Some("suite_not_permitted"),
                Some("suite"),
                None,
                None,
            ));
        }
        // 4. The parent's signature over the §3.2 payload, under
        // the suite the certificate names (slice 2's verifier
        // returns the SPEC-010 reason).
        let payload = jcs::canonicalize(&cert_payload(cert));
        let proof = json!({ "signature": info.signature });
        let verdict = suites::verify(algorithm, &parent_pem, payload.as_bytes(), &proof);
        if !verdict.ok {
            return Err(inr(verdict.reason.unwrap_or("bad_signature")));
        }
        // 5. The validity window covers now.
        let issued = str_field(cert, "issued_at").and_then(parse_iso8601);
        let expires = str_field(cert, "expires_at").and_then(parse_iso8601);
        match (issued, expires) {
            (Some(i), Some(e)) => {
                if input.now < i {
                    return Err(inr("not_yet_valid"));
                }
                if input.now > e {
                    return Err(inr("expired"));
                }
            }
            _ => return Err(inr("bad_time")),
        }
        // 6. The certificate itself is not revoked (§5.4).
        if input.revoked_certs.iter().any(|f| f == &info.fingerprint) {
            return Err(ChainResult::fail(
                "CERTIFICATE_REVOKED",
                None,
                None,
                None,
                Some(&info.fingerprint),
            ));
        }
        // 7. The child key is not revoked (§5.2).
        if input.revoked_kids.iter().any(|k| k == &info.child_kid) {
            return Err(ChainResult::fail(
                "KEY_REVOKED",
                None,
                None,
                Some(&info.child_kid),
                None,
            ));
        }
        // 8. The scope parses.
        let scope_text = str_field(cert, "scope").unwrap_or("");
        let cert_terms = match parse_scope(scope_text) {
            Ok(t) => t,
            Err(()) => {
                return Err(ChainResult::fail(
                    "OUT_OF_SCOPE",
                    Some("malformed_scope"),
                    None,
                    None,
                    None,
                ))
            }
        };
        // 9. The scope narrows the parent's effective scope — and,
        // under rev. 1.11, a claim or consent term may be
        // introduced only by the root or below a key that already
        // carries the same dimension.
        for term in &cert_terms {
            if input.revision == Revision::Rev111
                && (term.dim == "claim" || term.dim == "consent")
                && parent_kid != root_kid
                && parent_eff.get(&term.dim).is_none()
            {
                return Err(ChainResult::fail(
                    "OUT_OF_SCOPE",
                    Some("statement_below_root"),
                    Some(&term.dim),
                    None,
                    None,
                ));
            }
            if let Some(parent_value) = parent_eff.get(&term.dim) {
                if !narrows(&term.dim, parent_value, &term.value) {
                    return Err(ChainResult::fail(
                        "OUT_OF_SCOPE",
                        Some("widening"),
                        Some(&term.dim),
                        None,
                        None,
                    ));
                }
            }
        }
        let child_eff = parent_eff.narrowed_by(&cert_terms);
        hops.push((idx, parent_pem.clone()));
        path_kids.push(info.child_kid.clone());
        parent_kid = info.child_kid.clone();
        parent_pem = child_pem.to_string();
        parent_eff = child_eff;
    }

    // Admission: the purpose reads the target's effective scope.
    let refused = match purpose {
        Purpose::Artifact { artifact } => {
            let seal = artifact.get("seal").expect("gated");
            let suite = str_field(seal, "signature_algorithm").expect("gated");
            let meta = artifact.get("meta").cloned().unwrap_or(json!({}));
            admit_artifact(&parent_eff, &meta, suite)
        }
        Purpose::Statement {
            kind,
            name,
            suite,
            meta,
            ..
        } => admit_statement(&parent_eff, kind, name, suite, meta),
        Purpose::Signing { suite, .. } => {
            if parent_eff.permits_suite(suite) {
                None
            } else {
                Some("suite".to_string())
            }
        }
    };
    if let Some(dim) = refused {
        return Err(ChainResult::fail("OUT_OF_SCOPE", None, Some(&dim), None, None));
    }

    Ok(Validated {
        path_kids,
        eff: parent_eff,
        hops,
        leaf_pem: parent_pem,
    })
}

/// The seal check (NOMOS-SPEC-001 §8, SPEC-007 §4.7): the hash
/// over the artifact without its seal, then the signature over
/// JCS({hash, signed_by}) under the resolved key.
fn check_seal(artifact: &Value, leaf_pem: &str) -> Result<(), ChainResult> {
    let seal = artifact.get("seal").expect("gated");
    let mut unsigned = artifact.clone();
    if let Some(obj) = unsigned.as_object_mut() {
        obj.remove("seal");
        obj.remove("attestations");
    }
    let canonical = jcs::canonicalize(&unsigned);
    let digest = format!("{:x}", Sha256::digest(canonical.as_bytes()));
    let want_hash = str_field(seal, "hash").expect("gated");
    if digest != want_hash {
        return Err(ChainResult::fail(
            "SEAL_INVALID",
            Some("hash_mismatch"),
            None,
            None,
            None,
        ));
    }
    let payload = jcs::canonicalize(&json!({
        "hash": seal.get("hash").cloned().unwrap_or(Value::Null),
        "signed_by": seal.get("signed_by").cloned().unwrap_or(Value::Null),
    }));
    let proof = json!({ "signature": str_field(seal, "signature").expect("gated") });
    let suite = str_field(seal, "signature_algorithm").expect("gated");
    let verdict = suites::verify(suite, leaf_pem, payload.as_bytes(), &proof);
    if verdict.ok {
        Ok(())
    } else {
        Err(ChainResult::fail(
            "SEAL_INVALID",
            verdict.reason,
            None,
            None,
            None,
        ))
    }
}

/// The §5.5 staple arithmetic over the resolved path: the root
/// is never staple-coverable and is not counted (the base file's
/// own case note and rev. 1.9 §5.5 agree on this against the base
/// text's prose); every other kid on the path needs a valid,
/// in-window staple signed by its actual certifying parent, or
/// the whole path reports `unchecked`.
fn revocation_checked(input: &ChainInput, validated: &Validated) -> String {
    if validated.hops.is_empty() {
        return "unchecked".into();
    }
    for (idx, parent_pem) in &validated.hops {
        let cert = &input.certs[*idx];
        let child_kid = str_field(cert, "child_kid").expect("gated");
        let parent_kid = str_field(cert, "parent_kid").expect("gated");
        let covered = input.staples.iter().any(|staple| {
            if str_field(staple, "child_kid") != Some(child_kid)
                || str_field(staple, "parent_kid") != Some(parent_kid)
            {
                return false;
            }
            let as_of = str_field(staple, "as_of").and_then(parse_iso8601);
            let valid_until = str_field(staple, "valid_until").and_then(parse_iso8601);
            match (as_of, valid_until) {
                (Some(a), Some(u)) if a <= input.now && input.now <= u => {}
                _ => return false,
            }
            let payload = jcs::canonicalize(&json!({
                "child_kid": staple.get("child_kid").cloned().unwrap_or(Value::Null),
                "parent_kid": staple.get("parent_kid").cloned().unwrap_or(Value::Null),
                "as_of": staple.get("as_of").cloned().unwrap_or(Value::Null),
                "valid_until": staple.get("valid_until").cloned().unwrap_or(Value::Null),
            }));
            let proof = json!({ "signature": str_field(staple, "signature").unwrap_or("") });
            let algorithm = str_field(staple, "algorithm").unwrap_or("");
            suites::verify(algorithm, parent_pem, payload.as_bytes(), &proof).ok
        });
        if !covered {
            return "unchecked".into();
        }
    }
    "staple".into()
}

/// Resolve one presented case.
pub fn resolve(input: &ChainInput, purpose: &Purpose) -> ChainResult {
    // The root key: parseable, and a key type a chain can anchor.
    let root_der = match pem_to_der(input.root_pem) {
        Some(d) => d,
        None => return ChainResult::malformed("bad_root"),
    };
    match parse_spki_pem(input.root_pem) {
        Some(k)
            if matches!(
                k.kind,
                crate::keys::KeyKind::Ed25519 | crate::keys::KeyKind::P256
            ) => {}
        _ => return ChainResult::malformed("bad_root"),
    }
    let root_kid = compute_kid(&root_der);

    if let Some(reason) = malformed_gate(input, purpose) {
        return ChainResult::malformed(reason);
    }

    let target: String = match purpose {
        Purpose::Artifact { artifact } => artifact
            .get("seal")
            .and_then(|s| str_field(s, "kid"))
            .expect("gated")
            .to_string(),
        Purpose::Statement { kid, .. } => kid.to_string(),
        Purpose::Signing { kid, .. } => kid.to_string(),
    };

    // §4.2a step 1: a revoked root resolves nothing.
    if input.revoked_kids.iter().any(|k| k == &root_kid) {
        return ChainResult::fail("KEY_REVOKED", None, None, Some(&root_kid), None);
    }

    let infos: Vec<CertInfo> = input
        .certs
        .iter()
        .map(|cert| CertInfo {
            parent_kid: str_field(cert, "parent_kid").unwrap_or("").to_string(),
            child_kid: str_field(cert, "child_kid").unwrap_or("").to_string(),
            fingerprint: cert_fingerprint(cert),
            signature: str_field(cert, "signature").unwrap_or("").to_string(),
        })
        .collect();

    let mut paths = enumerate_paths(&infos, &target, &root_kid);
    if paths.is_empty() {
        let reason = if infos.iter().any(|i| i.parent_kid == root_kid) {
            "chain_broken"
        } else {
            "no_certificate_for_root"
        };
        return ChainResult::fail("ISSUER_NOT_RECOGNIZED", Some(reason), None, None, None);
    }
    let descending = matches!(
        input.order,
        OrderRule::LeafFpDesc | OrderRule::RootFpDesc | OrderRule::LeafCertFpDesc | OrderRule::RootCertFpDesc
    );
    paths.sort_by(|a, b| {
        let ka = order_key(&infos, a, input.order);
        let kb = order_key(&infos, b, input.order);
        if descending {
            kb.cmp(&ka)
        } else {
            ka.cmp(&kb)
        }
    });

    let mut first_failure: Option<ChainResult> = None;
    for path in &paths {
        match validate_path(input, &infos, path, &root_kid, purpose) {
            Ok(validated) => {
                if let Purpose::Artifact { artifact } = purpose {
                    if let Err(seal_fail) = check_seal(artifact, &validated.leaf_pem) {
                        return seal_fail;
                    }
                }
                let decision = match purpose {
                    Purpose::Artifact { .. } => "ALLOWED",
                    Purpose::Statement { .. } | Purpose::Signing { .. } => "RESOLVED",
                };
                return ChainResult {
                    decision: decision.into(),
                    leaf_kid: Some(target.clone()),
                    path: Some(validated.path_kids.clone()),
                    effective_scope: validated.eff.render(),
                    revocation_checked: Some(revocation_checked(input, &validated)),
                    ..Default::default()
                };
            }
            Err(f) => {
                if first_failure.is_none() {
                    first_failure = Some(f);
                }
            }
        }
    }
    first_failure.expect("at least one candidate was tried")
}

/// Whether `kid` resolves to the pinned root within
/// `input.certs` at `input.now`, for a key acting by signing
/// under `suite` — the resolution §5.1a rule 3 and §5.3a step 4
/// of rev. 1.10 both name. Unlike `resolve`, this runs no
/// §4.4 gate over the presented set: a revocation pool is the
/// relying party's own material (a list's `key_certs` are
/// shape-gated by §5.3a step 1 before they reach the pool), it
/// may hold far more than the §4.5 cap of 20, and a certificate
/// that is not well-formed can never be a hop on a validating
/// path, so the pool is filtered to well-formed certificates
/// before paths are enumerated. Revocation is consulted exactly
/// as `input.revoked_kids` / `input.revoked_certs` carry it:
/// rule 3 passes empty lists, step 4 passes the list's own
/// established revocations.
pub fn key_resolves(input: &ChainInput, kid: &str, suite: &str) -> bool {
    let root_der = match pem_to_der(input.root_pem) {
        Some(d) => d,
        None => return false,
    };
    match parse_spki_pem(input.root_pem) {
        Some(k)
            if matches!(
                k.kind,
                crate::keys::KeyKind::Ed25519 | crate::keys::KeyKind::P256
            ) => {}
        _ => return false,
    }
    let root_kid = compute_kid(&root_der);
    if input.revoked_kids.iter().any(|k| k == &root_kid) {
        return false;
    }
    let certs: Vec<Value> = input
        .certs
        .iter()
        .filter(|c| cert_well_formed(c))
        .cloned()
        .collect();
    let filtered = ChainInput {
        revision: input.revision,
        order: input.order,
        root_pem: input.root_pem,
        now: input.now,
        certs: &certs,
        revoked_kids: input.revoked_kids,
        revoked_certs: input.revoked_certs,
        staples: &[],
    };
    let infos: Vec<CertInfo> = certs
        .iter()
        .map(|cert| CertInfo {
            parent_kid: str_field(cert, "parent_kid").unwrap_or("").to_string(),
            child_kid: str_field(cert, "child_kid").unwrap_or("").to_string(),
            fingerprint: cert_fingerprint(cert),
            signature: str_field(cert, "signature").unwrap_or("").to_string(),
        })
        .collect();
    let mut paths = enumerate_paths(&infos, kid, &root_kid);
    if paths.is_empty() {
        return false;
    }
    let descending = matches!(
        input.order,
        OrderRule::LeafFpDesc | OrderRule::RootFpDesc | OrderRule::LeafCertFpDesc | OrderRule::RootCertFpDesc
    );
    paths.sort_by(|a, b| {
        let ka = order_key(&infos, a, input.order);
        let kb = order_key(&infos, b, input.order);
        if descending {
            kb.cmp(&ka)
        } else {
            ka.cmp(&kb)
        }
    });
    let purpose = Purpose::Signing { kid, suite };
    paths
        .iter()
        .any(|path| validate_path(&filtered, &infos, path, &root_kid, &purpose).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fixture_timestamps() {
        assert_eq!(parse_iso8601("2027-01-01T00:00:00.000Z"), Some(1_798_761_600));
        assert_eq!(parse_iso8601("2026-01-01T00:00:00Z"), Some(1_767_225_600));
        assert_eq!(parse_iso8601("2026-08-27T00:00:00Z"), Some(1_787_788_800));
        assert_eq!(parse_iso8601("not a time"), None);
        assert_eq!(parse_iso8601("2026-01-01"), None);
    }

    #[test]
    fn scope_parsing_and_narrowing() {
        let terms = parse_scope("industry:financial/lending claim:credit_score,dti_ratio").unwrap();
        assert_eq!(terms.len(), 2);
        assert!(parse_scope("industry").is_err());
        assert!(parse_scope("suite:ES256,WebAuthn-ES256").is_err());
        assert!(parse_scope("suite:RS256").is_err());
        assert!(parse_scope("approver:p-17,p-18").is_err());
        assert!(parse_scope("industry:a industry:b").is_err());
        let parent = ScopeValue::Single("financial".into());
        let child = ScopeValue::Single("financial/lending".into());
        assert!(narrows("industry", &parent, &child));
        let widened = ScopeValue::Single("healthcare".into());
        assert!(!narrows("industry", &parent, &widened));
        let prefix_trap = ScopeValue::Single("financial-services".into());
        assert!(!narrows("industry", &parent, &prefix_trap));
    }

    #[test]
    fn fingerprint_matches_the_revoked_certificate_vector() {
        // The direct certificate of the 1.9 case
        // revoked_certificate_withdraws_one_delegation: the file's
        // revoked_certs entry is this certificate's fingerprint.
        let cert = json!({
            "parent_kid": "F2yMBYzKwS39wH-d",
            "child_kid": "w0vb8k81OYZEExXa",
            "child_public_key_pem": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEApWQDJom0acMho/rW1/pxLJiDVjliskkMqQXPHgzrJzg=\n-----END PUBLIC KEY-----\n",
            "issued_at": "2026-01-01T00:00:00.000Z",
            "expires_at": "2030-01-01T00:00:00.000Z",
            "algorithm": "Ed25519",
            "signature": "sm9NW1GrWW5W/A33WpU2tSVYF4Vuu7WcdYIA4U3bBMOjxR6gNyn/rK/r3AYUuqyCqfUu8LHdBqG1jHqyc9kHDg=="
        });
        assert_eq!(
            cert_fingerprint(&cert),
            "6a457e2791fd086cfce6c7167a3fa572bd2b13426e27b34da945707f22a409b6"
        );
    }
}

// -------------------------------------------------- Act consent paths

/// Every candidate path for a consent key, evaluated for
/// NOMOS-SPEC-008 §4.4's path independence: the relying party must
/// look at every path that validates and is admitted, and the
/// consent counts for the person only if they all name the same
/// `approver`.
pub struct ConsentPaths {
    /// The `approver` term of each admitted path that carries one,
    /// in candidate order.
    pub admitted_approvers: Vec<String>,
    /// At least one path validated and was admitted for the
    /// consent purpose but carried no `approver` term — such a
    /// path is refused on dimension `approver` (§4.4), so it is
    /// not admitted; this flag records that it existed.
    pub saw_unpersoned_path: bool,
    /// The first path failure, when no path validated at all.
    pub first_failure: Option<ChainResult>,
}

pub fn consent_paths(
    input: &ChainInput,
    kid: &str,
    role: &str,
    suite: &str,
    meta: &Value,
) -> ConsentPaths {
    let mut out = ConsentPaths {
        admitted_approvers: Vec::new(),
        saw_unpersoned_path: false,
        first_failure: None,
    };
    let root_der = match pem_to_der(input.root_pem) {
        Some(d) => d,
        None => {
            out.first_failure = Some(ChainResult::malformed("bad_root"));
            return out;
        }
    };
    match parse_spki_pem(input.root_pem) {
        Some(k)
            if matches!(
                k.kind,
                crate::keys::KeyKind::Ed25519 | crate::keys::KeyKind::P256
            ) => {}
        _ => {
            out.first_failure = Some(ChainResult::malformed("bad_root"));
            return out;
        }
    }
    let root_kid = compute_kid(&root_der);
    let purpose = Purpose::Statement {
        kind: "consent",
        name: role,
        kid,
        suite,
        meta,
    };
    if let Some(reason) = malformed_gate(input, &purpose) {
        out.first_failure = Some(ChainResult::malformed(reason));
        return out;
    }
    if input.revoked_kids.iter().any(|k| k == &root_kid) {
        out.first_failure = Some(ChainResult::fail(
            "KEY_REVOKED",
            None,
            None,
            Some(&root_kid),
            None,
        ));
        return out;
    }
    let infos: Vec<CertInfo> = input
        .certs
        .iter()
        .map(|cert| CertInfo {
            parent_kid: str_field(cert, "parent_kid").unwrap_or("").to_string(),
            child_kid: str_field(cert, "child_kid").unwrap_or("").to_string(),
            fingerprint: cert_fingerprint(cert),
            signature: str_field(cert, "signature").unwrap_or("").to_string(),
        })
        .collect();
    let mut paths = enumerate_paths(&infos, kid, &root_kid);
    if paths.is_empty() {
        let reason = if infos.iter().any(|i| i.parent_kid == root_kid) {
            "chain_broken"
        } else {
            "no_certificate_for_root"
        };
        out.first_failure = Some(ChainResult::fail(
            "ISSUER_NOT_RECOGNIZED",
            Some(reason),
            None,
            None,
            None,
        ));
        return out;
    }
    let descending = matches!(
        input.order,
        OrderRule::LeafFpDesc
            | OrderRule::RootFpDesc
            | OrderRule::LeafCertFpDesc
            | OrderRule::RootCertFpDesc
    );
    paths.sort_by(|a, b| {
        let ka = order_key(&infos, a, input.order);
        let kb = order_key(&infos, b, input.order);
        if descending {
            kb.cmp(&ka)
        } else {
            ka.cmp(&kb)
        }
    });
    for path in &paths {
        match validate_path(input, &infos, path, &root_kid, &purpose) {
            Ok(validated) => match validated.eff.get("approver") {
                Some(ScopeValue::Single(name)) => {
                    out.admitted_approvers.push(name.clone());
                }
                _ => {
                    out.saw_unpersoned_path = true;
                }
            },
            Err(f) => {
                if out.first_failure.is_none() {
                    out.first_failure = Some(f);
                }
            }
        }
    }
    out
}
