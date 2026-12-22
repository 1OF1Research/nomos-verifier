//! NOMOS-SPEC-007 rev. 1.10.0 revocation sources, slice 4.
//!
//! The contract is the revision text alone — §5.1 (the
//! statement), §5.1a (when a statement counts), §5.3 (the list)
//! and §5.3a (verifying a source as one deterministic
//! procedure) — plus each vector file's own `_readme`. The
//! authors' reference code and the mutant generator stayed
//! unread; the mutants' `expected` is the reference's verdict,
//! which this build must agree with field for field.
//!
//! Resolution of a parent or list signer reuses slice 3's
//! chain machinery through `chain::key_resolves`, with the
//! rev. 1.9 rules the revision extends: §5.1a rule 3 consults
//! no revocation and evaluates the parent's path at the
//! statement's `issued_at`; §5.3a step 4 evaluates the list
//! signer at `generated_at` under the revocations the list
//! itself establishes.

use serde_json::{json, Value};

use crate::chain::{
    self, cert_fingerprint, cert_payload, cert_well_formed, parse_iso8601, str_field, ChainInput,
    Revision,
};
use crate::jcs;
use crate::keys::{compute_kid, pem_to_der};
use crate::suites;

/// The outcome of verifying one revocation source, in the
/// vector files' own field shape: a MALFORMED result carries
/// only its reason code; an OK result carries the revoked kids
/// and certificates (sorted), the ignored statements with the
/// first rule each failed, and `as_of` only when the list's
/// date counts.
#[derive(Clone, Debug, PartialEq)]
pub struct RevocationResult {
    pub decision: String,
    pub reason_code: Option<String>,
    pub revoked_kids: Vec<String>,
    pub revoked_certs: Vec<String>,
    pub ignored: Vec<(usize, &'static str)>,
    pub as_of: Option<String>,
}

impl RevocationResult {
    fn malformed(reason: &str) -> Self {
        RevocationResult {
            decision: "MALFORMED".into(),
            reason_code: Some(reason.into()),
            revoked_kids: Vec::new(),
            revoked_certs: Vec::new(),
            ignored: Vec::new(),
            as_of: None,
        }
    }

    pub fn to_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("decision".into(), json!(self.decision));
        if self.decision == "MALFORMED" {
            if let Some(r) = &self.reason_code {
                obj.insert("reason_code".into(), json!(r));
            }
            return Value::Object(obj);
        }
        obj.insert("revoked_kids".into(), json!(self.revoked_kids));
        obj.insert("revoked_certs".into(), json!(self.revoked_certs));
        let ignored: Vec<Value> = self
            .ignored
            .iter()
            .map(|(index, reason)| json!({ "index": index, "reason": reason }))
            .collect();
        obj.insert("ignored".into(), json!(ignored));
        if let Some(a) = &self.as_of {
            obj.insert("as_of".into(), json!(a));
        }
        Value::Object(obj)
    }
}

/// What a counted statement revokes.
enum Target {
    Key(String),
    Cert(String),
}

/// The key material a kid names in the pool: the pinned root's
/// own PEM for the root kid, otherwise the child key of the
/// pool certificate whose stated child kid is `kid` and whose
/// key material the kid actually binds to (SPEC-001 §8.4) —
/// a certificate merely claiming the kid does not lend its key.
fn parent_pem(pool: &[Value], root_pem: &str, root_kid: &str, kid: &str) -> Option<String> {
    if kid == root_kid {
        return Some(root_pem.to_string());
    }
    for cert in pool {
        if str_field(cert, "child_kid") != Some(kid) {
            continue;
        }
        let pem = str_field(cert, "child_public_key_pem")?;
        if pem_to_der(pem).map(|der| compute_kid(&der)) == Some(kid.to_string()) {
            return Some(pem.to_string());
        }
    }
    None
}

/// §5.1a, rules 1–5 in their order. `Ok(target)` is a counted
/// statement; `Err(reason)` is the first rule it failed, named
/// as §5.3a names it.
fn evaluate_statement(
    stmt: &Value,
    pool: &[Value],
    root_pem: &str,
    root_kid: &str,
    now: i64,
) -> Result<Target, &'static str> {
    // Rule 1 — shape: exactly one target; the five named fields
    // are strings; issued_at parses and is not later than now.
    if !stmt.is_object() {
        return Err("bad_statement");
    }
    let has_kid = stmt.get("revoked_kid").map(|v| !v.is_null()).unwrap_or(false);
    let has_fp = stmt
        .get("revoked_fingerprint")
        .map(|v| !v.is_null())
        .unwrap_or(false);
    if has_kid == has_fp {
        return Err("bad_statement");
    }
    for field in ["reason", "issued_at", "kid", "algorithm", "signature"] {
        if str_field(stmt, field).is_none() {
            return Err("bad_statement");
        }
    }
    let issued_at = str_field(stmt, "issued_at").expect("checked");
    let issued = match parse_iso8601(issued_at) {
        Some(t) if t <= now => t,
        _ => return Err("bad_statement"),
    };
    let kid = str_field(stmt, "kid").expect("checked");
    let algorithm = str_field(stmt, "algorithm").expect("checked");

    // Rule 2 — the revoked object: a pool certificate the
    // statement's signer issued for the target.
    let target = if has_kid {
        Target::Key(str_field(stmt, "revoked_kid").unwrap_or("").to_string())
    } else {
        Target::Cert(str_field(stmt, "revoked_fingerprint").unwrap_or("").to_string())
    };
    let candidates: Vec<&Value> = pool
        .iter()
        .filter(|cert| {
            if str_field(cert, "parent_kid") != Some(kid) {
                return false;
            }
            match &target {
                Target::Key(k) => str_field(cert, "child_kid") == Some(k.as_str()),
                Target::Cert(f) => cert_fingerprint(cert) == *f,
            }
        })
        .collect();
    if candidates.is_empty() {
        return Err("no_certificate");
    }

    // Rule 3 — the parent is recognized: the root itself, or a
    // key resolving to the root within the pool at issued_at,
    // under a purpose that admits any effective scope
    // permitting the statement's algorithm. Revocation is not
    // consulted on this path.
    let recognized = kid == root_kid
        || chain::key_resolves(
            &ChainInput {
                revision: Revision::Rev19,
                order: chain::MEASURED_ORDER,
                root_pem,
                now: issued,
                certs: pool,
                revoked_kids: &[],
                revoked_certs: &[],
                staples: &[],
            },
            kid,
            algorithm,
        );
    if !recognized {
        return Err("signer_not_recognized");
    }
    let parent = match parent_pem(pool, root_pem, root_kid, kid) {
        Some(p) => p,
        None => return Err("bad_certificate_signature"),
    };

    // Rule 4 — the parent made the certificate: some candidate
    // certificate's §3.2 signature verifies under the parent's
    // key.
    let made = candidates.iter().any(|cert| {
        let payload = jcs::canonicalize(&cert_payload(cert));
        let proof = json!({ "signature": str_field(cert, "signature").unwrap_or("") });
        let suite = str_field(cert, "algorithm").unwrap_or("");
        suites::verify(suite, &parent, payload.as_bytes(), &proof).ok
    });
    if !made {
        return Err("bad_certificate_signature");
    }

    // Rule 5 — the parent signed the statement, over the
    // payload its kind names: the field name is part of the
    // payload, so a signature over one kind can never be read
    // as the other.
    let payload = match &target {
        Target::Key(_) => jcs::canonicalize(&json!({
            "revoked_kid": stmt.get("revoked_kid").cloned().unwrap_or(Value::Null),
            "reason": stmt.get("reason").cloned().unwrap_or(Value::Null),
            "issued_at": stmt.get("issued_at").cloned().unwrap_or(Value::Null),
        })),
        Target::Cert(_) => jcs::canonicalize(&json!({
            "revoked_fingerprint": stmt.get("revoked_fingerprint").cloned().unwrap_or(Value::Null),
            "reason": stmt.get("reason").cloned().unwrap_or(Value::Null),
            "issued_at": stmt.get("issued_at").cloned().unwrap_or(Value::Null),
        })),
    };
    let proof = json!({ "signature": str_field(stmt, "signature").expect("checked") });
    if !suites::verify(algorithm, &parent, payload.as_bytes(), &proof).ok {
        return Err("bad_signature");
    }
    Ok(target)
}

/// §5.3a: verify one revocation source — a list, the relying
/// party's pinned root and own certificates, and the time.
pub fn verify_source(list: &Value, root_pem: &str, own_certs: &[Value], now: i64) -> RevocationResult {
    // Step 1 — shape.
    if !list.is_object() {
        return RevocationResult::malformed("bad_list");
    }
    for field in ["generated_at", "kid", "algorithm", "signature"] {
        if str_field(list, field).is_none() {
            return RevocationResult::malformed("bad_list");
        }
    }
    let statements = match list.get("statements").and_then(Value::as_array) {
        Some(s) => s,
        None => return RevocationResult::malformed("bad_list"),
    };
    let empty: Vec<Value> = Vec::new();
    let key_certs = match list.get("key_certs") {
        None => &empty,
        Some(v) => match v.as_array() {
            Some(a) if a.len() <= 1000 && a.iter().all(|c| cert_well_formed(c)) => a,
            _ => return RevocationResult::malformed("bad_list"),
        },
    };

    // Step 2 — the pool: the list's certificates and the
    // relying party's own, each once by fingerprint.
    let mut pool: Vec<Value> = Vec::new();
    for cert in key_certs.iter().chain(own_certs.iter()) {
        let fp = cert_fingerprint(cert);
        if !pool.iter().any(|c| cert_fingerprint(c) == fp) {
            pool.push(cert.clone());
        }
    }

    let root_kid = pem_to_der(root_pem)
        .map(|der| compute_kid(&der))
        .unwrap_or_default();

    // Step 3 — the statements, each on its own authority; the
    // result does not depend on their order.
    let mut revoked_kids: Vec<String> = Vec::new();
    let mut revoked_certs: Vec<String> = Vec::new();
    let mut ignored: Vec<(usize, &'static str)> = Vec::new();
    for (index, stmt) in statements.iter().enumerate() {
        match evaluate_statement(stmt, &pool, root_pem, &root_kid, now) {
            Ok(Target::Key(k)) => {
                if !revoked_kids.contains(&k) {
                    revoked_kids.push(k);
                }
            }
            Ok(Target::Cert(f)) => {
                if !revoked_certs.contains(&f) {
                    revoked_certs.push(f);
                }
            }
            Err(reason) => ignored.push((index, reason)),
        }
    }
    revoked_kids.sort();
    revoked_certs.sort();

    // Step 4 — the date: it counts only from a signer the root
    // reaches, evaluated at generated_at under the revocations
    // of step 3, with the list's signature over
    // JCS({ generated_at, statements }) verifying under that
    // key, and generated_at not later than now.
    let generated_at = str_field(list, "generated_at").expect("checked");
    let list_kid = str_field(list, "kid").expect("checked");
    let list_algorithm = str_field(list, "algorithm").expect("checked");
    let mut as_of = None;
    if let Some(generated) = parse_iso8601(generated_at) {
        if generated <= now {
            let recognized = list_kid == root_kid
                || chain::key_resolves(
                    &ChainInput {
                        revision: Revision::Rev19,
                        order: chain::MEASURED_ORDER,
                        root_pem,
                        now: generated,
                        certs: &pool,
                        revoked_kids: &revoked_kids,
                        revoked_certs: &revoked_certs,
                        staples: &[],
                    },
                    list_kid,
                    list_algorithm,
                );
            if recognized {
                if let Some(signer) = parent_pem(&pool, root_pem, &root_kid, list_kid) {
                    let payload = jcs::canonicalize(&json!({
                        "generated_at": list.get("generated_at").cloned().unwrap_or(Value::Null),
                        "statements": list.get("statements").cloned().unwrap_or(Value::Null),
                    }));
                    let proof =
                        json!({ "signature": str_field(list, "signature").expect("checked") });
                    if suites::verify(list_algorithm, &signer, payload.as_bytes(), &proof).ok {
                        as_of = Some(generated_at.to_string());
                    }
                }
            }
        }
    }

    RevocationResult {
        decision: "OK".into(),
        reason_code: None,
        revoked_kids,
        revoked_certs,
        ignored,
        as_of,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_list_shapes() {
        let root = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA4LPV5/vRzVyJ9/vw8LziYdCrZh1lOH4m8JHx3Br3XPQ=\n-----END PUBLIC KEY-----\n";
        // statements not an array
        let list = json!({
            "generated_at": "2026-12-31T23:00:00.000Z",
            "kid": "AeNh4o4fZp5pDcXX",
            "algorithm": "Ed25519",
            "signature": "x",
            "statements": {}
        });
        let r = verify_source(&list, root, &[], 1_798_761_600);
        assert_eq!(r.decision, "MALFORMED");
        assert_eq!(r.reason_code.as_deref(), Some("bad_list"));
        // an empty, well-formed list: nothing revoked, and a
        // signer the root does not reach establishes no date
        let list = json!({
            "generated_at": "2026-12-31T23:00:00.000Z",
            "kid": "AeNh4o4fZp5pDcXX",
            "algorithm": "Ed25519",
            "signature": "x",
            "statements": []
        });
        let r = verify_source(&list, root, &[], 1_798_761_600);
        assert_eq!(r.decision, "OK");
        assert!(r.revoked_kids.is_empty());
        assert_eq!(r.as_of, None);
    }
}
