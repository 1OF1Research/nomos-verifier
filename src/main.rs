//! Harness: read a published NOMOS vector file, verify its SHA-256
//! against the digest recorded when it was fetched, and run the
//! checks the build has reached so far.
//!
//! Usage: nomos-verifier <vectors.json> <expected-sha256-hex>
//!        nomos-verifier chain <vectors.json> <expected-sha256-hex> <1.7|1.9|1.11> [order-rule]
//!
//! Slice 1 exercised JCS on every case's decoded payload:
//! canonicalize, re-parse, canonicalize again — the two canonical
//! forms must be byte-identical (idempotence), which is the property
//! every seal hash in the later steps depends on.
//!
//! Slice 2 adds SPEC-010 signature verification: every case runs
//! through `suites::verify` and the verdict — ok flag and failure
//! reason alike — must equal the case's published `expected`.
//! Per-family and total counts are printed, and any mismatch makes
//! the run fail.
//!
//! Slice 3 adds SPEC-007 chain resolution (`chain` mode): every
//! case is resolved in every presentation order its `orders` list
//! names, and the result is compared against `expected` — field by
//! field, with the absence rule the file's `_readme` states. The
//! optional order-rule argument exists so the published vectors
//! can arbitrate between candidate orderings (see SLICE-3.md);
//! the default is the measured rule.

use base64::Engine as _;
use nomos_verifier::chain::{self, ChainInput, OrderRule, Purpose, Revision};
use nomos_verifier::{jcs, revocation, suites};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 2 && args[1] == "chain" {
        return chain_main(&args[2..]);
    }
    if args.len() >= 2 && args[1] == "revoke" {
        return revoke_main(&args[2..]);
    }
    if args.len() >= 2 && args[1] == "act" {
        return act_main(&args[2..]);
    }
    if args.len() >= 2 && args[1] == "actmut" {
        return actmut_main(&args[2..]);
    }
    if args.len() != 3 {
        eprintln!("usage: nomos-verifier <vectors.json> <expected-sha256-hex>");
        return ExitCode::from(2);
    }
    let bytes = match std::fs::read(&args[1]) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read {}: {e}", args[1]);
            return ExitCode::from(2);
        }
    };
    let digest = format!("{:x}", Sha256::digest(&bytes));
    println!("sha256: {digest}");
    if digest != args[2] {
        eprintln!("digest mismatch: expected {}", args[2]);
        return ExitCode::FAILURE;
    }
    let root: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid JSON: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(spec) = root.get("spec").and_then(|s| s.as_str()) {
        println!("spec: {spec}");
    }
    let cases = match root.get("cases").and_then(|c| c.as_array()) {
        Some(c) => c,
        None => {
            eprintln!("no top-level cases array");
            return ExitCode::FAILURE;
        }
    };
    println!("cases: {}", cases.len());

    // Slice 1: JCS idempotence over every decoded payload.
    let mut by_suite: Vec<(String, usize)> = Vec::new();
    let mut checked_payloads = 0usize;
    for case in cases {
        if let Some(suite) = case.get("suite").and_then(|s| s.as_str()) {
            if let Some(entry) = by_suite.iter_mut().find(|(name, _)| name == suite) {
                entry.1 += 1;
            } else {
                by_suite.push((suite.to_string(), 1));
            }
        }
        if let Some(payload_b64) = case.get("payload_b64").and_then(|p| p.as_str()) {
            let raw = base64::engine::general_purpose::STANDARD
                .decode(payload_b64)
                .expect("payload_b64 decodes");
            let value: serde_json::Value =
                serde_json::from_slice(&raw).expect("payload is JSON");
            let first = jcs::canonicalize(&value);
            let reparsed: serde_json::Value =
                serde_json::from_str(&first).expect("canonical form re-parses");
            let second = jcs::canonicalize(&reparsed);
            assert_eq!(first, second, "JCS idempotence failed for a payload");
            checked_payloads += 1;
        }
    }
    for (suite, count) in &by_suite {
        println!("suite {suite}: {count}");
    }
    println!("jcs payload idempotence: {checked_payloads} payloads OK");

    // Slice 2: signature verification against each case's expected
    // verdict, ok flag and reason alike.
    let mut family: Vec<(String, usize, usize)> = Vec::new(); // (suite, passed, total)
    let mut total_passed = 0usize;
    let mut failures: Vec<String> = Vec::new();
    for case in cases {
        let name = case.get("name").and_then(|n| n.as_str()).unwrap_or("?");
        let suite = case.get("suite").and_then(|s| s.as_str()).unwrap_or("?");
        let pem = case.get("public_key_pem").and_then(|p| p.as_str()).unwrap_or("");
        let payload = base64::engine::general_purpose::STANDARD
            .decode(case.get("payload_b64").and_then(|p| p.as_str()).unwrap_or(""))
            .expect("payload_b64 decodes");
        let proof = case.get("proof").cloned().unwrap_or(serde_json::Value::Null);
        let expected = case.get("expected").expect("case carries expected");
        let exp_ok = expected.get("ok").and_then(|o| o.as_bool()).unwrap_or(false);
        let exp_reason = expected.get("reason").and_then(|r| r.as_str());

        let verdict = suites::verify(suite, pem, &payload, &proof);
        let matched = verdict.ok == exp_ok && verdict.reason == exp_reason;
        if let Some(entry) = family.iter_mut().find(|(s, _, _)| s == suite) {
            entry.2 += 1;
            if matched {
                entry.1 += 1;
            }
        } else {
            family.push((suite.to_string(), matched as usize, 1));
        }
        if matched {
            total_passed += 1;
            println!("PASS {name} ({suite})");
        } else {
            println!(
                "FAIL {name} ({suite}): expected ok={exp_ok} reason={exp_reason:?}, \
                 got ok={} reason={:?}",
                verdict.ok, verdict.reason
            );
            failures.push(name.to_string());
        }
    }
    println!("--- suite verification, per family ---");
    for (suite, passed, total) in &family {
        println!("{suite}: {passed}/{total}");
    }
    println!("suite verification: {total_passed}/{} cases matched", cases.len());
    if failures.is_empty() {
        ExitCode::SUCCESS
    } else {
        eprintln!("mismatched cases: {}", failures.join(", "));
        ExitCode::FAILURE
    }
}

// ------------------------------------------------------------ slice 3

fn parse_order_rule(name: &str) -> Option<OrderRule> {
    Some(match name {
        "leaf-fp-asc" => OrderRule::LeafFpAsc,
        "leaf-fp-desc" => OrderRule::LeafFpDesc,
        "root-fp-asc" => OrderRule::RootFpAsc,
        "root-fp-desc" => OrderRule::RootFpDesc,
        "max-fp-asc" => OrderRule::MaxFpAsc,
        "min-fp-asc" => OrderRule::MinFpAsc,
        "leaf-cert-fp-asc" => OrderRule::LeafCertFpAsc,
        "leaf-cert-fp-desc" => OrderRule::LeafCertFpDesc,
        "root-cert-fp-asc" => OrderRule::RootCertFpAsc,
        "root-cert-fp-desc" => OrderRule::RootCertFpDesc,
        "parent-kid-asc" => OrderRule::ParentKidAsc,
        _ => return None,
    })
}

fn str_list(case: &Value, field: &str) -> Vec<String> {
    case.get(field)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Compare a result against a case's `expected`. The base (1.7)
/// file asserts the fields it names; the 1.9/1.11 files require
/// the six compared fields to match in presence and value alike.
fn result_matches(got: &Value, expected: &Value, revision: Revision) -> bool {
    let exp = match expected.as_object() {
        Some(o) => o,
        None => return false,
    };
    match revision {
        Revision::Base17 => exp
            .iter()
            .all(|(k, v)| got.get(k).map(|g| g == v).unwrap_or(false)),
        Revision::Rev19 | Revision::Rev111 => {
            const UNIVERSE: [&str; 6] = [
                "decision",
                "reason_code",
                "dimension",
                "path",
                "effective_scope",
                "revoked_kid",
            ];
            UNIVERSE.iter().all(|k| got.get(*k) == exp.get(*k))
        }
    }
}

/// The JCS seal-input survey for the number-extremes test set:
/// walk one seal input (the artifact without its seal) and count
/// the numbers that reach the float path at all, and those whose
/// ECMAScript layout is the exponent form.
fn survey_numbers(value: &Value, floats: &mut usize, exponent_form: &mut usize) {
    match value {
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if n.as_i64().is_none() && n.as_u64().is_none() {
                    *floats += 1;
                    if f != 0.0 && (f.abs() >= 1e21 || f.abs() < 1e-6) {
                        *exponent_form += 1;
                    }
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                survey_numbers(item, floats, exponent_form);
            }
        }
        Value::Object(map) => {
            for item in map.values() {
                survey_numbers(item, floats, exponent_form);
            }
        }
        _ => {}
    }
}

fn chain_main(args: &[String]) -> ExitCode {
    if args.len() < 3 || args.len() > 4 {
        eprintln!(
            "usage: nomos-verifier chain <vectors.json> <expected-sha256-hex> <1.7|1.9|1.11> [order-rule]"
        );
        return ExitCode::from(2);
    }
    let revision = match args[2].as_str() {
        "1.7" => Revision::Base17,
        "1.9" => Revision::Rev19,
        "1.11" => Revision::Rev111,
        other => {
            eprintln!("unknown revision {other}");
            return ExitCode::from(2);
        }
    };
    let order = match args.get(3) {
        Some(name) => match parse_order_rule(name) {
            Some(r) => r,
            None => {
                eprintln!("unknown order rule {name}");
                return ExitCode::from(2);
            }
        },
        None => chain::MEASURED_ORDER,
    };
    let bytes = match std::fs::read(&args[0]) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read {}: {e}", args[0]);
            return ExitCode::from(2);
        }
    };
    let digest = format!("{:x}", Sha256::digest(&bytes));
    println!("sha256: {digest}");
    if digest != args[1] {
        eprintln!("digest mismatch: expected {}", args[1]);
        return ExitCode::FAILURE;
    }
    let root: Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid JSON: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(spec) = root.get("spec").and_then(Value::as_str) {
        println!("spec: {spec}");
    }
    let root_pem = match root.get("root_public_key_pem").and_then(Value::as_str) {
        Some(p) => p.to_string(),
        None => {
            eprintln!("no root_public_key_pem");
            return ExitCode::FAILURE;
        }
    };
    let now = match root
        .get("check_at")
        .and_then(Value::as_str)
        .and_then(chain::parse_iso8601)
    {
        Some(t) => t,
        None => {
            eprintln!("no parseable check_at");
            return ExitCode::FAILURE;
        }
    };
    let cases = match root.get("cases").and_then(Value::as_array) {
        Some(c) => c,
        None => {
            eprintln!("no top-level cases array");
            return ExitCode::FAILURE;
        }
    };
    println!("cases: {}", cases.len());
    println!("order rule: {order:?}");

    let empty_certs: Vec<Value> = Vec::new();
    let empty_staples: Vec<Value> = Vec::new();
    let mut passed_cases = 0usize;
    let mut total_presentations = 0usize;
    let mut passed_presentations = 0usize;
    let mut failures: Vec<String> = Vec::new();
    let mut seal_inputs = 0usize;
    let mut float_numbers = 0usize;
    let mut exponent_numbers = 0usize;

    for case in cases {
        let name = case.get("name").and_then(Value::as_str).unwrap_or("?");
        let certs = case.get("key_certs").and_then(Value::as_array).unwrap_or(&empty_certs);
        let staples = case
            .get("freshness_staples")
            .and_then(Value::as_array)
            .unwrap_or(&empty_staples);
        let revoked_kids = str_list(case, "revoked_kids");
        let revoked_certs = str_list(case, "revoked_certs");
        let expected = case.get("expected").cloned().unwrap_or(Value::Null);

        // Presentation orders: each entry permutes key_certs; the
        // base file lists none and is presented as written.
        let identity: Vec<usize> = (0..certs.len()).collect();
        let orders: Vec<Vec<usize>> = match case.get("orders").and_then(Value::as_array) {
            Some(list) => list
                .iter()
                .map(|o| {
                    o.as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_u64().map(|n| n as usize))
                                .collect::<Vec<usize>>()
                        })
                        .unwrap_or_else(|| identity.clone())
                })
                .collect(),
            None => vec![identity],
        };

        let mut case_ok = true;
        for (pi, order_idx) in orders.iter().enumerate() {
            total_presentations += 1;
            let presented: Vec<Value> = order_idx.iter().map(|&i| certs[i].clone()).collect();
            let input = ChainInput {
                revision,
                order,
                root_pem: &root_pem,
                now,
                certs: &presented,
                revoked_kids: &revoked_kids,
                revoked_certs: &revoked_certs,
                staples,
            };
            let got = if let Some(statement) = case.get("statement") {
                let meta = statement
                    .get("authority_meta")
                    .cloned()
                    .unwrap_or(Value::Null);
                let purpose = Purpose::Statement {
                    kind: statement.get("kind").and_then(Value::as_str).unwrap_or(""),
                    name: statement.get("name").and_then(Value::as_str).unwrap_or(""),
                    kid: statement.get("kid").and_then(Value::as_str).unwrap_or(""),
                    suite: statement.get("suite").and_then(Value::as_str).unwrap_or(""),
                    meta: &meta,
                };
                chain::resolve(&input, &purpose).to_json()
            } else {
                let artifact = case.get("artifact").cloned().unwrap_or(Value::Null);
                let purpose = Purpose::Artifact {
                    artifact: &artifact,
                };
                chain::resolve(&input, &purpose).to_json()
            };
            if result_matches(&got, &expected, revision) {
                passed_presentations += 1;
            } else {
                case_ok = false;
                println!(
                    "FAIL {name} presentation {pi}: expected {}, got {}",
                    serde_json::to_string(&expected).unwrap_or_default(),
                    serde_json::to_string(&got).unwrap_or_default()
                );
                failures.push(format!("{name}#{pi}"));
            }
        }
        if case_ok {
            passed_cases += 1;
            println!("PASS {name} ({} presentations)", orders.len());
        }

        // Seal-input survey (artifact cases): the input the seal
        // hash covers, walked for the number-extremes test set.
        if let Some(artifact) = case.get("artifact") {
            let mut unsigned = artifact.clone();
            if let Some(obj) = unsigned.as_object_mut() {
                obj.remove("seal");
                obj.remove("attestations");
            }
            seal_inputs += 1;
            survey_numbers(&unsigned, &mut float_numbers, &mut exponent_numbers);
        }
    }

    println!("--- chain verification ---");
    println!(
        "cases: {passed_cases}/{} matched; presentations: {passed_presentations}/{total_presentations} matched",
        cases.len()
    );
    println!(
        "jcs seal-input survey: {seal_inputs} seal inputs, {float_numbers} float-path numbers, {exponent_numbers} exponent-form numbers"
    );
    if failures.is_empty() {
        ExitCode::SUCCESS
    } else {
        eprintln!("mismatched presentations: {}", failures.join(", "));
        ExitCode::FAILURE
    }
}

// ------------------------------------------------------------ slice 4

/// Revocation mode (SPEC-007 rev. 1.10 §5.3a): verify each
/// case's list against its pinned root, own certificates and
/// clock, and compare the result with `expected` field for
/// field — the comparison the vector files' `_readme` states.
fn revoke_main(args: &[String]) -> ExitCode {
    if args.len() != 2 {
        eprintln!("usage: nomos-verifier revoke <vectors.json> <expected-sha256-hex>");
        return ExitCode::from(2);
    }
    let bytes = match std::fs::read(&args[0]) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read {}: {e}", args[0]);
            return ExitCode::from(2);
        }
    };
    let digest = format!("{:x}", Sha256::digest(&bytes));
    println!("sha256: {digest}");
    if digest != args[1] {
        eprintln!("digest mismatch: expected {}", args[1]);
        return ExitCode::FAILURE;
    }
    let root: Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid JSON: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(spec) = root.get("spec").and_then(Value::as_str) {
        println!("spec: {spec}");
    }
    if let Some(count) = root.get("count") {
        println!("file count field: {count}");
    }
    let cases = match root.get("cases").and_then(Value::as_array) {
        Some(c) => c,
        None => {
            eprintln!("no top-level cases array");
            return ExitCode::FAILURE;
        }
    };
    println!("cases: {}", cases.len());

    let empty: Vec<Value> = Vec::new();
    let mut passed = 0usize;
    let mut failures: Vec<String> = Vec::new();
    for case in cases {
        let label = match case.get("name").and_then(Value::as_str) {
            Some(n) => n.to_string(),
            None => format!(
                "{} / {}",
                case.get("case").and_then(Value::as_str).unwrap_or("?"),
                case.get("mutation").and_then(Value::as_str).unwrap_or("?")
            ),
        };
        let root_pem = case
            .get("root_public_key_pem")
            .and_then(Value::as_str)
            .unwrap_or("");
        let now = case
            .get("now")
            .and_then(Value::as_str)
            .and_then(chain::parse_iso8601)
            .unwrap_or(0);
        let own_certs = case
            .get("own_certs")
            .and_then(Value::as_array)
            .unwrap_or(&empty);
        let list = case.get("list").cloned().unwrap_or(Value::Null);
        let expected = case.get("expected").cloned().unwrap_or(Value::Null);
        let got = revocation::verify_source(&list, root_pem, own_certs, now).to_json();
        if got == expected {
            passed += 1;
            println!("PASS {label}");
        } else {
            println!(
                "FAIL {label}: expected {}, got {}",
                serde_json::to_string(&expected).unwrap_or_default(),
                serde_json::to_string(&got).unwrap_or_default()
            );
            failures.push(label);
        }
    }
    println!("--- revocation verification ---");
    println!("cases: {passed}/{} matched", cases.len());
    if failures.is_empty() {
        ExitCode::SUCCESS
    } else {
        eprintln!("mismatched cases: {}", failures.join(", "));
        ExitCode::FAILURE
    }
}

// ------------------------------------------------------------ slice 5

use nomos_verifier::act::{self, ActConfig};

fn load_vector_file(path: &str, expected_sha: &str) -> Option<Value> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read {path}: {e}");
            return None;
        }
    };
    let digest = format!("{:x}", Sha256::digest(&bytes));
    println!("sha256: {digest}");
    if digest != expected_sha {
        eprintln!("digest mismatch: expected {expected_sha}");
        return None;
    }
    match serde_json::from_slice(&bytes) {
        Ok(v) => Some(v),
        Err(e) => {
            eprintln!("invalid JSON: {e}");
            None
        }
    }
}

/// The relying party's configuration for one Act case: the file's
/// top level, with the case's own overrides applied.
fn act_config(file: &Value, case: &Value) -> ActConfig {
    let record = file
        .get("in_force")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    ActConfig {
        root_pem: file
            .get("root_public_key_pem")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        relying_party_id: file
            .get("relying_party_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        local_facts: case
            .get("local_facts")
            .cloned()
            .unwrap_or_else(|| file.get("local_facts").cloned().unwrap_or(json!({}))),
        currency_policy: case
            .get("currency_policy")
            .and_then(Value::as_str)
            .unwrap_or_else(|| {
                file.get("currency_policy")
                    .and_then(Value::as_str)
                    .unwrap_or("record_or_statement")
            })
            .to_string(),
        record,
        revoked_artifacts: case
            .get("revoked_artifacts")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
    }
}

/// Compare only the keys `expected` names (the files' own rule);
/// `detail` is free text and excluded where it appears.
fn expected_matches(got: &Value, expected: &Value) -> bool {
    let exp = match expected.as_object() {
        Some(o) => o,
        None => return got == expected,
    };
    exp.iter().all(|(k, v)| {
        k == "detail" || got.get(k).map(|g| g == v).unwrap_or(false)
    })
}

fn run_act_case(file: &Value, case: &Value) -> Value {
    let cfg = act_config(file, case);
    let now = case
        .get("now")
        .and_then(Value::as_str)
        .and_then(chain::parse_iso8601)
        .unwrap_or(0);
    let seen: Vec<String> = case
        .get("seen_nonces")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let act = case.get("act").cloned().unwrap_or(Value::Null);
    act::verify_act(&act, &cfg, now, &seen)
}

fn act_main(args: &[String]) -> ExitCode {
    if args.len() != 2 {
        eprintln!("usage: nomos-verifier act <vectors.json> <expected-sha256-hex>");
        return ExitCode::from(2);
    }
    let root = match load_vector_file(&args[0], &args[1]) {
        Some(v) => v,
        None => return ExitCode::FAILURE,
    };
    let cases = root.get("cases").and_then(Value::as_array).cloned().unwrap_or_default();
    println!("cases: {}", cases.len());
    let mut passed = 0usize;
    let mut failures: Vec<String> = Vec::new();
    for case in &cases {
        let name = case.get("name").and_then(Value::as_str).unwrap_or("?");
        let expected = case.get("expected").cloned().unwrap_or(Value::Null);
        let got = run_act_case(&root, case);
        if expected_matches(&got, &expected) {
            passed += 1;
        } else {
            failures.push(name.to_string());
            println!(
                "FAIL {name}: expected {}, got {}",
                serde_json::to_string(&expected).unwrap_or_default(),
                serde_json::to_string(&got).unwrap_or_default()
            );
        }
    }
    println!("act vectors: {passed}/{} passed", cases.len());

    // The two non-finite cases live in neither file: check.py
    // builds them in memory from the first vector (IMPLEMENTING.md
    // step 5; SPEC-008 §10). Constructed here the same way: the
    // authorized_by_rule Act with its amount replaced by a NaN and
    // by an infinite literal in the JSON text.
    let mut constructed_passed = 0usize;
    if let Some(base) = cases
        .iter()
        .find(|c| c.get("name").and_then(Value::as_str) == Some("authorized_by_rule"))
    {
        let cfg = act_config(&root, base);
        let now = base
            .get("now")
            .and_then(Value::as_str)
            .and_then(chain::parse_iso8601)
            .unwrap_or(0);
        let text = serde_json::to_string(base.get("act").unwrap_or(&Value::Null))
            .unwrap_or_default();
        for literal in ["NaN", "Infinity"] {
            let mutated = text.replace("\"amount\":4000", &format!("\"amount\":{literal}"));
            if mutated == text {
                println!("FAIL constructed {literal}: amount literal not found in base act");
                continue;
            }
            let got = act::verify_act_text(&mutated, &cfg, now, &[]);
            if got.get("decision").and_then(Value::as_str) == Some("MALFORMED") {
                constructed_passed += 1;
            } else {
                println!(
                    "FAIL constructed {literal}: expected MALFORMED, got {}",
                    serde_json::to_string(&got).unwrap_or_default()
                );
            }
        }
    }
    println!("constructed non-finite: {constructed_passed}/2 passed");
    if failures.is_empty() && constructed_passed == 2 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Derive one mutant Act from its base vector by the transformation
/// its kind names. Kinds whose exact changed value the name does
/// not determine return None (recorded as underived in
/// SLICE-5.md); kinds whose verdict cannot depend on the exact
/// changed value (any tamper breaks the signature or the seal
/// before the value is read) use a canonical change.
fn derive_mutant(base_act: &Value, kind: &str) -> Option<Value> {
    let mut act = base_act.clone();
    let (head, tail) = kind.split_once('_').unwrap_or((kind, ""));
    match head {
        "identity" | "policy" => Some(act),
        "reverse" => {
            if let Some(certs) = act
                .get_mut("authority")
                .and_then(|a| a.get_mut("key_certs"))
                .and_then(Value::as_array_mut)
            {
                certs.reverse();
            }
            Some(act)
        }
        "readdress" => {
            act["relying_party"] = json!("elsewhere:other-ledger");
            Some(act)
        }
        "drop" => {
            let (what, arg) = tail.split_once('_').unwrap_or((tail, ""));
            match what {
                "cert" => {
                    let idx: usize = arg.parse().ok()?;
                    let certs = act
                        .get_mut("authority")
                        .and_then(|a| a.get_mut("key_certs"))
                        .and_then(Value::as_array_mut)?;
                    if idx < certs.len() {
                        certs.remove(idx);
                    }
                    Some(act)
                }
                "testimony" => {
                    let idx: usize = arg.parse().ok()?;
                    let stmts = act.get_mut("testimony").and_then(Value::as_array_mut)?;
                    if idx < stmts.len() {
                        stmts.remove(idx);
                    }
                    Some(act)
                }
                "consent" => {
                    let idx: usize = arg.parse().ok()?;
                    let consents = act.get_mut("consents").and_then(Value::as_array_mut)?;
                    if idx < consents.len() {
                        consents.remove(idx);
                    }
                    Some(act)
                }
                "param" => {
                    act.get_mut("action")
                        .and_then(|a| a.get_mut("params"))
                        .and_then(Value::as_object_mut)?
                        .remove(arg);
                    Some(act)
                }
                _ => None,
            }
        }
        "dup" => {
            let (what, arg) = tail.split_once('_').unwrap_or((tail, ""));
            if what != "consent" {
                return None;
            }
            let idx: usize = arg.parse().ok()?;
            let consents = act.get_mut("consents").and_then(Value::as_array_mut)?;
            if idx < consents.len() {
                let c = consents[idx].clone();
                consents.push(c);
            }
            Some(act)
        }
        "tamper" => {
            if tail == "rules" {
                // Any change to the artifact breaks the seal hash
                // before a rule is read; the verdict cannot depend
                // on which change.
                let decisions = act
                    .get_mut("authority")
                    .and_then(|a| a.get_mut("artifact"))
                    .and_then(|a| a.get_mut("logic"))
                    .and_then(|l| l.get_mut("decisions"))
                    .and_then(Value::as_array_mut)?;
                if let Some(first) = decisions.first_mut() {
                    first["priority"] = json!(999);
                }
                return Some(act);
            }
            let (what, arg) = tail.split_once('_').unwrap_or((tail, ""));
            if what != "testimony" {
                return None;
            }
            let idx: usize = arg.parse().ok()?;
            let stmts = act.get_mut("testimony").and_then(Value::as_array_mut)?;
            let stmt = stmts.get_mut(idx)?;
            // Any value change breaks the statement's signature
            // before the value is relied on.
            match stmt.get_mut("value")? {
                Value::Number(n) => {
                    let v = n.as_f64().unwrap_or(0.0) + 1.0;
                    *n = serde_json::Number::from_f64(v)?;
                }
                Value::Bool(b) => *b = !*b,
                Value::String(t) => *t = format!("{t}x"),
                _ => return None,
            }
            Some(act)
        }
        "widen" => {
            // widen_cert_N: the certificate's scope is widened
            // to the maximum the texts name — the empty scope,
            // which SPEC-007 §3.4 defines as UNRESTRICTED. The
            // scope sits in the §3.2 signed payload (§3.4: "it
            // cannot be altered without invalidating the
            // certificate"), so the widened certificate's
            // signature no longer verifies, on every pool —
            // including the sealing certificate, whose scope is
            // null: null -> "" still changes the payload bytes.
            // (Slice 5's remove-the-key reading was a byte no-op
            // for that one certificate — null and absent both
            // reconstruct as null in the payload — which was the
            // whole 42-case disagreement; the file arbitrates
            // for a changed value: widen agrees with drop on
            // 199 of 241 cases, and differs exactly where drop
            // reports the missing link (chain_broken) and widen
            // reports the present-but-invalid certificate
            // (bad_signature). SLICE-7.md carries the full
            // derivation.)
            let (what, arg) = tail.split_once('_').unwrap_or((tail, ""));
            if what != "cert" {
                return None;
            }
            let idx: usize = arg.parse().ok()?;
            let certs = act
                .get_mut("authority")
                .and_then(|a| a.get_mut("key_certs"))
                .and_then(Value::as_array_mut)?;
            if idx < certs.len() {
                if let Some(obj) = certs[idx].as_object_mut() {
                    obj.insert("scope".into(), json!(""));
                }
            }
            Some(act)
        }
        "presenter" => {
            // presenter_claims_fact: the presenter asserts the
            // base Act's first testimony fact in presenter_facts.
            let first = act
                .get("testimony")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .cloned()?;
            let claim = first.get("claim").and_then(Value::as_str)?.to_string();
            let value = first.get("value").cloned().unwrap_or(Value::Null);
            let mut pf = Map::new();
            pf.insert(claim, value);
            act["presenter_facts"] = Value::Object(pf);
            Some(act)
        }
        "bad" => {
            // bad_authority: the authority no longer seals —
            // every plausible form (unsealed, seal removed,
            // artifact emptied) is MALFORMED at §6 step 1.
            let seal = act
                .get_mut("authority")
                .and_then(|a| a.get_mut("artifact"))
                .and_then(|a| a.get_mut("seal"))
                .and_then(Value::as_object_mut)?;
            seal.insert("status".into(), json!("draft"));
            Some(act)
        }
        "role" => {
            // role_consent_N: the consent claims the other role
            // of the pair the corpus uses.
            let (what, arg) = tail.split_once('_').unwrap_or((tail, ""));
            if what != "consent" {
                return None;
            }
            let idx: usize = arg.parse().ok()?;
            let consents = act.get_mut("consents").and_then(Value::as_array_mut)?;
            let consent = consents.get_mut(idx)?;
            let role = consent.get("role").and_then(Value::as_str)?.to_string();
            consent["role"] = json!(match role.as_str() {
                "SENIOR_APPROVER" => "REVIEWER",
                _ => "SENIOR_APPROVER",
            });
            Some(act)
        }
        "relabel" => {
            let (what, arg) = tail.split_once('_').unwrap_or((tail, ""));
            match what {
                "seal" => {
                    // relabel_seal: the seal names the other suite;
                    // verification under it fails as SEAL_INVALID
                    // on every base whose earlier steps pass.
                    let seal = act
                        .get_mut("authority")
                        .and_then(|a| a.get_mut("artifact"))
                        .and_then(|a| a.get_mut("seal"))
                        .and_then(Value::as_object_mut)?;
                    let alg = seal
                        .get("signature_algorithm")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    seal.insert(
                        "signature_algorithm".into(),
                        json!(if alg == "Ed25519" { "ES256" } else { "Ed25519" }),
                    );
                    Some(act)
                }
                "testimony" => {
                    // relabel_testimony_N: the statement's
                    // algorithm is relabelled "ES256" — for an
                    // Ed25519 statement the reference reports the
                    // original claim with reason
                    // suite_key_mismatch, and for the ES256
                    // witness's own statements the relabel is a
                    // no-op whose Act still authorizes with the
                    // base digest (the mutants arbitrated both).
                    let idx: usize = arg.parse().ok()?;
                    let stmts = act.get_mut("testimony").and_then(Value::as_array_mut)?;
                    let stmt = stmts.get_mut(idx)?;
                    stmt["algorithm"] = json!("ES256");
                    Some(act)
                }
                _ => None,
            }
        }
        "change" => {
            // change_param_amount: the amount times ten — pinned
            // exactly against the expected binding digests of all
            // 14 digest-carrying mutants of this kind (a string
            // amount repeats, as the generator's arithmetic does).
            // change_param_has_cosigner: a value of the wrong type
            // (the string "true"); every base that reaches §6
            // step 7 expects FACT_TYPE_VIOLATION for it, and no
            // digest-carrying mutant of this kind exists to pin
            // the exact wrong value. change_param_loan_purpose:
            // the string "changed" — pinned exactly against the
            // expected binding digests of all 14 digest-carrying
            // mutants of this kind, and the unique match in a
            // 10,737-candidate universe (every string in all
            // eight vector files and the four specification
            // texts, with case and separator transforms, plus
            // non-string values); slice 5's search missed it
            // because the value appears in neither vector file.
            // change_param_terms: the string "changed" in place
            // of the object — no digest-carrying mutant of this
            // kind exists, so the value follows the pinned
            // loan_purpose convention of this same generator
            // family; the expected verdict (FACT_TYPE_VIOLATION,
            // field terms, declared object) pins the type fault,
            // which any non-object value reproduces. SLICE-7.md
            // carries both derivations.
            let (what, arg) = tail.split_once('_').unwrap_or((tail, ""));
            if what != "param" {
                return None;
            }
            let params = act
                .get_mut("action")
                .and_then(|a| a.get_mut("params"))
                .and_then(Value::as_object_mut)?;
            match arg {
                "amount" => match params.get_mut("amount") {
                    Some(Value::Number(n)) => {
                        let v = n.as_f64()? * 10.0;
                        *n = serde_json::Number::from_f64(v)?;
                        Some(act)
                    }
                    Some(Value::String(t)) => {
                        *t = t.repeat(10);
                        Some(act)
                    }
                    _ => None,
                },
                "has_cosigner" => {
                    if params.contains_key("has_cosigner") {
                        params.insert("has_cosigner".into(), json!("true"));
                    }
                    Some(act)
                }
                "loan_purpose" => {
                    if params.contains_key("loan_purpose") {
                        params.insert("loan_purpose".into(), json!("changed"));
                    }
                    Some(act)
                }
                "terms" => {
                    if params.contains_key("terms") {
                        params.insert("terms".into(), json!("changed"));
                    }
                    Some(act)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn actmut_main(args: &[String]) -> ExitCode {
    if args.len() != 4 {
        eprintln!(
            "usage: nomos-verifier actmut <mutants.json> <sha> <vectors.json> <sha>"
        );
        return ExitCode::from(2);
    }
    let mroot = match load_vector_file(&args[0], &args[1]) {
        Some(v) => v,
        None => return ExitCode::FAILURE,
    };
    let vroot = match load_vector_file(&args[2], &args[3]) {
        Some(v) => v,
        None => return ExitCode::FAILURE,
    };
    let bases: std::collections::HashMap<String, Value> = vroot
        .get("cases")
        .and_then(Value::as_array)
        .map(|cases| {
            cases
                .iter()
                .filter_map(|c| {
                    c.get("name")
                        .and_then(Value::as_str)
                        .map(|n| (n.to_string(), c.clone()))
                })
                .collect()
        })
        .unwrap_or_default();
    let mutants = mroot
        .get("cases")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    println!("mutants: {}", mutants.len());
    let mut passed = 0usize;
    let mut underived = 0usize;
    let mut failed: Vec<String> = Vec::new();
    let mut kind_stats: std::collections::BTreeMap<String, (usize, usize, usize)> =
        Default::default();
    for m in &mutants {
        let base_name = m.get("base").and_then(Value::as_str).unwrap_or("");
        let kind = m.get("mutant").and_then(Value::as_str).unwrap_or("");
        let stat = kind_stats.entry(kind.to_string()).or_default();
        let base = match bases.get(base_name) {
            Some(b) => b,
            None => {
                stat.2 += 1;
                continue;
            }
        };
        let derived = derive_mutant(base.get("act").unwrap_or(&Value::Null), kind);
        let derived = match derived {
            Some(a) => a,
            None => {
                underived += 1;
                stat.2 += 1;
                continue;
            }
        };
        let mut mcase = m.clone();
        mcase["act"] = derived;
        // The mutant's own case-level fields govern; the file-level
        // configuration (root, record, local facts) is the vectors
        // file's.
        let got = run_act_case(&vroot, &mcase);
        let expected = m.get("expected").cloned().unwrap_or(Value::Null);
        if expected_matches(&got, &expected) {
            passed += 1;
            stat.0 += 1;
        } else {
            stat.1 += 1;
            failed.push(format!("{base_name}/{kind}"));
            println!(
                "FAIL {base_name}/{kind}: expected {}, got {}",
                serde_json::to_string(&expected).unwrap_or_default(),
                serde_json::to_string(&got).unwrap_or_default()
            );
        }
    }
    for (kind, (p, f, u)) in &kind_stats {
        println!("kind {kind}: {p} passed, {f} failed, {u} underived");
    }
    println!(
        "act mutants: {passed} passed, {} failed, {underived} underived, {} total",
        failed.len(),
        mutants.len()
    );
    if failed.is_empty() && underived == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
