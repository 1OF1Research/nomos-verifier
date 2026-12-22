//! SPEC-010 signature-suite verification, slice 2.
//!
//! The contract is the suite-vector file's own `_readme`: decode
//! `payload_b64` to the exact payload bytes and call
//! `verify(suite, public_key_pem, payload, proof)`; the result must
//! equal the case's `expected` — both the `ok` flag and the failure
//! `reason`. The reasons form the taxonomy this module returns:
//! `unknown_suite`, `invalid_key`, `suite_key_mismatch`,
//! `bad_encoding`, `high_s`, `bad_signature`, and for WebAuthn
//! `bad_client_data`, `challenge_mismatch`, `user_not_verified`.
//!
//! The checks run in the order the taxonomy implies:
//! 1. the suite must be in the closed registry (§2), else
//!    `unknown_suite` — RS256, `none`, and HashML-DSA-65 are not
//!    registered suites in 0.3.0;
//! 2. the key must parse as a registered key type, else
//!    `invalid_key` (ML-DSA-44 is not a registered key type);
//! 3. the key type must be the suite's type, else
//!    `suite_key_mismatch`;
//! 4. the key itself must be well-formed — uncompressed on-curve EC
//!    points, canonical non-small-order Ed25519 points, full-length
//!    ML-DSA keys — else `invalid_key`;
//! 5. the proof's encodings must be canonical — padded standard
//!    base64 for the plain suites, unpadded base64url for WebAuthn,
//!    exact signature lengths, EC scalars in range — else
//!    `bad_encoding`;
//! 6. plain EC suites enforce low-S (SPEC-010: P1363, low-S), else
//!    `high_s`; WebAuthn carries DER signatures and no low-S rule,
//!    so a high-S WebAuthn signature is accepted, as its vector says;
//! 7. WebAuthn's semantic checks: client-data type
//!    (`bad_client_data`), challenge bound to the payload hash
//!    (`challenge_mismatch`), user verification (`user_not_verified`);
//! 8. the cryptography itself, else `bad_signature`.
//!
//! ML-DSA verification is the FIPS 204 pure form with an empty
//! context string, per the plan; it is carried by the maintained
//! RustCrypto `ml-dsa` crate — no post-quantum cryptography is
//! hand-rolled here.

use base64::Engine as _;
use serde_json::Value;
use sha2::{Digest, Sha256};
use signature::Verifier as _;

use crate::keys::{parse_spki_pem, KeyKind, SpkiKey};

/// A verification outcome in the vector file's own shape.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Verdict {
    pub ok: bool,
    pub reason: Option<&'static str>,
}

fn pass() -> Verdict {
    Verdict { ok: true, reason: None }
}

fn fail(reason: &'static str) -> Verdict {
    Verdict { ok: false, reason: Some(reason) }
}

/// Verify one suite-vector case.
pub fn verify(suite: &str, public_key_pem: &str, payload: &[u8], proof: &Value) -> Verdict {
    let required = match suite {
        "Ed25519" => KeyKind::Ed25519,
        "ES256" | "WebAuthn-ES256" => KeyKind::P256,
        "ES384" => KeyKind::P384,
        "ES512" => KeyKind::P521,
        "ML-DSA-65" => KeyKind::MlDsa65,
        "ML-DSA-87" => KeyKind::MlDsa87,
        _ => return fail("unknown_suite"),
    };
    let key = match parse_spki_pem(public_key_pem) {
        Some(k) => k,
        None => return fail("invalid_key"),
    };
    if key.kind != required {
        return fail("suite_key_mismatch");
    }
    if !key_is_valid(&key) {
        return fail("invalid_key");
    }
    match suite {
        "Ed25519" => verify_ed25519(&key, payload, proof),
        "ES256" => verify_es(&key, payload, proof, &ES256, EsCurve::P256),
        "ES384" => verify_es(&key, payload, proof, &ES384, EsCurve::P384),
        "ES512" => verify_es(&key, payload, proof, &ES512, EsCurve::P521),
        "WebAuthn-ES256" => verify_webauthn(&key, payload, proof),
        "ML-DSA-65" => verify_mldsa65(&key, payload, proof),
        "ML-DSA-87" => verify_mldsa87(&key, payload, proof),
        _ => unreachable!("suite registry matched above"),
    }
}

// ---------------------------------------------------------------- keys

fn key_is_valid(key: &SpkiKey) -> bool {
    let b = &key.subject_key;
    match key.kind {
        KeyKind::Ed25519 => valid_ed25519_key(b),
        KeyKind::P256 => {
            b.len() == 65
                && b[0] == 0x04
                && p256::ecdsa::VerifyingKey::from_sec1_bytes(b).is_ok()
        }
        KeyKind::P384 => {
            b.len() == 97
                && b[0] == 0x04
                && p384::ecdsa::VerifyingKey::from_sec1_bytes(b).is_ok()
        }
        KeyKind::P521 => {
            b.len() == 133
                && b[0] == 0x04
                && p521::ecdsa::VerifyingKey::from_sec1_bytes(b).is_ok()
        }
        // The encoded ML-DSA verifying key has one exact length per
        // parameter set; the truncated-key vector is one byte short.
        KeyKind::MlDsa65 => b.len() == 1952,
        KeyKind::MlDsa87 => b.len() == 2592,
    }
}

fn valid_ed25519_key(bytes: &[u8]) -> bool {
    if bytes.len() != 32 {
        return false;
    }
    // Canonical encoding: the y coordinate, read little-endian with
    // the x-sign bit masked off, must be below p = 2^255 - 19. A
    // compressed point whose y is p or above is a non-canonical
    // encoding and is refused at load.
    let raw: [u8; 32] = bytes.try_into().expect("length checked");
    let mut y = raw;
    y[31] &= 0x7F;
    let mut p = [0xFFu8; 32];
    p[0] = 0xED;
    p[31] = 0x7F;
    if cmp_le(&y, &p) != std::cmp::Ordering::Less {
        return false;
    }
    // On-curve and not small-order (the plan's load-time refusal).
    let compressed = curve25519_dalek::edwards::CompressedEdwardsY(raw);
    match compressed.decompress() {
        Some(point) => !point.is_small_order(),
        None => false,
    }
}

/// Compare two 32-byte little-endian integers.
fn cmp_le(a: &[u8; 32], b: &[u8; 32]) -> std::cmp::Ordering {
    for i in (0..32).rev() {
        match a[i].cmp(&b[i]) {
            std::cmp::Ordering::Equal => continue,
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

// ------------------------------------------------------- base64 forms

/// Canonical padded standard base64: it must decode, and re-encoding
/// the decoded bytes must reproduce the input exactly. This is what
/// makes the unpadded-signature vector a `bad_encoding`.
fn decode_std_canonical(s: &str) -> Option<Vec<u8>> {
    let engine = base64::engine::general_purpose::STANDARD;
    let bytes = engine.decode(s).ok()?;
    if engine.encode(&bytes) != s {
        return None;
    }
    Some(bytes)
}

/// Canonical unpadded base64url, the WebAuthn form: padded input
/// does not decode under the no-pad engine, and the re-encode check
/// catches any remaining non-canonical trailing bits.
fn decode_url_canonical(s: &str) -> Option<Vec<u8>> {
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let bytes = engine.decode(s).ok()?;
    if engine.encode(&bytes) != s {
        return None;
    }
    Some(bytes)
}

fn proof_signature(proof: &Value) -> Option<&str> {
    proof.get("signature").and_then(Value::as_str)
}

// ------------------------------------------------------------- Ed25519

fn verify_ed25519(key: &SpkiKey, payload: &[u8], proof: &Value) -> Verdict {
    let sig_text = match proof_signature(proof) {
        Some(s) => s,
        None => return fail("bad_encoding"),
    };
    let sig_bytes = match decode_std_canonical(sig_text) {
        Some(b) if b.len() == 64 => b,
        _ => return fail("bad_encoding"),
    };
    let key_bytes: [u8; 32] = key.subject_key.as_slice().try_into().expect("validated key");
    let vk = match ed25519_dalek::VerifyingKey::from_bytes(&key_bytes) {
        Ok(v) => v,
        Err(_) => return fail("invalid_key"),
    };
    let sig_array: [u8; 64] = sig_bytes.as_slice().try_into().expect("64 bytes");
    let sig = ed25519_dalek::Signature::from_bytes(&sig_array);
    match vk.verify(payload, &sig) {
        Ok(()) => pass(),
        Err(_) => fail("bad_signature"),
    }
}

// -------------------------------------------------------- ECDSA suites

/// Per-curve constants: scalar byte length and group order (hex).
struct EsSpec {
    size: usize,
    order_hex: &'static str,
}

const ES256: EsSpec = EsSpec {
    size: 32,
    order_hex: "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
};
const ES384: EsSpec = EsSpec {
    size: 48,
    order_hex: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973",
};
const ES512: EsSpec = EsSpec {
    size: 66,
    order_hex: "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409",
};

#[derive(Clone, Copy)]
enum EsCurve {
    P256,
    P384,
    P521,
}

fn hex_bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("constant hex"))
        .collect()
}

/// floor(n / 2) of a big-endian integer, by a one-bit right shift.
fn half_be(n: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; n.len()];
    let mut carry = 0u8;
    for i in 0..n.len() {
        out[i] = (n[i] >> 1) | (carry << 7);
        carry = n[i] & 1;
    }
    out
}

/// The P1363 scalar checks shared by the plain EC suites: r and s
/// must each be in [1, n - 1] (a zero scalar is the vectors'
/// `bad_encoding`), and s must be low (n/2 or below), else `high_s`.
/// Exact signature length is checked by the caller.
fn check_scalars(sig: &[u8], spec: &EsSpec) -> Result<(), &'static str> {
    let order = hex_bytes(spec.order_hex);
    let r = &sig[..spec.size];
    let s = &sig[spec.size..];
    let zero = |b: &[u8]| b.iter().all(|&x| x == 0);
    if zero(r) || zero(s) {
        return Err("bad_encoding");
    }
    if r.cmp(&order) != std::cmp::Ordering::Less
        || s.cmp(&order) != std::cmp::Ordering::Less
    {
        return Err("bad_encoding");
    }
    if s.cmp(&half_be(&order)) == std::cmp::Ordering::Greater {
        return Err("high_s");
    }
    Ok(())
}

macro_rules! verify_es_typed {
    ($vk_ty:ty, $sig_ty:ty, $key:expr, $payload:expr, $sig_bytes:expr) => {{
        let vk = match <$vk_ty>::from_sec1_bytes(&$key.subject_key) {
            Ok(v) => v,
            Err(_) => return fail("invalid_key"),
        };
        let sig = match <$sig_ty>::from_slice($sig_bytes) {
            Ok(s) => s,
            Err(_) => return fail("bad_encoding"),
        };
        // Each curve crate's Verifier hashes the message with the
        // suite's own digest (SHA-256 / SHA-384 / SHA-512).
        match vk.verify($payload, &sig) {
            Ok(()) => pass(),
            Err(_) => fail("bad_signature"),
        }
    }};
}

fn verify_es(
    key: &SpkiKey,
    payload: &[u8],
    proof: &Value,
    spec: &EsSpec,
    curve: EsCurve,
) -> Verdict {
    let sig_text = match proof_signature(proof) {
        Some(s) => s,
        None => return fail("bad_encoding"),
    };
    let sig_bytes = match decode_std_canonical(sig_text) {
        Some(b) if b.len() == 2 * spec.size => b,
        _ => return fail("bad_encoding"),
    };
    if let Err(reason) = check_scalars(&sig_bytes, spec) {
        return fail(reason);
    }
    match curve {
        EsCurve::P256 => {
            verify_es_typed!(p256::ecdsa::VerifyingKey, p256::ecdsa::Signature, key, payload, &sig_bytes)
        }
        EsCurve::P384 => {
            verify_es_typed!(p384::ecdsa::VerifyingKey, p384::ecdsa::Signature, key, payload, &sig_bytes)
        }
        EsCurve::P521 => {
            verify_es_typed!(p521::ecdsa::VerifyingKey, p521::ecdsa::Signature, key, payload, &sig_bytes)
        }
    }
}

// ------------------------------------------------------------- WebAuthn

fn verify_webauthn(key: &SpkiKey, payload: &[u8], proof: &Value) -> Verdict {
    let (auth_text, client_text, sig_text) = match (
        proof.get("authenticator_data").and_then(Value::as_str),
        proof.get("client_data_json").and_then(Value::as_str),
        proof_signature(proof),
    ) {
        (Some(a), Some(c), Some(s)) => (a, c, s),
        _ => return fail("bad_encoding"),
    };
    let auth_data = match decode_url_canonical(auth_text) {
        Some(b) => b,
        None => return fail("bad_encoding"),
    };
    let client_data = match decode_url_canonical(client_text) {
        Some(b) => b,
        None => return fail("bad_encoding"),
    };
    let sig_der = match decode_url_canonical(sig_text) {
        Some(b) => b,
        None => return fail("bad_encoding"),
    };
    // Authenticator data is at least rpIdHash (32) + flags (1) +
    // sign count (4).
    if auth_data.len() < 37 {
        return fail("bad_encoding");
    }
    let client_json: Value = match serde_json::from_slice(&client_data) {
        Ok(v) => v,
        Err(_) => return fail("bad_client_data"),
    };
    if client_json.get("type").and_then(Value::as_str) != Some("webauthn.get") {
        return fail("bad_client_data");
    }
    // The challenge is bound to the payload: base64url of the
    // payload's SHA-256, as the valid vector confirms byte-for-byte.
    let expected_challenge = Sha256::digest(payload);
    let challenge_ok = client_json
        .get("challenge")
        .and_then(Value::as_str)
        .and_then(|c| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(c)
                .ok()
        })
        .map(|c| c == expected_challenge.as_slice())
        .unwrap_or(false);
    if !challenge_ok {
        return fail("challenge_mismatch");
    }
    // Flags: UP is bit 0, UV is bit 2. A user-present-only assertion
    // is not a consent under this suite.
    let flags = auth_data[32];
    if flags & 0x04 == 0 {
        return fail("user_not_verified");
    }
    let sig = match p256::ecdsa::Signature::from_der(&sig_der) {
        Ok(s) => s,
        Err(_) => return fail("bad_encoding"),
    };
    let vk = match p256::ecdsa::VerifyingKey::from_sec1_bytes(&key.subject_key) {
        Ok(v) => v,
        Err(_) => return fail("invalid_key"),
    };
    // The signed bytes are authenticatorData || SHA-256(clientDataJSON).
    let mut signed = auth_data.clone();
    signed.extend_from_slice(&Sha256::digest(&client_data));
    match vk.verify(&signed, &sig) {
        Ok(()) => pass(),
        Err(_) => fail("bad_signature"),
    }
}

// -------------------------------------------------------------- ML-DSA

fn ml_dsa_sig_bytes(proof: &Value, expected_len: usize) -> Result<Vec<u8>, Verdict> {
    let sig_text = proof_signature(proof).ok_or_else(|| fail("bad_encoding"))?;
    match decode_std_canonical(sig_text) {
        Some(b) if b.len() == expected_len => Ok(b),
        _ => Err(fail("bad_encoding")),
    }
}

fn verify_mldsa65(key: &SpkiKey, payload: &[u8], proof: &Value) -> Verdict {
    let sig_bytes = match ml_dsa_sig_bytes(proof, 3309) {
        Ok(b) => b,
        Err(v) => return v,
    };
    let enc_vk = match ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(
        key.subject_key.as_slice(),
    ) {
        Ok(e) => e,
        Err(_) => return fail("invalid_key"),
    };
    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&enc_vk);
    let enc_sig =
        match ml_dsa::EncodedSignature::<ml_dsa::MlDsa65>::try_from(sig_bytes.as_slice()) {
            Ok(e) => e,
            Err(_) => return fail("bad_encoding"),
        };
    let sig = match ml_dsa::Signature::<ml_dsa::MlDsa65>::decode(&enc_sig) {
        Some(s) => s,
        // Right length but undecodable (e.g. a malformed hint):
        // the vector taxonomy calls that a failed signature.
        None => return fail("bad_signature"),
    };
    // Pure ML-DSA, empty context: a signature made over a context
    // does not verify here, which is exactly the with-context
    // vector's expectation.
    if vk.verify_with_context(payload, &[], &sig) {
        pass()
    } else {
        fail("bad_signature")
    }
}

fn verify_mldsa87(key: &SpkiKey, payload: &[u8], proof: &Value) -> Verdict {
    let sig_bytes = match ml_dsa_sig_bytes(proof, 4627) {
        Ok(b) => b,
        Err(v) => return v,
    };
    let enc_vk = match ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa87>::try_from(
        key.subject_key.as_slice(),
    ) {
        Ok(e) => e,
        Err(_) => return fail("invalid_key"),
    };
    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&enc_vk);
    let enc_sig =
        match ml_dsa::EncodedSignature::<ml_dsa::MlDsa87>::try_from(sig_bytes.as_slice()) {
            Ok(e) => e,
            Err(_) => return fail("bad_encoding"),
        };
    let sig = match ml_dsa::Signature::<ml_dsa::MlDsa87>::decode(&enc_sig) {
        Some(s) => s,
        None => return fail("bad_signature"),
    };
    if vk.verify_with_context(payload, &[], &sig) {
        pass()
    } else {
        fail("bad_signature")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_suites_are_refused_before_anything() {
        let proof = serde_json::json!({"signature": ""});
        for suite in ["RS256", "none", "HashML-DSA-65", "ES999"] {
            let v = verify(suite, "not a pem", b"payload", &proof);
            assert_eq!(v, fail("unknown_suite"), "suite {suite}");
        }
    }

    #[test]
    fn half_of_p256_order_is_right() {
        // (n - 1) / 2 for P-256, a published constant.
        let half = half_be(&hex_bytes(ES256.order_hex));
        assert_eq!(
            half,
            hex_bytes("7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8")
        );
    }

    #[test]
    fn canonical_base64_rejects_unpadded() {
        assert!(decode_std_canonical("QUJD").is_some());
        assert!(decode_std_canonical("QUJDRA==").is_some());
        assert!(decode_std_canonical("QUJDRA").is_none());
        assert!(decode_url_canonical("QUJDRA").is_some());
        assert!(decode_url_canonical("QUJDRA==").is_none());
    }
}
