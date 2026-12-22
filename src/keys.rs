//! SubjectPublicKeyInfo parsing for the NOMOS-SPEC-010 key types.
//!
//! The suite vectors carry keys as PEM-encoded SubjectPublicKeyInfo
//! (RFC 5280). This module is a small strict DER reader for exactly
//! that shape — SEQUENCE { SEQUENCE { OID [, OID] }, BIT STRING } —
//! plus the registry of key types the closed suite registry (§2)
//! admits. Anything outside the registry (an RSA key, an ML-DSA-44
//! key, a malformed encoding) does not parse, and the caller reports
//! it as `invalid_key`.
//!
//! Key *validity* (on-curve, canonical, not small-order) is checked
//! separately in `suites.rs`, after the suite/key match, so the
//! vector file's reason taxonomy keeps its shape: an unregistered or
//! unparseable key is `invalid_key`, a registered key of the wrong
//! type for the suite is `suite_key_mismatch`, and a key of the right
//! type that is itself malformed is `invalid_key` again.

use base64::Engine as _;
use sha2::{Digest, Sha256};

/// The key types the SPEC-010 registry names.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeyKind {
    Ed25519,
    P256,
    P384,
    P521,
    MlDsa65,
    MlDsa87,
}

/// A parsed SubjectPublicKeyInfo: the algorithm it names and the raw
/// subjectPublicKey bytes (the BIT STRING contents after the
/// unused-bits count byte).
#[derive(Clone, Debug)]
pub struct SpkiKey {
    pub kind: KeyKind,
    pub subject_key: Vec<u8>,
}

// OID content octets (the value bytes of the OID TLV).
const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70]; // 1.3.101.112
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]; // 1.2.840.10045.2.1
const OID_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]; // 1.2.840.10045.3.1.7
const OID_P384: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22]; // 1.3.132.0.34
const OID_P521: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x23]; // 1.3.132.0.35
const OID_MLDSA65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]; // 2.16.840.1.101.3.4.3.18
const OID_MLDSA87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13]; // 2.16.840.1.101.3.4.3.19
// ML-DSA-44 (…4.3.17) is deliberately absent: it is not a registered
// key type, so a key naming it does not parse.

/// Parse a PEM "PUBLIC KEY" block into a registered key.
/// Returns `None` for anything unparseable or unregistered.
pub fn parse_spki_pem(pem: &str) -> Option<SpkiKey> {
    let der = decode_pem(pem)?;
    parse_spki_der(&der)
}

/// The DER bytes inside a PEM "PUBLIC KEY" block, for the callers
/// (chain resolution) that hash the encoding itself.
pub fn pem_to_der(pem: &str) -> Option<Vec<u8>> {
    decode_pem(pem)
}

/// The NOMOS key id (NOMOS-SPEC-001 §8.4, carried into SPEC-007
/// §3.1): the first 16 characters of the base64url (unpadded)
/// encoding of the SHA-256 of the SPKI DER.
pub fn compute_kid(spki_der: &[u8]) -> String {
    let digest = Sha256::digest(spki_der);
    let text = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
    text[..16].to_string()
}

/// Whether a parsed key is in the canonical form SPEC-007 rev.
/// 1.9 §3.3 check 1 requires of a certified child: an Ed25519 key
/// with a canonical, on-curve, non-small-order point, or a P-256
/// key as an uncompressed on-curve point. (A compressed P-256
/// point is a different encoding of a key and is refused: one key,
/// one kid.) Other registered kinds are not chain keys in this
/// revision and do not pass.
pub fn is_canonical_chain_key(key: &SpkiKey) -> bool {
    let b = &key.subject_key;
    match key.kind {
        KeyKind::Ed25519 => {
            if b.len() != 32 {
                return false;
            }
            // Canonical encoding: y (little-endian, sign bit masked)
            // below p = 2^255 - 19.
            let raw: [u8; 32] = b.as_slice().try_into().expect("length checked");
            let mut y = raw;
            y[31] &= 0x7F;
            let mut p = [0xFFu8; 32];
            p[0] = 0xED;
            p[31] = 0x7F;
            let mut order = std::cmp::Ordering::Equal;
            for i in (0..32).rev() {
                match y[i].cmp(&p[i]) {
                    std::cmp::Ordering::Equal => continue,
                    other => {
                        order = other;
                        break;
                    }
                }
            }
            if order != std::cmp::Ordering::Less {
                return false;
            }
            let compressed = curve25519_dalek::edwards::CompressedEdwardsY(raw);
            match compressed.decompress() {
                Some(point) => !point.is_small_order(),
                None => false,
            }
        }
        KeyKind::P256 => {
            b.len() == 65
                && b[0] == 0x04
                && p256::ecdsa::VerifyingKey::from_sec1_bytes(b).is_ok()
        }
        _ => false,
    }
}

fn decode_pem(pem: &str) -> Option<Vec<u8>> {
    let mut lines = pem.lines().map(str::trim).filter(|l| !l.is_empty());
    if lines.next()? != "-----BEGIN PUBLIC KEY-----" {
        return None;
    }
    let mut body = String::new();
    let mut closed = false;
    for line in lines {
        if line == "-----END PUBLIC KEY-----" {
            closed = true;
            break;
        }
        body.push_str(line);
    }
    if !closed {
        return None;
    }
    base64::engine::general_purpose::STANDARD.decode(body).ok()
}

/// A bounds-checked DER cursor. Only definite lengths of at most
/// three length octets are accepted — more than any SPKI here needs.
struct Der<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Der<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Der { buf, pos: 0 }
    }

    fn read_tlv(&mut self, tag: u8) -> Option<&'a [u8]> {
        if self.pos >= self.buf.len() || self.buf[self.pos] != tag {
            return None;
        }
        self.pos += 1;
        let first = *self.buf.get(self.pos)?;
        self.pos += 1;
        let len: usize = if first < 0x80 {
            first as usize
        } else {
            let n = (first & 0x7F) as usize;
            if n == 0 || n > 3 {
                return None;
            }
            let mut v: usize = 0;
            for _ in 0..n {
                v = (v << 8) | *self.buf.get(self.pos)? as usize;
                self.pos += 1;
            }
            v
        };
        let end = self.pos.checked_add(len)?;
        let content = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(content)
    }

    fn at_end(&self) -> bool {
        self.pos == self.buf.len()
    }
}

fn parse_spki_der(der: &[u8]) -> Option<SpkiKey> {
    let mut outer = Der::new(der);
    let spki = outer.read_tlv(0x30)?;
    if !outer.at_end() {
        return None;
    }
    let mut r = Der::new(spki);
    let alg = r.read_tlv(0x30)?;
    let bit_string = r.read_tlv(0x03)?;
    if !r.at_end() {
        return None;
    }
    // BIT STRING: first content octet is the unused-bits count.
    if bit_string.first() != Some(&0) {
        return None;
    }
    let subject_key = bit_string[1..].to_vec();

    let mut a = Der::new(alg);
    let oid1 = a.read_tlv(0x06)?;
    let oid2 = if a.at_end() {
        None
    } else {
        let o = a.read_tlv(0x06)?;
        if !a.at_end() {
            return None;
        }
        Some(o)
    };

    let kind = match (oid1, oid2) {
        (OID_ED25519, None) => KeyKind::Ed25519,
        (OID_EC_PUBLIC_KEY, Some(OID_P256)) => KeyKind::P256,
        (OID_EC_PUBLIC_KEY, Some(OID_P384)) => KeyKind::P384,
        (OID_EC_PUBLIC_KEY, Some(OID_P521)) => KeyKind::P521,
        (OID_MLDSA65, None) => KeyKind::MlDsa65,
        (OID_MLDSA87, None) => KeyKind::MlDsa87,
        _ => return None,
    };
    Some(SpkiKey { kind, subject_key })
}

#[cfg(test)]
mod tests {
    use super::*;

    // The Ed25519 key from the suite vectors' first case.
    const ED_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEATcSoD4ZQg1cFbPf5YaCxj5CiFJ/uYS7DVm3nliW+Uok=\n-----END PUBLIC KEY-----\n";

    #[test]
    fn parses_ed25519_spki() {
        let key = parse_spki_pem(ED_PEM).expect("parses");
        assert_eq!(key.kind, KeyKind::Ed25519);
        assert_eq!(key.subject_key.len(), 32);
    }

    #[test]
    fn rejects_non_pem_and_truncation() {
        assert!(parse_spki_pem("not a pem").is_none());
        assert!(parse_spki_pem(&ED_PEM[..40]).is_none());
    }

    #[test]
    fn kid_matches_the_chain_vectors_root() {
        // The base chain vectors' pinned root: its kid is the first
        // element of every expected path in that file.
        let pem = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA6RPr+84XvdeSzmKPEvfzLpOgkdCiMmP+5mPBfQXKiOY=\n-----END PUBLIC KEY-----\n";
        let der = pem_to_der(pem).expect("der");
        assert_eq!(compute_kid(&der), "oce5bYh8xC2E7WZS");
        assert!(is_canonical_chain_key(&parse_spki_pem(pem).expect("key")));
    }
}
