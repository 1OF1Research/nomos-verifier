//! RFC 8785 (JSON Canonicalization Scheme) over `serde_json::Value`.
//!
//! Step 1 of the build order. Object members are sorted by the UTF-16
//! code-unit order of their names, strings are escaped per RFC 8785
//! section 3.2.2, and numbers are serialized with the ECMAScript
//! Number-to-String rules JCS incorporates.
//!
//! The float path implements the ECMAScript rules exactly (slice 3):
//! the shortest round-trip digits are taken from Rust's scientific
//! rendering, then re-laid-out by the ECMAScript formatting rules —
//! plain decimal for magnitudes in [1e-6, 1e21), exponent form with
//! an explicit sign outside it (1e-7 serializes as "1e-7", 1e21 as
//! "1e+21"). The unit tests pin the serializer against the sample
//! table in RFC 8785 Appendix B, including the subnormal minimum,
//! the largest double, and the round-to-even case. The integer path
//! stays exact (4.0 serializes as "4").

use serde_json::Value;
use std::fmt::Write as _;

/// Serialize a parsed JSON value to its JCS canonical form.
pub fn canonicalize(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, &mut out);
    out
}

fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => out.push_str(&serialize_number(n)),
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            // RFC 8785 3.2.3: sort member names by their UTF-16
            // code-unit sequences.
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| utf16_key(a.0).cmp(&utf16_key(b.0)));
            out.push('{');
            for (i, (name, val)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(name, out);
                out.push(':');
                write_value(val, out);
            }
            out.push('}');
        }
    }
}

fn utf16_key(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn write_string(s: &str, out: &mut String) {
    // RFC 8785 3.2.2: escape only the quotation mark, the reverse
    // solidus, and the control characters with defined short forms
    // (\b \t \n \f \r); other control characters use \u00xx with
    // lowercase hex. Everything else is literal UTF-8.
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{0009}' => out.push_str("\\t"),
            '\u{000A}' => out.push_str("\\n"),
            '\u{000C}' => out.push_str("\\f"),
            '\u{000D}' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn serialize_number(n: &serde_json::Number) -> String {
    if let Some(i) = n.as_i64() {
        return i.to_string();
    }
    if let Some(u) = n.as_u64() {
        return u.to_string();
    }
    let f = n.as_f64().expect("JSON number is i64, u64 or f64");
    serialize_f64(f)
}

/// ECMAScript Number-to-String (radix 10), as RFC 8785 §3.2.2.3
/// incorporates it. The shortest round-trip digit string comes
/// from ryu, whose digit generation applies the ECMAScript tie
/// rule (an exact tie between two shortest candidates rounds to
/// the even last digit — the case RFC 8785 Appendix B note 4
/// calls out; Rust's own float rendering rounds that tie the
/// other way, measured in slice 3). The layout is then
/// ECMAScript's: with `digits` the k-digit string and n the
/// position such that value = digits × 10^(n−k) —
///   k ≤ n ≤ 21:        digits followed by n−k zeros;
///   0 < n ≤ 21, n < k: decimal point inside the digits;
///   −6 < n ≤ 0:        "0." then −n zeros then the digits;
///   otherwise:         exponent form, "e" and a signed n−1.
fn serialize_f64(f: f64) -> String {
    if f == 0.0 {
        // ECMAScript: both 0 and -0 serialize as "0".
        return "0".to_string();
    }
    if !f.is_finite() {
        // Not reachable from parsed JSON (serde_json rejects
        // non-finite input); RFC 8785 §3.2.2.3 errors on these too.
        panic!("JCS cannot serialize a non-finite number");
    }
    let sign = if f < 0.0 { "-" } else { "" };
    let mut buffer = ryu::Buffer::new();
    let text = buffer.format_finite(f.abs());
    let (digits, n) = shortest_digits(text);
    let k = digits.len() as i32;
    let mut out = String::from(sign);
    if k <= n && n <= 21 {
        out.push_str(&digits);
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        let n = n as usize;
        out.push_str(&digits[..n]);
        out.push('.');
        out.push_str(&digits[n..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        if k == 1 {
            out.push_str(&digits);
        } else {
            out.push_str(&digits[..1]);
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        let e = n - 1;
        if e >= 0 {
            out.push('+');
        }
        out.push_str(&e.to_string());
    }
    out
}

/// Reduce ryu's rendering of a positive finite double to the
/// ECMAScript pair: the shortest digit string (no leading or
/// trailing zeros) and the position n with value = digits ×
/// 10^(n−k). Ryu writes some magnitudes in plain decimal and
/// others in scientific form; both are reduced here.
fn shortest_digits(text: &str) -> (String, i32) {
    if let Some((mantissa, exp_text)) = text.split_once('e') {
        let exp: i32 = exp_text.parse().expect("ryu exponent is an integer");
        let raw: String = mantissa.chars().filter(|c| *c != '.').collect();
        let digits = raw.trim_end_matches('0').to_string();
        (digits, exp + 1)
    } else {
        let (int_part, frac_part) = match text.split_once('.') {
            Some((i, f)) => (i, f),
            None => (text, ""),
        };
        let combined = format!("{int_part}{frac_part}");
        let stripped = combined.trim_start_matches('0');
        let trailing = stripped.len() - stripped.trim_end_matches('0').len();
        let digits = stripped.trim_end_matches('0').to_string();
        let k = digits.len() as i32;
        let n = k + trailing as i32 - frac_part.len() as i32;
        (digits, n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorts_members_and_drops_whitespace() {
        let v = json!({"b": 1, "a": [true, null]});
        assert_eq!(canonicalize(&v), "{\"a\":[true,null],\"b\":1}");
    }

    #[test]
    fn integral_double_has_no_fraction() {
        let v = json!({"value": 4200.0});
        assert_eq!(canonicalize(&v), "{\"value\":4200}");
    }

    #[test]
    fn escapes_only_what_jcs_escapes() {
        let v = json!("a\"b\\c\nd\u{0001}e");
        assert_eq!(canonicalize(&v), "\"a\\\"b\\\\c\\nd\\u0001e\"");
    }

    /// The ECMAScript layout, pinned against RFC 8785 Appendix B's
    /// published sample table (IEEE 754 bit pattern -> JSON form)
    /// and the build plan's own two examples (4.0 -> "4",
    /// 1e-7 -> "1e-7").
    #[test]
    fn numbers_follow_ecmascript_layout() {
        let from_bits = |bits: u64| serialize_f64(f64::from_bits(bits));
        // RFC 8785 Appendix B samples.
        assert_eq!(from_bits(0x0000000000000001), "5e-324");
        assert_eq!(from_bits(0x8000000000000001), "-5e-324");
        assert_eq!(from_bits(0x7fefffffffffffff), "1.7976931348623157e+308");
        assert_eq!(from_bits(0x4340000000000000), "9007199254740992");
        assert_eq!(from_bits(0xc340000000000000), "-9007199254740992");
        assert_eq!(from_bits(0x4430000000000000), "295147905179352830000");
        assert_eq!(from_bits(0x44b52d02c7e14af5), "9.999999999999997e+22");
        assert_eq!(from_bits(0x44b52d02c7e14af6), "1e+23");
        assert_eq!(from_bits(0x44b52d02c7e14af7), "1.0000000000000001e+23");
        assert_eq!(from_bits(0x444b1ae4d6e2ef4e), "999999999999999700000");
        assert_eq!(from_bits(0x444b1ae4d6e2ef50), "1e+21");
        assert_eq!(from_bits(0x3eb0c6f7a0b5ed8c), "9.999999999999997e-7");
        assert_eq!(from_bits(0x3eb0c6f7a0b5ed8d), "0.000001");
        assert_eq!(from_bits(0x41b3de4355555555), "333333333.3333333");
        assert_eq!(from_bits(0xbecbf647612f3696), "-0.0000033333333333333333");
        assert_eq!(from_bits(0x43143ff3c1cb0959), "1424953923781206.2");
        // The plan's step-1 examples and the RFC's worked example.
        assert_eq!(serialize_f64(4.0), "4");
        assert_eq!(serialize_f64(1e-7), "1e-7");
        assert_eq!(serialize_f64(1e30), "1e+30");
        assert_eq!(serialize_f64(2e-3), "0.002");
        assert_eq!(serialize_f64(1e-27), "1e-27");
        assert_eq!(serialize_f64(4.5), "4.5");
        assert_eq!(serialize_f64(0.000001), "0.000001");
        assert_eq!(serialize_f64(-0.0), "0");
    }
}
