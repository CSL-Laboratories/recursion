#![no_main]

use csl_crypto_jcs::{
    canonicalize_value, cmp_utf16_be, encode_cbor, parse_strict, serde_jcs_bytes, JcsError,
    JcsProfile, JcsValue, DEFAULT_MAX_BYTES, MAX_SAFE_INT,
};
use libfuzzer_sys::fuzz_target;
use JcsProfile::{CslCjV0, Rfc8785V1};

const LIMIT: usize = DEFAULT_MAX_BYTES;

// Some finite floats print as bare integers outside the admission range
// for integer tokens. Their serialization must still agree with Serde.
fn emits_large_integer(value: &JcsValue) -> bool {
    match value {
        JcsValue::Float(n) => n.abs() > MAX_SAFE_INT as f64 && n.abs() < 1e21,
        JcsValue::Array(items) => items.iter().any(emits_large_integer),
        JcsValue::Object(items) => items.iter().any(|(_, v)| emits_large_integer(v)),
        _ => false,
    }
}

fn exercise(data: &[u8], profile: JcsProfile) {
    let depth = profile.default_depth();
    let Ok(value) = parse_strict(data, profile, LIMIT, depth) else {
        return;
    };
    let result = canonicalize_value(&value, profile, depth, LIMIT);
    let reference = serde_jcs_bytes(&value);
    assert!(reference.is_ok());
    if let Ok(bytes) = reference {
        if bytes.len() > LIMIT {
            assert_eq!(result, Err(JcsError::Size));
            return;
        }
        assert_eq!(result.as_deref(), Ok(bytes.as_slice()));
    }
    if let Ok(bytes) = result {
        if profile == CslCjV0 {
            assert_eq!(bytes, data);
            assert_eq!(
                canonicalize_value(&value, Rfc8785V1, 64, LIMIT),
                Ok(bytes.clone())
            );
        }
        match parse_strict(&bytes, profile, LIMIT, depth) {
            Err(JcsError::IntRange) => assert!(emits_large_integer(&value)),
            other => {
                assert!(other.is_ok());
                if let Ok(reparsed) = other {
                    assert_eq!(
                        canonicalize_value(&reparsed, profile, depth, LIMIT),
                        Ok(bytes)
                    );
                    assert_eq!(encode_cbor(&reparsed), encode_cbor(&value));
                }
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    exercise(data, Rfc8785V1);
    exercise(data, CslCjV0);
    if data.len() > 4096 {
        return;
    }
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let first = format!("\u{10000}{s}");
    let second = format!("\u{e000}{s}");
    assert!(cmp_utf16_be(&first, &second).is_lt());
    let obj = JcsValue::Object(vec![
        (second, JcsValue::Bool(false)),
        (first, JcsValue::Str(s.to_owned())),
    ]);
    if let Ok(encoded) = canonicalize_value(&obj, Rfc8785V1, 64, LIMIT) {
        exercise(&encoded, Rfc8785V1);
    }
    let dup = JcsValue::Object(vec![
        (s.into(), JcsValue::Null),
        (s.into(), JcsValue::Int(0)),
    ]);
    assert_eq!(
        canonicalize_value(&dup, Rfc8785V1, 64, LIMIT),
        Err(JcsError::DupKey)
    );
    // Refusals from the Python decoder, including faults before object close.
    for (input, error) in [
        (&br#"{"a":0,"\u0061":1e999}"#[..], JcsError::Nonfinite),
        (br#"{"a":0,"\u0061":}"#, JcsError::Syntax),
        (br#"["\ud800",1e999]"#, JcsError::Nonfinite),
        (b"[99999999999999999999,\"\xff\"]", JcsError::Syntax),
        (b"[99999999999999999999.]", JcsError::IntRange),
        (b"[99999999999999999999e]", JcsError::IntRange),
        (b"9007199254740992e", JcsError::IntRange),
        (b"-99999999999999999999.", JcsError::IntRange),
        (b"[1.]", JcsError::Syntax),
        (b"[1e]", JcsError::Syntax),
        (&[b'['; 65], JcsError::Syntax),
    ] {
        assert_eq!(parse_strict(input, Rfc8785V1, LIMIT, 64), Err(error));
    }
    for input in [&b"[1.5e]"[..], b"[1.5e+]"] {
        assert_eq!(parse_strict(input, CslCjV0, LIMIT, 32), Err(JcsError::Float));
    }
    // The duplicate is only observable after its value is complete.
    let mut raw = br#"{"a":0,"\u0061":"#.to_vec();
    raw.extend_from_slice(data);
    raw.push(b'}');
    for profile in [Rfc8785V1, CslCjV0] {
        if parse_strict(data, profile, LIMIT, profile.default_depth() - 1).is_ok() {
            assert_eq!(parse_strict(&raw, profile, LIMIT, 64), Err(JcsError::DupKey));
        }
    }
});
