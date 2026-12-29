//! Strict byte admission and canonical JSON output share a lossless value tree.

use std::cmp::Ordering;
use std::str::{self, FromStr};

pub const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JcsProfile {
    Rfc8785V1,
    CslCjV0,
}

impl FromStr for JcsProfile {
    type Err = JcsError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "rfc8785/v1" => Ok(Self::Rfc8785V1),
            "csl-cj/v0" => Ok(Self::CslCjV0),
            _ => Err(JcsError::Profile),
        }
    }
}

impl JcsProfile {
    pub const fn default_depth(self) -> usize {
        match self {
            Self::Rfc8785V1 => crate::DEFAULT_MAX_DEPTH,
            Self::CslCjV0 => 32,
        }
    }

    fn check_text(self, text: &str) -> Result<(), JcsError> {
        if self == Self::CslCjV0 && !text.is_ascii() {
            return Err(JcsError::NonAscii);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JcsError {
    DupKey,
    IntRange,
    LoneSurrogate,
    Nonfinite,
    IdNotString,
    Bom,
    Depth,
    Size,
    Float,
    NonAscii,
    Noncanonical,
    Syntax,
    Profile,
}

impl JcsError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::DupKey => "E_JCS_DUP_KEY",
            Self::IntRange => "E_JCS_INT_RANGE",
            Self::LoneSurrogate => "E_JCS_LONE_SURROGATE",
            Self::Nonfinite => "E_JCS_NONFINITE",
            Self::IdNotString => "E_JCS_ID_NOT_STRING",
            Self::Bom => "E_JCS_BOM",
            Self::Depth => "E_JCS_DEPTH",
            Self::Size => "E_JCS_SIZE",
            Self::Float => "E_JCS_FLOAT",
            Self::NonAscii => "E_JCS_NON_ASCII",
            Self::Noncanonical => "E_JCS_NONCANONICAL",
            Self::Syntax => "E_JCS_SYNTAX",
            Self::Profile => "E_JCS_PROFILE",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum JcsValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<JcsValue>),
    Object(Vec<(String, JcsValue)>),
}

fn integer(n: i64) -> Result<i64, JcsError> {
    if !(-MAX_SAFE_INT..=MAX_SAFE_INT).contains(&n) {
        return Err(JcsError::IntRange);
    }
    Ok(n)
}

// Keep only malformed keys as UTF-16. They cannot equal a valid Rust string,
// even the empty string or a literal replacement character.
enum Frame {
    Array(Vec<JcsValue>),
    Object(Vec<(String, JcsValue)>, Vec<Vec<u16>>),
}

struct Scanner<'a> {
    raw: &'a str,
    pos: usize,
    profile: JcsProfile,
    limit: usize,
    deferred: Option<JcsError>,
}

// Find a run with no controls, quotes or backslashes. A byte below 0x20
// borrows on subtraction. Mask off bytes whose high bit was already set.
// A borrow into another lane is harmless: any hit triggers a scalar rescan.
fn plain(bytes: &[u8]) -> usize {
    const ONES: u64 = 0x0101_0101_0101_0101;
    let zero = |x: u64| x.wrapping_sub(ONES) & !x;
    let mut i = 0;
    while let Some(chunk) = bytes[i..].first_chunk::<8>() {
        let w = u64::from_le_bytes(*chunk);
        let hits = (w.wrapping_sub(ONES * 32) & !w) | zero(w ^ (ONES * 34)) | zero(w ^ (ONES * 92));
        if hits & (ONES * 128) != 0 { break; }
        i += 8;
    }
    while matches!(bytes.get(i), Some(&b) if b >= 32 && b != b'"' && b != b'\\') { i += 1; }
    i
}

fn duplicates<T: Ord>(keys: &mut [T]) -> bool {
    keys.sort_unstable();
    keys.windows(2).any(|pair| pair[0] == pair[1])
}

impl Scanner<'_> {
    fn peek(&self) -> Option<u8> {
        self.peek_at(0)
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.raw.as_bytes().get(self.pos + offset).copied()
    }

    fn next(&mut self) -> Result<u8, JcsError> {
        let byte = self.peek().ok_or(JcsError::Syntax)?;
        self.pos += 1;
        Ok(byte)
    }

    fn eat(&mut self, byte: u8) -> bool {
        if self.peek() != Some(byte) { return false; }
        self.pos += 1;
        true
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn escape(&mut self) -> Result<u16, JcsError> {
        let b = self.next()?;
        Ok(match b {
            b'"' | b'\\' | b'/' => u16::from(b),
            b'b' => 8,
            b'f' => 12,
            b'n' => 10,
            b'r' => 13,
            b't' => 9,
            b'u' => {
                let mut code = 0;
                for _ in 0..4 {
                    let digit = char::from(self.next()?).to_digit(16).ok_or(JcsError::Syntax)?;
                    code = code * 16 + digit as u16;
                }
                code
            }
            _ => return Err(JcsError::Syntax),
        })
    }

    fn string(&mut self) -> Result<(String, Option<Vec<u16>>), JcsError> {
        if !self.eat(b'"') { return Err(JcsError::Syntax); }
        let mut units = Vec::new();
        let text = loop {
            let start = self.pos;
            self.pos += plain(&self.raw.as_bytes()[start..]);
            // Delimiters are ASCII, so a run ends on a UTF-8 boundary.
            let run = &self.raw[start..self.pos];
            let end = self.next()?;
            if end == b'"' && units.is_empty() { break run.to_owned(); }
            units.extend(run.encode_utf16());
            match end {
                b'"' => match String::from_utf16(&units) {
                    Ok(text) => break text,
                    Err(_) => {
                        self.deferred.get_or_insert(JcsError::LoneSurrogate);
                        return Ok((String::new(), Some(units)));
                    }
                },
                b'\\' => units.push(self.escape()?),
                _ => return Err(JcsError::Syntax),
            }
        };
        if let Err(err) = self.profile.check_text(&text) { self.deferred.get_or_insert(err); }
        Ok((text, None))
    }

    fn digits(&mut self) {
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
    }

    fn number(&mut self) -> Result<JcsValue, JcsError> {
        let start = self.pos;
        self.eat(b'-');
        if !self.eat(b'0') {
            if !matches!(self.peek(), Some(b'1'..=b'9')) { return Err(JcsError::Syntax); }
            self.digits();
        }
        // CPython validates the longest complete numeric prefix first.
        let fraction = self.peek() == Some(b'.') && self.peek_at(1).is_some_and(|b| b.is_ascii_digit());
        if fraction {
            self.pos += 1;
            self.digits();
        }
        let skip = 1 + usize::from(matches!(self.peek_at(1), Some(b'+' | b'-')));
        let exponent = matches!(self.peek(), Some(b'e' | b'E'))
            && self.peek_at(skip).is_some_and(|b| b.is_ascii_digit());
        if exponent {
            self.pos += skip;
            self.digits();
        }
        let token = &self.raw[start..self.pos];
        if !fraction && !exponent {
            let n = token.parse().map_err(|_| JcsError::IntRange)?;
            return integer(n).map(JcsValue::Int);
        }
        if self.profile == JcsProfile::CslCjV0 { return Err(JcsError::Float); }
        let f: f64 = token.parse().map_err(|_| JcsError::Syntax)?;
        if !f.is_finite() { return Err(JcsError::Nonfinite); }
        if f.fract() == 0.0 && f.abs() <= MAX_SAFE_INT as f64 {
            return Ok(JcsValue::Int(f as i64));
        }
        Ok(JcsValue::Float(f))
    }

    fn scalar(&mut self) -> Result<JcsValue, JcsError> {
        let remaining = &self.raw.as_bytes()[self.pos..];
        if remaining.starts_with(b"NaN") || remaining.starts_with(b"Infinity")
            || remaining.starts_with(b"-Infinity") {
            return Err(JcsError::Nonfinite);
        }
        match self.peek() {
            Some(b'"') => return Ok(JcsValue::Str(self.string()?.0)),
            Some(b'-' | b'0'..=b'9') => return self.number(),
            _ => {}
        }
        for (token, value) in [
            (&b"null"[..], JcsValue::Null),
            (b"true", JcsValue::Bool(true)),
            (b"false", JcsValue::Bool(false)),
        ] {
            if remaining.starts_with(token) {
                self.pos += token.len();
                return Ok(value);
            }
        }
        Err(JcsError::Syntax)
    }

    // After the first deferred fault, scan only grammar, numbers and object
    // keys. No recursive descent or deeply nested value to drop on failure.
    fn value(&mut self) -> Result<JcsValue, JcsError> {
        let mut stack = Vec::new();
        'read: loop {
            self.space();
            if let Some(Frame::Object(entries, malformed)) = stack.last_mut() {
                match self.string()? {
                    (_, Some(units)) => malformed.push(units),
                    (key, None) => entries.push((key, JcsValue::Null)),
                }
                self.space();
                if !self.eat(b':') { return Err(JcsError::Syntax); }
                self.space();
            }
            if stack.len() > self.limit {
                self.deferred.get_or_insert(JcsError::Depth);
            }
            let mut value = if self.eat(b'[') {
                self.space();
                if !self.eat(b']') {
                    stack.push(Frame::Array(Vec::new()));
                    continue;
                }
                JcsValue::Array(Vec::new())
            } else if self.eat(b'{') {
                self.space();
                if !self.eat(b'}') {
                    stack.push(Frame::Object(Vec::new(), Vec::new()));
                    continue;
                }
                JcsValue::Object(Vec::new())
            } else {
                self.scalar()?
            };
            while let Some(frame) = stack.last_mut() {
                if self.deferred.is_none() {
                    match frame {
                        Frame::Array(items) => items.push(value),
                        Frame::Object(entries, _) => {
                            entries.last_mut().ok_or(JcsError::Syntax)?.1 = value;
                        }
                    }
                }
                self.space();
                if self.eat(b',') { continue 'read; }
                value = match (self.next()?, stack.pop()) {
                    (b']', Some(Frame::Array(items))) => JcsValue::Array(items),
                    (b'}', Some(Frame::Object(entries, mut malformed))) => {
                        if malformed.len() > 1 && duplicates(&mut malformed) { return Err(JcsError::DupKey); }
                        if entries.len() > 1 {
                            let mut keys = Vec::new();
                            keys.try_reserve_exact(entries.len()).map_err(|_| JcsError::Size)?;
                            keys.extend(entries.iter().map(|pair| pair.0.as_str()));
                            if duplicates(&mut keys) { return Err(JcsError::DupKey); }
                        }
                        JcsValue::Object(entries)
                    }
                    _ => return Err(JcsError::Syntax),
                };
            }
            return Ok(value);
        }
    }
}

pub fn parse_strict(
    raw: &[u8],
    profile: JcsProfile,
    max_bytes: usize,
    max_depth: impl TryInto<usize>,
) -> Result<JcsValue, JcsError> {
    if raw.len() > max_bytes { return Err(JcsError::Size); }
    if raw.starts_with(b"\xef\xbb\xbf") { return Err(JcsError::Bom); }
    let raw = str::from_utf8(raw).map_err(|_| JcsError::Syntax)?;
    // A negative limit rejects even the root, but only after JSON decoding.
    let max_depth = max_depth.try_into().ok();
    let mut scanner = Scanner {
        deferred: max_depth.is_none().then_some(JcsError::Depth),
        raw,
        profile,
        pos: 0,
        limit: max_depth.unwrap_or_default().min(profile.default_depth()),
    };
    let value = scanner.value()?;
    scanner.space();
    if scanner.pos != raw.len() { return Err(JcsError::Syntax); }
    if let Some(err) = scanner.deferred { return Err(err); }
    if profile == JcsProfile::CslCjV0
        && canonicalize_value(&value, profile, scanner.limit, max_bytes)? != raw.as_bytes()
    {
        return Err(JcsError::Noncanonical);
    }
    Ok(value)
}

pub fn cmp_utf16_be(a: &str, b: &str) -> Ordering {
    if a.is_ascii() && b.is_ascii() { return a.as_bytes().cmp(b.as_bytes()); }
    a.encode_utf16().cmp(b.encode_utf16())
}

struct Writer {
    out: Vec<u8>,
    cap: usize,
    limit: usize,
    profile: JcsProfile,
}

impl Writer {
    fn emit(&mut self, bytes: &[u8]) -> Result<(), JcsError> {
        if bytes.len() > self.cap - self.out.len() { return Err(JcsError::Size); }
        self.out.try_reserve(bytes.len()).map_err(|_| JcsError::Size)?;
        self.out.extend_from_slice(bytes);
        Ok(())
    }

    fn quoted(&mut self, s: &str) -> Result<(), JcsError> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        self.profile.check_text(s)?;
        self.emit(b"\"")?;
        let mut rest = s.as_bytes();
        while !rest.is_empty() {
            let (run, suffix) = rest.split_at(plain(rest));
            self.emit(run)?;
            let Some((&b, tail)) = suffix.split_first() else { break; };
            rest = tail;
            let escaped: &[u8] = match b {
                8 => b"\\b",
                9 => b"\\t",
                10 => b"\\n",
                12 => b"\\f",
                13 => b"\\r",
                b'"' => b"\\\"",
                b'\\' => b"\\\\",
                _ => &[b'\\', b'u', b'0', b'0', HEX[(b >> 4) as usize], HEX[(b & 15) as usize]],
            };
            self.emit(escaped)?;
        }
        self.emit(b"\"")
    }

    fn object(&mut self, entries: &[(String, JcsValue)], depth: usize) -> Result<(), JcsError> {
        self.emit(b"{")?;
        if entries.len() > (self.cap - self.out.len()) / 5 {
            return Err(JcsError::Size);
        }
        let mut unsorted = entries.iter();
        let mut ordered = Vec::new();
        if entries.len() > 1 {
            ordered.try_reserve_exact(entries.len()).map_err(|_| JcsError::Size)?;
            ordered.extend(unsorted.by_ref());
            ordered.sort_unstable_by(|a, b| cmp_utf16_be(&a.0, &b.0));
        }
        let mut last = None;
        for (key, value) in unsorted.chain(ordered) {
            if last == Some(key) { return Err(JcsError::DupKey); }
            if last.is_some() { self.emit(b",")?; }
            last = Some(key);
            self.quoted(key)?;
            self.emit(b":")?;
            self.value(value, depth + 1)?;
        }
        self.emit(b"}")
    }

    fn value(&mut self, v: &JcsValue, depth: usize) -> Result<(), JcsError> {
        if depth > self.limit { return Err(JcsError::Depth); }
        match v {
            JcsValue::Null => self.emit(b"null"),
            JcsValue::Bool(true) => self.emit(b"true"),
            JcsValue::Bool(false) => self.emit(b"false"),
            JcsValue::Int(i) => {
                let n = integer(*i)?;
                let mut magnitude = n.unsigned_abs();
                let mut digits = [0; 17]; // 16 safe integer digits and an optional sign.
                let mut pos = digits.len();
                loop {
                    pos -= 1;
                    digits[pos] = b'0' + (magnitude % 10) as u8;
                    magnitude /= 10;
                    if magnitude == 0 { break; }
                }
                if n < 0 { pos -= 1; digits[pos] = b'-'; }
                self.emit(&digits[pos..])
            }
            JcsValue::Float(f) => {
                if self.profile == JcsProfile::CslCjV0 {
                    return Err(JcsError::Float);
                }
                if !f.is_finite() { return Err(JcsError::Nonfinite); }
                if *f == 0.0 { return self.emit(b"0"); }
                self.emit(ryu_js::Buffer::new().format(*f).as_bytes())
            }
            JcsValue::Str(s) => self.quoted(s),
            JcsValue::Object(pairs) => self.object(pairs, depth),
            JcsValue::Array(values) => {
                self.emit(b"[")?;
                for (i, item) in values.iter().enumerate() {
                    if i != 0 { self.emit(b",")?; }
                    self.value(item, depth + 1)?;
                }
                self.emit(b"]")
            }
        }
    }
}

pub fn canonicalize_value(
    value: &JcsValue,
    profile: JcsProfile,
    max_depth: usize,
    max_bytes: usize,
) -> Result<Vec<u8>, JcsError> {
    let mut writer = Writer {
        out: Vec::new(),
        cap: max_bytes,
        limit: max_depth.min(profile.default_depth()),
        profile,
    };
    writer.value(value, 0)?;
    Ok(writer.out)
}

pub fn validate_decimal_u64_id_field(
    obj: &[(String, JcsValue)],
    field: &str,
) -> Result<Option<u64>, JcsError> {
    let mut result = None;
    for (_, value) in obj.iter().filter(|(key, _)| key == field) {
        if result.is_some() { return Err(JcsError::DupKey); }
        let JcsValue::Str(s) = value else {
            return Err(JcsError::IdNotString);
        };
        // FromStr rejects non-digits except a leading '+'. Check the first
        // digit here, then let the checked u64 parser scan the rest once.
        if s.len() > 20 || !s.as_bytes().first().is_some_and(u8::is_ascii_digit)
            || (s.len() > 1 && s.starts_with('0')) {
            return Err(JcsError::IdNotString);
        }
        result = Some(s.parse().map_err(|_| JcsError::IdNotString)?);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use JcsProfile::*;

    #[test]
    fn admission() {
        let parse = |raw: &[u8]| parse_strict(raw, Rfc8785V1, 256, 2);
        assert_eq!(parse(br#"{"a":1,"\u0061":}"#), Err(JcsError::Syntax));
        assert_eq!(parse(br#"{"a":1,"\u0061":0}"#), Err(JcsError::DupKey));
        assert_eq!(parse(br#"{"a":1,"\u0061":1e999}"#), Err(JcsError::Nonfinite));
        assert_eq!(parse(br#"{"\ud800":1,"\ud800":0}"#), Err(JcsError::DupKey));
        assert_eq!(parse(br#"{"\ud800":1,"\ud801":0}"#), Err(JcsError::LoneSurrogate));
        assert_eq!(parse(br#"["\ud800",1e999]"#), Err(JcsError::Nonfinite));
        assert_eq!(parse(b"[99999999999999999999,\"\xff\"]"), Err(JcsError::Syntax));
        assert_eq!(parse(b"[[[[["), Err(JcsError::Syntax));
        assert_eq!(parse(br#"[[[{"x":1,"x":2}]]]"#), Err(JcsError::DupKey));
        assert_eq!(parse(br#""\uD800""#), Err(JcsError::LoneSurrogate));
        assert_eq!(parse(br#""\udc00""#), Err(JcsError::LoneSurrogate));
        assert_eq!(parse(b"[[[1]]]"), Err(JcsError::Depth));
        assert_eq!(parse(b"\xef\xbb\xbf{}"), Err(JcsError::Bom));
        assert_eq!(parse(b"9007199254740992"), Err(JcsError::IntRange));
        for raw in ["[99999999999999999999.]", "[99999999999999999999e]", "9007199254740992e",
                    "-99999999999999999999.", "9007199254740992E-"] {
            assert_eq!(parse(raw.as_bytes()), Err(JcsError::IntRange));
        }
        assert_eq!(parse(b"1.5E+1"), Ok(JcsValue::Int(15)));
        assert_eq!(parse_strict(b"[", Rfc8785V1, 256, -1), Err(JcsError::Syntax));
        assert_eq!(parse_strict(b"0", Rfc8785V1, 256, -1), Err(JcsError::Depth));
        for raw in ["NaN", "Infinity", "-Infinity", "1e999"] {
            assert_eq!(parse(raw.as_bytes()), Err(JcsError::Nonfinite));
        }
        for raw in [
            "01",
            "-01",
            "-.5",
            "+1",
            "1.",
            "[1,]",
            "1e-",
            "true false",
            "1e+-1",
        ] {
            assert_eq!(parse(raw.as_bytes()), Err(JcsError::Syntax));
        }
        assert_eq!(parse(b"\"\xff\""), Err(JcsError::Syntax));
        assert_eq!(parse(b"-0.0"), Ok(JcsValue::Int(0)));
    }

    #[test]
    fn depth_scan_is_iterative() {
        let raw = format!("{}0{}", "[".repeat(10000), "]".repeat(10000));
        assert_eq!(parse_strict(raw.as_bytes(), Rfc8785V1, raw.len(), 64), Err(JcsError::Depth));
        assert_eq!(parse_strict(&raw.as_bytes()[..65], Rfc8785V1, 65, 64), Err(JcsError::Syntax));
        let mut deep = vec![b'['; 20000];
        assert_eq!(parse_strict(&deep, Rfc8785V1, deep.len(), 64), Err(JcsError::Syntax));
        deep.extend_from_slice(b"1e999");
        assert_eq!(parse_strict(&deep, Rfc8785V1, deep.len(), 64), Err(JcsError::Nonfinite));
    }

    #[test]
    fn ascii_profile() {
        let parse = |raw: &[u8]| parse_strict(raw, CslCjV0, 256, 64);
        assert!(parse(b"\"\x7f\"").is_ok());
        assert_eq!(parse(br#""\u007f""#), Err(JcsError::Noncanonical));
        assert_eq!(parse(b"1.0"), Err(JcsError::Float));
        assert_eq!(parse(b"[1.5e]"), Err(JcsError::Float));
        assert_eq!(parse(b"[1.5e+]"), Err(JcsError::Float));
        assert_eq!(parse(b"-0"), Err(JcsError::Noncanonical));
        assert_eq!(parse(br#""\u0080""#), Err(JcsError::NonAscii));
        assert_eq!(parse(b"1 "), Err(JcsError::Noncanonical));
    }

    #[test]
    fn number_and_utf16_order() -> Result<(), JcsError> {
        let raw = br#"{"\ue000":"\u0001","\ud83d\ude00":[1e21,5e-324,1.0,-0.0,1e-7,1e-6]}"#;
        let value = parse_strict(raw, Rfc8785V1, 256, 64)?;
        let encoded = canonicalize_value(&value, Rfc8785V1, 64, 256)?;
        let expected = "{\"\u{1f600}\":[1e+21,5e-324,1,0,1e-7,0.000001],\"\u{e000}\":\"\\u0001\"}";
        assert_eq!(encoded, expected.as_bytes());
        assert_eq!(serde_jcs::to_vec(&value).ok(), Some(encoded));
        assert_eq!(
            canonicalize_value(&value, Rfc8785V1, 64, 10),
            Err(JcsError::Size)
        );
        Ok(())
    }

    #[test]
    fn decimal_ids() {
        let check = |v| validate_decimal_u64_id_field(&[("id".to_owned(), v)], "id");
        assert_eq!(
            check(JcsValue::Str(u64::MAX.to_string())),
            Ok(Some(u64::MAX))
        );
        assert_eq!(check(JcsValue::Int(3)), Err(JcsError::IdNotString));
        for s in ["01", "+1", "", "18446744073709551616"] {
            assert_eq!(
                check(JcsValue::Str(s.to_owned())),
                Err(JcsError::IdNotString)
            );
        }
    }

    #[test]
    fn byte_lanes_and_escaping_match_scalar_scan() -> Result<(), JcsError> {
        for fill in [b'a', 32, 33, 0x80, 0xff] {
            for pos in 0..24 {
                let mut input = [fill; 25];
                for byte in 0..=255 {
                    input[pos] = byte;
                    let special = byte < 32 || byte == b'"' || byte == b'\\';
                    assert_eq!(plain(&input), if special { pos } else { input.len() });
                }
            }
        }
        for prefix in 0..17 {
            let mut s = "a".repeat(prefix);
            s.extend((0..=127).map(char::from));
            s.push_str("\u{1f600}\u{80}\u{e000}\\\"\u{0}end");
            let expected = serde_json::to_vec(&s).map_err(|_| JcsError::Syntax)?;
            let value = JcsValue::Str(s);
            assert_eq!(canonicalize_value(&value, Rfc8785V1, 0, expected.len())?, expected);
            assert_eq!(parse_strict(&expected, Rfc8785V1, expected.len(), 0)?, value);
        }
        Ok(())
    }

    #[test]
    fn key_identity_and_string_fault_order() {
        let parse = |raw: &[u8], profile| parse_strict(raw, profile, 512, 64);
        for profile in [Rfc8785V1, CslCjV0] {
            for raw in [
                r#"{"b":0,"a":0,"\u0062":1}"#,
                r#"{"\ud800":1,"\uD800":0}"#,
                r#"{"a\udfff":0,"\u0061\udfff":0}"#,
                "{\"\\ud83d\\ude00\":1,\"\u{1f600}\":2}",
                "{\"a\u{80}\":1,\"a\\u0080\":2}",
                r#"{"\ud800":0,"":1,"":2}"#,
            ] {
                assert_eq!(parse(raw.as_bytes(), profile), Err(JcsError::DupKey));
            }
            for raw in [
                r#"{"\ud800":1,"\ud801":0}"#,
                r#"{"\ud800":1,"":0,"\ufffd":0}"#,
                r#""\u0080\ud800""#,
            ] {
                assert_eq!(parse(raw.as_bytes(), profile), Err(JcsError::LoneSurrogate));
            }
            assert_eq!(parse(br#"{"x":0,"x":1,"y":NaN}"#, profile), Err(JcsError::Nonfinite));
            assert_eq!(parse(br#"{"x":0,"x":1,}"#, profile), Err(JcsError::Syntax));
            assert_eq!(parse(br#"{"x":0,"x":1}!"#, profile), Err(JcsError::DupKey));
            assert_eq!(parse(br#"["\ud800\q"]"#, profile), Err(JcsError::Syntax));
        }
        assert_eq!(parse(br#"["\u0080","\ud800"]"#, CslCjV0), Err(JcsError::NonAscii));
        assert_eq!(parse(br#"["\u0080",1e999]"#, CslCjV0), Err(JcsError::Float));
        for raw in [r#"{"z":1,"a":2}"#, r#"{"a": 0}"#, r#""\u0061""#, r#""\/""#] {
            assert_eq!(parse(raw.as_bytes(), CslCjV0), Err(JcsError::Noncanonical));
        }
    }

    #[test]
    fn key_order_and_parse_order() -> Result<(), JcsError> {
        let strings = ["", "A", "a", "aa", "\u{7f}", "\u{80}", "\u{d7ff}",
                       "\u{10000}", "\u{1f600}", "\u{10ffff}", "\u{e000}", "\u{ffff}"];
        for (i, a) in strings.iter().enumerate() {
            for (j, b) in strings.iter().enumerate() {
                assert_eq!(cmp_utf16_be(a, b), i.cmp(&j));
            }
        }
        let raw = br#"{"z":1,"a":2,"b":3}"#;
        let parsed = parse_strict(raw, Rfc8785V1, raw.len(), 1)?;
        let JcsValue::Object(ref entries) = parsed else { return Err(JcsError::Syntax); };
        assert_eq!(entries.iter().map(|e| e.0.as_str()).collect::<Vec<_>>(), ["z", "a", "b"]);
        assert_eq!(canonicalize_value(&parsed, Rfc8785V1, 1, raw.len())?, br#"{"a":2,"b":3,"z":1}"#);
        let dup = JcsValue::Object(vec![entries[0].clone(), entries[1].clone(), entries[0].clone()]);
        assert_eq!(canonicalize_value(&dup, Rfc8785V1, 1, 256), Err(JcsError::DupKey));
        Ok(())
    }

    #[test]
    fn safe_decimal_format_and_limits() -> Result<(), JcsError> {
        for n in [0, -1, 1, -MAX_SAFE_INT, MAX_SAFE_INT, 10, -100, 999_999_999_999_999] {
            let mut buf = ryu_js::Buffer::new();
            let expected = buf.format(n as f64).as_bytes();
            for profile in [Rfc8785V1, CslCjV0] {
                let v = JcsValue::Int(n);
                assert_eq!(canonicalize_value(&v, profile, 0, expected.len())?, expected);
                assert_eq!(parse_strict(expected, profile, expected.len(), 0)?, v);
                assert_eq!(canonicalize_value(&v, profile, 0, expected.len() - 1), Err(JcsError::Size));
            }
        }
        for n in [i64::MIN, -MAX_SAFE_INT - 1, MAX_SAFE_INT + 1, i64::MAX] {
            assert_eq!(canonicalize_value(&JcsValue::Int(n), Rfc8785V1, 0, 0), Err(JcsError::IntRange));
        }
        for profile in [Rfc8785V1, CslCjV0] {
            let depth = profile.default_depth();
            let raw = format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
            let bytes = raw.as_bytes();
            let v = parse_strict(bytes, profile, bytes.len(), depth)?;
            assert_eq!(canonicalize_value(&v, profile, depth, bytes.len())?, bytes);
            assert_eq!(parse_strict(bytes, profile, bytes.len() - 1, depth), Err(JcsError::Size));
            assert_eq!(parse_strict(bytes, profile, bytes.len(), depth - 1), Err(JcsError::Depth));
            assert_eq!(canonicalize_value(&v, profile, depth - 1, bytes.len()), Err(JcsError::Depth));
            let deeper = format!("[{raw}]");
            assert_eq!(parse_strict(deeper.as_bytes(), profile, 256, usize::MAX), Err(JcsError::Depth));
        }
        Ok(())
    }

    #[test]
    fn decimal_id_duplicates_and_syntax() {
        let field = |s: &str| ("id".to_string(), JcsValue::Str(s.to_owned()));
        let check = |obj: &[(String, JcsValue)]| validate_decimal_u64_id_field(obj, "id");
        assert_eq!(check(&[]), Ok(None));
        assert_eq!(check(&[field("0")]), Ok(Some(0)));
        assert_eq!(check(&[field("1"), field("2")]), Err(JcsError::DupKey));
        assert_eq!(check(&[field("0"), field("+1")]), Err(JcsError::DupKey));
        for bad in ["00", "01", " 1", "-0", "1+", "1_0", "\u{661}", "1\n",
                    "18446744073709551616", "100000000000000000000"] {
            assert_eq!(check(&[field(bad), field("2")]), Err(JcsError::IdNotString));
        }
    }
}
