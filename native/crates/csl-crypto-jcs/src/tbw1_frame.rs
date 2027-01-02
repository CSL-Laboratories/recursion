//! TBW1 uses Python's compact JSON spelling and signed 64-bit integers.
#![forbid(unsafe_code)]

use Tbw1Error::{Canonical, Schema};
type Check<T> = Result<T, Tbw1Error>;
const MAX_DEPTH: u8 = 32;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Tbw1Error {
    Args, Magic, Truncated, Length, Crc, Prev, Digest, Canonical, Schema, Genesis, AllocBound,
}

impl Tbw1Error {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Args => "E_TBW1_ARGS",
            Self::Magic => "E_TBW1_MAGIC",
            Self::Truncated => "E_TBW1_TRUNCATED",
            Self::Length => "E_TBW1_LENGTH",
            Self::Crc => "E_TBW1_CRC",
            Self::Prev => "E_TBW1_PREV",
            Self::Digest => "E_TBW1_DIGEST",
            Self::Canonical => "E_TBW1_CANONICAL",
            Self::Schema => "E_TBW1_SCHEMA",
            Self::Genesis => "E_TBW1_GENESIS",
            Self::AllocBound => "E_ALLOC_BOUND",
        }
    }
}

static CRC: [[u32; 256]; 8] = {
    let mut tables = [[0; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut v = i as u32;
        let mut k = 0;
        while k < 64 {
            v = (v >> 1) ^ (0xedb88320 & 0u32.wrapping_sub(v & 1));
            if k % 8 == 7 { tables[k / 8][i] = v; }
            k += 1;
        }
        i += 1;
    }
    tables
};

pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    let mut blocks = data.chunks_exact(8);
    for b in &mut blocks {
        let x = (crc ^ u32::from_le_bytes([b[0], b[1], b[2], b[3]])).to_le_bytes();
        crc = CRC[7][x[0] as usize] ^ CRC[6][x[1] as usize] ^ CRC[5][x[2] as usize]
            ^ CRC[4][x[3] as usize] ^ CRC[3][b[4] as usize] ^ CRC[2][b[5] as usize]
            ^ CRC[1][b[6] as usize] ^ CRC[0][b[7] as usize];
    }
    for &b in blocks.remainder() {
        crc = (crc >> 8) ^ CRC[0][(crc as u8 ^ b) as usize];
    }
    !crc
}

#[derive(Debug, Eq, PartialEq)]
pub struct Tbw1Meta {
    pub seq: u64,
    pub turn_id: String,
}

#[derive(Debug, Eq, PartialEq)]
pub enum CanonicalCheck {
    Valid(Tbw1Meta),
    Fallback,
}

fn timestamp(s: &[u8]) -> bool {
    let format = b"0000-00-00T00:00:00.000Z";
    if s.len() != format.len() || !s.iter().zip(format).all(|(a, b)|
        if *b == b'0' { a.is_ascii_digit() } else { a == b }) { return false; }
    let pair = |i: usize| 10 * (s[i] - b'0') + s[i + 1] - b'0';
    let year = 100 * pair(0) as u16 + pair(2) as u16;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match pair(5) {
        2 => 28 + u8::from(leap),
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => return false,
    };
    year > 0 && (1..=days).contains(&pair(8)) && pair(11) < 24 && pair(14) < 60 && pair(17) < 60
}

// Nested keys are arbitrary strings. Compare decoded bytes, including control escapes.
fn decoded(s: &[u8]) -> impl Iterator<Item = u8> + '_ {
    let mut bytes = s.iter().copied();
    std::iter::from_fn(move || Some(match bytes.next()? {
        b'\\' => match bytes.next()? {
            b'b' => 8, b'f' => 12, b'n' => 10, b'r' => 13, b't' => 9, b => b,
        },
        b => b,
    }))
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, token: &[u8]) -> bool {
        if let Some(rest) = self.0.strip_prefix(token) {
            self.0 = rest;
            return true;
        }
        false
    }

    fn need(&mut self, token: &[u8]) -> Check<()> {
        self.take(token).then_some(()).ok_or(Canonical)
    }

    fn string(&mut self) -> Check<&'a [u8]> {
        self.need(b"\"")?;
        let s = self.0;
        let mut i = 0;
        while let Some(&b) = s.get(i) {
            if b == b'"' {
                self.0 = &s[i + 1..];
                return Ok(&s[..i]);
            }
            if b == b'\\' {
                i += 1;
                if !matches!(s.get(i), Some(b'"' | b'\\' | b'b' | b'f' | b'n' | b'r' | b't')) {
                    return Err(Canonical);
                }
            }
            i += 1;
        }
        Err(Canonical)
    }

    fn integer(&mut self) -> Check<i64> {
        let s = self.0;
        let neg = self.take(b"-");
        let n = self.0.iter().take_while(|b| b.is_ascii_digit()).count();
        if n == 0 || (self.0[0] == b'0' && (neg || n > 1)) { return Err(Canonical); }
        self.0 = &self.0[n..];
        let text = std::str::from_utf8(&s[..n + usize::from(neg)]).map_err(|_| Canonical)?;
        text.parse().map_err(|_| Schema)
    }

    fn value(&mut self, remaining: u8) -> Check<()> {
        if remaining == 0 { return Err(Schema); }
        match self.0.first() {
            Some(b'"') => self.string().map(drop),
            Some(b'n') => self.need(b"null"),
            Some(b't') => self.need(b"true"),
            Some(b'f') => self.need(b"false"),
            Some(b'{' | b'[') => {
                let object = self.take(b"{");
                if !object { self.need(b"[")?; }
                let end = if object { b"}" } else { b"]" };
                if self.take(end) { return Ok(()); }
                let mut last = None;
                loop {
                    if object {
                        let key = self.string()?;
                        if last.is_some_and(|prev| decoded(prev).cmp(decoded(key)).is_ge()) {
                            return Err(Canonical);
                        }
                        last = Some(key);
                        self.need(b":")?;
                    }
                    self.value(remaining - 1)?;
                    if self.take(end) { return Ok(()); }
                    self.need(b",")?;
                }
            }
            _ => self.integer().map(drop),
        }
    }

    fn reference(&mut self) -> Check<()> {
        self.need(b"{\"sha256\":")?;
        let sha = self.string()?;
        if sha.len() != 64 || !sha.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(Schema);
        }
        self.need(b",\"size\":")?;
        if !(0..=16_777_216).contains(&self.integer()?) { return Err(Schema); }
        self.need(b"}")
    }

    fn record(&mut self) -> Check<Tbw1Meta> {
        self.need(b"{\"at\":")?;
        if !timestamp(self.string()?) { return Err(Schema); }
        self.need(b",\"kind\":")?;
        if !matches!(self.string()?, b"turn" | b"effect" | b"approval.open" | b"approval.close") {
            return Err(Schema);
        }
        let mut names: [&[u8]; 64] = [&[]; 64];
        let mut count = 0;
        for refs in [false, true] {
            self.need(if refs { b",\"refs\":{" } else { b",\"payload\":{" })?;
            if self.take(b"}") { continue; }
            let start = count;
            loop {
                let key = self.string()?;
                if count == 64 || !(1..=32).contains(&key.len()) || !key[0].is_ascii_lowercase()
                    || !key.iter().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
                    || names[..start].binary_search(&key).is_ok() { return Err(Schema); }
                if count > start && names[count - 1] >= key { return Err(Canonical); }
                names[count] = key;
                count += 1;
                self.need(b":")?;
                if refs { self.reference()?; } else { self.value(MAX_DEPTH)?; }
                if self.take(b"}") { break; }
                self.need(b",")?;
            }
        }
        self.need(b",\"seq\":")?;
        let seq = self.integer()?;
        self.need(b",\"turn_id\":")?;
        let id = self.string()?;
        if seq < 1 || !(6..=64).contains(&id.len()) || !id.starts_with(b"turn-")
            || !id[5..].iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')) {
            return Err(Schema);
        }
        self.need(b"}")?;
        if !self.0.is_empty() { return Err(Canonical); }
        let turn_id = std::str::from_utf8(id).map_err(|_| Schema)?.to_owned();
        Ok(Tbw1Meta { seq: seq as u64, turn_id })
    }
}

// Only scan again on rejection. Escaped backslashes and digits inside strings
// must not turn ordinary ASCII text into a Python-only value.
fn needs_python(data: &[u8]) -> Check<bool> {
    let mut quoted = false;
    let mut depth = 0usize;
    let mut over_limit = false;
    let mut i = 0;
    while i < data.len() {
        match data[i] {
            b'"' => quoted = !quoted,
            b'\\' => {
                i += 1;
                if data.get(i) == Some(&b'u')
                    && data.get(i + 1..i + 5).is_some_and(|v| v.iter().all(u8::is_ascii_hexdigit)) {
                    if quoted { return Ok(true); }
                    // The Python scanner consumes all four digits even outside strings.
                    i += 4;
                }
            }
            b'{' | b'[' if !quoted => {
                depth += 1;
                over_limit |= depth > usize::from(MAX_DEPTH) + 2;
            }
            b'}' | b']' if !quoted => depth = depth.saturating_sub(1),
            b'0'..=b'9' if !quoted => {
                let start = i;
                while data.get(i + 1).is_some_and(u8::is_ascii_digit) { i += 1; }
                if matches!(data.get(i + 1), Some(b'.' | b'e' | b'E')) { return Ok(true); }
                if i - start >= 18 && data[start] != b'0' {
                    let neg = start != 0 && data[start - 1] == b'-';
                    let text = &data[start - usize::from(neg)..=i];
                    over_limit |= std::str::from_utf8(text).map_err(|_| Canonical)?.parse::<i64>().is_err();
                }
            }
            _ => (),
        }
        i += 1;
    }
    if over_limit { Err(Schema) } else { Ok(false) }
}

pub fn tbw1_validate_canonical(data: &[u8], is_genesis: bool) -> Check<CanonicalCheck> {
    if !data.iter().all(|b| (0x20..=0x7e).contains(b)) { return Err(Canonical); }
    match Cursor(data).record() {
        Ok(meta) if (meta.seq == 1) != is_genesis => Err(Tbw1Error::Genesis),
        Ok(meta) => Ok(CanonicalCheck::Valid(meta)),
        Err(_) => {
            if needs_python(data)? { return Ok(CanonicalCheck::Fallback); }
            // Separate noncanonical syntax from a canonical object of the wrong shape.
            let mut json = Cursor(data);
            json.value(MAX_DEPTH + 3)?;
            Err(if json.0.is_empty() { Schema } else { Canonical })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use CanonicalCheck::{Fallback, Valid};

    fn record(payload: &str, refs: &str) -> String {
        format!(r#"{{"at":"2024-02-29T23:59:59.999Z","kind":"approval.close","payload":{{{payload}}},"refs":{{{refs}}},"seq":1,"turn_id":"turn-a_9-Z"}}"#)
    }

    fn check(payload: &str) -> Check<CanonicalCheck> {
        tbw1_validate_canonical(record(payload, "").as_bytes(), true)
    }

    #[test]
    fn crc_vectors() {
        assert_eq!(crc32_ieee(b""), 0);
        assert_eq!(crc32_ieee(b"123456789"), 0xcbf43926);
        let data: Vec<_> = (0..=255u8).cycle().take(1 << 20).collect();
        assert_eq!(crc32_ieee(&data), 0x04d0e435);
        for start in 0..8 {
            for end in start..start + 80 {
                let mut crc = !0u32;
                for &b in &data[start..end] {
                    crc ^= u32::from(b);
                    for _ in 0..8 {
                        crc = (crc >> 1) ^ if crc & 1 == 1 { 0xedb88320 } else { 0 };
                    }
                }
                assert_eq!(crc32_ieee(&data[start..end]), !crc);
            }
        }
    }

    #[test]
    fn dates_and_genesis() {
        let base = record("", "");
        let test = |from: &str, to: &str| tbw1_validate_canonical(base.replace(from, to).as_bytes(), true);
        assert_eq!(check(""), Ok(Valid(Tbw1Meta { seq: 1, turn_id: "turn-a_9-Z".into() })));
        for year in ["2026", "0000", "1900"] {
            assert_eq!(test("2024", year), Err(Schema));
        }
        assert!(test("2024", "2000").is_ok());
        for t in ["24:00:00", "00:60:00", "00:00:60", "00:0a:00"] {
            assert_eq!(test("23:59:59", t), Err(Schema));
        }
        assert_eq!(test("02-29", "04-31"), Err(Schema));
        assert_eq!(test("02-29", "13-01"), Err(Schema));
        assert_eq!(test("turn-a_9-Z", "turn-"), Err(Schema));
        assert_eq!(test("approval.close", "other"), Err(Schema));
        assert_eq!(tbw1_validate_canonical(base.as_bytes(), false), Err(Tbw1Error::Genesis));
        assert_eq!(test("seq\":1", "seq\":2"), Err(Tbw1Error::Genesis));
        assert_eq!(test("seq\":1", "seq\":0"), Err(Schema));
    }

    #[test]
    fn unquoted_unicode_escapes() {
        let cases: &[&[u8]] = &[
            b"\\u00e9", b"{\"a\":\\u00e9}", b"\\u1234.", b"\\u100012345678901234567",
        ];
        for data in cases {
            assert_eq!(tbw1_validate_canonical(data, true), Err(Canonical), "{data:?}");
        }
    }

    #[test]
    fn payloads() {
        assert!(check(r#""a":[-9223372036854775808,9223372036854775807,true,false,null,{},[]]"#).is_ok());
        assert!(check(r#""a":{"\n":"\\u00e9"," ":"1.5e-2","\"":1,"\\":2}"#).is_ok());
        for v in ["-9223372036854775809", "9223372036854775808"] {
            assert_eq!(check(&format!("\"a\":{v}")), Err(Schema));
        }
        for v in ["1.0", "-0.0", "1e+12", "2E3", r#""\u00e9""#, r#""\ud800""#] {
            assert_eq!(check(&format!("\"a\":{v}")), Ok(Fallback));
        }
        for v in ["-0", "01", "0 ", r#""\/""#, r#"{"z":0,"a":1}"#, r#"{"a":1,"a":2}"#] {
            assert_eq!(check(&format!("\"a\":{v}")), Err(Canonical));
        }
        assert_eq!(check(r#""z":1,"a":2"#), Err(Canonical));
        assert_eq!(check(r#""a":1,"a":2"#), Err(Canonical));
        assert_eq!(check(r#""A":1"#), Err(Schema));
        let deep = |n| check(&format!("\"x\":{}1{}", "[".repeat(n), "]".repeat(n)));
        assert!(matches!(deep(31), Ok(Valid(_))));
        assert_eq!(deep(32), Err(Schema));
    }

    #[test]
    fn field_budget_and_references() {
        let refs = format!(r#""a":{{"sha256":"{}","size":16777216}}"#, "a".repeat(64));
        let verify = |p: &str, r: &str| tbw1_validate_canonical(record(p, r).as_bytes(), true);
        assert!(verify("", &refs).is_ok());
        assert_eq!(verify("\"a\":1", &refs), Err(Schema));
        assert_eq!(verify("", &refs.replace("16777216", "16777217")), Err(Schema));
        assert_eq!(verify("", &refs.replace("aa", "AA")), Err(Schema));
        let payload = (0..64).map(|i| format!("\"x{i:02}\":1")).collect::<Vec<_>>().join(",");
        assert!(check(&payload).is_ok());
        assert_eq!(verify(&payload, &refs), Err(Schema));
    }
}
