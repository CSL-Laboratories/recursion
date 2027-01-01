//! RFC 8949 section 4.2.1. Keys compare by their complete encoded octets.
//! Size admission precedes output allocation and map scratch allocation.

use crate::jcs::{JcsValue, MAX_SAFE_INT};

pub const MAX_DEPTH: usize = 64;
pub const MAX_BYTES: usize = 262_144;
const UNSIGNED: u8 = 0;
const NEGATIVE: u8 = 1;
const BYTES: u8 = 2;
const TEXT: u8 = 3;
const ARRAY: u8 = 4;
const MAP: u8 = 5;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CborError {
    DupKey,
    Float,
    IntRange,
    Depth,
    Size,
}

impl CborError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::DupKey => "E_CBOR_DUP_KEY",
            Self::Float => "E_CBOR_FLOAT",
            Self::IntRange => "E_CBOR_INT_RANGE",
            Self::Depth => "E_CBOR_DEPTH",
            Self::Size => "E_CBOR_SIZE",
        }
    }
}

fn int_parts(value: i64) -> Result<(u8, u64), CborError> {
    if !(-MAX_SAFE_INT..=MAX_SAFE_INT).contains(&value) {
        return Err(CborError::IntRange);
    }
    if value < 0 {
        Ok((NEGATIVE, (-1 - value) as u64))
    } else {
        Ok((UNSIGNED, value as u64))
    }
}

/// Additional information and the number of big-endian argument bytes.
fn argument(value: u64) -> (u8, usize) {
    match value {
        0..=23 => (value as u8, 0),
        24..=255 => (24, 1),
        256..=65535 => (25, 2),
        65536..=0xffff_ffff => (26, 4),
        _ => (27, 8),
    }
}

/// Minimal headers for a streaming encoder. A container's count may only
/// be known after the last child, so allow backfilling a one-byte slot.
#[derive(Clone, Copy)]
pub enum Head {
    Integer(i64),
    Text(usize),
    Array(usize),
    Map(usize),
}

impl Head {
    pub fn bytes(self, buf: &mut [u8; 9]) -> Result<&[u8], CborError> {
        let (major, n) = match self {
            Self::Integer(value) => int_parts(value)?,
            Self::Text(n) => (TEXT, n as u64),
            Self::Array(n) => (ARRAY, n as u64),
            Self::Map(n) => (MAP, n as u64),
        };
        let (info, width) = argument(n);
        buf[0] = (major << 5) | info;
        buf[1..1 + width].copy_from_slice(&n.to_be_bytes()[8 - width..]);
        Ok(&buf[..1 + width])
    }
}

fn header(out: &mut Vec<u8>, major: u8, n: u64) {
    let (info, width) = argument(n);
    out.push((major << 5) | info);
    if width != 0 {
        out.extend_from_slice(&n.to_be_bytes()[8 - width..]);
    }
}

fn blob(out: &mut Vec<u8>, major: u8, bytes: &[u8]) {
    header(out, major, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn allocate<T>(n: usize) -> Result<Vec<T>, CborError> {
    let mut result = Vec::new();
    result.try_reserve_exact(n).map_err(|_| CborError::Size)?;
    Ok(result)
}

struct Budget {
    remaining: usize,
    depth_limit: usize,
}

impl Budget {
    fn charge(&mut self, size: usize) -> Result<(), CborError> {
        self.remaining = self.remaining.checked_sub(size).ok_or(CborError::Size)?;
        Ok(())
    }

    fn header(&mut self, n: u64) -> Result<(), CborError> {
        self.charge(1 + argument(n).1)
    }

    fn blob(&mut self, size: usize) -> Result<(), CborError> {
        self.header(size as u64)?;
        self.charge(size)
    }

    fn visit(&mut self, value: &JcsValue, depth: usize) -> Result<(), CborError> {
        if depth > self.depth_limit {
            return Err(CborError::Depth);
        }
        match value {
            JcsValue::Null | JcsValue::Bool(_) => self.charge(1),
            JcsValue::Float(_) => Err(CborError::Float),
            JcsValue::Int(n) => self.header(int_parts(*n)?.1),
            JcsValue::Str(text) => self.blob(text.len()),
            JcsValue::Array(values) => {
                self.header(values.len() as u64)?;
                for item in values {
                    self.visit(item, depth + 1)?;
                }
                Ok(())
            }
            JcsValue::Object(entries) => {
                self.header(entries.len() as u64)?;
                for (key, item) in entries {
                    self.blob(key.len())?;
                    self.visit(item, depth + 1)?;
                }
                Ok(())
            }
        }
    }
}

pub fn encoded_len(
    value: &JcsValue,
    max_depth: usize,
    max_bytes: usize,
) -> Result<usize, CborError> {
    let cap = max_bytes.min(MAX_BYTES);
    let mut budget = Budget {
        remaining: cap,
        depth_limit: max_depth.min(MAX_DEPTH),
    };
    budget.visit(value, 0)?;
    Ok(cap - budget.remaining)
}

fn write_map(out: &mut Vec<u8>, entries: &[(String, JcsValue)]) -> Result<(), CborError> {
    header(out, MAP, entries.len() as u64);
    if entries.len() <= 1 {
        if let Some((key, value)) = entries.first() {
            blob(out, TEXT, key.as_bytes());
            write_value(out, value)?;
        }
        return Ok(());
    }

    // All keys have major type 3. Minimal length headers increase by width,
    // then by big-endian argument. Equal lengths leave only UTF-8 bytes.
    let mut members = allocate(entries.len())?;
    members.extend(entries);
    members.sort_unstable_by_key(|&entry| (entry.0.len(), entry.0.as_bytes()));
    if members.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(CborError::DupKey);
    }
    for (key, value) in members {
        blob(out, TEXT, key.as_bytes());
        write_value(out, value)?;
    }
    Ok(())
}

fn write_value(out: &mut Vec<u8>, value: &JcsValue) -> Result<(), CborError> {
    match value {
        JcsValue::Null => out.push(0xf6),
        JcsValue::Bool(false) => out.push(0xf4),
        JcsValue::Bool(true) => out.push(0xf5),
        JcsValue::Int(n) => {
            let (major, arg) = int_parts(*n)?;
            header(out, major, arg);
        }
        JcsValue::Float(_) => return Err(CborError::Float),
        JcsValue::Str(text) => blob(out, TEXT, text.as_bytes()),
        JcsValue::Array(items) => {
            header(out, ARRAY, items.len() as u64);
            for item in items {
                write_value(out, item)?;
            }
        }
        JcsValue::Object(entries) => write_map(out, entries)?,
    }
    Ok(())
}

pub fn encode_cbor(value: &JcsValue) -> Result<Vec<u8>, CborError> {
    encode_bounded(value, MAX_DEPTH, MAX_BYTES)
}

pub fn encode_bounded(
    value: &JcsValue,
    max_depth: usize,
    max_bytes: usize,
) -> Result<Vec<u8>, CborError> {
    let size = encoded_len(value, max_depth, max_bytes)?;
    let mut out = allocate(size)?;
    write_value(&mut out, value)?;
    if out.len() != size {
        return Err(CborError::Size);
    }
    Ok(out)
}

/// Encode a CBOR byte string without converting its bytes to JSON text.
pub fn encode_bytes(bytes: &[u8]) -> Result<Vec<u8>, CborError> {
    let mut budget = Budget {
        remaining: MAX_BYTES,
        depth_limit: MAX_DEPTH,
    };
    budget.blob(bytes.len())?;
    let mut out = allocate(MAX_BYTES - budget.remaining)?;
    blob(&mut out, BYTES, bytes);
    Ok(out)
}

/// Encode a definite array of binary frames without intermediate encoded
/// copies. The outer length and every element count toward the same cap.
pub fn encode_byte_array(frames: &[&[u8]]) -> Result<Vec<u8>, CborError> {
    let mut budget = Budget {
        remaining: MAX_BYTES,
        depth_limit: MAX_DEPTH,
    };
    budget.header(frames.len() as u64)?;
    for frame in frames {
        budget.blob(frame.len())?;
    }
    let mut out = allocate(MAX_BYTES - budget.remaining)?;
    header(&mut out, ARRAY, frames.len() as u64);
    for frame in frames {
        blob(&mut out, BYTES, frame);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use JcsValue::*;

    #[test]
    fn streaming_heads_match_tree_encoder() -> Result<(), CborError> {
        let mut buf = [0; 9];
        for n in [0, 23, 24, 255, 256, 65535, 65536] {
            assert_eq!(Head::Text(n).bytes(&mut buf)?, &encode_cbor(&Str("x".repeat(n)))?[..1 + argument(n as u64).1]);
            for i in [n as i64, -1 - n as i64] {
                assert_eq!(Head::Integer(i).bytes(&mut buf)?, encode_cbor(&Int(i))?);
            }
        }
        assert_eq!(Head::Integer(i64::MIN).bytes(&mut buf), Err(CborError::IntRange));
        assert_eq!(Head::Array(24).bytes(&mut buf)?, [0x98, 24]);
        assert_eq!(Head::Map(256).bytes(&mut buf)?, [0xb9, 1, 0]);
        Ok(())
    }

    #[test]
    fn encoded_order_and_shortest_forms() -> Result<(), CborError> {
        let value = Object(vec![
            ("aa".into(), Int(256)),
            ("z".into(), Array(vec![Int(-1), Int(-25), Bool(true), Null])),
        ]);
        let encoded = encode_cbor(&value)?;
        assert_eq!(
            encoded,
            [0xa2, 0x61, b'z', 0x84, 0x20, 0x38, 0x18, 0xf5, 0xf6, 0x62, b'a', b'a', 0x19, 1, 0]
        );
        let parsed: Result<serde_json::Value, _> = ciborium::de::from_reader(encoded.as_slice());
        assert_eq!(
            parsed.ok(),
            Some(serde_json::json!({"aa":256,"z":[-1,-25,true,null]}))
        );
        for n in [0, 23, 24, 255, 256, 65535, 65536, 1 << 32, MAX_SAFE_INT] {
            for i in [n, -n] {
                let encoded = encode_cbor(&Int(i))?;
                assert_eq!(encoded.len(), 1 + argument(int_parts(i)?.1).1);
                let decoded: Result<i64, _> = ciborium::de::from_reader(encoded.as_slice());
                assert_eq!(decoded.ok(), Some(i));
            }
        }
        Ok(())
    }

    #[test]
    fn refusal_before_output() {
        let dup = Object(vec![("a".into(), Null), ("a".into(), Null)]);
        assert_eq!(encode_cbor(&dup), Err(CborError::DupKey));
        assert_eq!(encode_cbor(&Float(1.0)), Err(CborError::Float));
        assert_eq!(encode_cbor(&Int(i64::MIN)), Err(CborError::IntRange));
        assert_eq!(encode_bytes(&vec![0; MAX_BYTES]), Err(CborError::Size));
        assert_eq!(encode_bytes(&[0xff]), Ok(vec![0x41, 0xff]));
        assert_eq!(
            encode_byte_array(&[b"", b"x"]),
            Ok(vec![0x82, 0x40, 0x41, b'x'])
        );
        let nested = (0..65).fold(Null, |v, _| Array(vec![v]));
        assert_eq!(encode_cbor(&nested), Err(CborError::Depth));
    }

    #[test]
    fn text_order_matches_complete_encodings() -> Result<(), CborError> {
        let mut keys: Vec<_> = [0, 23, 24, 255, 256, 65535, 65536]
            .into_iter()
            .map(|n| "x".repeat(n))
            .collect();
        keys.extend(["z", "aa", "\u{e9}", "a\u{301}", "\u{e000}", "\u{10000}", "xxxx"]
            .map(String::from));
        keys.reverse();
        let entries: Vec<_> = keys.into_iter().enumerate()
            .map(|(i, key)| (key, Int(i as i64))).collect();
        let mut reference = Vec::new();
        for (key, value) in &entries {
            let mut encoded_key = Vec::new();
            ciborium::ser::into_writer(key, &mut encoded_key).map_err(|_| CborError::Size)?;
            reference.push((encoded_key, encode_cbor(value)?));
        }
        reference.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let mut expected = vec![0xa0 | entries.len() as u8];
        for (key, value) in reference {
            expected.extend(key);
            expected.extend(value);
        }
        let obj = Object(entries);
        assert_eq!(encoded_len(&obj, 1, usize::MAX)?, expected.len());
        assert_eq!(encode_bounded(&obj, 1, expected.len())?, expected);
        assert_eq!(encode_bounded(&obj, 1, expected.len() - 1), Err(CborError::Size));
        Ok(())
    }

    #[test]
    fn map_fast_paths_and_duplicate_order() {
        assert_eq!(encode_cbor(&Object(vec![])), Ok(vec![0xa0]));
        let single = Object(vec![("".into(), Null)]);
        assert_eq!(encode_cbor(&single), Ok(vec![0xa1, 0x60, 0xf6]));
        let key = "\u{1f680}".repeat(64);
        let dup = Object(vec![(key.clone(), Null), ("z".into(), single), (key, Int(2))]);
        assert_eq!(encode_cbor(&dup), Err(CborError::DupKey));
        assert_eq!(encode_bounded(&dup, 1, MAX_BYTES), Err(CborError::Depth));
        assert_eq!(encode_bounded(&dup, MAX_DEPTH, 1), Err(CborError::Size));
        let invalid = Object(vec![("a".into(), Null), ("a".into(), Float(1.0))]);
        assert_eq!(encode_cbor(&invalid), Err(CborError::Float));
    }

    #[test]
    fn exact_depth_and_numeric_limits() -> Result<(), CborError> {
        let nested = (0..64).fold(Null, |v, _| Array(vec![v]));
        assert_eq!(encode_bounded(&nested, 64, 65)?.len(), 65);
        assert_eq!(encode_bounded(&nested, 64, 64), Err(CborError::Size));
        assert_eq!(encode_bounded(&nested, 63, 65), Err(CborError::Depth));
        let deep = Array(vec![nested]);
        assert_eq!(encode_bounded(&deep, usize::MAX, usize::MAX), Err(CborError::Depth));
        for n in [i64::MIN, -MAX_SAFE_INT - 1, MAX_SAFE_INT + 1, i64::MAX] {
            assert_eq!(encode_cbor(&Int(n)), Err(CborError::IntRange));
        }
        let mut budget = Budget { remaining: MAX_BYTES, depth_limit: 0 };
        assert_eq!(budget.blob(usize::MAX), Err(CborError::Size));
        Ok(())
    }

    #[test]
    fn definite_bytes_and_array_caps() -> Result<(), CborError> {
        assert_eq!(encode_byte_array(&[])?, [0x80]);
        for (size, width) in [(0, 1), (23, 1), (24, 2), (255, 2), (256, 3),
                              (65535, 3), (65536, 5)] {
            let data = vec![0xab; size];
            let encoded = encode_bytes(&data)?;
            assert_eq!(encoded.len(), size + width);
            assert_eq!(&encoded[width..], data);
            let array = encode_byte_array(&[&data])?;
            assert_eq!(array[0], 0x81);
            assert_eq!(&array[1..], encoded);
            let empty: &[u8] = &[];
            let many = encode_byte_array(&vec![empty; size])?;
            assert_eq!(many.len(), size + width);
            assert_eq!(many[0], encoded[0] + 0x40);
            assert!(many[width..].iter().all(|b| *b == 0x40));
        }
        let bytes = vec![42; MAX_BYTES - 4];
        assert_eq!(encode_bytes(&bytes[1..])?.len(), MAX_BYTES);
        assert_eq!(encode_bytes(&bytes), Err(CborError::Size));
        assert_eq!(encode_byte_array(&[&bytes[2..]])?.len(), MAX_BYTES);
        assert_eq!(encode_byte_array(&[&bytes[1..]]), Err(CborError::Size));
        let text = Str("x".repeat(MAX_BYTES - 5));
        assert_eq!(encode_bounded(&text, 0, usize::MAX)?.len(), MAX_BYTES);
        assert_eq!(encode_bounded(&text, 0, MAX_BYTES - 1), Err(CborError::Size));
        Ok(())
    }
}
