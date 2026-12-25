//! RFC 8949 section 4.2.1. Keys compare by their complete encoded octets.
//! Size admission precedes output allocation and map scratch allocation.

use crate::jcs::{JcsValue, MAX_SAFE_INT};
use std::ops::Range;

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

fn header(out: &mut Vec<u8>, major: u8, n: u64) {
    let (info, width) = argument(n);
    out.push((major << 5) | info);
    out.extend_from_slice(&n.to_be_bytes()[8 - width..]);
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

struct Member<'a> {
    range: Range<usize>,
    value: &'a JcsValue,
}

/// One key buffer and one index per map, independent of the number of
/// allocations used to hold the caller's strings. Values stay borrowed.
struct SortedMap<'a> {
    keys: Vec<u8>,
    members: Vec<Member<'a>>,
}

impl<'a> SortedMap<'a> {
    fn new(entries: &'a [(String, JcsValue)]) -> Result<Self, CborError> {
        // The entire tree has already passed the size check.
        let capacity = entries
            .iter()
            .map(|(key, _)| 1 + argument(key.len() as u64).1 + key.len())
            .sum();
        let mut keys = allocate(capacity)?;
        let mut members = allocate(entries.len())?;
        for (key, value) in entries {
            let start = keys.len();
            blob(&mut keys, TEXT, key.as_bytes());
            members.push(Member {
                range: start..keys.len(),
                value,
            });
        }
        members.sort_unstable_by(|a, b| keys[a.range.clone()].cmp(&keys[b.range.clone()]));
        for pair in members.windows(2) {
            if keys[pair[0].range.clone()] == keys[pair[1].range.clone()] {
                return Err(CborError::DupKey);
            }
        }
        Ok(Self { keys, members })
    }

    fn write(&self, out: &mut Vec<u8>) -> Result<(), CborError> {
        header(out, MAP, self.members.len() as u64);
        for member in &self.members {
            out.extend_from_slice(&self.keys[member.range.clone()]);
            write_value(out, member.value)?;
        }
        Ok(())
    }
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
        JcsValue::Object(entries) => SortedMap::new(entries)?.write(out)?,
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
}
