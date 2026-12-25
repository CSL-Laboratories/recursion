//! Platform-dispatched BLAKE3 and CRC32C. Feed disjoint slices directly
//! into the hash state so a record never needs a concatenated staging buffer.

use blake3::{Hash, Hasher, KEY_LEN, OUT_LEN};

pub const MAX_OUT_LEN: usize = 1_048_576;
pub const MAC_CONTEXT: &str = "csl.ring.v2 mac key";
const RING_MAGIC: &[u8; 8] = b"CSLRING2";
const MASK_DELTA: u32 = 0xa282_ead8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HashError {
    KeyLen,
    Args,
    OutLen,
}

impl HashError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::KeyLen => "E_HASH_KEY_LEN",
            Self::Args => "E_HASH_ARGS",
            Self::OutLen => "E_HASH_OUT_LEN",
        }
    }
}

fn key_bytes(key: &[u8]) -> Result<&[u8; KEY_LEN], HashError> {
    key.try_into().map_err(|_| HashError::KeyLen)
}

fn start(key: Option<&[u8]>, derive_context: Option<&str>) -> Result<Hasher, HashError> {
    match (key, derive_context) {
        (Some(_), Some(_)) => Err(HashError::Args),
        (Some(key), None) => Ok(Hasher::new_keyed(key_bytes(key)?)),
        (None, Some(ctx)) => Ok(Hasher::new_derive_key(ctx)),
        (None, None) => Ok(Hasher::new()),
    }
}

pub fn blake3_hash(
    data: &[u8],
    key: Option<&[u8]>,
    derive_context: Option<&str>,
    out_len: usize,
) -> Result<Vec<u8>, HashError> {
    if key.is_some() && derive_context.is_some() {
        return Err(HashError::Args);
    }
    if !(1..=MAX_OUT_LEN).contains(&out_len) {
        return Err(HashError::OutLen);
    }
    let mut state = start(key, derive_context)?;
    let mut out = Vec::new();
    out.try_reserve_exact(out_len)
        .map_err(|_| HashError::OutLen)?;
    out.resize(out_len, 0);
    state.update(data);
    state.finalize_xof().fill(&mut out);
    Ok(out)
}

pub fn derive_mac_key(session_secret: &[u8]) -> [u8; KEY_LEN] {
    blake3::derive_key(MAC_CONTEXT, session_secret)
}

fn record_hash(
    mac_key: &[u8],
    ring_id: u64,
    rec_hdr24: &[u8],
    payload: &[u8],
) -> Result<Hash, HashError> {
    let key = key_bytes(mac_key)?;
    if rec_hdr24.len() != 24 {
        return Err(HashError::Args);
    }
    let mut state = Hasher::new_keyed(key);
    state.update(RING_MAGIC);
    state.update(&ring_id.to_le_bytes());
    state.update(rec_hdr24);
    state.update(payload);
    Ok(state.finalize())
}

pub fn compute_record_tag(
    mac_key: &[u8],
    ring_id: u64,
    rec_hdr24: &[u8],
    payload: &[u8],
) -> Result<[u8; OUT_LEN], HashError> {
    let tag = record_hash(mac_key, ring_id, rec_hdr24, payload)?;
    Ok(*tag.as_bytes())
}

pub fn verify_record_tag(
    mac_key: &[u8],
    ring_id: u64,
    rec_hdr24: &[u8],
    payload: &[u8],
    tag: &[u8],
) -> Result<bool, HashError> {
    let received: [u8; OUT_LEN] = tag.try_into().map_err(|_| HashError::Args)?;
    let expected = record_hash(mac_key, ring_id, rec_hdr24, payload)?;
    // Hash equality uses the library's constant-time comparison.
    Ok(expected == Hash::from(received))
}

pub fn crc32c_raw(data: &[u8]) -> u32 {
    crc32c::crc32c(data)
}

pub fn mask_crc32c(crc: u32) -> u32 {
    crc.rotate_right(15).wrapping_add(MASK_DELTA)
}

pub fn unmask_crc32c(masked: u32) -> u32 {
    masked.wrapping_sub(MASK_DELTA).rotate_left(15)
}

pub fn crc32c_masked(data: &[u8]) -> u32 {
    mask_crc32c(crc32c_raw(data))
}

/// CSLRING2 excludes the checksum, reserved word and trailing alignment slack.
pub fn record_crc32c(
    rec_hdr24: &[u8],
    payload: &[u8],
    tag: Option<&[u8]>,
) -> Result<u32, HashError> {
    if rec_hdr24.len() != 24 {
        return Err(HashError::Args);
    }
    let mut crc = crc32c::crc32c_append(crc32c_raw(rec_hdr24), payload);
    if let Some(tag) = tag {
        if tag.len() != OUT_LEN {
            return Err(HashError::Args);
        }
        crc = crc32c::crc32c_append(crc, tag);
    }
    Ok(mask_crc32c(crc))
}

/// Bind the checksum and MAC to the same borrowed record. The caller supplies
/// the negotiated key independently of the record's untrusted flags.
pub fn verify_record_integrity(
    key: Option<&[u8]>,
    ring_id: u64,
    rec_hdr24: &[u8],
    payload: &[u8],
    tag: Option<&[u8]>,
    masked_crc: u32,
) -> Result<bool, HashError> {
    if rec_hdr24.len() != 24 || payload.len() > MAX_OUT_LEN {
        return Err(HashError::Args);
    }
    let length = (payload.len() as u32).to_le_bytes();
    let flags = u16::from(key.is_some()).to_le_bytes();
    if rec_hdr24[..4] != length || rec_hdr24[6..8] != flags || tag.is_some() != key.is_some() {
        return Err(HashError::Args);
    }
    if record_crc32c(rec_hdr24, payload, tag)? != masked_crc {
        return Ok(false);
    }
    match (key, tag) {
        (Some(k), Some(t)) => verify_record_tag(k, ring_id, rec_hdr24, payload, t),
        (None, None) => Ok(true),
        _ => Err(HashError::Args),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_and_bounds() -> Result<(), HashError> {
        let key = [1; 32];
        assert_eq!(
            blake3_hash(b"", None, None, 32)?,
            blake3::hash(b"").as_bytes().as_slice()
        );
        assert_eq!(blake3_hash(b"", None, None, 0), Err(HashError::OutLen));
        assert_eq!(
            blake3_hash(b"", None, None, MAX_OUT_LEN + 1),
            Err(HashError::OutLen)
        );
        assert_eq!(
            blake3_hash(b"", Some(&key), Some("x"), 32),
            Err(HashError::Args)
        );
        assert_eq!(
            blake3_hash(b"", Some(&key[..31]), None, 32),
            Err(HashError::KeyLen)
        );
        let xof = blake3_hash(b"abc", Some(&key), None, 100)?;
        assert_eq!(&xof[..32], blake3::keyed_hash(&key, b"abc").as_bytes());
        Ok(())
    }

    #[test]
    fn record_domain() -> Result<(), HashError> {
        let key = derive_mac_key(b"session");
        assert_eq!(blake3_hash(b"session", None, Some(MAC_CONTEXT), 32)?, key);
        let mut header = [0u8; 24];
        header[0] = 3;
        header[4] = 2;
        header[16] = 1;
        assert_eq!(record_crc32c(&header, b"csl", None)?, 0x6ceb_10e3);
        header[6] = 1;
        let id = 0x0102_0304_0506_0708u64;
        let tag = compute_record_tag(&key, id, &header, b"csl")?;
        let bytes = [&RING_MAGIC[..], &id.to_le_bytes(), &header, b"csl"].concat();
        assert_eq!(&tag, blake3::keyed_hash(&key, &bytes).as_bytes());
        assert!(verify_record_tag(&key, id, &header, b"csl", &tag)?);
        assert!(!verify_record_tag(&key, id + 1, &header, b"csl", &tag)?);
        let crc = record_crc32c(&header, b"csl", Some(&tag))?;
        let check =
            |key, id, crc| verify_record_integrity(key, id, &header, b"csl", Some(&tag), crc);
        assert!(check(Some(&key), id, crc)?);
        assert!(!check(Some(&key), id + 1, crc)?);
        assert!(!check(Some(&key), id, crc ^ 1)?);
        assert_eq!(check(None, id, crc), Err(HashError::Args));
        assert_eq!(crc32c_raw(b"123456789"), 0xe306_9283);
        for crc in [0, 1, 0x8000_0000, u32::MAX] {
            assert_eq!(unmask_crc32c(mask_crc32c(crc)), crc);
        }
        Ok(())
    }
}
