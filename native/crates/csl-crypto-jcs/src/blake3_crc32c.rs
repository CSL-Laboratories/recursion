//! Platform-dispatched BLAKE3 and CRC32C. Small records use one chunk;
//! larger payloads go directly into the streaming hasher.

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

// Keep the streaming state off the one-shot path.
#[inline(never)]
fn fill_xof(data: &[u8], key: Option<&[u8; KEY_LEN]>, ctx: Option<&str>, out: &mut [u8]) {
    let mut state = match (key, ctx) {
        (Some(key), _) => Hasher::new_keyed(key),
        (_, Some(ctx)) => Hasher::new_derive_key(ctx),
        _ => Hasher::new(),
    };
    state.update(data).finalize_xof().fill(out);
}

/// Independent unkeyed leaf digests in input order, with one allocation
/// for the entire output. No framing, concatenation or tree reduction.
pub fn blake3_batch(leaves: &[&[u8]]) -> Vec<[u8; OUT_LEN]> {
    leaves.iter().map(|data| *blake3::hash(data).as_bytes()).collect()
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
    let key = key.map(key_bytes).transpose()?;
    let mut out = Vec::new();
    out.try_reserve_exact(out_len)
        .map_err(|_| HashError::OutLen)?;
    if out_len == OUT_LEN {
        let digest = match (key, derive_context) {
            (Some(key), _) => blake3::keyed_hash(key, data),
            (_, Some(ctx)) => Hash::from(blake3::derive_key(ctx, data)),
            _ => blake3::hash(data),
        };
        out.extend_from_slice(digest.as_bytes());
    } else {
        out.resize(out_len, 0);
        fill_xof(data, key, derive_context, &mut out);
    }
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
    let prefix = |dst: &mut [u8]| {
        dst[..8].copy_from_slice(RING_MAGIC);
        dst[8..16].copy_from_slice(&ring_id.to_le_bytes());
        dst[16..40].copy_from_slice(rec_hdr24);
    };
    if payload.len() <= 1024 - 40 {
        let mut buf = [0; 1024];
        let end = 40 + payload.len();
        prefix(&mut buf);
        buf[40..end].copy_from_slice(payload);
        return Ok(blake3::keyed_hash(key, &buf[..end]));
    }
    let mut buf = [0; 40];
    prefix(&mut buf);
    Ok(stream_record(key, &buf, payload))
}

#[inline(never)]
fn stream_record(key: &[u8; KEY_LEN], prefix: &[u8; 40], payload: &[u8]) -> Hash {
    Hasher::new_keyed(key).update(prefix).update(payload).finalize()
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
    if rec_hdr24.len() != 24 || tag.is_some_and(|t| t.len() != OUT_LEN) {
        return Err(HashError::Args);
    }
    let mut crc = crc32c::crc32c_append(crc32c_raw(rec_hdr24), payload);
    if let Some(tag) = tag {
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
    let length = u32::try_from(payload.len()).map_err(|_| HashError::Args)?.to_le_bytes();
    let flags = u16::from(key.is_some()).to_le_bytes();
    if rec_hdr24[..4] != length || rec_hdr24[6..8] != flags || tag.is_some() != key.is_some() {
        return Err(HashError::Args);
    }
    if tag.is_some_and(|t| t.len() != OUT_LEN) { return Err(HashError::Args); }
    if let Some(k) = key { key_bytes(k)?; }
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
    fn batch_preserves_leaf_boundaries() -> Result<(), HashError> {
        let data = [7; 2049];
        let leaves: &[&[u8]] = &[b"", &data[..64], &data[..1024], &data, b"", &data[..1025]];
        assert!(blake3_batch(&[]).is_empty());
        let hashes = blake3_batch(leaves);
        assert_eq!(hashes.len(), leaves.len());
        for (digest, leaf) in hashes.iter().zip(leaves) {
            assert_eq!(digest.as_slice(), blake3_hash(leaf, None, None, OUT_LEN)?);
        }
        Ok(())
    }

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

    #[test]
    fn xof_matches_each_mode_across_chunks() -> Result<(), HashError> {
        let key = [0xab; KEY_LEN];
        for size in [0, 1, 63, 64, 984, 985, 1024, 1025, 4096, 65536] {
            let data: Vec<_> = (0..size).map(|i| i as u8).collect();
            for (secret, ctx, mut reference) in [
                (None, None, Hasher::new()),
                (Some(key.as_slice()), None, Hasher::new_keyed(&key)),
                (None, Some("test"), Hasher::new_derive_key("test")),
            ] {
                let mut expected = [0; 129];
                reference.update(&data).finalize_xof().fill(&mut expected);
                for n in [1, 31, 32, 33, 64, 129] {
                    assert_eq!(blake3_hash(&data, secret, ctx, n)?, &expected[..n]);
                }
            }
        }
        assert_eq!(blake3_hash(b"", None, None, MAX_OUT_LEN)?.len(), MAX_OUT_LEN);
        assert_eq!(blake3_hash(b"", Some(&[]), None, 0), Err(HashError::OutLen));
        assert_eq!(blake3_hash(b"", Some(&[]), Some(""), 0), Err(HashError::Args));
        Ok(())
    }

    #[test]
    fn record_chunk_and_length_boundaries() -> Result<(), HashError> {
        let key = [17; 32];
        let id = 0x1020_3040_5060_7080u64;
        for size in [0, 984, 985, 1024, 1025, 4096, MAX_OUT_LEN] {
            let data: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
            let mut header = [0x55; 24];
            header[..4].copy_from_slice(&(size as u32).to_le_bytes());
            header[6..8].copy_from_slice(&1u16.to_le_bytes());
            let tag = compute_record_tag(&key, id, &header, &data)?;
            let mut reference = Hasher::new_keyed(&key);
            reference.update(b"CSLRING2").update(&id.to_le_bytes()).update(&header).update(&data);
            assert_eq!(&tag, reference.finalize().as_bytes());
            let crc = record_crc32c(&header, &data, Some(&tag))?;
            assert!(verify_record_integrity(Some(&key), id, &header, &data, Some(&tag), crc)?);
            header[6] = 0;
            let crc = record_crc32c(&header, &data, None)?;
            assert!(verify_record_integrity(None, id, &header, &data, None, crc)?);
        }
        Ok(())
    }

    #[test]
    fn integrity_argument_order() -> Result<(), HashError> {
        let mut hdr = [0; 24];
        hdr[6] = 1;
        let key = [7; 32];
        let tag = compute_record_tag(&key, 5, &hdr, b"")?;
        let bad_crc = record_crc32c(&hdr, b"", Some(&tag))? ^ 1;
        let check = |k: Option<&[u8]>, h: &[u8], data: &[u8], t: Option<&[u8]>| {
            verify_record_integrity(k, 5, h, data, t, bad_crc)
        };
        assert_eq!(check(Some(&key), &hdr, b"", Some(&tag)), Ok(false));
        for len in [0, 31, 33] {
            let short_or_long = vec![0; len];
            assert_eq!(check(Some(&short_or_long), &hdr, b"", Some(&tag)), Err(HashError::KeyLen));
            assert_eq!(check(Some(&key), &hdr, b"", Some(&short_or_long)), Err(HashError::Args));
            assert_eq!(verify_record_tag(&key, 5, &hdr, b"", &short_or_long), Err(HashError::Args));
            assert_eq!(record_crc32c(&hdr, b"", Some(&short_or_long)), Err(HashError::Args));
        }
        assert_eq!(check(Some(&key), &hdr, b"", None), Err(HashError::Args));
        assert_eq!(check(None, &hdr, b"", Some(&tag)), Err(HashError::Args));
        assert_eq!(check(Some(&key), &hdr[..23], b"", Some(&tag)), Err(HashError::Args));
        assert_eq!(check(Some(&key), &hdr, b"x", Some(&tag)), Err(HashError::Args));
        for flags in [0u16, 2, 3, 257, u16::MAX] {
            hdr[6..8].copy_from_slice(&flags.to_le_bytes());
            assert_eq!(check(Some(&key), &hdr, b"", Some(&tag)), Err(HashError::Args));
        }
        let oversized = vec![0; MAX_OUT_LEN + 1];
        hdr[6..8].fill(0);
        hdr[..4].copy_from_slice(&(oversized.len() as u32).to_le_bytes());
        assert_eq!(check(None, &hdr, &oversized, None), Err(HashError::Args));
        Ok(())
    }

    #[test]
    fn mask_permutation() {
        for i in 0..=u16::MAX {
            let value = u32::from(i).wrapping_mul(0x9e37_79b9);
            assert_eq!(unmask_crc32c(mask_crc32c(value)), value);
            assert_eq!(mask_crc32c(unmask_crc32c(value)), value);
        }
    }
}
