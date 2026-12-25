//! Raw LZ4 blocks. Lengths are supplied by the enclosing frame, never by the
//! compressed input. Check the complete allocation policy before reserving.

use lz4_flex::block;

pub const MAX_FRAME_BYTES: usize = 1_048_576;
pub const MAX_EXPANSION_RATIO: usize = 255;
pub const RATIO_SLACK: usize = 16;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Lz4Error {
    Bound,
    Ratio,
    Len,
    Corrupt,
}

impl Lz4Error {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Bound => "E_LZ4_BOUND",
            Self::Ratio => "E_LZ4_RATIO",
            Self::Len => "E_LZ4_LEN",
            Self::Corrupt => "E_LZ4_CORRUPT",
        }
    }
}

fn preflight(
    compressed_len: usize,
    expected_len: usize,
    max_out: usize,
    available: usize,
) -> Result<(), Lz4Error> {
    if expected_len > max_out || max_out > MAX_FRAME_BYTES || available < expected_len {
        return Err(Lz4Error::Bound);
    }
    let permitted = compressed_len as u128 * MAX_EXPANSION_RATIO as u128 + RATIO_SLACK as u128;
    if expected_len as u128 > permitted {
        return Err(Lz4Error::Ratio);
    }
    Ok(())
}

fn allocate(len: usize) -> Result<Vec<u8>, Lz4Error> {
    if len > MAX_FRAME_BYTES {
        return Err(Lz4Error::Bound);
    }
    let mut out = Vec::new();
    out.try_reserve_exact(len).map_err(|_| Lz4Error::Bound)?;
    out.resize(len, 0);
    Ok(out)
}

pub fn decompress_into(
    src: &[u8],
    out: &mut [u8],
    expected_len: usize,
    max_out: usize,
) -> Result<usize, Lz4Error> {
    preflight(src.len(), expected_len, max_out, out.len())?;
    let written =
        block::decompress_into(src, &mut out[..expected_len]).map_err(|_| Lz4Error::Corrupt)?;
    if written != expected_len {
        return Err(Lz4Error::Len);
    }
    Ok(written)
}

pub fn decompress(src: &[u8], expected_len: usize, max_out: usize) -> Result<Vec<u8>, Lz4Error> {
    preflight(src.len(), expected_len, max_out, expected_len)?;
    let mut out = allocate(expected_len)?;
    decompress_into(src, &mut out, expected_len, max_out)?;
    Ok(out)
}

fn compression_capacity(input_len: usize, max_out: usize) -> Result<usize, Lz4Error> {
    if input_len > MAX_FRAME_BYTES || max_out > MAX_FRAME_BYTES || max_out == 0 {
        return Err(Lz4Error::Bound);
    }
    Ok(block::get_maximum_output_size(input_len).min(max_out))
}

/// Reuse caller-owned scratch space without touching the suffix beyond
/// max_out. On refusal, discard the unfinished prefix.
pub fn compress_into_bounded(
    src: &[u8],
    out: &mut [u8],
    max_out: usize,
) -> Result<usize, Lz4Error> {
    let capacity = compression_capacity(src.len(), max_out)?;
    let dst = out.get_mut(..capacity).ok_or(Lz4Error::Bound)?;
    match block::compress_into(src, dst) {
        Ok(n) if n <= capacity => Ok(n),
        // The library requires its full worst-case capacity even for runs.
        // Reuse the same storage when that much headroom is unavailable.
        Err(_) if capacity < block::get_maximum_output_size(src.len()) => tight_block(src, dst),
        _ => Err(Lz4Error::Bound),
    }
}

pub fn compress_bounded(src: &[u8], max_out: usize) -> Result<Vec<u8>, Lz4Error> {
    let capacity = compression_capacity(src.len(), max_out)?;
    let mut out = allocate(capacity)?;
    let written = compress_into_bounded(src, &mut out, max_out)?;
    out.truncate(written);
    Ok(out)
}

const MIN_MATCH: usize = 4;
const FINAL_LITERALS: usize = 5;
const LAST_MATCH_DISTANCE: usize = 12;
const EXTENDED: usize = 15;

struct BlockWriter<'a> {
    bytes: &'a mut [u8],
    pos: usize,
}

impl BlockWriter<'_> {
    fn write(&mut self, data: &[u8]) -> Result<(), Lz4Error> {
        let end = self.pos.checked_add(data.len()).ok_or(Lz4Error::Bound)?;
        let dest = self.bytes.get_mut(self.pos..end).ok_or(Lz4Error::Bound)?;
        dest.copy_from_slice(data);
        self.pos = end;
        Ok(())
    }

    // Even an exact multiple of 255 needs a terminating extension byte.
    fn extend_length(&mut self, len: usize) -> Result<(), Lz4Error> {
        if len < EXTENDED {
            return Ok(());
        }
        let mut extra = len - EXTENDED;
        while extra >= 255 {
            self.write(&[255])?;
            extra -= 255;
        }
        self.write(&[extra as u8])
    }

    fn sequence(&mut self, literals: &[u8], backref: Option<(u16, usize)>) -> Result<(), Lz4Error> {
        let n = literals.len();
        let match_code = backref.map_or(0, |(_, len)| len - MIN_MATCH);
        let token = (n.min(EXTENDED) << 4) | match_code.min(EXTENDED);
        self.write(&[token as u8])?;
        self.extend_length(n)?;
        self.write(literals)?;
        if let Some((offset, _)) = backref {
            self.write(&offset.to_le_bytes())?;
            self.extend_length(match_code)?;
        }
        Ok(())
    }
}

/// A fixed size index into the original input. Hash collisions only evict
/// candidates. Every back-reference is checked against the actual bytes.
struct MatchIndex {
    last: [u32; 4096],
}

impl MatchIndex {
    fn new() -> Self {
        Self {
            last: [u32::MAX; 4096],
        }
    }

    fn candidate(&mut self, src: &[u8], pos: usize) -> Option<usize> {
        let chunk: [u8; 4] = src.get(pos..pos + MIN_MATCH)?.try_into().ok()?;
        let hash = u32::from_le_bytes(chunk).wrapping_mul(0x9e37_79b1);
        let slot = &mut self.last[(hash >> 20) as usize];
        let earlier = std::mem::replace(slot, pos as u32) as usize;
        let distance = pos.checked_sub(earlier)?;
        if distance == 0 || distance > u16::MAX as usize {
            return None;
        }
        if src[earlier..earlier + MIN_MATCH] != chunk {
            return None;
        }
        Some(earlier)
    }
}

fn tight_block(src: &[u8], out: &mut [u8]) -> Result<usize, Lz4Error> {
    let mut writer = BlockWriter { bytes: out, pos: 0 };
    let mut index = MatchIndex::new();
    let mut literal_start = 0;
    let mut pos = 0;
    while src.len() - pos >= LAST_MATCH_DISTANCE {
        let Some(earlier) = index.candidate(src, pos) else {
            pos += 1;
            continue;
        };
        let mut len = MIN_MATCH;
        let limit = src.len() - FINAL_LITERALS - pos;
        while len < limit && src[earlier + len] == src[pos + len] {
            len += 1;
        }
        let distance = (pos - earlier) as u16;
        writer.sequence(&src[literal_start..pos], Some((distance, len)))?;
        pos += len;
        literal_start = pos;
    }
    writer.sequence(&src[literal_start..], None)?;
    Ok(writer.pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_precede_ratio_and_allocation() {
        assert_eq!(
            decompress(&[], MAX_FRAME_BYTES + 1, MAX_FRAME_BYTES),
            Err(Lz4Error::Bound)
        );
        assert_eq!(decompress(&[0], 272, 300), Err(Lz4Error::Ratio));
        assert_eq!(decompress(&[0], 271, 300), Err(Lz4Error::Len));
        assert_eq!(decompress(&[0x10], 1, 1), Err(Lz4Error::Corrupt));
        assert_eq!(
            decompress_into(&[], &mut [], 100, 100),
            Err(Lz4Error::Bound)
        );
        assert_eq!(compress_bounded(b"abcd", 4), Err(Lz4Error::Bound));
    }

    #[test]
    fn tight_blocks_and_sentinel() -> Result<(), Lz4Error> {
        for n in [0, 1, 12, 13, 15, 24, 25, 280, 535, 65536, MAX_FRAME_BYTES] {
            let src = vec![0x42; n];
            let cap = if n < 13 { n + 1 } else { n / 255 + 12 };
            let wire = compress_bounded(&src, cap)?;
            assert!(wire.len() <= cap);
            let mut dst = vec![0xdd; n + 1];
            assert_eq!(decompress_into(&wire, &mut dst, n, n)?, n);
            assert_eq!(dst[n], 0xdd);
            assert_eq!(dst[..n], src);
        }
        Ok(())
    }

    #[test]
    fn bounded_caller_buffer() -> Result<(), Lz4Error> {
        let mut out = [0xcc; 32];
        let data = [0; 128];
        let n = compress_into_bounded(&data, &mut out, 16)?;
        assert_eq!(out[16..], [0xcc; 16]);
        assert_eq!(decompress(&out[..n], 128, 128)?, data);
        assert_eq!(
            compress_into_bounded(&data, &mut out, n - 1),
            Err(Lz4Error::Bound)
        );
        Ok(())
    }

    #[test]
    fn library_path() -> Result<(), Lz4Error> {
        let src = b"one two three one two three one two three";
        let data = compress_bounded(src, 100)?;
        assert_eq!(decompress(&data, src.len(), src.len())?, src);
        Ok(())
    }
}
