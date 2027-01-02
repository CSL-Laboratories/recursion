//! SQLite WAL validation and the byte encodings shared by tree and frame digests.
#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WalHashError {
    Args,
    AllocBound,
    VfsAscii,
    VfsInt,
    BatchBound,
}

impl WalHashError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Args => "E_WAL_ARGS",
            Self::AllocBound => "E_ALLOC_BOUND",
            Self::VfsAscii => "E_VFS_ASCII",
            Self::VfsInt => "E_VFS_INT",
            Self::BatchBound => "E_BATCH_BOUND",
        }
    }
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(2 * bytes.len());
    for &b in bytes {
        text.push(HEX[usize::from(b >> 4)] as char);
        text.push(HEX[usize::from(b & 15)] as char);
    }
    text
}

pub fn sha256_hex_prefix16(data: &[u8]) -> String {
    lower_hex(&sha256_bytes(data)[..8])
}

pub fn sha256_hex(data: &[u8]) -> String {
    lower_hex(&sha256_bytes(data))
}

/// Allow an interrupt check between a full frame and its trailing bytes.
pub struct Sha256Prefix(Sha256);

impl Sha256Prefix {
    pub fn new(prefix: &[u8]) -> Self {
        Self(Sha256::new().chain_update(prefix))
    }

    pub fn finish(self, suffix: &[u8]) -> [u8; 32] {
        self.0.chain_update(suffix).finalize().into()
    }

    pub fn finish_hex(self, suffix: &[u8]) -> String {
        lower_hex(&self.finish(suffix))
    }
}

pub fn wal_checksum(
    data: &[u8], mut s0: u32, mut s1: u32, big_endian: bool,
) -> Result<(u32, u32), WalHashError> {
    if data.len() % 8 != 0 {
        return Err(WalHashError::Args);
    }
    for pair in data.chunks_exact(8) {
        let read = if big_endian { u32::from_be_bytes } else { u32::from_le_bytes };
        let x0 = read([pair[0], pair[1], pair[2], pair[3]]);
        let x1 = read([pair[4], pair[5], pair[6], pair[7]]);
        s0 = s0.wrapping_add(x0).wrapping_add(s1);
        s1 = s1.wrapping_add(x1).wrapping_add(s0);
    }
    Ok((s0, s1))
}

#[derive(Debug, Eq, PartialEq)]
pub struct WalScanResult {
    pub committed_pgnos: Vec<u32>,
    pub valid_cksums: Vec<(u32, u32)>,
    pub mx_page: u32,
    pub frame_hashes: Vec<(u32, String)>,
}

fn reserved<T>(n: usize) -> Result<Vec<T>, WalHashError> {
    let mut values = Vec::new();
    values.try_reserve_exact(n).map_err(|_| WalHashError::AllocBound)?;
    Ok(values)
}

// Frame headers are always big-endian, including little-endian checksum WALs.
fn word(frame: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([frame[offset], frame[offset + 1], frame[offset + 2], frame[offset + 3]])
}

#[allow(clippy::too_many_arguments)]
pub fn wal_scan_frames(
    raw: &[u8], page_size: u32, big_endian: bool, salt1: u32, salt2: u32,
    start_offset: usize, mut s0: u32, mut s1: u32,
) -> Result<WalScanResult, WalHashError> {
    if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
        return Err(WalHashError::Args);
    }
    let stride = 24 + page_size as usize;
    if !(32..=raw.len()).contains(&start_offset) || (start_offset - 32) % stride != 0 {
        return Err(WalHashError::Args);
    }
    let resumed_frames = (start_offset - 32) / stride;
    let frames = raw[start_offset..].chunks_exact(stride);
    let mut result = WalScanResult {
        committed_pgnos: reserved(frames.len())?,
        valid_cksums: reserved(frames.len())?,
        mx_page: 0,
        frame_hashes: reserved(frames.len())?,
    };
    let mut pending = reserved(frames.len())?;
    let same_salt = |frame: &[u8]| word(frame, 8) == salt1 && word(frame, 12) == salt2;
    for frame in frames.clone() {
        let pgno = word(frame, 0);
        if pgno == 0 || !same_salt(frame) {
            break;
        }
        (s0, s1) = wal_checksum(&frame[..8], s0, s1, big_endian)?;
        (s0, s1) = wal_checksum(&frame[24..], s0, s1, big_endian)?;
        if (s0, s1) != (word(frame, 16), word(frame, 20)) {
            break;
        }
        result.valid_cksums.push((s0, s1));
        pending.push(pgno);
        let db_size = word(frame, 4);
        if db_size > 0 {
            result.committed_pgnos.append(&mut pending);
            result.mx_page = db_size;
        }
    }
    // Tail accounting includes matching slots even beyond a torn or stale frame.
    for (i, frame) in frames.enumerate() {
        if same_salt(frame) {
            let slot = (resumed_frames + i + 1) as u32;
            result.frame_hashes.push((slot, sha256_hex_prefix16(frame)));
        }
    }
    Ok(result)
}

fn decimal(hash: &mut Sha256, mut value: u64) {
    let mut digits = [0; 20];
    let mut start = digits.len();
    loop {
        start -= 1;
        digits[start] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    hash.update(&digits[start..]);
}

pub fn vfs_tree_digest(
    tag: &[u8], paths: &[&str], digests: &[&str], sizes: &[u64],
    modes: Option<&[u64]>, already_sorted: bool,
) -> Result<String, WalHashError> {
    let n = paths.len();
    if digests.len() != n || sizes.len() != n || modes.is_some_and(|m| m.len() != n) {
        return Err(WalHashError::Args);
    }
    if !paths.iter().chain(digests).all(|text| text.is_ascii()) {
        return Err(WalHashError::VfsAscii);
    }
    let mut order = reserved(n)?;
    order.extend(0..n);
    if !already_sorted {
        order.sort_by(|&a, &b| paths[a].as_bytes().cmp(paths[b].as_bytes()));
    }
    let mut hash = Sha256::new();
    hash.update(tag);
    for i in order {
        hash.update(paths[i].as_bytes());
        hash.update(b"\0");
        hash.update(digests[i].as_bytes());
        hash.update(b"\0");
        decimal(&mut hash, sizes[i]);
        if let Some(m) = modes {
            hash.update(b"\0");
            decimal(&mut hash, m[i]);
        }
        hash.update(b"\n");
    }
    Ok(lower_hex(&hash.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_sha256_vectors() {
        assert_eq!(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(sha256_hex_prefix16(b"abc"), "ba7816bf8f01cfea");
        assert_eq!(sha256_hex(&vec![b'a'; 1_000_000]),
                   "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }

    const STRIDE: usize = 536;
    // Independent running checksums from workspace._dwpd.wal_checksum.
    const LE: [(u32, u32); 5] = [
        (750898253, 1443440401), (233780947, 394909344), (3489335881, 3828506935),
        (2741726167, 2382972838), (1801179261, 3148283477),
    ];
    const BE: [(u32, u32); 5] = [
        (2506987311, 2828278968), (3285940847, 204908521), (645961286, 3935856897),
        (1681176172, 2428919385), (2019315254, 2136567958),
    ];

    fn wal(checksums: &[(u32, u32); 5]) -> Vec<u8> {
        let mut raw = vec![0; 32];
        for (i, &(c0, c1)) in checksums.iter().enumerate() {
            let pgno = i as u32 + 1;
            for word in [pgno, [0, 7, 0, 9, 0][i], 11, 12, c0, c1] {
                raw.extend(word.to_be_bytes());
            }
            raw.extend([pgno as u8; 512]);
        }
        raw.extend(b"partial");
        raw
    }

    #[test]
    fn commits_resume_and_pending_tail() -> Result<(), WalHashError> {
        for (big, sums) in [(false, LE), (true, BE)] {
            let raw = wal(&sums);
            let result = wal_scan_frames(&raw, 512, big, 11, 12, 32, u32::MAX, 2)?;
            assert_eq!(result.committed_pgnos, [1, 2, 3, 4]);
            assert_eq!(result.valid_cksums, sums);
            assert_eq!(result.mx_page, 9);
            assert_eq!(result.frame_hashes.len(), 5);
            let tail = wal_scan_frames(&raw, 512, big, 11, 12, 32 + 2 * STRIDE, sums[1].0, sums[1].1)?;
            assert_eq!(tail.committed_pgnos, [3, 4]);
            assert_eq!(tail.valid_cksums, sums[2..]);
            assert_eq!(tail.frame_hashes, result.frame_hashes[2..]);
            assert_eq!(tail.frame_hashes[0].0, 3);
        }
        Ok(())
    }

    #[test]
    fn torn_checksum_and_rotated_salt() -> Result<(), WalHashError> {
        for (field, slots) in [(16, vec![1, 2, 3, 4, 5]), (12, vec![1, 2, 4, 5])] {
            let mut raw = wal(&LE);
            raw[32 + STRIDE * 2 + field] ^= 1;
            let result = wal_scan_frames(&raw, 512, false, 11, 12, 32, u32::MAX, 2)?;
            assert_eq!(result.committed_pgnos, [1, 2]);
            assert_eq!(result.valid_cksums, LE[..2]);
            assert_eq!(result.mx_page, 7);
            assert_eq!(result.frame_hashes.iter().map(|row| row.0).collect::<Vec<_>>(), slots);
        }
        Ok(())
    }

    #[test]
    fn invalid_shape_and_ranges() {
        assert_eq!(wal_checksum(&[1; 7], 0, 0, false), Err(WalHashError::Args));
        for (len, page, start) in [(31, 512, 32), (32, 256, 32), (32, 513, 32),
                                   (32, 131072, 32), (32, 512, 0), (33, 512, 33), (32, 512, usize::MAX)] {
            assert_eq!(wal_scan_frames(&vec![0; len], page, false, 0, 0, start, 0, 0), Err(WalHashError::Args));
        }
        assert_eq!(vfs_tree_digest(b"", &["a"], &[], &[], None, false), Err(WalHashError::Args));
        assert_eq!(vfs_tree_digest(b"", &[], &[], &[], Some(&[1]), false), Err(WalHashError::Args));
        assert_eq!(vfs_tree_digest(b"", &["a"], &["\u{80}"], &[0], None, true), Err(WalHashError::VfsAscii));
    }

    #[test]
    fn stable_order_and_decimal_fields() -> Result<(), WalHashError> {
        let paths = ["z", "a", "a"];
        let digests = ["1", "2", "3"];
        let sizes = [u64::MAX, 0, 17];
        let plain = vfs_tree_digest(b"tag", &paths, &digests, &sizes, None, false)?;
        assert_eq!(plain, sha256_hex(b"taga\x002\x000\na\x003\x0017\nz\x001\x0018446744073709551615\n"));
        let modes = vfs_tree_digest(b"tag", &paths, &digests, &sizes, Some(&[0, 420, 9]), true)?;
        assert_eq!(modes, sha256_hex(b"tagz\x001\x0018446744073709551615\x000\na\x002\x000\x00420\na\x003\x0017\x009\n"));
        Ok(())
    }
}
