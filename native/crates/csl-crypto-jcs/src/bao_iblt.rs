//! Bao range proofs, deterministic reconciliation and Merkle fallback.
//! A range is half-open. Callback offsets are absolute payload offsets.

use bao_tree::io::outboard::PreOrderMemOutboard;
use bao_tree::io::sync::{encode_ranges_validated, DecodeResponseIter};
use bao_tree::io::{round_up_to_chunks, BaoContentItem};
use bao_tree::{BaoTree, BlockSize, ByteRanges, ChunkRanges};
use std::collections::{BTreeSet, VecDeque};

pub const BAO_CHUNK_LOG: u8 = 4;
pub const BAO_GROUP_BYTES: usize = 16_384;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BaoIbltError {
    ChunkVerify,
    OutboardRatio,
    DecodePoison,
    SpeedupBelowTarget,
}

impl BaoIbltError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::ChunkVerify => "E_BAO_CHUNK_VERIFY",
            Self::OutboardRatio => "E_BAO_OUTBOARD_RATIO",
            Self::DecodePoison => "E_IBLT_DECODE_POISON",
            Self::SpeedupBelowTarget => "E_IBLT_SPEEDUP",
        }
    }
}

pub const fn expected_outboard_bytes(payload_len: u64) -> u64 {
    if payload_len <= BAO_GROUP_BYTES as u64 {
        0
    } else {
        64 * (payload_len.div_ceil(BAO_GROUP_BYTES as u64) - 1)
    }
}

pub const fn check_outboard_ratio(
    payload_bytes: u64,
    outboard_bytes: u64,
) -> Result<(), BaoIbltError> {
    if (outboard_bytes as u128) * 16_384u128 > 64u128 * (payload_bytes as u128) {
        return Err(BaoIbltError::OutboardRatio);
    }
    Ok(())
}

fn validate_outboard(payload_len: u64, outboard: &[u8]) -> Result<(), BaoIbltError> {
    let size = outboard.len() as u64;
    check_outboard_ratio(payload_len, size)?;
    if size != expected_outboard_bytes(payload_len) {
        return Err(BaoIbltError::ChunkVerify);
    }
    Ok(())
}

pub fn bao_create_outboard(payload: &[u8]) -> Result<([u8; 32], Vec<u8>), BaoIbltError> {
    let outboard = PreOrderMemOutboard::create(payload, BlockSize::from_chunk_log(BAO_CHUNK_LOG));
    validate_outboard(payload.len() as u64, &outboard.data)?;
    Ok((*outboard.root.as_bytes(), outboard.data))
}

fn requested_chunks(
    root: &[u8; 32],
    total_len: u64,
    start: u64,
    end: u64,
) -> Result<Option<ChunkRanges>, BaoIbltError> {
    if start > end || end > total_len {
        return Err(BaoIbltError::ChunkVerify);
    }
    if total_len == 0 && root != blake3::hash(&[]).as_bytes() {
        return Err(BaoIbltError::ChunkVerify);
    }
    if start == end {
        return Ok(None);
    }
    Ok(Some(round_up_to_chunks(&ByteRanges::from(start..end))))
}

pub fn bao_encode_range(
    payload: &[u8],
    root: &[u8; 32],
    outboard: &[u8],
    start: u64,
    end: u64,
) -> Result<Vec<u8>, BaoIbltError> {
    let total_len = payload.len() as u64;
    let ranges = requested_chunks(root, total_len, start, end)?;
    validate_outboard(total_len, outboard)?;
    let Some(ranges) = ranges else {
        return Ok(Vec::new());
    };
    let ob = PreOrderMemOutboard {
        root: (*root).into(),
        tree: BaoTree::new(total_len, BlockSize::from_chunk_log(BAO_CHUNK_LOG)),
        data: outboard,
    };
    let mut encoded = Vec::new();
    encode_ranges_validated(payload, &ob, &ranges, &mut encoded)
        .map_err(|_| BaoIbltError::ChunkVerify)?;
    Ok(encoded)
}

// A range may begin or end inside a decoded leaf. Only the first
// leaf may start before the cursor and only the last may extend past end.
struct VerifiedRange {
    total_len: u64,
    start: u64,
    end: u64,
    cursor: u64,
    partial: Vec<u8>,
}

impl VerifiedRange {
    fn new(total_len: u64, start: u64, end: u64) -> Self {
        Self {
            total_len,
            start,
            end,
            cursor: start,
            partial: Vec::new(),
        }
    }

    fn accept(
        &mut self,
        offset: u64,
        bytes: &[u8],
        on_verified_chunk: &mut dyn FnMut(u64, &[u8]),
    ) -> Result<(), BaoIbltError> {
        let invalid = BaoIbltError::ChunkVerify;
        let limit = offset.checked_add(bytes.len() as u64).ok_or(invalid)?;
        if limit > self.total_len || limit <= self.cursor || self.cursor >= self.end {
            return Err(invalid);
        }
        if offset > self.cursor || (self.cursor != self.start && offset != self.cursor) {
            return Err(invalid);
        }
        let next = self.end.min(limit);
        // A proof for an unaligned range can split a group into smaller
        // leaves. Release the requested part of that group atomically.
        while self.cursor < next {
            let room = BAO_GROUP_BYTES as u64 - self.cursor % BAO_GROUP_BYTES as u64;
            let boundary = self.cursor.saturating_add(room).min(self.end);
            let stop = next.min(boundary);
            let lo = usize::try_from(self.cursor - offset).map_err(|_| invalid)?;
            let hi = usize::try_from(stop - offset).map_err(|_| invalid)?;
            let chunk = bytes.get(lo..hi).ok_or(invalid)?;
            if self.partial.is_empty() && stop == boundary {
                on_verified_chunk(self.cursor, chunk);
            } else {
                self.partial.extend_from_slice(chunk);
                if stop == boundary {
                    on_verified_chunk(stop - self.partial.len() as u64, &self.partial);
                    self.partial.clear();
                }
            }
            self.cursor = stop;
        }
        Ok(())
    }

    fn finish(self, remaining: &[u8]) -> Result<(), BaoIbltError> {
        if self.cursor != self.end || !self.partial.is_empty() || !remaining.is_empty() {
            return Err(BaoIbltError::ChunkVerify);
        }
        Ok(())
    }
}

/// Only leaves released by the authenticated decoder reach the callback.
/// A later error does not retract a previously verified prefix.
pub fn bao_verify_stream_chunks(
    root: &[u8; 32],
    total_len: u64,
    encoded: &[u8],
    start: u64,
    end: u64,
    on_verified_chunk: &mut dyn FnMut(u64, &[u8]),
) -> Result<(), BaoIbltError> {
    if usize::try_from(total_len).is_err() {
        return Err(BaoIbltError::ChunkVerify);
    }
    let Some(ranges) = requested_chunks(root, total_len, start, end)? else {
        return if encoded.is_empty() {
            Ok(())
        } else {
            Err(BaoIbltError::ChunkVerify)
        };
    };
    let tree = BaoTree::new(total_len, BlockSize::from_chunk_log(BAO_CHUNK_LOG));
    let mut remaining = encoded;
    let mut verified = VerifiedRange::new(total_len, start, end);
    let decoder = DecodeResponseIter::new((*root).into(), tree, &mut remaining, &ranges);
    for item in decoder {
        let item = item.map_err(|_| BaoIbltError::ChunkVerify)?;
        if let BaoContentItem::Leaf(leaf) = item {
            verified.accept(leaf.offset, leaf.data.as_ref(), on_verified_chunk)?;
        }
    }
    verified.finish(remaining)
}

/// Stage verified leaves locally so callers receive the entire slice or an error.
pub fn bao_verify_range(
    root: &[u8; 32],
    total_len: u64,
    encoded: &[u8],
    start: u64,
    end: u64,
) -> Result<Vec<u8>, BaoIbltError> {
    let cap = usize::try_from(end.saturating_sub(start)).unwrap_or(0).min(encoded.len());
    let mut verified = Vec::new();
    verified.try_reserve_exact(cap).map_err(|_| BaoIbltError::ChunkVerify)?;
    bao_verify_stream_chunks(root, total_len, encoded, start, end, &mut |_, chunk| {
        verified.extend_from_slice(chunk);
    })?;
    Ok(verified)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IbltCell {
    pub count: i64,
    pub key_xor: [u8; 32],
    pub hash_xor: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IbltSketch {
    pub cells: Vec<IbltCell>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IbltDiff {
    pub local_only: Vec<[u8; 32]>,
    pub peer_only: Vec<[u8; 32]>,
}

type Key = [u8; 32];
const K: usize = 3;
pub const MAX_IBLT_SYMBOLS: usize = 65_536;

fn hash_parts(parts: &[&[u8]]) -> Key {
    let mut hasher = blake3::Hasher::new();
    for part in parts {
        hasher.update(part);
    }
    *hasher.finalize().as_bytes()
}

fn word_le(hash: &Key, index: usize) -> u64 {
    let mut word = [0; 8];
    word.copy_from_slice(&hash[index * 8..index * 8 + 8]);
    u64::from_le_bytes(word)
}

pub fn iblt_key_checksum(key: &[u8; 32]) -> u64 {
    word_le(&hash_parts(&[b"csl.iblt.chk.v1\0", key]), 0)
}

// Read words 0, 1 and 2 from h. Retry only a colliding word using word 0
// of BLAKE3(h || LE32(counter)). The counter starts at 1 per key, advancing
// after every retry. The base digest h never changes.
fn mapped_indices(key: &Key, m: usize) -> Result<impl Iterator<Item = usize>, BaoIbltError> {
    let h = hash_parts(&[b"csl.iblt.map.v1\0", key]);
    let mut slots = [0usize; K];
    let mut counter = 0u32;
    let count = K.min(m);
    for j in 0..count {
        let mut index = (word_le(&h, j) % m as u64) as usize;
        while slots[..j].contains(&index) {
            counter = counter.checked_add(1).ok_or(BaoIbltError::DecodePoison)?;
            let retry = hash_parts(&[&h, &counter.to_le_bytes()]);
            index = (word_le(&retry, 0) % m as u64) as usize;
        }
        slots[j] = index;
    }
    Ok(slots.into_iter().take(count))
}

impl IbltCell {
    fn xor(&mut self, key: &Key, checksum: u64) {
        for (byte, value) in self.key_xor.iter_mut().zip(key) {
            *byte ^= value;
        }
        self.hash_xor ^= checksum;
    }

    fn subtract(&mut self, other: &Self) -> Result<(), BaoIbltError> {
        self.count = self.count.checked_sub(other.count).ok_or(BaoIbltError::DecodePoison)?;
        self.xor(&other.key_xor, other.hash_xor);
        Ok(())
    }

    fn singleton(&self) -> bool {
        matches!(self.count, -1 | 1)
    }
}

pub fn iblt_encode(keys: &[[u8; 32]], symbol_count: usize) -> Result<IbltSketch, BaoIbltError> {
    if !(K..=MAX_IBLT_SYMBOLS).contains(&symbol_count) {
        return Err(BaoIbltError::DecodePoison);
    }
    let mut cells = Vec::new();
    cells.try_reserve_exact(symbol_count).map_err(|_| BaoIbltError::DecodePoison)?;
    cells.resize(symbol_count, IbltCell::default());
    let mut seen = BTreeSet::new();
    for key in keys {
        if !seen.insert(key) {
            return Err(BaoIbltError::DecodePoison);
        }
        let checksum = iblt_key_checksum(key);
        for index in mapped_indices(key, symbol_count)? {
            let cell = &mut cells[index];
            cell.count = cell.count.checked_add(1).ok_or(BaoIbltError::DecodePoison)?;
            cell.xor(key, checksum);
        }
    }
    Ok(IbltSketch { cells })
}

/// Unauthenticated reconciliation hint: callers must verify `merkle_root_keys`
/// against an independently authenticated peer root and fall back to
/// `merkle_walk_diff` on any mismatch.
pub fn iblt_decode(local: &IbltSketch, peer: &IbltSketch) -> Result<IbltDiff, BaoIbltError> {
    let m = local.cells.len();
    if !(K..=MAX_IBLT_SYMBOLS).contains(&m) || m != peer.cells.len() {
        return Err(BaoIbltError::DecodePoison);
    }
    let mut cells = local.cells.clone();
    let mut pending = VecDeque::new();
    for (index, (cell, other)) in cells.iter_mut().zip(&peer.cells).enumerate() {
        cell.subtract(other)?;
        if cell.singleton() {
            pending.push_back(index);
        }
    }

    let mut peeled = BTreeSet::new();
    let (mut local_only, mut peer_only) = (Vec::new(), Vec::new());
    while let Some(index) = pending.pop_front() {
        let symbol = cells[index];
        // Another removal may already have emptied this cell.
        if !symbol.singleton() {
            continue;
        }
        let key = symbol.key_xor;
        // A net count of one can hide several keys until other slots peel.
        if key == [0; 32] || iblt_key_checksum(&key) != symbol.hash_xor {
            continue;
        }
        if peeled.len() >= m || !peeled.insert(key) {
            return Err(BaoIbltError::DecodePoison);
        }
        for slot in mapped_indices(&key, m)? {
            cells[slot].subtract(&symbol)?;
            if cells[slot].singleton() {
                pending.push_back(slot);
            }
        }
        // A forged singleton could have been placed outside its own map.
        if cells[index] != IbltCell::default() {
            return Err(BaoIbltError::DecodePoison);
        }
        if symbol.count == 1 {
            local_only.push(key);
        } else {
            peer_only.push(key);
        }
    }
    if cells.iter().any(|cell| *cell != IbltCell::default()) {
        return Err(BaoIbltError::DecodePoison);
    }
    local_only.sort_unstable();
    peer_only.sort_unstable();
    Ok(IbltDiff {
        local_only,
        peer_only,
    })
}

pub fn check_iblt_speedup(merkle_bytes: u64, iblt_bytes: u64) -> Result<(), BaoIbltError> {
    if iblt_bytes == 0 || u128::from(merkle_bytes) < 5 * u128::from(iblt_bytes) {
        return Err(BaoIbltError::SpeedupBelowTarget);
    }
    Ok(())
}

// Sort distinct keys as unsigned bytes. Hash leaves and ordered pairs in
// different domains. Promote an unpaired rightmost node unchanged.
struct MerkleTree {
    keys: Vec<Key>,
    levels: Vec<Vec<Key>>,
}

impl MerkleTree {
    fn build(input: &[Key]) -> Self {
        let mut keys = input.to_vec();
        keys.sort_unstable();
        keys.dedup();
        let leaves = keys
            .iter()
            .map(|key| hash_parts(&[b"csl.merkle.leaf.v1\0", key]))
            .collect::<Vec<_>>();
        let mut levels = vec![leaves];
        while let Some(children) = levels.last() {
            if children.len() <= 1 {
                break;
            }
            let mut parents = Vec::with_capacity(children.len().div_ceil(2));
            for pair in children.chunks(2) {
                let digest = if let Some(right) = pair.get(1) {
                    hash_parts(&[b"csl.merkle.node.v1\0", &pair[0], right])
                } else {
                    pair[0]
                };
                parents.push(digest);
            }
            levels.push(parents);
        }
        Self { keys, levels }
    }

    fn root(&self) -> Key {
        self.levels
            .last()
            .and_then(|top| top.first())
            .copied()
            .unwrap_or_else(|| hash_parts(&[b"csl.merkle.empty.v1\0"]))
    }

    // Align unequal heights by promoting the shorter root along the left edge.
    fn node(&self, height: usize, index: usize) -> Option<&Key> {
        let level = height.min(self.levels.len() - 1);
        self.levels[level].get(index)
    }

    // Each visited peer hash and each disclosed peer key is one 32-byte
    // wire item. Equal subtrees need no further disclosures.
    fn walk(&self, peer: &Self, mut receive: impl FnMut(&Key)) -> IbltDiff {
        let height = self.levels.len().max(peer.levels.len()) - 1;
        let mut stack = vec![(height, 0usize)];
        let mut local_leaves = BTreeSet::new();
        let mut peer_leaves = BTreeSet::new();
        while let Some((height, index)) = stack.pop() {
            let ours = self.node(height, index);
            let theirs = peer.node(height, index);
            if let Some(digest) = theirs {
                receive(digest);
            }
            if ours == theirs {
                continue;
            }
            if height > 0 {
                stack.push((height - 1, index * 2 + 1));
                stack.push((height - 1, index * 2));
                continue;
            }
            if let Some(key) = self.keys.get(index) {
                local_leaves.insert(*key);
            }
            if let Some(key) = peer.keys.get(index) {
                receive(key);
                peer_leaves.insert(*key);
            }
        }

        // Insertion can shift unchanged keys to different leaf positions.
        // Cancel those keys after traversing all divergent subtrees.
        let local_only = local_leaves.difference(&peer_leaves).copied().collect();
        let peer_only = peer_leaves.difference(&local_leaves).copied().collect();
        IbltDiff {
            local_only,
            peer_only,
        }
    }
}

pub fn merkle_root_keys(keys: &[[u8; 32]]) -> [u8; 32] {
    let mut nodes = keys.to_vec();
    nodes.sort_unstable();
    nodes.dedup();
    if nodes.is_empty() {
        return hash_parts(&[b"csl.merkle.empty.v1\0"]);
    }
    for node in &mut nodes {
        *node = hash_parts(&[b"csl.merkle.leaf.v1\0", node]);
    }
    while nodes.len() > 1 {
        let next_len = nodes.len().div_ceil(2);
        for i in 0..next_len {
            nodes[i] = if let Some(right) = nodes.get(2 * i + 1) {
                hash_parts(&[b"csl.merkle.node.v1\0", &nodes[2 * i], right])
            } else {
                nodes[2 * i]
            };
        }
        nodes.truncate(next_len);
    }
    nodes[0]
}

/// Recompute both commitments from the supplied key sets. Callers compare
/// these roots with their independently authenticated commitments.
pub fn merkle_walk_diff(local: &[[u8; 32]], peer: &[[u8; 32]]) -> (IbltDiff, [u8; 32], [u8; 32]) {
    let local_tree = MerkleTree::build(local);
    let peer_tree = MerkleTree::build(peer);
    let diff = local_tree.walk(&peer_tree, |_| {});
    (diff, local_tree.root(), peer_tree.root())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Byte i of the Bao payload is i mod 251.
    const GOLDEN_BAO_PAYLOAD_LEN: usize = 65536;
    const GOLDEN_BAO_ROOT_HEX: &str =
        "68d647e619a930e7b1082f74f334b0c65a315725569bdc123f0ee11881717bfe";
    const GOLDEN_BAO_OUTBOARD_LEN: usize = 192;
    const GOLDEN_IBLT_KEY_A_HEX: &str =
        "1111111111111111111111111111111111111111111111111111111111111111";
    const GOLDEN_IBLT_KEY_B_HEX: &str =
        "2222222222222222222222222222222222222222222222222222222222222222";
    const GOLDEN_IBLT_CHK_A: u64 = 12398648319638326188;
    const GOLDEN_MERKLE_ROOT_AB_HEX: &str =
        "524e5d04b6d46c748b0beaca63964c2da2629643dc927a8a4e8b4bcc47682e83";
    const GOLDEN_MERKLE_ROOT_ABC_HEX: &str =
        "7876ccda12908a11cf6b705cbf1aa427ecd0689119b21826cde05580ea59e7ec";
    const GOLDEN_MERKLE_EMPTY_HEX: &str =
        "c0b1c96ebc8fdc6a837e9dc30986a7fe35e2ee68db233be697cded8ed001af45";

    fn check_hex(value: Key, expected: &str) {
        assert_eq!(blake3::Hash::from(value).to_hex().as_str(), expected);
    }

    fn payload(size: usize) -> Vec<u8> {
        (0..size).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn m1_exact_outboard_ratio() -> Result<(), BaoIbltError> {
        for (size, expected) in [(0, 0), (16384, 0), (16385, 64), (65536, 192)] {
            let (root, ob) = bao_create_outboard(&payload(size))?;
            assert_eq!(expected_outboard_bytes(size as u64), expected);
            assert_eq!(ob.len() as u64, expected);
            check_outboard_ratio(size as u64, expected)?;
            if size == GOLDEN_BAO_PAYLOAD_LEN {
                check_hex(root, GOLDEN_BAO_ROOT_HEX);
                assert_eq!(ob.len(), GOLDEN_BAO_OUTBOARD_LEN);
            }
        }
        let error = Err(BaoIbltError::OutboardRatio);
        assert_eq!(check_outboard_ratio(0, 1), error);
        assert_eq!(check_outboard_ratio(16384, 65), error);
        assert_eq!(check_outboard_ratio(u64::MAX, u64::MAX), error);
        check_outboard_ratio(16384, 64)?;
        check_outboard_ratio(u64::MAX, expected_outboard_bytes(u64::MAX))?;
        Ok(())
    }

    #[test]
    fn exact_ranges_and_framing() -> Result<(), BaoIbltError> {
        let data = payload(BAO_GROUP_BYTES * 3 + 7);
        let total = data.len() as u64;
        let (root, ob) = bao_create_outboard(&data)?;
        for (start, end) in [(0, 1), (999, 18000), (16384, total), (0, total), (total, total)] {
            let mut wire = bao_encode_range(&data, &root, &ob, start, end)?;
            let verified = bao_verify_range(&root, total, &wire, start, end)?;
            assert_eq!(verified, data[start as usize..end as usize]);
            let mut streamed = Vec::new();
            bao_verify_stream_chunks(&root, total, &wire, start, end, &mut |offset, bytes| {
                assert_eq!(offset, start + streamed.len() as u64);
                streamed.extend_from_slice(bytes);
            })?;
            assert_eq!(streamed, verified);
            let error = Err(BaoIbltError::ChunkVerify);
            if !wire.is_empty() {
                assert_eq!(bao_verify_range(&root, total, &wire[..wire.len() - 1], start, end), error);
                assert_eq!(bao_verify_range(&[0; 32], total, &wire, start, end), error);
            }
            wire.push(0);
            assert_eq!(bao_verify_range(&root, total, &wire, start, end), error);
        }
        for (start, end) in [(2, 1), (0, total + 1)] {
            let error = Err(BaoIbltError::ChunkVerify);
            assert_eq!(bao_encode_range(&data, &root, &ob, start, end), error);
            assert_eq!(bao_verify_range(&root, total, &[], start, end), error);
        }
        let (empty, _) = bao_create_outboard(&[])?;
        assert!(bao_verify_range(&empty, 0, &[], 0, 0)?.is_empty());
        assert_eq!(bao_verify_range(&root, 0, &[], 0, 0), Err(BaoIbltError::ChunkVerify));
        Ok(())
    }

    #[test]
    fn unaligned_group_is_atomic() -> Result<(), BaoIbltError> {
        let data = payload(BAO_GROUP_BYTES);
        let (root, ob) = bao_create_outboard(&data)?;
        let (start, end) = (1234, 12345);
        let total = data.len() as u64;
        let mut wire = bao_encode_range(&data, &root, &ob, start, end)?;
        let mut calls = 0;
        bao_verify_stream_chunks(&root, total, &wire, start, end, &mut |offset, bytes| {
            calls += 1;
            assert_eq!(offset, start);
            assert_eq!(bytes, &data[start as usize..end as usize]);
        })?;
        assert_eq!(calls, 1);
        let last = wire.last_mut().ok_or(BaoIbltError::ChunkVerify)?;
        *last ^= 1;
        let result = bao_verify_stream_chunks(&root, total, &wire, start, end, &mut |_, _| {
            calls += 1;
        });
        assert_eq!(result, Err(BaoIbltError::ChunkVerify));
        assert_eq!(calls, 1);
        Ok(())
    }

    #[test]
    fn tampered_group_never_reaches_consumer() -> Result<(), BaoIbltError> {
        for groups in [1, 2] {
            let data = payload(groups * BAO_GROUP_BYTES);
            let total = data.len() as u64;
            let (root, ob) = bao_create_outboard(&data)?;
            let mut encoded = bao_encode_range(&data, &root, &ob, 0, total)?;
            let middle = encoded.len() - BAO_GROUP_BYTES / 2;
            encoded[middle] ^= 1;
            let mut received = Vec::new();
            let result =
                bao_verify_stream_chunks(&root, total, &encoded, 0, total, &mut |_, bytes| {
                    received.extend_from_slice(bytes);
                });
            assert_eq!(result, Err(BaoIbltError::ChunkVerify));
            assert_eq!(received, data[..(groups - 1) * BAO_GROUP_BYTES]);
            assert_eq!(
                bao_verify_range(&root, total, &encoded, 0, total),
                Err(BaoIbltError::ChunkVerify)
            );
        }
        Ok(())
    }

    #[test]
    fn golden_map_checksum_and_roots() -> Result<(), BaoIbltError> {
        let (a, b, c) = ([0x11; 32], [0x22; 32], [0x33; 32]);
        check_hex(a, GOLDEN_IBLT_KEY_A_HEX);
        check_hex(b, GOLDEN_IBLT_KEY_B_HEX);
        assert_eq!(iblt_key_checksum(&a), GOLDEN_IBLT_CHK_A);
        for m in 0..3 {
            let slots = mapped_indices(&a, m)?.collect::<BTreeSet<_>>();
            assert_eq!(slots, (0..m).collect());
        }
        assert_eq!(mapped_indices(&a, 3)?.collect::<Vec<_>>(), [2, 1, 0]);
        assert_eq!(mapped_indices(&b, 7)?.collect::<Vec<_>>(), [0, 2, 1]);
        let sketch = iblt_encode(&[a], 7)?;
        for (i, cell) in sketch.cells.iter().enumerate() {
            if [6, 2, 3].contains(&i) {
                assert_eq!(cell.count, 1);
                assert_eq!(cell.key_xor, a);
                assert_eq!(cell.hash_xor, GOLDEN_IBLT_CHK_A);
            } else {
                assert_eq!(*cell, IbltCell::default());
            }
        }
        check_hex(merkle_root_keys(&[]), GOLDEN_MERKLE_EMPTY_HEX);
        check_hex(merkle_root_keys(&[b, a, a]), GOLDEN_MERKLE_ROOT_AB_HEX);
        check_hex(merkle_root_keys(&[a, b, c]), GOLDEN_MERKLE_ROOT_ABC_HEX);
        Ok(())
    }

    #[test]
    fn bounded_symbols_and_five_cell_peel() -> Result<(), BaoIbltError> {
        let size = MAX_IBLT_SYMBOLS + 1;
        assert_eq!(iblt_encode(&[], size), Err(BaoIbltError::DecodePoison));
        let large = IbltSketch { cells: vec![IbltCell::default(); size] };
        assert_eq!(iblt_decode(&large, &large), Err(BaoIbltError::DecodePoison));
        let (a, b, c) = (key(1), key(2), key(5));
        let local = iblt_encode(&[a, b], 5)?;
        let peer = iblt_encode(&[c], 5)?;
        assert_eq!((local.cells[1].count, peer.cells[1].count), (2, 1));
        let diff = iblt_decode(&local, &peer)?;
        assert_eq!(diff.local_only, [a, b]);
        assert_eq!(diff.peer_only, [c]);
        Ok(())
    }

    #[test]
    fn impure_first_cell_is_peelable() -> Result<(), BaoIbltError> {
        // Slot zero sees all three keys. The second triple also XORs to zero.
        for (a, b, c) in [([1; 32], [4; 32], [7; 32]), ([1; 32], [32; 32], [33; 32])] {
            let mut local = iblt_encode(&[a, b], 8)?;
            let peer = iblt_encode(&[c], 8)?;
            let mut mixed = local.cells[0];
            assert_eq!((mixed.count, peer.cells[0].count), (2, 1));
            mixed.subtract(&peer.cells[0])?;
            assert_eq!(mixed.count, 1);
            assert_ne!(iblt_key_checksum(&mixed.key_xor), mixed.hash_xor);
            let diff = iblt_decode(&local, &peer)?;
            assert_eq!(diff.local_only, [a, b]);
            assert_eq!(diff.peer_only, [c]);
            local.cells[0].hash_xor ^= 1;
            assert_eq!(iblt_decode(&local, &peer), Err(BaoIbltError::DecodePoison));
        }
        Ok(())
    }

    #[test]
    fn poisoned_decode_then_verified_merkle_walk() -> Result<(), BaoIbltError> {
        let (a, b, c) = ([0x11; 32], [0x22; 32], [0x33; 32]);
        let mut local = iblt_encode(&[a, b], 7)?;
        let peer = iblt_encode(&[b, c], 7)?;
        local.cells[6].hash_xor ^= 1;
        assert_eq!(iblt_decode(&local, &peer), Err(BaoIbltError::DecodePoison));
        let (diff, left, right) = merkle_walk_diff(&[a, b], &[b, c]);
        check_hex(left, GOLDEN_MERKLE_ROOT_AB_HEX);
        assert_eq!(diff.local_only, [a]);
        assert_eq!(diff.peer_only, [c]);
        assert_eq!(merkle_root_keys(&[b, diff.peer_only[0]]), right);
        let (unequal, _, _) = merkle_walk_diff(&[a], &[a, b, c]);
        assert!(unequal.local_only.is_empty());
        assert_eq!(unequal.peer_only, [b, c]);
        Ok(())
    }

    #[test]
    fn malformed_and_residual_cells() -> Result<(), BaoIbltError> {
        let a = [0x11; 32];
        let poison = BaoIbltError::DecodePoison;
        assert_eq!(iblt_encode(&[a, a], 3), Err(poison));
        assert_eq!(iblt_encode(&[], 2), Err(poison));
        let small = IbltSketch { cells: vec![IbltCell::default(); 2] };
        assert_eq!(iblt_decode(&small, &small), Err(poison));
        let empty = iblt_encode(&[], 3)?;
        assert_eq!(iblt_decode(&empty, &iblt_encode(&[], 4)?), Err(poison));
        assert_eq!(iblt_decode(&iblt_encode(&[[0; 32]], 3)?, &empty), Err(poison));
        let crowded = iblt_encode(&[a, [0x22; 32]], 3)?;
        assert_eq!(iblt_decode(&crowded, &empty), Err(poison));
        let mut bad = empty.clone();
        bad.cells[1].hash_xor = 1;
        assert_eq!(iblt_decode(&bad, &empty), Err(poison));
        bad.cells[1].count = i64::MIN;
        assert_eq!(iblt_decode(&bad, &iblt_encode(&[a], 3)?), Err(poison));
        Ok(())
    }

    fn key(i: u32) -> Key {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&i.to_be_bytes());
        bytes
    }

    #[test]
    fn m2_four_symmetric_differences_in_512_keys() -> Result<(), BaoIbltError> {
        let local: Vec<_> = (1..=512).map(key).collect();
        let peer: Vec<_> = (1..=514)
            .filter(|i| *i != 64 && *i != 321)
            .map(key)
            .collect();
        assert_eq!(peer.len(), 512);
        let sketch = iblt_encode(&peer, 16)?;
        let diff = iblt_decode(&iblt_encode(&local, 16)?, &sketch)?;
        assert_eq!(diff.local_only, [key(64), key(321)]);
        assert_eq!(diff.peer_only, [key(513), key(514)]);
        let mut merkle_bytes = 0;
        let walked = MerkleTree::build(&local).walk(&MerkleTree::build(&peer), |item| {
            merkle_bytes += item.len() as u64;
        });
        assert_eq!(diff, walked);
        let iblt_bytes = sketch.cells.len() as u64 * (8 + 32 + 8);
        assert_eq!((merkle_bytes, iblt_bytes), (43_456, 768));
        check_iblt_speedup(merkle_bytes, iblt_bytes)?;
        check_iblt_speedup(5, 1)?;
        for (m, i) in [(4, 1), (0, 0), (u64::MAX, u64::MAX)] {
            assert_eq!(check_iblt_speedup(m, i), Err(BaoIbltError::SpeedupBelowTarget));
        }
        Ok(())
    }

    #[test]
    fn inplace_merkle_root_matches_tree_across_sizes() {
        for n in (0..=35).chain([64, 129, 513]) {
            let mut ks: Vec<_> = (0..n).map(|i| key(i as u32)).collect();
            if n > 2 { ks.push(key(0)); ks.reverse(); }
            assert_eq!(merkle_root_keys(&ks), MerkleTree::build(&ks).root());
        }
    }
}
