//! Monotonic gittuf RSL transitions. Verification is parametric in the
//! digest of each entry. The runtime binds these inputs to SHA-256 below.

pub const RSL_DOMAIN_PREFIX: &[u8; 11] = b"csl.rsl.v1\0";

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

pub type RslDigest = [u8; 32];

pub enum RslFenceError {
    StaleSequence,
    DigestMismatch,
    EpochRollback,
    RefMismatch,
    SeqOverflow,
    InvalidGenesis,
}

pub struct RslEntry {
    pub seq: u64,
    pub epoch: u64,
    pub ref_name_hash: RslDigest,
    pub target_oid: RslDigest,
    pub prev_digest: RslDigest,
}

pub open spec fn spec_digest_eq(a: Seq<u8>, b: Seq<u8>) -> bool {
    a == b
}

pub open spec fn spec_valid_step(prev: RslEntry, next: RslEntry, prev_hash: RslDigest) -> bool {
    &&& 1 <= prev.seq < u64::MAX
    &&& next.seq == prev.seq + 1
    &&& next.epoch >= prev.epoch
    &&& spec_digest_eq(next.ref_name_hash@, prev.ref_name_hash@)
    &&& spec_digest_eq(next.prev_digest@, prev_hash@)
}

pub open spec fn spec_chain_valid(entries: Seq<RslEntry>, digests: Seq<RslDigest>) -> bool {
    &&& 0 < entries.len()
    &&& entries.len() == digests.len()
    &&& entries[0].seq == 1
    &&& entries[0].prev_digest@ == Seq::new(32, |_i: int| 0u8)
    &&& forall|i: int| 0 <= i < entries.len() - 1 ==>
        spec_valid_step(entries[i], entries[i + 1], #[trigger] digests[i])
}

pub fn digest_eq(a: &RslDigest, b: &RslDigest) -> (eq: bool)
    requires true,
    ensures eq <==> a@ == b@,
{
    let mut i = 0usize;
    while i < 32
        invariant
            a@.len() == 32,
            b@.len() == 32,
            i <= 32,
            forall|j: int| 0 <= j < i ==> #[trigger] a@[j] == b@[j],
        decreases 32 - i,
    {
        if a[i] != b[i] {
            assert(a@[i as int] != b@[i as int]);
            return false;
        }
        assert(a@[i as int] == b@[i as int]);
        i += 1;
    }
    assert(a@ =~= b@);
    true
}

pub fn rsl_fence_check_with_digest(
    prev: &RslEntry,
    next: &RslEntry,
    expected_prev_digest: &RslDigest,
) -> (res: Result<(), RslFenceError>)
    requires true,
    ensures
        res.is_ok() <==> spec_valid_step(*prev, *next, *expected_prev_digest),
        res == if prev.seq == u64::MAX { Err(RslFenceError::SeqOverflow) }
            else if prev.seq == 0 || next.seq != prev.seq + 1 { Err(RslFenceError::StaleSequence) }
            else if next.epoch < prev.epoch { Err(RslFenceError::EpochRollback) }
            else if next.ref_name_hash@ != prev.ref_name_hash@ { Err(RslFenceError::RefMismatch) }
            else if next.prev_digest@ != expected_prev_digest@ { Err(RslFenceError::DigestMismatch) }
            else { Ok(()) },
{
    if prev.seq == u64::MAX {
        return Err(RslFenceError::SeqOverflow);
    }
    if prev.seq == 0 || next.seq != prev.seq + 1 {
        return Err(RslFenceError::StaleSequence);
    }
    if next.epoch < prev.epoch {
        return Err(RslFenceError::EpochRollback);
    }
    if !digest_eq(&next.ref_name_hash, &prev.ref_name_hash) {
        return Err(RslFenceError::RefMismatch);
    }
    if !digest_eq(&next.prev_digest, expected_prev_digest) {
        return Err(RslFenceError::DigestMismatch);
    }
    Ok(())
}

pub fn check_genesis(entry: &RslEntry) -> (res: Result<(), RslFenceError>)
    requires true,
    ensures res.is_ok() <==>
        (entry.seq == 1 && entry.prev_digest@ == Seq::new(32, |_i: int| 0u8)),
        res.is_err() ==> res == Err(RslFenceError::InvalidGenesis),
{
    let zero = [0u8; 32];
    assert(zero@ =~= Seq::new(32, |_i: int| 0u8));
    if entry.seq != 1 || !digest_eq(&entry.prev_digest, &zero) {
        return Err(RslFenceError::InvalidGenesis);
    }
    Ok(())
}

pub proof fn lemma_step_strictly_monotone(prev: RslEntry, next: RslEntry, h: RslDigest)
    requires spec_valid_step(prev, next, h),
    ensures
        next.seq > prev.seq,
        next.epoch >= prev.epoch,
{}

pub proof fn lemma_rollback_impossible(prev: RslEntry, next: RslEntry, h: RslDigest)
    requires next.seq <= prev.seq || next.epoch < prev.epoch,
    ensures !spec_valid_step(prev, next, h),
{
    if spec_valid_step(prev, next, h) {
        lemma_step_strictly_monotone(prev, next, h);
    }
}

pub proof fn lemma_digest_binding(prev: RslEntry, next: RslEntry, h: RslDigest)
    requires next.prev_digest@ != h@,
    ensures !spec_valid_step(prev, next, h),
{}

// Induct from an arbitrary earlier position to the end of the interval.
proof fn lemma_interval(entries: Seq<RslEntry>, digests: Seq<RslDigest>, i: int, j: int)
    requires spec_chain_valid(entries, digests), 0 <= i <= j < entries.len(),
    ensures
        entries[j].seq == entries[i].seq + (j - i),
        entries[i].epoch <= entries[j].epoch,
        entries[i].ref_name_hash@ == entries[j].ref_name_hash@,
    decreases j - i,
{
    if i < j {
        lemma_interval(entries, digests, i, j - 1);
        assert(spec_valid_step(entries[j - 1], entries[j], digests[j - 1]));
        lemma_step_strictly_monotone(entries[j - 1], entries[j], digests[j - 1]);
    }
}

pub proof fn lemma_chain_seq_equals_index(entries: Seq<RslEntry>, digests: Seq<RslDigest>)
    requires spec_chain_valid(entries, digests),
    ensures
        forall|i: int| 0 <= i < entries.len() ==> #[trigger] entries[i].seq == i + 1,
        forall|i: int, j: int| 0 <= i < j < entries.len() ==>
            (#[trigger] entries[i].seq < #[trigger] entries[j].seq
                && entries[i].epoch <= entries[j].epoch
                && entries[i].ref_name_hash@ == entries[j].ref_name_hash@),
{
    assert forall|i: int| 0 <= i < entries.len() implies #[trigger] entries[i].seq == i + 1 by {
        lemma_interval(entries, digests, 0, i);
    }
    assert forall|i: int, j: int| 0 <= i < j < entries.len() implies
        (#[trigger] entries[i].seq < #[trigger] entries[j].seq
            && entries[i].epoch <= entries[j].epoch
            && entries[i].ref_name_hash@ == entries[j].ref_name_hash@) by {
        lemma_interval(entries, digests, i, j);
    }
}

pub proof fn lemma_no_replay_in_valid_chain(entries: Seq<RslEntry>, digests: Seq<RslDigest>)
    requires spec_chain_valid(entries, digests),
    ensures forall|i: int, j: int|
        0 <= i < entries.len() && 0 <= j < entries.len() && i != j ==>
            #[trigger] entries[i].seq != #[trigger] entries[j].seq,
{
    lemma_chain_seq_equals_index(entries, digests);
    assert forall|i: int, j: int|
        0 <= i < entries.len() && 0 <= j < entries.len() && i != j implies
            #[trigger] entries[i].seq != #[trigger] entries[j].seq by {
        assert(entries[i].seq == i + 1);
        assert(entries[j].seq == j + 1);
    }
}

pub proof fn witness_rsl_pair()
    ensures exists|es: Seq<RslEntry>, ds: Seq<RslDigest>|
        es.len() == 2 && #[trigger] spec_chain_valid(es, ds),
{
    let z: RslDigest = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let h: RslDigest = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1];
    let g = RslEntry { seq: 1, epoch: 7, ref_name_hash: h, target_oid: z, prev_digest: z };
    let n = RslEntry { seq: 2, epoch: 7, ref_name_hash: h, target_oid: h, prev_digest: h };
    let es = seq![g, n];
    let ds = seq![h, z];
    assert(z@ =~= Seq::new(32, |_i: int| 0u8));
    assert forall|i: int| 0 <= i < es.len() - 1 implies
        spec_valid_step(es[i], es[i + 1], #[trigger] ds[i]) by {
        assert(i == 0);
    }
    assert(es.len() == 2 && spec_chain_valid(es, ds));
    lemma_no_replay_in_valid_chain(es, ds);
}

} // verus!

impl RslFenceError {
    pub const fn code(self) -> &'static str {
        "E_RSL_FENCE_STALE"
    }
}

#[cfg(not(verus_keep_ghost))]
pub use self::runtime::*;

#[cfg(not(verus_keep_ghost))]
mod runtime {
    use super::RSL_DOMAIN_PREFIX;

    pub type RslDigest = [u8; 32];

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum RslFenceError {
        StaleSequence,
        DigestMismatch,
        EpochRollback,
        RefMismatch,
        SeqOverflow,
        InvalidGenesis,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct RslEntry {
        pub seq: u64,
        pub epoch: u64,
        pub ref_name_hash: RslDigest,
        pub target_oid: RslDigest,
        pub prev_digest: RslDigest,
    }

    /// FIPS 180-4, sections 5.1.1 and 6.2. Only the tail needs a scratch buffer.
    fn sha256(data: &[u8]) -> [u8; 32] {
        let mut state = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        let (blocks, tail) = data.split_at(data.len() / 64 * 64);
        for block in blocks.chunks(64) {
            compress(&mut state, block);
        }
        let mut padding = [0u8; 128];
        let end = if tail.len() < 56 { 64 } else { 128 };
        padding[..tail.len()].copy_from_slice(tail);
        padding[tail.len()] = 0x80;
        padding[end - 8..end].copy_from_slice(&(data.len() as u64).wrapping_mul(8).to_be_bytes());
        for block in padding[..end].chunks(64) {
            compress(&mut state, block);
        }
        let mut digest = [0; 32];
        for (bytes, word) in digest.chunks_mut(4).zip(state) {
            bytes.copy_from_slice(&word.to_be_bytes());
        }
        digest
    }

    fn compress(state: &mut [u32; 8], block: &[u8]) {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];
        let mut w = [0u32; 64];
        for (dst, b) in w.iter_mut().zip(block.chunks(4)) {
            *dst = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        }
        for i in 16..64 {
            let (x, y) = (w[i - 15], w[i - 2]);
            let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (k, word) in K.into_iter().zip(w) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
            [a, b, c, d, e, f, g, h] = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
        }
        for (dst, word) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *dst = dst.wrapping_add(word);
        }
    }

    pub fn rsl_entry_digest(entry: &RslEntry) -> RslDigest {
        let mut preimage = [0u8; 123];
        preimage[..11].copy_from_slice(RSL_DOMAIN_PREFIX);
        preimage[11..19].copy_from_slice(&entry.seq.to_be_bytes());
        preimage[19..27].copy_from_slice(&entry.epoch.to_be_bytes());
        preimage[27..59].copy_from_slice(&entry.ref_name_hash);
        preimage[59..91].copy_from_slice(&entry.target_oid);
        preimage[91..].copy_from_slice(&entry.prev_digest);
        sha256(&preimage)
    }

    pub fn digest_eq(a: &RslDigest, b: &RslDigest) -> bool {
        a == b
    }

    pub fn check_genesis(entry: &RslEntry) -> Result<(), RslFenceError> {
        if entry.seq != 1 || !digest_eq(&entry.prev_digest, &[0; 32]) {
            return Err(RslFenceError::InvalidGenesis);
        }
        Ok(())
    }

    pub fn rsl_fence_check_with_digest(
        prev: &RslEntry,
        next: &RslEntry,
        expected_prev_digest: &RslDigest,
    ) -> Result<(), RslFenceError> {
        if prev.seq == u64::MAX {
            return Err(RslFenceError::SeqOverflow);
        }
        if prev.seq == 0 || next.seq != prev.seq + 1 {
            return Err(RslFenceError::StaleSequence);
        }
        if next.epoch < prev.epoch {
            return Err(RslFenceError::EpochRollback);
        }
        if !digest_eq(&next.ref_name_hash, &prev.ref_name_hash) {
            return Err(RslFenceError::RefMismatch);
        }
        if !digest_eq(&next.prev_digest, expected_prev_digest) {
            return Err(RslFenceError::DigestMismatch);
        }
        Ok(())
    }

    pub fn rsl_fence_check(prev: &RslEntry, next: &RslEntry) -> Result<RslDigest, RslFenceError> {
        let expected_prev = rsl_entry_digest(prev);
        rsl_fence_check_with_digest(prev, next, &expected_prev)?;
        Ok(rsl_entry_digest(next))
    }

    pub fn rsl_verify_chain(entries: &[RslEntry]) -> Result<RslDigest, RslFenceError> {
        let (first, rest) = entries.split_first().ok_or(RslFenceError::InvalidGenesis)?;
        check_genesis(first)?;
        let mut prev = first;
        let mut digest = rsl_entry_digest(first);
        for next in rest {
            rsl_fence_check_with_digest(prev, next, &digest)?;
            digest = rsl_entry_digest(next);
            prev = next;
        }
        Ok(digest)
    }
}

#[cfg(test)]
#[cfg(not(verus_keep_ghost))]
mod tests {
    use super::*;

    const GOLDEN_RSL_GENESIS_DIGEST_HEX: &str =
        "2143cfe6f34d6df3e6ec71249fbabe04434634a20c0e094b59ea0c4ac85b66c3";
    const GOLDEN_RSL_STEP2_DIGEST_HEX: &str =
        "49f45d0897e44be5c0dd3c5eb09369a04c83fb5315b7e59ac0b9d3b9d757c1e8";

    fn pair() -> (RslEntry, RslEntry) {
        let first = RslEntry {
            seq: 1,
            epoch: 7,
            ref_name_hash: [0x11; 32],
            target_oid: [0x21; 32],
            prev_digest: [0; 32],
        };
        let second = RslEntry {
            seq: 2,
            epoch: 8,
            target_oid: [0x22; 32],
            prev_digest: rsl_entry_digest(&first),
            ..first
        };
        (first, second)
    }

    fn check_hex(digest: RslDigest, expected: &str) {
        assert_eq!(expected.len(), 64);
        for (index, byte) in digest.into_iter().enumerate() {
            let start = 2 * index;
            assert_eq!(
                u8::from_str_radix(&expected[start..start + 2], 16),
                Ok(byte)
            );
        }
    }

    #[test]
    fn golden_chain_and_epoch_plateau() -> Result<(), RslFenceError> {
        let (first, second) = pair();
        check_hex(rsl_verify_chain(&[first])?, GOLDEN_RSL_GENESIS_DIGEST_HEX);
        let digest = rsl_verify_chain(&[first, second])?;
        check_hex(digest, GOLDEN_RSL_STEP2_DIGEST_HEX);
        let third = RslEntry {
            seq: 3,
            prev_digest: digest,
            ..second
        };
        assert_eq!(
            rsl_verify_chain(&[first, second, third])?,
            rsl_entry_digest(&third)
        );
        Ok(())
    }

    #[test]
    fn genesis_is_required() {
        let (first, second) = pair();
        let bad_link = RslEntry {
            prev_digest: [1; 32],
            ..first
        };
        let bad_seq = RslEntry { seq: 2, ..first };
        for chain in [&[][..], &[bad_link], &[bad_seq], &[second]] {
            assert_eq!(rsl_verify_chain(chain), Err(RslFenceError::InvalidGenesis));
        }
    }

    #[test]
    fn rollback_replay_gap_and_overflow() {
        let (first, second) = pair();
        for seq in [0, 1, 3, u64::MAX] {
            let next = RslEntry { seq, ..second };
            assert_eq!(
                rsl_fence_check(&first, &next),
                Err(RslFenceError::StaleSequence)
            );
        }
        for replay in [first, second] {
            assert_eq!(
                rsl_verify_chain(&[first, second, replay]),
                Err(RslFenceError::StaleSequence)
            );
        }
        let zero = RslEntry { seq: 0, ..first };
        let one = RslEntry { prev_digest: rsl_entry_digest(&zero), ..first };
        assert_eq!(rsl_fence_check(&zero, &one), Err(RslFenceError::StaleSequence));
        let penultimate = RslEntry { seq: u64::MAX - 1, ..first };
        let top = RslEntry { seq: u64::MAX, prev_digest: rsl_entry_digest(&penultimate), ..second };
        assert_eq!(rsl_fence_check(&penultimate, &top), Ok(rsl_entry_digest(&top)));
        let last = RslEntry {
            seq: u64::MAX,
            ..first
        };
        assert_eq!(
            rsl_fence_check(&last, &second),
            Err(RslFenceError::SeqOverflow)
        );
    }

    #[test]
    fn epoch_ref_and_digest_are_bound() {
        let (first, second) = pair();
        let old = RslEntry { epoch: 6, ..second };
        assert_eq!(
            rsl_fence_check(&first, &old),
            Err(RslFenceError::EpochRollback)
        );
        let fork = RslEntry {
            ref_name_hash: [7; 32],
            ..second
        };
        assert_eq!(
            rsl_fence_check(&first, &fork),
            Err(RslFenceError::RefMismatch)
        );
        let mut changed = first;
        changed.target_oid[0] ^= 1;
        assert_eq!(
            rsl_verify_chain(&[changed, second]),
            Err(RslFenceError::DigestMismatch)
        );
        for i in 0..32 {
            let mut tampered = second;
            tampered.prev_digest[i] ^= 1;
            assert_eq!(
                rsl_fence_check(&first, &tampered),
                Err(RslFenceError::DigestMismatch)
            );
        }
    }

    #[test]
    fn long_chain_cached_digest_parity() -> Result<(), RslFenceError> {
        let (first, _) = pair();
        let mut chain = vec![first];
        let mut prev_digest = rsl_entry_digest(&first);
        for seq in 2..=64u64 {
            let mut oid = [0u8; 32];
            oid[..8].copy_from_slice(&seq.to_be_bytes());
            let entry = RslEntry { seq, epoch: 7 + seq / 8, target_oid: oid, prev_digest, ..first };
            prev_digest = rsl_fence_check(&chain[chain.len() - 1], &entry)?;
            chain.push(entry);
        }
        assert_eq!(rsl_verify_chain(&chain)?, prev_digest);
        chain[32].target_oid[0] ^= 1;
        assert_eq!(rsl_verify_chain(&chain), Err(RslFenceError::DigestMismatch));
        Ok(())
    }
}
