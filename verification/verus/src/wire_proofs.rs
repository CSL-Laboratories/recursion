//! PV-03 and PV-08. CSLRING2 records and CSLIPC01 admission bounds.
use vstd::prelude::*;

verus! {

pub spec const MAX_FRAME_BYTES: nat = 1_048_576;
pub spec const MAX_SLOTS: nat = 8;
pub spec const HEADER_LEN: nat = 32;
pub spec const TAG_LEN: nat = 32;
pub spec const REC_ALIGN: nat = 64;

// Reflected Castagnoli recurrence, least significant bit first.
pub open spec fn crc32c_bits(seed: u32, n: nat) -> u32
    decreases n,
{
    if n == 0 {
        seed
    } else {
        let c = crc32c_bits(seed, (n - 1) as nat);
        (c >> 1) ^ (if (c & 1u32) == 0 { 0u32 } else { 0x82f6_3b78u32 })
    }
}

pub open spec fn crc32c_byte_step(c: u32, byte: u8) -> u32 {
    crc32c_bits(c ^ (byte as u32), 8)
}

pub open spec fn crc32c_update(seed: u32, bytes: Seq<u8>) -> u32
    decreases bytes.len(),
{
    if bytes.len() == 0 {
        seed
    } else {
        crc32c_byte_step(crc32c_update(seed, bytes.drop_last()), bytes.last())
    }
}

#[verifier::opaque]
pub open spec fn crc32c_spec(bytes: Seq<u8>) -> u32 {
    !crc32c_update(u32::MAX, bytes)
}

// LevelDB mask: rotate_right(15).wrapping_add(0xa282_ead8).
pub open spec fn mask_crc32c_spec(c: u32) -> u32 {
    let rotated = (c >> 15) | (c << 17);
    ((rotated as nat + 0xa282_ead8) % 0x1_0000_0000) as u32
}

#[verifier::rlimit(30)]
pub exec fn exec_crc32c_byte(c: u32, byte: u8) -> (out: u32)
    ensures out == crc32c_byte_step(c, byte),
{
    let seed = c ^ (byte as u32);
    let mut word = seed;
    let mut bit = 0u32;
    while bit < 8
        invariant
            bit <= 8,
            word == crc32c_bits(seed, bit as nat),
        decreases 8 - bit,
    {
        word = (word >> 1) ^ (if (word & 1) == 0 { 0 } else { 0x82f6_3b78 });
        bit += 1;
    }
    word
}

#[verifier::rlimit(30)]
pub exec fn exec_crc32c(data: &[u8]) -> (res: u32)
    ensures res == crc32c_spec(data@),
{
    let mut i = 0usize;
    let mut c = u32::MAX;
    while i < data.len()
        invariant
            i <= data.len(),
            c == crc32c_update(u32::MAX, data@.subrange(0, i as int)),
        decreases data.len() - i,
    {
        let byte = data[i];
        c = exec_crc32c_byte(c, byte);
        proof {
            let next = data@.subrange(0, i as int + 1);
            assert(next.drop_last() =~= data@.subrange(0, i as int));
            assert(next.last() == byte);
            assert(c == crc32c_update(u32::MAX, next));
        }
        i += 1;
    }
    proof {
        reveal(crc32c_spec);
        assert(data@.subrange(0, i as int) =~= data@);
        assert((!c) == crc32c_spec(data@));
    }
    !c
}

#[verifier::rlimit(30)]
pub exec fn exec_mask_crc32c(c: u32) -> (res: u32)
    ensures res == mask_crc32c_spec(c),
{
    let rotated = (c >> 15) | (c << 17);
    let sum = rotated as u64 + 0xa282_ead8u64;
    (sum % 0x1_0000_0000u64) as u32
}

// Prove both endian inverses. Arbitrary input bytes need the reverse law too.
pub open spec fn u16_to_le_bytes(x: u16) -> Seq<u8> {
    seq![x as u8, (x >> 8) as u8]
}

pub open spec fn le_bytes_to_u16(b: Seq<u8>) -> u16
    recommends b.len() == 2,
{
    (b[0] as u16) | ((b[1] as u16) << 8)
}

#[verifier::rlimit(20)]
pub proof fn lemma_u16_roundtrip(x: u16, b: Seq<u8>)
    requires b.len() == 2,
    ensures
        u16_to_le_bytes(x).len() == 2,
        le_bytes_to_u16(u16_to_le_bytes(x)) == x,
        u16_to_le_bytes(le_bytes_to_u16(b)) =~= b,
{
    assert(((x as u8) as u16) | ((((x >> 8) as u8) as u16) << 8) == x) by (bit_vector);
    let lo = b[0];
    let hi = b[1];
    let y = le_bytes_to_u16(b);
    assert(y as u8 == lo && (y >> 8) as u8 == hi) by (bit_vector)
        requires y == (lo as u16) | ((hi as u16) << 8);
    assert(b =~= seq![lo, hi]);
}

pub open spec fn u32_to_le_bytes(x: u32) -> Seq<u8> {
    seq![x as u8, (x >> 8) as u8, (x >> 16) as u8, (x >> 24) as u8]
}

pub open spec fn le_bytes_to_u32(b: Seq<u8>) -> u32
    recommends b.len() == 4,
{
    (b[0] as u32) | ((b[1] as u32) << 8) | ((b[2] as u32) << 16) | ((b[3] as u32) << 24)
}

#[verifier::rlimit(20)]
pub proof fn lemma_u32_roundtrip(x: u32)
    ensures
        u32_to_le_bytes(x).len() == 4,
        le_bytes_to_u32(u32_to_le_bytes(x)) == x,
{
    assert(
        ((x as u8) as u32) | ((((x >> 8) as u8) as u32) << 8)
        | ((((x >> 16) as u8) as u32) << 16) | ((((x >> 24) as u8) as u32) << 24) == x
    ) by (bit_vector);
}

#[verifier::rlimit(20)]
pub proof fn lemma_u32_bytes_roundtrip(b: Seq<u8>)
    requires b.len() == 4,
    ensures u32_to_le_bytes(le_bytes_to_u32(b)) =~= b,
{
    let a0 = b[0];
    let a1 = b[1];
    let a2 = b[2];
    let a3 = b[3];
    let x = le_bytes_to_u32(b);
    assert(x == (a0 as u32) | ((a1 as u32) << 8) | ((a2 as u32) << 16) | ((a3 as u32) << 24));
    assert(x as u8 == a0 && (x >> 8) as u8 == a1
        && (x >> 16) as u8 == a2 && (x >> 24) as u8 == a3) by (bit_vector)
        requires x == (a0 as u32) | ((a1 as u32) << 8) | ((a2 as u32) << 16) | ((a3 as u32) << 24);
    assert(b =~= seq![a0, a1, a2, a3]);
}

pub open spec fn u64_to_le_bytes(x: u64) -> Seq<u8> {
    u32_to_le_bytes(x as u32) + u32_to_le_bytes((x >> 32) as u32)
}

pub open spec fn le_bytes_to_u64(b: Seq<u8>) -> u64
    recommends b.len() == 8,
{
    (le_bytes_to_u32(b.subrange(0, 4)) as u64)
        | ((le_bytes_to_u32(b.subrange(4, 8)) as u64) << 32)
}

#[verifier::rlimit(20)]
pub proof fn lemma_u64_roundtrip(x: u64)
    ensures
        u64_to_le_bytes(x).len() == 8,
        le_bytes_to_u64(u64_to_le_bytes(x)) == x,
{
    let bytes = u64_to_le_bytes(x);
    let lo = x as u32;
    let hi = (x >> 32) as u32;
    lemma_u32_roundtrip(lo);
    lemma_u32_roundtrip(hi);
    assert(bytes.subrange(0, 4) =~= u32_to_le_bytes(lo));
    assert(bytes.subrange(4, 8) =~= u32_to_le_bytes(hi));
    assert(((x as u32) as u64) | ((((x >> 32) as u32) as u64) << 32) == x) by (bit_vector);
}

#[verifier::rlimit(20)]
pub proof fn lemma_u64_bytes_roundtrip(b: Seq<u8>)
    requires b.len() == 8,
    ensures u64_to_le_bytes(le_bytes_to_u64(b)) =~= b,
{
    let left = b.subrange(0, 4);
    let right = b.subrange(4, 8);
    lemma_u32_bytes_roundtrip(left);
    lemma_u32_bytes_roundtrip(right);
    let lo = le_bytes_to_u32(left);
    let hi = le_bytes_to_u32(right);
    let x = le_bytes_to_u64(b);
    assert(x as u32 == lo && (x >> 32) as u32 == hi) by (bit_vector)
        requires x == (lo as u64) | ((hi as u64) << 32);
    assert(left + right =~= b);
}

// The control block carries the magic. Each record begins with a length.
pub struct RecordHeader {
    pub payload_len: u32,
    pub kind: u16,
    pub flags: u16,
    pub seq: u64,
    pub epoch: u64,
    pub crc: u32,
    pub reserved: u32,
}

pub struct Record {
    pub header: RecordHeader,
    // Payload followed by exactly one 32-byte tag when flags == 1.
    pub body: Seq<u8>,
}

#[verifier::opaque]
pub open spec fn prefix_24(h: RecordHeader) -> Seq<u8> {
    u32_to_le_bytes(h.payload_len) + u16_to_le_bytes(h.kind) + u16_to_le_bytes(h.flags)
        + u64_to_le_bytes(h.seq) + u64_to_le_bytes(h.epoch)
}

pub open spec fn encode_header(h: RecordHeader) -> Seq<u8> {
    prefix_24(h) + u32_to_le_bytes(h.crc) + u32_to_le_bytes(h.reserved)
}

#[verifier::opaque]
pub open spec fn read_fields(b: Seq<u8>) -> RecordHeader
    recommends b.len() >= HEADER_LEN,
{
    RecordHeader {
        payload_len: le_bytes_to_u32(b.subrange(0, 4)),
        kind: le_bytes_to_u16(b.subrange(4, 6)),
        flags: le_bytes_to_u16(b.subrange(6, 8)),
        seq: le_bytes_to_u64(b.subrange(8, 16)),
        epoch: le_bytes_to_u64(b.subrange(16, 24)),
        crc: le_bytes_to_u32(b.subrange(24, 28)),
        reserved: le_bytes_to_u32(b.subrange(28, 32)),
    }
}

pub open spec fn body_end(h: RecordHeader) -> nat {
    HEADER_LEN + h.payload_len as nat + (if h.flags == 1 { TAG_LEN } else { 0 })
}

pub open spec fn slack(h: RecordHeader) -> nat {
    ((REC_ALIGN - body_end(h) % REC_ALIGN) as nat) % REC_ALIGN
}

pub open spec fn padding(h: RecordHeader) -> Seq<u8> {
    Seq::new(slack(h), |i: int| 0u8)
}

pub open spec fn geometry(h: RecordHeader) -> bool {
    h.payload_len <= MAX_FRAME_BYTES && (h.kind == 1 || h.kind == 2 || h.kind == 0xffff)
        && h.flags <= 1 && h.seq != u64::MAX && h.epoch != 0
        && (h.kind != 0xffff || slack(h) == 0)
}

pub open spec fn record_checksum_spec(h: RecordHeader, body: Seq<u8>) -> u32 {
    mask_crc32c_spec(crc32c_spec(prefix_24(h) + body))
}

pub open spec fn verify_seal(r: Record, xm: u64, vc: u64) -> bool {
    let h = r.header;
    geometry(h) && HEADER_LEN + r.body.len() == body_end(h)
        && h.epoch == xm && h.seq == vc && h.crc == record_checksum_spec(h, r.body)
}

pub open spec fn with_crc(r: Record, crc: u32) -> Record {
    Record { header: RecordHeader { crc, ..r.header }, ..r }
}

// PV-03. Uniqueness concerns the accepted stamp and stored checksum for
// a fixed prefix and body. Distinct messages may share a checksum.
#[verifier::rlimit(20)]
pub proof fn lemma_verify_seal_binding(r: Record, xm: u64, vc: u64)
    ensures
        verify_seal(r, xm, vc) ==> r.header.epoch == xm && r.header.seq == vc
            && r.header.payload_len <= MAX_FRAME_BYTES
            && r.body.len() == r.header.payload_len + (if r.header.flags == 1 { TAG_LEN } else { 0 })
            && r.header.crc == mask_crc32c_spec(crc32c_spec(prefix_24(r.header) + r.body)),
        verify_seal(r, xm, vc) ==> (forall|other_xm: u64, other_vc: u64|
            #[trigger] verify_seal(r, other_xm, other_vc) <==> other_xm == xm && other_vc == vc),
        verify_seal(r, xm, vc) ==> (forall|c: u32| #[trigger] verify_seal(with_crc(r, c), xm, vc)
            <==> c == r.header.crc),
{
    if verify_seal(r, xm, vc) {
        assert forall|c: u32| #[trigger] verify_seal(with_crc(r, c), xm, vc)
            <==> c == r.header.crc by {
            reveal(prefix_24);
            assert(prefix_24(with_crc(r, c).header) == prefix_24(r.header));
        }
    }
}

#[verifier::rlimit(20)]
pub proof fn lemma_seal_rejects_mismatch(r: Record, xm: u64, vc: u64, bad_crc: u32)
    requires verify_seal(r, xm, vc), bad_crc != r.header.crc,
    ensures
        !verify_seal(with_crc(r, bad_crc), xm, vc),
        bad_crc != record_checksum_spec(r.header, r.body),
        forall|x: u64, v: u64| x != xm || v != vc ==> !(#[trigger] verify_seal(r, x, v)),
{
    lemma_verify_seal_binding(r, xm, vc);
}

// PV-08. IPC capacity and slots belong to a separate 40-byte control header.
pub struct IpcHeader {
    pub epoch: u64,
    pub write: u64,
    pub read: u64,
    pub slots: u32,
    pub cap: u32,
}

pub open spec fn ipc_magic() -> Seq<u8> {
    seq![0x43u8, 0x53u8, 0x4cu8, 0x49u8, 0x50u8, 0x43u8, 0x30u8, 0x31u8]
}

pub open spec fn decode_header(b: Seq<u8>) -> Option<IpcHeader> {
    if b.len() < 40 || b.subrange(0, 8) != ipc_magic() {
        None
    } else {
        let h = IpcHeader {
            epoch: le_bytes_to_u64(b.subrange(8, 16)),
            write: le_bytes_to_u64(b.subrange(16, 24)),
            read: le_bytes_to_u64(b.subrange(24, 32)),
            slots: le_bytes_to_u32(b.subrange(32, 36)),
            cap: le_bytes_to_u32(b.subrange(36, 40)),
        };
        if h.epoch != 0 && 1 <= h.slots <= MAX_SLOTS && 1 <= h.cap <= MAX_FRAME_BYTES
            && h.read <= h.write && h.write - h.read <= h.slots {
            Some(h)
        } else {
            None
        }
    }
}

pub open spec fn wf(r: Record) -> bool {
    r.header.reserved == 0 && verify_seal(r, r.header.epoch, r.header.seq)
}

pub open spec fn serialize_record(r: Record) -> Seq<u8> {
    encode_header(r.header) + r.body + padding(r.header)
}

pub open spec fn parse_record(b: Seq<u8>) -> Option<(Record, nat)> {
    if b.len() < HEADER_LEN {
        None
    } else {
        let h = read_fields(b);
        let end = body_end(h);
        let used = end + slack(h);
        if !geometry(h) || used > b.len() || h.reserved != 0
            || b.subrange(end as int, used as int) != padding(h) {
            None
        } else {
            let r = Record { header: h, body: b.subrange(HEADER_LEN as int, end as int) };
            if verify_seal(r, h.epoch, h.seq) { Some((r, used)) } else { None }
        }
    }
}

// The parser copies just the payload after checking the borrowed frame.
pub open spec fn alloc_bytes(b: Seq<u8>) -> nat {
    match parse_record(b) {
        Some((r, _)) => r.header.payload_len as nat,
        None => 0,
    }
}

#[verifier::rlimit(20)]
pub proof fn lemma_decode_header_bounds(b: Seq<u8>)
    ensures
        match decode_header(b) {
            None => true,
            Some(h) => b.len() >= 40 && 1 <= h.slots <= MAX_SLOTS
                && 1 <= h.cap <= MAX_FRAME_BYTES && h.epoch != 0
                && h.read <= h.write && h.write - h.read <= h.slots,
        },
        alloc_bytes(b) <= MAX_FRAME_BYTES,
        b.len() < HEADER_LEN ==> parse_record(b) == None && alloc_bytes(b) == 0,
        b.len() >= HEADER_LEN && (read_fields(b).payload_len > MAX_FRAME_BYTES
            || body_end(read_fields(b)) + slack(read_fields(b)) > b.len())
            ==> parse_record(b) == None && alloc_bytes(b) == 0,
        alloc_bytes(b) > 0 ==> HEADER_LEN + alloc_bytes(b) <= b.len(),
{
    if let Some((r, used)) = parse_record(b) {
        assert(geometry(r.header));
        assert(HEADER_LEN + r.header.payload_len <= used <= b.len());
    }
}

#[verifier::rlimit(20)]
pub proof fn lemma_read_encoded_header(h: RecordHeader, suffix: Seq<u8>)
    ensures
        prefix_24(h).len() == 24,
        encode_header(h).len() == HEADER_LEN,
        read_fields(encode_header(h) + suffix) == h,
        (encode_header(h) + suffix).subrange(0, 24) =~= prefix_24(h),
{
    reveal(prefix_24);
    reveal(read_fields);
    lemma_u32_roundtrip(h.payload_len);
    lemma_u16_roundtrip(h.kind, u16_to_le_bytes(h.kind));
    lemma_u16_roundtrip(h.flags, u16_to_le_bytes(h.flags));
    lemma_u64_roundtrip(h.seq);
    lemma_u64_roundtrip(h.epoch);
    lemma_u32_roundtrip(h.crc);
    lemma_u32_roundtrip(h.reserved);
    let b = encode_header(h) + suffix;
    assert(b.subrange(0, 4) =~= u32_to_le_bytes(h.payload_len));
    assert(b.subrange(4, 6) =~= u16_to_le_bytes(h.kind));
    assert(b.subrange(6, 8) =~= u16_to_le_bytes(h.flags));
    assert(b.subrange(8, 16) =~= u64_to_le_bytes(h.seq));
    assert(b.subrange(16, 24) =~= u64_to_le_bytes(h.epoch));
    assert(b.subrange(24, 28) =~= u32_to_le_bytes(h.crc));
    assert(b.subrange(28, 32) =~= u32_to_le_bytes(h.reserved));
    assert(b.subrange(0, 24) =~= prefix_24(h));
}

#[verifier::rlimit(20)]
pub proof fn lemma_reencode_fields(b: Seq<u8>)
    requires b.len() >= HEADER_LEN,
    ensures
        prefix_24(read_fields(b)) =~= b.subrange(0, 24),
        encode_header(read_fields(b)) =~= b.subrange(0, HEADER_LEN as int),
{
    reveal(prefix_24);
    reveal(read_fields);
    lemma_u32_bytes_roundtrip(b.subrange(0, 4));
    lemma_u16_roundtrip(1, b.subrange(4, 6));
    lemma_u16_roundtrip(0, b.subrange(6, 8));
    lemma_u64_bytes_roundtrip(b.subrange(8, 16));
    lemma_u64_bytes_roundtrip(b.subrange(16, 24));
    lemma_u32_bytes_roundtrip(b.subrange(24, 28));
    lemma_u32_bytes_roundtrip(b.subrange(28, 32));
    let p = prefix_24(read_fields(b));
    assert(p.len() == 24);
    assert forall|i: int| 0 <= i < 24 implies #[trigger] p[i] == b[i] by {
        if i < 4 {
            assert(p[i] == b.subrange(0, 4)[i]);
        } else if i < 6 {
            assert(p[i] == b.subrange(4, 6)[i - 4]);
        } else if i < 8 {
            assert(p[i] == b.subrange(6, 8)[i - 6]);
        } else if i < 16 {
            assert(p[i] == b.subrange(8, 16)[i - 8]);
        } else {
            assert(p[i] == b.subrange(16, 24)[i - 16]);
        }
    }
    assert(p =~= b.subrange(0, 24));
    assert(encode_header(read_fields(b)) =~= b.subrange(0, 32));
}

#[verifier::rlimit(20)]
pub proof fn lemma_parse_sound(b: Seq<u8>)
    ensures
        match parse_record(b) {
            None => alloc_bytes(b) == 0,
            Some((r, used)) => used <= b.len() && wf(r)
                && serialize_record(r) =~= b.subrange(0, used as int)
                && used == body_end(r.header) + slack(r.header)
                && r.header.crc == mask_crc32c_spec(crc32c_spec(b.subrange(0, 24) + r.body))
                && alloc_bytes(b) == r.header.payload_len && alloc_bytes(b) <= MAX_FRAME_BYTES,
        },
{
    lemma_decode_header_bounds(b);
    if let Some((r, used)) = parse_record(b) {
        let h = r.header;
        let end = body_end(h);
        assert(h == read_fields(b) && HEADER_LEN <= end <= used <= b.len());
        lemma_reencode_fields(b);
        assert(wf(r));
        assert(r.body =~= b.subrange(HEADER_LEN as int, end as int));
        assert(encode_header(h) + r.body =~= b.subrange(0, end as int));
        assert(padding(h) =~= b.subrange(end as int, used as int));
        assert(serialize_record(r) =~= b.subrange(0, used as int));
    }
}

// A suffix may contain later records. Consume exactly one aligned frame.
#[verifier::rlimit(20)]
pub proof fn lemma_parse_prefix(r: Record, suffix: Seq<u8>)
    requires wf(r),
    ensures
        parse_record(serialize_record(r) + suffix) == Some((r, serialize_record(r).len())),
        serialize_record(r).len() == body_end(r.header) + slack(r.header),
{
    let h = r.header;
    let end = body_end(h);
    let used = end + slack(h);
    let b = serialize_record(r) + suffix;
    lemma_read_encoded_header(h, r.body + padding(h) + suffix);
    assert(b =~= encode_header(h) + (r.body + padding(h) + suffix));
    assert(read_fields(b) == h);
    assert(HEADER_LEN + r.body.len() == end);
    assert(padding(h).len() == slack(h));
    assert(used <= b.len());
    assert(b.subrange(HEADER_LEN as int, end as int) =~= r.body);
    assert(b.subrange(end as int, used as int) =~= padding(h));
    assert(verify_seal(r, h.epoch, h.seq));
}

#[verifier::rlimit(20)]
pub proof fn lemma_parse_complete(r: Record)
    ensures
        wf(r) ==> parse_record(serialize_record(r)) == Some((r, serialize_record(r).len())),
{
    if wf(r) {
        lemma_parse_prefix(r, Seq::empty());
        assert(serialize_record(r) + Seq::<u8>::empty() =~= serialize_record(r));
    }
}

pub open spec fn example_record() -> Record {
    let body = seq![0x01u8, 0x80u8, 0xffu8];
    let h = RecordHeader { payload_len: 3, kind: 2, flags: 0, seq: 9, epoch: 2, crc: 0, reserved: 0 };
    Record { header: RecordHeader { crc: record_checksum_spec(h, body), ..h }, body }
}

#[verifier::rlimit(20)]
pub proof fn witness_wire_bounds()
    ensures
        wf(example_record()),
        verify_seal(example_record(), 2, 9),
        parse_record(serialize_record(example_record())) == Some((example_record(), 64nat)),
        alloc_bytes(serialize_record(example_record())) == 3,
{
    // Exhibit a nonempty IPC queue at both inclusive limits.
    let ipc = ipc_magic() + u64_to_le_bytes(1) + u64_to_le_bytes(8) + u64_to_le_bytes(0)
        + u32_to_le_bytes(8) + u32_to_le_bytes(1_048_576);
    assert(decode_header(ipc) == Some(IpcHeader {
        epoch: 1, write: 8, read: 0, slots: 8, cap: 1_048_576,
    })) by {
        lemma_u64_roundtrip(1);
        lemma_u64_roundtrip(8);
        lemma_u64_roundtrip(0);
        lemma_u32_roundtrip(8);
        lemma_u32_roundtrip(1_048_576);
        assert(ipc.subrange(0, 8) =~= ipc_magic());
        assert(ipc.subrange(8, 16) =~= u64_to_le_bytes(1));
        assert(ipc.subrange(16, 24) =~= u64_to_le_bytes(8));
        assert(ipc.subrange(24, 32) =~= u64_to_le_bytes(0));
        assert(ipc.subrange(32, 36) =~= u32_to_le_bytes(8));
        assert(ipc.subrange(36, 40) =~= u32_to_le_bytes(1_048_576));
    }
    lemma_decode_header_bounds(ipc);

    let r = example_record();
    let h = r.header;
    let b = serialize_record(r);
    assert(verify_seal(r, 2, 9)) by {
        reveal(prefix_24);
        assert(prefix_24(h) == prefix_24(RecordHeader { crc: 0, ..h }));
    }
    assert(wf(r));
    lemma_verify_seal_binding(r, 2, 9);
    let other = if h.crc == 0 { 1u32 } else { 0u32 };
    lemma_seal_rejects_mismatch(r, 2, 9, other);
    assert(!verify_seal(r, 3, 9) && !verify_seal(r, 2, 10));
    lemma_u16_roundtrip(2, seq![2u8, 0u8]);
    lemma_u32_bytes_roundtrip(seq![3u8, 0u8, 0u8, 0u8]);
    lemma_u64_bytes_roundtrip(u64_to_le_bytes(9));
    lemma_read_encoded_header(h, r.body);
    assert(body_end(h) == 35 && slack(h) == 29 && b.len() == 64);
    lemma_reencode_fields(b);
    lemma_decode_header_bounds(b);
    lemma_parse_complete(r);
    lemma_parse_prefix(r, seq![4u8, 5u8]);
    lemma_parse_sound(b);
    assert(alloc_bytes(b) == 3);

    let short = encode_header(h) + r.body;
    lemma_decode_header_bounds(short);
    assert(parse_record(short) == None && alloc_bytes(short) == 0);
    let huge = RecordHeader { payload_len: 1_048_577, ..h };
    lemma_read_encoded_header(huge, r.body);
    lemma_decode_header_bounds(encode_header(huge) + r.body);
    assert(parse_record(encode_header(huge) + r.body) == None);
    let bad = with_crc(r, other);
    lemma_read_encoded_header(bad.header, bad.body + padding(bad.header));
    assert(serialize_record(bad) =~= encode_header(bad.header) + (bad.body + padding(bad.header)));
    assert(serialize_record(bad).subrange(32, 35) =~= bad.body);
    assert(parse_record(serialize_record(bad)) == None);
}

} // verus!

#[test]
fn refine_pv03_crc32c_and_verify_seal() {
    use csl_ring_verus::wire_bounds::{
        crc32c, mask_crc32c, parse_record, serialize_record, verify_seal, WireHeader, WireRecord,
    };
    assert_eq!(exec_crc32c(b"123456789"), 0xe306_9283);
    assert_eq!(exec_crc32c(b"123456789"), crc32c(b"123456789"));
    assert_eq!(exec_crc32c(b""), 0);
    for c in [0, 1, 0xe306_9283, u32::MAX] {
        assert_eq!(exec_mask_crc32c(c), mask_crc32c(c));
    }
    let seq = 0x0102_0304_0506_0708u64;
    let epoch = 0x8877_6655_4433_2211u64;
    for tag in [None, Some([0x5a; 32])] {
        let record = WireRecord { kind: 2, seq, epoch, payload: b"csl".to_vec(), tag };
        let bytes = serialize_record(&record).unwrap();
        let end = 32 + record.payload.len() + if tag.is_some() { 32 } else { 0 };
        assert_eq!(bytes.len(), if tag.is_some() { 128 } else { 64 });
        let mut prefix = [0u8; 24];
        prefix[0..4].copy_from_slice(&3u32.to_le_bytes());
        prefix[4..6].copy_from_slice(&2u16.to_le_bytes());
        prefix[6..8].copy_from_slice(&u16::from(tag.is_some()).to_le_bytes());
        prefix[8..16].copy_from_slice(&seq.to_le_bytes());
        prefix[16..24].copy_from_slice(&epoch.to_le_bytes());
        assert_eq!(&bytes[..24], &prefix);
        let body = &bytes[32..end];
        assert_eq!(&body[..3], b"csl");
        if let Some(t) = tag {
            assert_eq!(&body[3..], &t);
        }
        let covered = [&prefix[..], body].concat();
        let crc = exec_mask_crc32c(exec_crc32c(&covered));
        assert_eq!(crc, mask_crc32c(crc32c(&covered)));
        assert_eq!(&bytes[24..28], &crc.to_le_bytes());
        assert_eq!(&bytes[28..32], &[0; 4]);
        assert!(bytes[end..].iter().all(|&v| v == 0));
        assert_eq!(parse_record(&bytes).unwrap(), (record, bytes.len()));

        let hdr = WireHeader::Record { prefix, crc };
        assert!(verify_seal(&hdr, body, epoch, seq));
        assert!(!verify_seal(&hdr, body, epoch, seq + 1));
        assert!(!verify_seal(&hdr, body, epoch + 1, seq));
        // Match the changed stamp to isolate checksum coverage from equality.
        for (offset, xm, vc) in [(8, epoch, seq ^ 1), (16, epoch ^ 1, seq), (4, epoch, seq)] {
            let mut changed = prefix;
            changed[offset] ^= if offset == 4 { 3 } else { 1 };
            let bad = WireHeader::Record { prefix: changed, crc };
            assert!(!verify_seal(&bad, body, xm, vc));
        }
        let mut shorter = prefix;
        shorter[0] = 2;
        let bad = WireHeader::Record { prefix: shorter, crc };
        assert!(!verify_seal(&bad, body, epoch, seq));
        assert!(!verify_seal(&bad, &body[1..], epoch, seq));
        for offset in [0, body.len() - 1] {
            let mut changed = body.to_vec();
            changed[offset] ^= 1;
            assert!(!verify_seal(&hdr, &changed, epoch, seq));
        }
        for offset in [24, 28, end] {
            let mut changed = bytes.clone();
            changed[offset] ^= 1;
            assert!(parse_record(&changed).is_err());
        }
    }
}

#[test]
fn refine_pv08_decode_header_and_parse_bounds() {
    use csl_ring_verus::wire_bounds::{
        decode_header, parse_record, serialize_record, WireError, WireHeader, WireRecord,
        MAX_FRAME_BYTES, MAX_SLOTS,
    };
    assert_eq!((MAX_SLOTS, MAX_FRAME_BYTES), (8, 1_048_576));
    let mut ring = [0u8; 256];
    ring[..8].copy_from_slice(b"CSLRING2");
    for (off, word) in [(8, 2u32), (12, 256), (16, 6), (20, 64)] {
        ring[off..off + 4].copy_from_slice(&word.to_le_bytes());
    }
    let capacity = csl_ring_verus::ring_state::MIN_CAPACITY;
    for (off, wide) in [(24, 4096u64), (32, capacity), (40, 17), (48, 1), (80, 1), (144, 1)] {
        ring[off..off + 8].copy_from_slice(&wide.to_le_bytes());
    }
    let crc = exec_mask_crc32c(exec_crc32c(&ring[..56]));
    ring[56..60].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(decode_header(&ring), Ok(WireHeader::Ring {
        capacity, ring_id: 17, epoch_base: 1, flags: 6,
    }));
    ring[40] ^= 1;
    assert_eq!(decode_header(&ring), Err(WireError::Crc));

    let mut ipc = [0u8; 40];
    ipc[..8].copy_from_slice(b"CSLIPC01");
    ipc[8..16].copy_from_slice(&1u64.to_le_bytes());
    ipc[16..24].copy_from_slice(&8u64.to_le_bytes());
    let max = MAX_FRAME_BYTES as u32;
    ipc[32..36].copy_from_slice(&MAX_SLOTS.to_le_bytes());
    ipc[36..40].copy_from_slice(&max.to_le_bytes());
    assert_eq!(decode_header(&ipc), Ok(WireHeader::Ipc {
        epoch: 1, write: 8, read: 0, slots: MAX_SLOTS, cap: max,
    }));
    for (slots, cap) in [(MAX_SLOTS + 1, max), (MAX_SLOTS, max + 1), (0, max), (8, 0), (7, max)] {
        ipc[32..36].copy_from_slice(&slots.to_le_bytes());
        ipc[36..40].copy_from_slice(&cap.to_le_bytes());
        assert_eq!(decode_header(&ipc), Err(WireError::Bounds));
    }
    let mut lease = [0u8; 64];
    lease[..8].copy_from_slice(b"CSLLEAS1");
    lease[8..16].copy_from_slice(&2u64.to_le_bytes());
    lease[16..20].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(decode_header(&lease), Ok(WireHeader::Lease {
        stopped_epoch: 2, attached: 1, flags: 0,
    }));
    lease[20] = 4;
    assert_eq!(decode_header(&lease), Err(WireError::Invalid));

    let mut pad = WireRecord { kind: 0xffff, seq: 1, epoch: 1, payload: vec![0; 32], tag: None };
    let aligned = serialize_record(&pad).unwrap();
    assert_eq!(parse_record(&aligned).unwrap(), (pad.clone(), 64));
    assert_eq!(pad.payload.pop(), Some(0));
    assert_eq!(serialize_record(&pad), Err(WireError::Invalid));
    for (start, end, value) in [(4, 6, 0), (6, 8, 2), (8, 16, 0xff), (16, 24, 0)] {
        let mut invalid = aligned.clone();
        invalid[start..end].fill(value);
        assert_eq!(parse_record(&invalid), Err(WireError::Invalid));
    }

    // Only the prefix is present. Bounds must win over a missing body.
    let mut prefix = [0u8; 24];
    prefix[4] = 1;
    prefix[16] = 1;
    for size in [max + 1, u32::MAX] {
        prefix[..4].copy_from_slice(&size.to_le_bytes());
        assert_eq!(parse_record(&prefix), Err(WireError::Bounds));
    }
    let record = WireRecord {
        kind: 1, seq: 0, epoch: 1, payload: vec![7; MAX_FRAME_BYTES], tag: None,
    };
    let mut frame = serialize_record(&record).unwrap();
    assert_eq!(parse_record(&frame).unwrap(), (record, MAX_FRAME_BYTES + 64));
    // Alignment slack lets a one-byte oversize declaration fit the same frame.
    frame[..4].copy_from_slice(&(max + 1).to_le_bytes());
    assert_eq!(parse_record(&frame), Err(WireError::Bounds));
}
