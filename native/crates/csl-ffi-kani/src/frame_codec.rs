//! Decode immutable snapshots. CRC checks detect damage. Authenticate tagged
//! records with the session key before handing their payload to a consumer.

use crate::shm_view::{u32_at, u64_at, word};
use crate::{
    table, update, CTRL_LEN, DATA_OFF, IPC_HEADER_LEN, IPC_MAGIC, LEASE_LINE, LEASE_MAGIC,
    MAX_FRAME_BYTES, MAX_SLOTS, RECORD_LEN, REC_ALIGN, RING_MAGIC, SLOT_HEADER_LEN, TAG_LEN,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CodecError {
    Short,
    Corrupt,
    Header,
    Flags,
    Kind,
    Bounds,
    Stale,
    Crc,
}

impl CodecError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Corrupt => "E_RING_FRAME_CORRUPT",
            Self::Short => "E_SHM_SIZE",
            Self::Header => "E_SHM_BAD_HEADER",
            Self::Flags => "E_RING_BAD_FLAGS",
            Self::Kind => "E_RING_BAD_KIND",
            Self::Bounds => "E_RING_OVERSIZE",
            Self::Stale => "E_RING_STALE_EPOCH",
            Self::Crc => "E_RING_CRC",
        }
    }
}

const CASTAGNOLI: [u32; 256] = table(0x82f6_3b78);
const IEEE: [u32; 256] = table(0xedb8_8320);

pub fn crc32_ieee(data: &[u8]) -> u32 {
    !update(data, u32::MAX, &IEEE)
}

pub fn crc32c_pure(data: &[u8]) -> u32 {
    !update(data, u32::MAX, &CASTAGNOLI)
}

pub fn mask_crc32c(crc: u32) -> u32 {
    crc.rotate_right(15).wrapping_add(0xa282_ead8)
}

pub fn unmask_crc32c(masked: u32) -> u32 {
    masked.wrapping_sub(0xa282_ead8).rotate_left(15)
}

pub fn crc32c_masked_pure(data: &[u8]) -> u32 {
    mask_crc32c(crc32c_pure(data))
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct RingControl {
    pub flags: u32,
    pub data_len: u64,
    pub ring_id: u64,
    pub epoch_base: u64,
    // cursor, sequence, epoch, heartbeat
    pub producer: [u64; 4],
    pub consumer: [u64; 4],
    pub retire_epoch: u64,
    pub pins_live: u32,
    pub pins_prev: u32,
    pub run_state: u64,
}

impl RingControl {
    pub fn validate(&self) -> Result<(), CodecError> {
        if !matches!(self.flags, 6 | 7) {
            return Err(CodecError::Flags);
        }
        let [head, _, prod, _] = self.producer;
        let [tail, _, cons, _] = self.consumer;
        if !self.data_len.is_power_of_two()
            || !(1 << 22..=1 << 28).contains(&self.data_len)
            || self.epoch_base == 0
            || prod < self.epoch_base
            || cons < self.epoch_base
            || self.run_state > 2
            || head > 1 << 63
            || tail > head
            || head - tail > self.data_len
            || (head | tail) & 63 != 0
        {
            return Err(CodecError::Header);
        }
        Ok(())
    }

    pub fn decode(buf: &[u8]) -> Result<Self, CodecError> {
        let b = buf.get(..CTRL_LEN).ok_or(CodecError::Short)?;
        if !b.starts_with(RING_MAGIC)
            || u32_at(b, 8) != 2
            || u32_at(b, 12) != CTRL_LEN as u32
            || u32_at(b, 20) != REC_ALIGN as u32
            || u64_at(b, 24) != DATA_OFF as u64
            || u32_at(b, 60) != 0
            || b[96..128] != [0; 32]
            || b[160..192] != [0; 32]
            || b[216..] != [0; 40]
        {
            return Err(CodecError::Header);
        }
        let line = |i| std::array::from_fn(|n| u64_at(b, i + 8 * n));
        let ctrl = Self {
            flags: u32_at(b, 16),
            data_len: u64_at(b, 32),
            ring_id: u64_at(b, 40),
            epoch_base: u64_at(b, 48),
            producer: line(64),
            consumer: line(128),
            retire_epoch: u64_at(b, 192),
            pins_live: u32_at(b, 200),
            pins_prev: u32_at(b, 204),
            run_state: u64_at(b, 208),
        };
        ctrl.validate()?;
        if u32_at(b, 56) != crc32c_masked_pure(&b[..56]) {
            return Err(CodecError::Crc);
        }
        Ok(ctrl)
    }

    pub fn encode(&self) -> Result<[u8; CTRL_LEN], CodecError> {
        self.validate()?;
        let mut b = [0; CTRL_LEN];
        b[..8].copy_from_slice(RING_MAGIC);
        b[8] = 2;
        b[12..16].copy_from_slice(&(CTRL_LEN as u32).to_le_bytes());
        b[16..20].copy_from_slice(&self.flags.to_le_bytes());
        b[20] = REC_ALIGN as u8;
        b[24..32].copy_from_slice(&(DATA_OFF as u64).to_le_bytes());
        b[32..40].copy_from_slice(&self.data_len.to_le_bytes());
        b[40..48].copy_from_slice(&self.ring_id.to_le_bytes());
        b[48..56].copy_from_slice(&self.epoch_base.to_le_bytes());
        let crc = crc32c_masked_pure(&b[..56]);
        b[56..60].copy_from_slice(&crc.to_le_bytes());
        for (off, line) in [(64, self.producer), (128, self.consumer)] {
            for (chunk, v) in b[off..off + 32].chunks_exact_mut(8).zip(line) {
                chunk.copy_from_slice(&v.to_le_bytes());
            }
        }
        b[192..200].copy_from_slice(&self.retire_epoch.to_le_bytes());
        b[200..204].copy_from_slice(&self.pins_live.to_le_bytes());
        b[204..208].copy_from_slice(&self.pins_prev.to_le_bytes());
        b[208..216].copy_from_slice(&self.run_state.to_le_bytes());
        Ok(b)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RingRecordHeader {
    pub payload_len: u32,
    pub kind: u16,
    pub rflags: u16,
    pub seq: u64,
    pub epoch: u64,
    pub crc: u32,
    pub reserved: u32,
}

impl RingRecordHeader {
    /// Only admit a bounded snapshot here. CRC precedes field semantics on the ring.
    pub fn unpack_raw(buf: &[u8]) -> Result<Self, CodecError> {
        let b = buf.get(..RECORD_LEN).ok_or(CodecError::Corrupt)?;
        let payload_len = u32_at(b, 0);
        if payload_len as usize > MAX_FRAME_BYTES { return Err(CodecError::Bounds); }
        Ok(Self {
            payload_len,
            kind: u16::from_le_bytes(word(b, 4)),
            rflags: u16::from_le_bytes(word(b, 6)),
            seq: u64_at(b, 8),
            epoch: u64_at(b, 16),
            crc: u32_at(b, 24),
            reserved: u32_at(b, 28),
        })
    }

    pub fn length(&self) -> Result<usize, CodecError> {
        if self.payload_len as usize > MAX_FRAME_BYTES { return Err(CodecError::Bounds); }
        if !matches!(self.kind, 1 | 2 | 0xffff) { return Err(CodecError::Kind); }
        if self.rflags > 1 { return Err(CodecError::Flags); }
        if self.reserved != 0 || self.seq == u64::MAX || self.epoch == 0 {
            return Err(CodecError::Header);
        }
        Ok(RECORD_LEN + self.payload_len as usize + usize::from(self.rflags) * TAG_LEN)
    }
}

pub fn parse_ring_record_header(buf: &[u8]) -> Result<RingRecordHeader, CodecError> {
    let h = RingRecordHeader::unpack_raw(buf)?;
    h.length()?;
    Ok(h)
}

pub fn encode_ring_record_header(h: &RingRecordHeader) -> [u8; RECORD_LEN] {
    let mut b = [0; RECORD_LEN];
    b[..4].copy_from_slice(&h.payload_len.to_le_bytes());
    b[4..6].copy_from_slice(&h.kind.to_le_bytes());
    b[6..8].copy_from_slice(&h.rflags.to_le_bytes());
    b[8..16].copy_from_slice(&h.seq.to_le_bytes());
    b[16..24].copy_from_slice(&h.epoch.to_le_bytes());
    b[24..28].copy_from_slice(&h.crc.to_le_bytes());
    b[28..].copy_from_slice(&h.reserved.to_le_bytes());
    b
}

pub fn validate(snap: &[u8]) -> Result<RingRecordHeader, CodecError> {
    let h = parse_ring_record_header(snap)?;
    let end = h.length()?;
    let body = snap.get(RECORD_LEN..end).ok_or(CodecError::Short)?;
    if h.kind == 0xffff && end % REC_ALIGN != 0 {
        return Err(CodecError::Header);
    }
    let crc = !update(body, !crc32c_pure(&snap[..24]), &CASTAGNOLI);
    if mask_crc32c(crc) != h.crc {
        return Err(CodecError::Crc);
    }
    Ok(h)
}

pub fn crc_ok(snap: &[u8]) -> bool {
    validate(snap).is_ok()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpcHeader {
    pub epoch: u64,
    pub write: u64,
    pub read: u64,
    pub slots: u32,
    pub cap: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SlotHeader {
    pub epoch: u64,
    pub seq: u64,
    pub length: u32,
    pub crc: u32,
}

impl IpcHeader {
    pub fn decode(buf: &[u8]) -> Result<Self, CodecError> {
        let b = buf.get(..IPC_HEADER_LEN).ok_or(CodecError::Short)?;
        let h = Self {
            epoch: u64_at(b, 8),
            write: u64_at(b, 16),
            read: u64_at(b, 24),
            slots: u32_at(b, 32),
            cap: u32_at(b, 36),
        };
        if !b.starts_with(IPC_MAGIC)
            || h.epoch == 0
            || !(1..=MAX_SLOTS).contains(&h.slots)
            || !(1..=MAX_FRAME_BYTES).contains(&(h.cap as usize))
            || h.read > h.write
            || h.write - h.read > u64::from(h.slots)
        {
            return Err(CodecError::Header);
        }
        Ok(h)
    }

    pub fn slot<'a>(&self, buf: &'a [u8], seq: u64) -> Result<(SlotHeader, &'a [u8]), CodecError> {
        if Self::decode(buf)? != *self || !(self.read..self.write).contains(&seq) {
            return Err(CodecError::Stale);
        }
        let stride = SLOT_HEADER_LEN + self.cap as usize;
        let off = IPC_HEADER_LEN + (seq % u64::from(self.slots)) as usize * stride;
        let b = buf.get(off..off + stride).ok_or(CodecError::Short)?;
        let h = SlotHeader {
            epoch: u64_at(b, 0),
            seq: u64_at(b, 8),
            length: u32_at(b, 16),
            crc: u32_at(b, 20),
        };
        if h.seq != seq || h.epoch != self.epoch {
            return Err(CodecError::Stale);
        }
        let data = b[SLOT_HEADER_LEN..]
            .get(..h.length as usize)
            .ok_or(CodecError::Bounds)?;
        if crc32_ieee(data) != h.crc {
            return Err(CodecError::Crc);
        }
        Ok((h, data))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeaseControl {
    pub stopped_epoch: u64,
    pub attached: u32,
    pub flags: u32,
    pub write: u64,
    pub read: u64,
    pub leased: u64,
}

impl LeaseControl {
    pub fn decode(buf: &[u8]) -> Result<Self, CodecError> {
        let b = buf.get(..LEASE_LINE).ok_or(CodecError::Short)?;
        let h = Self {
            stopped_epoch: u64_at(b, 8),
            attached: u32_at(b, 16),
            flags: u32_at(b, 20),
            write: u64_at(b, 24),
            read: u64_at(b, 32),
            leased: u64_at(b, 40),
        };
        if !b.starts_with(LEASE_MAGIC)
            || h.flags > 3
            || !(h.read..=h.write).contains(&h.leased)
            || h.write - h.read > u64::from(MAX_SLOTS)
        {
            return Err(CodecError::Header);
        }
        Ok(h)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum DecodedFrame<'a> {
    Ring(RingControl),
    Ipc(IpcHeader, &'a [u8]),
    Lease(LeaseControl),
    Record(RingRecordHeader, &'a [u8]),
}

pub fn decode(buf: &[u8]) -> Result<DecodedFrame<'_>, CodecError> {
    if buf.starts_with(RING_MAGIC) {
        return RingControl::decode(buf).map(DecodedFrame::Ring);
    }
    if buf.starts_with(LEASE_MAGIC) {
        return LeaseControl::decode(buf).map(DecodedFrame::Lease);
    }
    if buf.starts_with(IPC_MAGIC) {
        let h = IpcHeader::decode(buf)?;
        let end = IPC_HEADER_LEN + h.slots as usize * (SLOT_HEADER_LEN + h.cap as usize);
        let image = buf.get(..end).ok_or(CodecError::Short)?;
        for seq in h.read..h.write {
            h.slot(image, seq)?;
        }
        return Ok(DecodedFrame::Ipc(h, image));
    }
    let h = validate(buf)?;
    Ok(DecodedFrame::Record(
        h,
        &buf[RECORD_LEN..RECORD_LEN + h.payload_len as usize],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_v2_vector() -> Result<(), CodecError> {
        let ctrl = RingControl {
            flags: 6,
            data_len: 1 << 22,
            ring_id: 0x0102_0304_0506_0708,
            epoch_base: 1,
            producer: [64, 1, 1, 0],
            consumer: [0, 0, 1, 0],
            retire_epoch: 0,
            pins_live: 0,
            pins_prev: 0,
            run_state: 0,
        };
        let mut wire = ctrl.encode()?;
        assert_eq!(u32_at(&wire, 56), 0xfebc_29a0);
        assert_eq!(RingControl::decode(&wire)?, ctrl);
        for off in [60, 96, 127, 160, 191, 216, 255] {
            wire[off] = 1;
            assert!(decode(&wire).is_err());
            wire[off] = 0;
        }
        let mut rec = [0; 64];
        rec[0] = 3;
        rec[4] = 2;
        rec[16] = 1;
        rec[24..28].copy_from_slice(&0x6ceb_10e3u32.to_le_bytes());
        rec[32..35].copy_from_slice(b"csl");
        let hdr = validate(&rec)?;
        assert_eq!(crate::validate_ring_snapshot(&ctrl, &rec, 0, 0)?, hdr);
        assert!(crate::validate_ring_snapshot(&ctrl, &rec, 0, 1).is_err());
        assert!(crate::validate_ring_snapshot(&ctrl, &rec, 1, 0).is_err());
        assert!(crate::validate_ring_snapshot(&ctrl, &rec[..63], 0, 0).is_err());
        let mut pad = [0u8; 64];
        pad[0] = 32;
        pad[4..6].copy_from_slice(&u16::MAX.to_le_bytes());
        pad[16] = 1;
        let crc = mask_crc32c(!update(&pad[32..64], !crc32c_pure(&pad[..24]), &CASTAGNOLI));
        pad[24..28].copy_from_slice(&crc.to_le_bytes());
        assert!(crc_ok(&pad));
        assert!(crate::validate_ring_snapshot(&ctrl, &pad, 0, 0).is_err());
        let mut wrapped = ctrl;
        wrapped.producer[0] = ctrl.data_len;
        wrapped.consumer[0] = ctrl.data_len - 64;
        assert!(crate::validate_ring_snapshot(&wrapped, &pad, ctrl.data_len - 64, 0).is_ok());
        assert_eq!(encode_ring_record_header(&hdr), rec[..32]);
        rec[32] ^= 1;
        assert!(!crc_ok(&rec));
        assert_eq!(crc32c_pure(b"123456789"), 0xe306_9283);
        Ok(())
    }

    #[test]
    fn raw_header_defers_semantics() -> Result<(), CodecError> {
        let mut raw = [0; RECORD_LEN];
        assert_eq!(RingRecordHeader::unpack_raw(&raw[..31]), Err(CodecError::Corrupt));
        assert_eq!(RingRecordHeader::unpack_raw(&raw)?.epoch, 0);
        assert_eq!(parse_ring_record_header(&raw), Err(CodecError::Kind));
        raw[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(RingRecordHeader::unpack_raw(&raw), Err(CodecError::Bounds));
        Ok(())
    }

    #[test]
    fn vector_image() -> Result<(), CodecError> {
        let mut image = [0u8; 200];
        let epoch = 0x0102_0304_0506_0708u64.to_le_bytes();
        image[..8].copy_from_slice(IPC_MAGIC);
        image[8..16].copy_from_slice(&epoch);
        image[16] = 3;
        image[32] = 4;
        image[36] = 16;
        for seq in 0..3 {
            let slot = &mut image[40 + 40 * seq..];
            slot[..8].copy_from_slice(&epoch);
            slot[8] = seq as u8;
        }
        image[96] = 3;
        image[100..104].copy_from_slice(&0xf5c6_ab2du32.to_le_bytes());
        image[104..107].copy_from_slice(b"csl");
        image[136] = 16;
        image[140..144].copy_from_slice(&0xcece_e288u32.to_le_bytes());
        for (byte, value) in image[144..160].iter_mut().zip(0..16) {
            *byte = value;
        }
        decode(&image)?;
        let header = IpcHeader::decode(&image)?;
        assert_eq!(header.slot(&image, 1)?.1, b"csl");
        image[150] ^= 1;
        assert_eq!(decode(&image), Err(CodecError::Crc));
        Ok(())
    }
}
