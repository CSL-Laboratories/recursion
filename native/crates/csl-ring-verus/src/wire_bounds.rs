//! Allocation-free header admission. Record lengths exclude alignment slack.

use crate::{record_size, CTRL_LEN, DATA_OFF, MAX_CAPACITY, MIN_CAPACITY, REC_ALIGN, TAG_LEN};

pub const MAX_FRAME_BYTES: usize = 1_048_576;
pub const MAX_SLOTS: u32 = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireError {
    Truncated,
    Magic,
    Version,
    Bounds,
    Invalid,
    Crc,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireHeader {
    Ring {
        capacity: u64,
        ring_id: u64,
        epoch_base: u64,
        flags: u32,
    },
    Ipc {
        epoch: u64,
        write: u64,
        read: u64,
        slots: u32,
        cap: u32,
    },
    Lease {
        stopped_epoch: u64,
        attached: u32,
        flags: u32,
    },
    Record {
        prefix: [u8; 24],
        crc: u32,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WireRecord {
    pub kind: u16,
    pub seq: u64,
    pub epoch: u64,
    pub payload: Vec<u8>,
    pub tag: Option<[u8; TAG_LEN]>,
}

fn field<const N: usize>(b: &[u8], off: usize) -> Result<[u8; N], WireError> {
    b.get(off..off + N)
        .and_then(|v| v.try_into().ok())
        .ok_or(WireError::Truncated)
}

fn update(mut c: u32, bytes: &[u8]) -> u32 {
    for &byte in bytes {
        c ^= u32::from(byte);
        for _ in 0..8 {
            c = (c >> 1) ^ (0x82f6_3b78 & 0u32.wrapping_sub(c & 1));
        }
    }
    c
}

pub fn crc32c(data: &[u8]) -> u32 {
    !update(u32::MAX, data)
}

pub fn mask_crc32c(c: u32) -> u32 {
    c.rotate_right(15).wrapping_add(0xa282_ead8)
}

fn checksum(prefix: &[u8], body: &[u8]) -> u32 {
    mask_crc32c(!update(update(u32::MAX, prefix), body))
}

pub fn decode_header(bytes: &[u8]) -> Result<WireHeader, WireError> {
    let word = |i| field(bytes, i).map(u32::from_le_bytes);
    let wide = |i| field(bytes, i).map(u64::from_le_bytes);
    match &field::<8>(bytes, 0)? {
        b"CSLRING2" => {
            let b = bytes.get(..CTRL_LEN).ok_or(WireError::Truncated)?;
            if word(8)? != 2 {
                return Err(WireError::Version);
            }
            let (flags, capacity, epoch_base) = (word(16)?, wide(32)?, wide(48)?);
            if word(12)? != CTRL_LEN as u32
                || word(20)? != REC_ALIGN as u32
                || wide(24)? != DATA_OFF as u64
                || !matches!(flags, 6 | 7)
                || !capacity.is_power_of_two()
                || !(MIN_CAPACITY..=MAX_CAPACITY).contains(&capacity)
                || epoch_base == 0
                || wide(80)? < epoch_base
                || wide(144)? < epoch_base
                || wide(208)? > 2
                || word(60)? != 0
                || b[96..128] != [0; 32]
                || b[160..192] != [0; 32]
                || b[216..] != [0; 40]
            {
                return Err(WireError::Invalid);
            }
            if word(56)? != mask_crc32c(crc32c(&b[..56])) {
                return Err(WireError::Crc);
            }
            Ok(WireHeader::Ring {
                capacity,
                ring_id: wide(40)?,
                epoch_base,
                flags,
            })
        }
        b"CSLIPC01" => {
            let (epoch, write, read, slots, cap) =
                (wide(8)?, wide(16)?, wide(24)?, word(32)?, word(36)?);
            if epoch == 0
                || !(1..=MAX_SLOTS).contains(&slots)
                || cap == 0
                || cap as usize > MAX_FRAME_BYTES
                || read > write
                || write - read > u64::from(slots)
            {
                return Err(WireError::Bounds);
            }
            Ok(WireHeader::Ipc {
                epoch,
                write,
                read,
                slots,
                cap,
            })
        }
        b"CSLLEAS1" => {
            bytes.get(..64).ok_or(WireError::Truncated)?;
            let flags = word(20)?;
            if flags > 3
                || wide(32)? > wide(40)?
                || wide(40)? > wide(24)?
                || wide(24)? - wide(32)? > 8
            {
                return Err(WireError::Invalid);
            }
            Ok(WireHeader::Lease {
                stopped_epoch: wide(8)?,
                attached: word(16)?,
                flags,
            })
        }
        _ => Err(WireError::Magic),
    }
}

fn geometry(p: &[u8]) -> Result<(usize, usize, usize), WireError> {
    let size = u32::from_le_bytes(field(p, 0)?) as usize;
    let kind = u16::from_le_bytes(field(p, 4)?);
    let flags = u16::from_le_bytes(field(p, 6)?);
    if !matches!(kind, 1 | 2 | 0xffff)
        || flags > 1
        || field::<8>(p, 8)? == [255; 8]
        || field::<8>(p, 16)? == [0; 8]
    {
        return Err(WireError::Invalid);
    }
    let total = record_size(size, flags == 1).map_err(|_| WireError::Bounds)?;
    let end = 32 + size + usize::from(flags) * TAG_LEN;
    if kind == 0xffff && end != total {
        return Err(WireError::Invalid);
    }
    Ok((size, end, total))
}

/// Check a record against expected epoch (xm) and sequence (vc). Body includes
/// any tag. CRC covers the tag but its authentication belongs to the MAC layer.
pub fn verify_seal(hdr: &WireHeader, payload: &[u8], xm: u64, vc: u64) -> bool {
    let WireHeader::Record { prefix, crc } = hdr else {
        return false;
    };
    geometry(prefix).is_ok_and(|(_, end, _)| end - 32 == payload.len())
        && prefix[16..] == xm.to_le_bytes()
        && prefix[8..16] == vc.to_le_bytes()
        && checksum(prefix, payload) == *crc
}

pub fn parse_record(bytes: &[u8]) -> Result<(WireRecord, usize), WireError> {
    let prefix = field::<24>(bytes, 0)?;
    let (size, end, total) = geometry(&prefix)?;
    let frame = bytes.get(..total).ok_or(WireError::Truncated)?;
    if frame[28..32] != [0; 4] || frame[end..].iter().any(|&b| b != 0) {
        return Err(WireError::Invalid);
    }
    let seq = u64::from_le_bytes(field(frame, 8)?);
    let epoch = u64::from_le_bytes(field(frame, 16)?);
    let crc = u32::from_le_bytes(field(frame, 24)?);
    let header = WireHeader::Record { prefix, crc };
    if !verify_seal(&header, &frame[32..end], epoch, seq) {
        return Err(WireError::Crc);
    }
    let record = WireRecord {
        kind: u16::from_le_bytes(field(frame, 4)?),
        seq,
        epoch,
        payload: frame[32..32 + size].to_vec(),
        tag: if end > 32 + size {
            Some(field(frame, 32 + size)?)
        } else {
            None
        },
    };
    Ok((record, total))
}

pub fn serialize_record(record: &WireRecord) -> Result<Vec<u8>, WireError> {
    let size = u32::try_from(record.payload.len()).map_err(|_| WireError::Bounds)?;
    let mut p = [0; 24];
    p[..4].copy_from_slice(&size.to_le_bytes());
    p[4..6].copy_from_slice(&record.kind.to_le_bytes());
    p[6..8].copy_from_slice(&u16::from(record.tag.is_some()).to_le_bytes());
    p[8..16].copy_from_slice(&record.seq.to_le_bytes());
    p[16..].copy_from_slice(&record.epoch.to_le_bytes());
    let (_, end, total) = geometry(&p)?;
    let mut frame = vec![0; total];
    frame[..24].copy_from_slice(&p);
    frame[32..32 + record.payload.len()].copy_from_slice(&record.payload);
    if let Some(tag) = record.tag {
        frame[end - TAG_LEN..end].copy_from_slice(&tag);
    }
    let crc = checksum(&p, &frame[32..end]);
    frame[24..28].copy_from_slice(&crc.to_le_bytes());
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_vector_and_tagged_round_trip() -> Result<(), WireError> {
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
        for tag in [None, Some([7; 32])] {
            let r = WireRecord {
                kind: 2,
                seq: 0,
                epoch: 1,
                payload: b"csl".to_vec(),
                tag,
            };
            let mut bytes = serialize_record(&r)?;
            if tag.is_none() {
                assert_eq!(&bytes[24..28], &[0xe3, 0x10, 0xeb, 0x6c]);
            }
            assert_eq!(parse_record(&bytes)?, (r, bytes.len()));
            for len in 0..bytes.len() {
                assert!(parse_record(&bytes[..len]).is_err());
            }
            bytes[32] ^= 1;
            assert_eq!(parse_record(&bytes), Err(WireError::Crc));
        }
        Ok(())
    }
}
