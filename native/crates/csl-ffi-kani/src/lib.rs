//! Shared-memory boundary, immutable frame snapshots and bounded block codecs.

pub mod frame_codec;
pub mod lz4_bounded;
pub mod shm_view;

pub use frame_codec::*;
pub use lz4_bounded::*;
pub use shm_view::*;

pub const CTRL_LEN: usize = 256;
pub const DATA_OFF: usize = 4096;
pub const REC_ALIGN: usize = 64;
pub const RECORD_LEN: usize = 32;
pub const TAG_LEN: usize = 32;
pub const IPC_HEADER_LEN: usize = 40;
pub const SLOT_HEADER_LEN: usize = 24;
pub const MAX_SLOTS: u32 = 8;
pub const LEASE_LINE: usize = 64;
pub const RING_MAGIC: &[u8; 8] = b"CSLRING2";
pub const IPC_MAGIC: &[u8; 8] = b"CSLIPC01";
pub const LEASE_MAGIC: &[u8; 8] = b"CSLLEAS1";

const fn table(poly: u32) -> [u32; 256] {
    let mut t = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut v = i as u32;
        let mut k = 0;
        while k < 8 {
            v = (v >> 1) ^ (poly & 0u32.wrapping_sub(v & 1));
            k += 1;
        }
        t[i] = v;
        i += 1;
    }
    t
}

fn update(bytes: &[u8], mut crc: u32, t: &[u32; 256]) -> u32 {
    for &b in bytes {
        crc = (crc >> 8) ^ t[usize::from(crc as u8 ^ b)];
    }
    crc
}
