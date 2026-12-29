//! State transitions and byte-level contracts shared by the native shell.

pub mod capability_lattice;
pub mod escrow_ledger;
pub mod ring_state;
pub mod rsl_fence;
pub mod wire_bounds;

pub use capability_lattice::{
    derive, grantable, is_reserved_name, join, meet, Cap, CapError, CapSet, DelegationTree,
    GrantNode, Principal,
};
pub use escrow_ledger::{
    EscrowError, EscrowEvent, EscrowLedger, EscrowState, EscrowToken, EvidenceLevel,
};
pub use ring_state::{
    CommitRecord, Counters, Reservation, RingError, RingState, MAX_CAPACITY, MAX_CURSOR,
    MAX_FRAME_BYTES, MIN_CAPACITY, REC_ALIGN,
};
#[cfg(not(verus_keep_ghost))]
pub use rsl_fence::{rsl_fence_check, rsl_verify_chain};
pub use rsl_fence::{RslDigest, RslEntry, RslFenceError};
pub use wire_bounds::{
    crc32c, decode_header, mask_crc32c, parse_record, serialize_record, verify_seal, WireError,
    WireHeader, WireRecord, MAX_SLOTS,
};

pub const CTRL_LEN: usize = 256;
pub const DATA_OFF: usize = 4096;
pub const RECORD_LEN: usize = 32;
pub const TAG_LEN: usize = 32;
pub const KIND_V1_FRAME: u16 = 1;
pub const KIND_CONTROL: u16 = 2;
pub const KIND_PAD: u16 = 0xffff;
pub const RFLAG_HAS_TAG: u16 = 1;

/// Length includes the header, optional tag and any trailing alignment bytes.
pub fn record_size(payload_bytes: usize, has_tag: bool) -> Result<usize, RingError> {
    if payload_bytes > MAX_FRAME_BYTES {
        return Err(RingError::Oversize);
    }
    let bytes = RECORD_LEN + payload_bytes + if has_tag { TAG_LEN } else { 0 };
    Ok(bytes.next_multiple_of(REC_ALIGN as usize))
}
