//! PK-01 and PK-04. Shared memory access and checked start offsets.

#[path = "frame_panic_free.rs"]
pub mod frame_panic_free;
#[path = "lz4_bounds.rs"]
pub mod lz4_bounds;
#[path = "tree_borrows_soteria.rs"]
pub mod tree_borrows_soteria;

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(26)]
pub fn snapshot_then_validate_under_peer_mutation() {
    // Start with an empty control record so a valid CRC needs no symbolic search.
    let mut shm = [0u8; 32];
    shm[4] = 2;
    shm[16] = 1;
    let crc = csl_ffi_kani::frame_codec::crc32c_masked_pure(&shm[..24]);
    shm[24..28].copy_from_slice(&crc.to_le_bytes());
    let flip: u8 = kani::any();
    shm[24] ^= flip;

    let snap = csl_ffi_kani::shm_view::snapshot_with(&mut shm, |s| {
        let i: usize = kani::any();
        kani::assume(i < s.len());
        s[i] = kani::any();
    });
    assert_eq!(snap.len(), shm.len());
    let v = csl_ffi_kani::frame_codec::validate(&snap);
    assert!(v.is_err() || csl_ffi_kani::frame_codec::crc_ok(&snap));
    kani::cover!(v.is_ok(), "valid snapshot reachable");
    kani::cover!(v.is_err(), "corrupt snapshot reachable");
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(8)]
pub fn shm_view_split_disjoint() {
    let mut buf: [u8; 32] = kani::any();
    let mid: usize = kani::any();
    kani::assume(mid <= 40);

    let res = csl_ffi_kani::shm_view::split(&mut buf, mid);
    assert_eq!(res.is_ok(), mid <= 32);
    kani::cover!(res.is_ok(), "valid split reachable");
    kani::cover!(res.is_err(), "out-of-bounds split rejected");
    if let Ok((left, right)) = res {
        assert_eq!(left.len(), mid);
        assert_eq!(right.len(), 32 - mid);
        let l_end = left.as_ptr_range().end;
        let r_start = right.as_ptr_range().start;
        assert!(l_end <= r_start);

        // Keep both borrows live across the writes, including at the seam.
        if let Some(last) = left.last_mut() {
            *last = 0x55;
        }
        if let Some(first) = right.first_mut() {
            *first = 0xaa;
        }
        if !left.is_empty() {
            assert_eq!(left[mid - 1], 0x55);
        }
        if !right.is_empty() {
            assert_eq!(right[0], 0xaa);
        }
    }
    let off: usize = kani::any();
    let len: usize = kani::any();
    let view = csl_ffi_kani::shm_view::view_mut(&mut buf, off, len);
    assert_eq!(view.is_ok(), off.checked_add(len).is_some_and(|e| e <= 32));
    kani::cover!(view.is_ok(), "valid mutable view reachable");
    kani::cover!(view.is_err(), "out-of-bounds mutable view rejected");
    if let Ok(bytes) = view {
        assert_eq!(bytes.len(), len);
        if let Some(first) = bytes.first_mut() {
            *first = 0x42;
            assert_eq!(buf[off], 0x42);
        }
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(4)]
pub fn shm_bounds_check_no_overflow() {
    let off: u64 = kani::any();
    let len: u64 = kani::any();
    let map_len: usize = kani::any();
    let r = csl_ffi_kani::shm_view::bounds_check(off, len, map_len);
    match r {
        Some(start) => {
            assert_eq!(start as u64, off);
            assert!(off.checked_add(len).is_some_and(|end| end <= map_len as u64));
        }
        None => {
            assert!(off.checked_add(len).map_or(true, |s| s > map_len as u64));
        }
    }
    kani::cover!(r.is_some(), "in-bounds region reachable");
    kani::cover!(r.is_none(), "overflow or oob region rejected");
}

#[cfg(test)]
#[test]
fn validate_owned_snapshot_after_peer_write() {
    use csl_ffi_kani::{frame_codec, shm_view};

    let mut shm = frame_panic_free::empty_control_record();
    // A write to the copied half leaves the snapshot intact. A later write
    // to the unread CRC byte is visible in the next snapshot.
    let good = shm_view::snapshot_with(&mut shm, |s| s[8] = 1);
    assert_eq!(shm[8], 1);
    shm[8] = 0;
    let bad = shm_view::snapshot_with(&mut shm, |s| s[24] ^= 1);
    assert!(frame_codec::validate(&good).is_ok());
    assert!(frame_codec::crc_ok(&good));
    assert!(frame_codec::validate(&bad).is_err());
    assert!(!frame_codec::crc_ok(&bad));
}

#[cfg(test)]
#[test]
fn split_and_view_cover_endpoints_and_overflow() {
    use csl_ffi_kani::shm_view::{split, view_mut};

    let mut buf = [0u8; 32];
    for mid in 0..=32 {
        let (left, right) = split(&mut buf, mid).expect("in-bounds split");
        assert_eq!((left.len(), right.len()), (mid, 32 - mid));
        left.fill(1);
        right.fill(2);
        assert!(buf[..mid].iter().all(|&b| b == 1));
        assert!(buf[mid..].iter().all(|&b| b == 2));
    }
    assert!(split(&mut buf, 33).is_err());
    view_mut(&mut buf, 30, 2).expect("ends at limit").fill(3);
    assert_eq!(&buf[29..], &[1, 3, 3]);
    assert!(view_mut(&mut buf, 32, 0).is_ok());
    assert!(view_mut(&mut buf, 32, 1).is_err());
    assert!(view_mut(&mut buf, usize::MAX, 2).is_err());
}

#[cfg(test)]
#[test]
fn bounds_check_distinguishes_limit_from_wraparound() {
    use csl_ffi_kani::shm_view::bounds_check;

    assert_eq!(bounds_check(0, 0, 0), Some(0));
    assert_eq!(bounds_check(25, 7, 32), Some(25));
    assert_eq!(bounds_check(25, 8, 32), None);
    assert_eq!(
        bounds_check(usize::MAX as u64, 0, usize::MAX),
        Some(usize::MAX)
    );
    assert_eq!(bounds_check(u64::MAX, 1, usize::MAX), None);
}
