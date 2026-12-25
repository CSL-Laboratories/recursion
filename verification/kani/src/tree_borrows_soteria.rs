//! PK-05. Exercise the lifetimes of the owner, its views and an owned copy.

#[cfg(any(kani, test))]
use csl_ffi_kani::shm_view::{snapshot_with, split, view_mut, GuardedBuf};
#[cfg(test)]
use csl_ffi_kani::shm_view::{bounds_check, ShmError};

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(16)]
pub fn tree_borrows_guarded_buf_and_split() {
    let initial: [u8; 8] = kani::any();
    let len = initial.len();
    assert!(GuardedBuf::new(len + 1, len).is_err());
    let mut owner = GuardedBuf::new(len, 16).expect("small guarded allocation");
    assert_eq!(owner.len(), len);
    assert!(!owner.is_empty());
    owner.write_from_slice(0, &initial).expect("write initial bytes");
    let mut buf = owner.copy_to_vec().expect("copy guarded bytes");
    drop(owner);
    assert_eq!(buf.as_slice(), &initial);

    let mid: usize = kani::any();
    kani::assume(mid <= len + 1);
    let parts = split(&mut buf, mid);
    let accepted = parts.is_ok();
    assert_eq!(accepted, mid <= len);
    if let Ok((left, right)) = parts {
        assert_eq!(left.len(), mid);
        assert_eq!(right.len(), len - mid);
        if let (Some(a), Some(b)) = (left.last_mut(), right.first_mut()) {
            *a = 0x12;
            *b = 0x34;
            assert_eq!(*a, 0x12);
            *a = !*b;
            assert_eq!(*b, 0x34);
            assert_eq!(*a, 0xcb);
        }
    }

    let window = view_mut(&mut buf, 1, 6).expect("interior view");
    let mut before = [0u8; 6];
    before.copy_from_slice(window);
    let snap = snapshot_with(window, |s| s[5] = !before[5]);
    assert_eq!(window[5], !before[5]);
    drop(buf);

    // Only the owned copy survives. The peer touched just the final byte.
    assert_eq!(snap.len(), 6);
    assert_eq!(&snap[..5], &before[..5]);
    assert!(snap[5] == before[5] || snap[5] == !before[5]);
    kani::cover!(accepted && mid == 4, "both halves written and read");
    kani::cover!(!accepted, "split past the end rejected");
}

#[cfg(test)]
#[test]
fn guarded_buffer_releases_each_borrow_before_reuse() {
    for len in [1, 8, 16] {
        let initial = vec![0x5a; len];
        assert!(GuardedBuf::new(len + 1, len).is_err());
        let mut owner = GuardedBuf::new(len, 16).expect("small guarded allocation");
        assert_eq!(owner.len(), len);
        assert!(!owner.is_empty());
        assert!(owner.allocation_len() >= len);
        assert!(!owner.as_ptr().is_null());
        assert!(!owner.as_mut_ptr().is_null());
        owner.write_from_slice(0, &initial).expect("write initial bytes");
        let before = owner.copy_to_vec().expect("copy initial bytes");
        owner.write_from_slice(len - 1, &[0xa5]).expect("write last byte");
        let after = owner.copy_to_vec().expect("copy updated bytes");
        drop(owner);
        assert_eq!(before, initial);
        assert_eq!(&after[..len - 1], &initial[..len - 1]);
        assert_eq!(after[len - 1], 0xa5);
    }
}

#[cfg(test)]
#[test]
fn guarded_buffer_enforces_cap_and_write_bounds() -> Result<(), ShmError> {
    let mut empty = GuardedBuf::new(0, 0)?;
    empty.write_from_slice(0, &[])?;
    assert_eq!(empty.write_from_slice(0, &[1]), Err(ShmError::Bounds));
    let copy = empty.copy_to_vec()?;
    drop(empty);
    assert!(copy.is_empty());

    let cap = 4096;
    assert!(matches!(GuardedBuf::new(cap + 1, cap), Err(ShmError::Size)));
    let mut owner = GuardedBuf::new(cap, cap)?;
    let start = bounds_check(4088, 8, owner.len()).expect("last eight bytes");
    owner.write_from_slice(start, b"abcdefgh")?;
    let before = owner.copy_to_vec()?;
    assert_eq!(bounds_check(4088, 9, owner.len()), None);
    assert_eq!(bounds_check(u64::MAX, 1, owner.len()), None);
    assert_eq!(owner.write_from_slice(cap - 1, b"XY"), Err(ShmError::Bounds));
    assert_eq!(owner.write_from_slice(usize::MAX, &[1]), Err(ShmError::Bounds));
    assert_eq!(owner.copy_to_vec()?, before);

    owner.write_from_slice(cap, &[])?;
    owner.write_from_slice(start + 2, &[0; 4])?;
    let after = owner.copy_to_vec()?;
    drop(owner);
    assert_eq!(&before[start..], b"abcdefgh");
    assert_eq!(&after[start..], b"ab\0\0\0\0gh");
    assert!(after[..start].iter().all(|&b| b == 0));
    Ok(())
}

#[cfg(test)]
#[test]
fn interleave_writes_through_disjoint_subviews() {
    let initial = [0u8; 8];
    let len = initial.len();
    let mut owner = GuardedBuf::new(len, 16).expect("small guarded allocation");
    owner.write_from_slice(0, &initial).expect("write initial bytes");
    let mut buf = owner.copy_to_vec().expect("copy guarded bytes");
    let middle = view_mut(&mut buf, 1, 6).expect("interior view");
    assert!(split(middle, 7).is_err());
    let (left, right) = split(middle, 3).expect("two equal halves");
    left[2] = 17;
    right[0] = left[2] + 1;
    left[0] = right[0] + 1;
    right[2] = left[0] + 1;
    assert_eq!(left, &[19, 0, 17]);
    assert_eq!(right, &[18, 0, 20]);
    assert_eq!(owner.copy_to_vec().expect("read original bytes"), initial);
    drop(owner);
    assert_eq!(buf, [0, 19, 0, 17, 18, 0, 20, 0]);
}

#[cfg(test)]
#[test]
fn shared_reborrows_survive_sibling_writes_then_parent_reuse() -> Result<(), ShmError> {
    let mut buf = *b"[abcdefgh]";
    let parent = view_mut(&mut buf, 1, 8)?;
    let (left, right) = split(parent, 4)?;
    let a = view_mut(left, 2, 2)?;
    let b = view_mut(right, 0, 2)?;

    // Keep each shared reborrow live across a write through its sibling.
    let read_a = &a[..];
    b.copy_from_slice(read_a);
    assert_eq!(read_a, b"cd");
    let read_b = &b[..];
    a.copy_from_slice(b"XY");
    assert_eq!(read_b, b"cd");

    left[0] = b'A';
    right[3] = b'H';
    assert_eq!(parent, b"AbXYcdgH");
    // Both children have expired. This new view crosses the old split.
    view_mut(parent, 3, 2)?.copy_from_slice(b"12");
    assert_eq!(&buf, b"[AbX12dgH]");
    Ok(())
}

#[cfg(test)]
#[test]
fn peer_writes_during_copy_and_snapshot_outlives_owner() {
    let initial = *b"abcdefgh";
    let len = initial.len();
    let mut owner = GuardedBuf::new(len, 16).expect("small guarded allocation");
    owner.write_from_slice(0, &initial).expect("write initial bytes");
    let mut buf = owner.copy_to_vec().expect("copy guarded bytes");
    let snap = snapshot_with(&mut buf, |s| {
        s[0] = b'A';
        s[7] = b'H';
    });
    assert_eq!(buf.as_slice(), b"AbcdefgH");
    buf.fill(0);
    drop(buf);
    drop(owner);
    // The first byte was copied before the peer write, the last one after.
    assert_eq!(snap, b"abcdefgH");
}

#[cfg(test)]
#[test]
fn nested_peer_reborrows_resume_each_snapshot_at_its_midpoint() -> Result<(), ShmError> {
    for len in [0, 1, 2, 7, 8, 31, 32] {
        let mut buf = [0xa5; 34];
        let window = view_mut(&mut buf, 1, len)?;
        let mid = len / 2;
        window.fill(0x11);
        let mut inner = None;
        let outer = snapshot_with(window, |peer| {
            peer.fill(0x22);
            inner = Some(snapshot_with(peer, |nested| {
                let (copied, pending) = split(nested, mid).expect("split at midpoint");
                copied.fill(0x33);
                pending.fill(0x44);
            }));
            // The inner read has resumed and finished. Change the unread
            // suffix once more before the outer read derives its pointers.
            peer[mid..].fill(0x55);
        });
        assert!(window[..mid].iter().all(|&b| b == 0x33));
        assert!(window[mid..].iter().all(|&b| b == 0x55));
        window.fill(0);
        assert_eq!(buf[0], 0xa5);
        assert_eq!(buf[len + 1], 0xa5);

        let inner = inner.expect("peer callback ran even for an empty window");
        for (snapshot, prefix, suffix) in [(inner, 0x22, 0x44), (outer, 0x11, 0x55)] {
            assert_eq!(snapshot.len(), len);
            assert!(snapshot[..mid].iter().all(|&b| b == prefix));
            assert!(snapshot[mid..].iter().all(|&b| b == suffix));
        }
    }
    Ok(())
}
