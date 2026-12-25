//! Access a mapping without ever borrowing a peer-owned byte range.
//! The shell must provide the mapping lifetime and SPSC ownership protocol.

use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub const LARGE_ALLOC_THRESHOLD: usize = 1_048_576;
const MIN_MAPPING: usize = 4096;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ShmError {
    Null,
    Alignment,
    Bounds,
    Size,
    Allocation,
    Mapping,
}

impl ShmError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Null => "E_SHM_NULL",
            Self::Alignment => "E_SHM_ALIGNMENT",
            Self::Bounds => "E_SHM_BOUNDS",
            Self::Size => "E_SHM_SIZE",
            Self::Allocation => "E_SHM_ALLOC",
            Self::Mapping => "E_SHM_MAP",
        }
    }
}

/// Return the validated start offset. Reject wrap before narrowing to usize.
pub fn bounds_check(off: u64, len: u64, map_len: usize) -> Option<usize> {
    let end = usize::try_from(off.checked_add(len)?).ok()?;
    if end > map_len {
        return None;
    }
    usize::try_from(off).ok()
}

fn checked_end(off: usize, len: usize, limit: usize) -> Result<usize, ShmError> {
    off.checked_add(len)
        .filter(|&end| end <= limit)
        .ok_or(ShmError::Bounds)
}

fn reserve_bytes(len: usize) -> Result<Vec<u8>, ShmError> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| ShmError::Allocation)?;
    Ok(bytes)
}

unsafe fn owned_copy(src: *const u8, len: usize) -> Result<Vec<u8>, ShmError> {
    let mut out = reserve_bytes(len)?;
    // SAFETY: Callers ensure stable input. Fresh output holds len disjoint bytes.
    unsafe { ptr::copy_nonoverlapping(src, out.as_mut_ptr(), len) };
    // SAFETY: The copy initialized exactly len bytes in reserved storage.
    unsafe { out.set_len(len) };
    Ok(out)
}

/// Neither Send nor Sync. Serializing operations on this endpoint is the
/// responsibility of its owner. Atomic control fields use the wire byte order.
pub struct ShmView {
    base: NonNull<u8>,
    len: usize,
}

impl ShmView {
    /// # Safety
    /// Keep one initialized, readable and writable mapping alive at ptr for
    /// the entire use of this view and all exported pointers. No truncation,
    /// remapping or external Rust references may overlap accessed ranges.
    /// Synchronize peers: concurrently accessed words must use matching
    /// atomic widths. Non-atomic copies require stable reads and exclusive
    /// writes. Never mix concurrent word access with payload copies or clears.
    pub unsafe fn from_raw_parts(ptr: *mut u8, len: usize) -> Result<Self, ShmError> {
        let base = NonNull::new(ptr).ok_or(ShmError::Null)?;
        if ptr.addr() & 7 != 0 {
            return Err(ShmError::Alignment);
        }
        if len < MIN_MAPPING || len > isize::MAX as usize || ptr.addr().checked_add(len).is_none() {
            return Err(ShmError::Size);
        }
        Ok(Self { base, len })
    }

    pub const fn map_len(&self) -> usize {
        self.len
    }

    fn at(&self, off: usize, len: usize) -> Result<*mut u8, ShmError> {
        checked_end(off, len, self.len)?;
        Ok(self.base.as_ptr().wrapping_add(off))
    }

    fn word<T>(&self, off: usize) -> Result<*mut T, ShmError> {
        let p = self.at(off, size_of::<T>())?.cast::<T>();
        if !p.is_aligned() {
            return Err(ShmError::Alignment);
        }
        Ok(p)
    }

    pub fn load_u64_acquire(&self, off: usize) -> Result<u64, ShmError> {
        let ptr = self.word::<AtomicU64>(off)?.cast::<u64>();
        // SAFETY: Checked aligned live word with matching atomic access by peers.
        let word = unsafe { AtomicU64::from_ptr(ptr) };
        Ok(u64::from_le(word.load(Ordering::Acquire)))
    }

    pub fn store_u64_release(&self, off: usize, val: u64) -> Result<(), ShmError> {
        let ptr = self.word::<AtomicU64>(off)?.cast::<u64>();
        // SAFETY: Checked aligned writable word under the mapping contract.
        let word = unsafe { AtomicU64::from_ptr(ptr) };
        word.store(val.to_le(), Ordering::Release);
        Ok(())
    }

    pub fn load_u32_acquire(&self, off: usize) -> Result<u32, ShmError> {
        let ptr = self.word::<AtomicU32>(off)?.cast::<u32>();
        // SAFETY: Checked aligned live word with matching atomic access by peers.
        let word = unsafe { AtomicU32::from_ptr(ptr) };
        Ok(u32::from_le(word.load(Ordering::Acquire)))
    }

    pub fn store_u32_release(&self, off: usize, val: u32) -> Result<(), ShmError> {
        let ptr = self.word::<AtomicU32>(off)?.cast::<u32>();
        // SAFETY: Checked aligned writable word under the mapping contract.
        let word = unsafe { AtomicU32::from_ptr(ptr) };
        word.store(val.to_le(), Ordering::Release);
        Ok(())
    }

    pub fn copy_out(&self, off: usize, len: usize) -> Result<Vec<u8>, ShmError> {
        let src = self.at(off, len)?;
        // SAFETY: A validated stable read under the mapping contract.
        unsafe { owned_copy(src, len) }
    }

    pub fn copy_in(&self, off: usize, src: &[u8]) -> Result<(), ShmError> {
        let dest = self.at(off, src.len())?;
        // SAFETY: Validated exclusive destination. Source cannot alias the mapping.
        unsafe { ptr::copy_nonoverlapping(src.as_ptr(), dest, src.len()) };
        Ok(())
    }

    pub fn zero_range(&self, off: usize, len: usize) -> Result<(), ShmError> {
        let dest = self.at(off, len)?;
        // SAFETY: The checked destination is exclusively owned during this clear.
        unsafe { ptr::write_bytes(dest, 0, len) };
        Ok(())
    }

    /// Export only after pinning. The mapping and the pin must outlive every
    /// read, including reads through a foreign buffer export.
    pub fn raw_ptr_at(&self, off: usize, len: usize) -> Result<*const u8, ShmError> {
        Ok(self.at(off, len)?.cast_const())
    }
}

/// Interleave a single modeled peer write with a byte-at-a-time read. Derive
/// fresh pointers after the callback reborrows the simulation buffer.
pub fn snapshot_with<F: FnOnce(&mut [u8])>(shm: &mut [u8], peer_write: F) -> Vec<u8> {
    let mid = shm.len() / 2;
    let mut snap = Vec::with_capacity(shm.len());
    let mut read = |part: &[u8]| {
        for i in 0..part.len() {
            let ptr = part.as_ptr().wrapping_add(i);
            // SAFETY: i is in the current immutable simulation slice.
            let byte = unsafe { ptr.read() };
            snap.push(byte);
        }
    };
    read(&shm[..mid]);
    peer_write(shm);
    read(&shm[mid..]);
    snap
}

pub fn view_mut(buf: &mut [u8], off: usize, len: usize) -> Result<&mut [u8], ShmError> {
    let end = checked_end(off, len, buf.len())?;
    Ok(&mut buf[off..end])
}

pub fn split(buf: &mut [u8], mid: usize) -> Result<(&mut [u8], &mut [u8]), ShmError> {
    buf.split_at_mut_checked(mid).ok_or(ShmError::Bounds)
}

struct Mapping {
    ptr: NonNull<u8>,
    aligned_len: usize,
}

#[cfg(unix)]
impl Mapping {
    fn allocate(aligned_len: usize) -> Result<Self, ShmError> {
        use libc::{MAP_ANONYMOUS, MAP_FAILED, MAP_PRIVATE, PROT_READ, PROT_WRITE};
        // SAFETY: Nonzero checked length, anonymous private mapping, no fixed address.
        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                aligned_len,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == MAP_FAILED {
            return Err(ShmError::Mapping);
        }
        let Some(ptr) = NonNull::new(raw.cast::<u8>()) else {
            // SAFETY: Release a successful mapping at address zero before refusing it.
            unsafe { libc::munmap(raw, aligned_len) };
            return Err(ShmError::Mapping);
        };
        Ok(Self { ptr, aligned_len })
    }
}

#[cfg(unix)]
impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: This owner holds the original address and length exactly once.
        unsafe { libc::munmap(self.ptr.as_ptr().cast(), self.aligned_len) };
    }
}

#[cfg(windows)]
impl Mapping {
    fn allocate(aligned_len: usize) -> Result<Self, ShmError> {
        use windows_sys::Win32::System::Memory::{
            VirtualAlloc, MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE,
        };
        // SAFETY: Nonzero checked length and a system-selected address for private pages.
        let raw = unsafe {
            VirtualAlloc(
                ptr::null(),
                aligned_len,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
        };
        let ptr = NonNull::new(raw.cast::<u8>()).ok_or(ShmError::Mapping)?;
        Ok(Self { ptr, aligned_len })
    }
}

#[cfg(windows)]
impl Drop for Mapping {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Memory::{VirtualFree, MEM_RELEASE};
        // SAFETY: Release the complete original reservation using its base and size zero.
        unsafe { VirtualFree(self.ptr.as_ptr().cast(), 0, MEM_RELEASE) };
    }
}

enum Storage {
    Heap(Vec<u8>),
    Pages(Mapping),
}

pub struct GuardedBuf {
    storage: Storage,
    len: usize,
}

// SAFETY: GuardedBuf exclusively owns its allocation. Neither backend is thread-affine.
unsafe impl Send for GuardedBuf {}
// SAFETY: Shared references permit only reads. Writes require exclusive ownership.
unsafe impl Sync for GuardedBuf {}

impl GuardedBuf {
    pub fn new(len: usize, cap: usize) -> Result<Self, ShmError> {
        if len > cap || len > isize::MAX as usize {
            return Err(ShmError::Size);
        }
        let storage = if len > LARGE_ALLOC_THRESHOLD {
            let aligned_len = len
                .checked_next_multiple_of(MIN_MAPPING)
                .filter(|&n| n <= isize::MAX as usize)
                .ok_or(ShmError::Size)?;
            Storage::Pages(Mapping::allocate(aligned_len)?)
        } else {
            let mut bytes = reserve_bytes(len)?;
            bytes.resize(len, 0);
            Storage::Heap(bytes)
        };
        Ok(Self { storage, len })
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn is_os_mapped(&self) -> bool {
        matches!(self.storage, Storage::Pages(_))
    }

    pub fn allocation_len(&self) -> usize {
        match &self.storage {
            Storage::Heap(bytes) => bytes.capacity(),
            Storage::Pages(mapping) => mapping.aligned_len,
        }
    }

    pub fn as_ptr(&self) -> *const u8 {
        match &self.storage {
            Storage::Heap(bytes) => bytes.as_ptr(),
            Storage::Pages(mapping) => mapping.ptr.as_ptr(),
        }
    }

    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        match &mut self.storage {
            Storage::Heap(bytes) => bytes.as_mut_ptr(),
            Storage::Pages(mapping) => mapping.ptr.as_ptr(),
        }
    }

    pub fn write_from_slice(&mut self, off: usize, src: &[u8]) -> Result<(), ShmError> {
        checked_end(off, src.len(), self.len)?;
        let dest = self.as_mut_ptr().wrapping_add(off);
        // SAFETY: Exclusive, in-bounds destination is disjoint from the borrowed source.
        unsafe { ptr::copy_nonoverlapping(src.as_ptr(), dest, src.len()) };
        Ok(())
    }

    pub fn copy_to_vec(&self) -> Result<Vec<u8>, ShmError> {
        // SAFETY: Both backends initialize all bytes and remain owned throughout.
        unsafe { owned_copy(self.as_ptr(), self.len) }
    }
}

// All callers first establish the fixed layout's minimum length.
pub(crate) fn word<const N: usize>(b: &[u8], offset: usize) -> [u8; N] {
    let mut bytes = [0; N];
    bytes.copy_from_slice(&b[offset..offset + N]);
    bytes
}

pub(crate) fn u32_at(b: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(word(b, offset))
}

pub(crate) fn u64_at(b: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(word(b, offset))
}

/// Per-slot metadata in a private CSLLEAS1 sidecar snapshot. At most eight
/// slots fit the ABI, so each array occupies exactly one cache line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeaseSlot {
    pub commit: u64,
    pub pins: u32,
    pub generation: u32,
}

impl LeaseSlot {
    pub fn read(sidecar: &[u8], slots: u32, seq: u64) -> Result<Self, ShmError> {
        use crate::{LEASE_LINE, MAX_SLOTS};
        if !(1..=MAX_SLOTS).contains(&slots) || sidecar.len() < 4 * LEASE_LINE {
            return Err(ShmError::Bounds);
        }
        let control = crate::LeaseControl::decode(sidecar).map_err(|_| ShmError::Bounds)?;
        if control.write - control.read > u64::from(slots) {
            return Err(ShmError::Bounds);
        }
        let i = (seq % u64::from(slots)) as usize;
        Ok(Self {
            commit: u64_at(sidecar, LEASE_LINE + i * 8),
            pins: u32_at(sidecar, 2 * LEASE_LINE + i * 4),
            generation: u32_at(sidecar, 3 * LEASE_LINE + i * 4),
        })
    }

    pub fn sealed(&self, seq: u64) -> bool {
        seq.checked_add(1) == Some(self.commit)
    }
}

/// Bind a complete, private snapshot to the next physical slot. The cursor
/// can be ahead of the public tail while earlier records are still pinned.
/// Tagged records also require MAC verification by the caller.
pub fn validate_ring_snapshot(
    ctrl: &crate::RingControl,
    snap: &[u8],
    cursor: u64,
    seq: u64,
) -> Result<crate::RingRecordHeader, crate::CodecError> {
    use crate::{CodecError, REC_ALIGN};
    ctrl.validate()?;
    let [head, _, prod_epoch, _] = ctrl.producer;
    let [tail, first, _, _] = ctrl.consumer;
    if ctrl.run_state == 2
        || !(tail..head).contains(&cursor)
        || cursor & (REC_ALIGN as u64 - 1) != 0
        || seq < first
    {
        return Err(CodecError::Header);
    }
    let h = crate::parse_ring_record_header(snap)?;
    if h.seq != seq || h.epoch <= ctrl.retire_epoch || h.epoch > prod_epoch {
        return Err(CodecError::Stale);
    }
    if u32::from(h.rflags) != ctrl.flags & 1 {
        return Err(CodecError::Flags);
    }
    let remaining = ctrl.data_len - (cursor & (ctrl.data_len - 1));
    let size = h.length()?;
    let total = size.next_multiple_of(REC_ALIGN);
    if total as u64 > head - cursor
        || total as u64 > remaining
        || (h.kind == 0xffff && size as u64 != remaining)
    {
        return Err(CodecError::Bounds);
    }
    crate::validate(snap.get(..total).ok_or(CodecError::Short)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_spsc_frames() {
        use crate::{encode_ring_record_header, RingRecordHeader, DATA_OFF, RECORD_LEN};
        use std::sync::atomic::AtomicPtr;
        use std::time::{Duration, Instant};

        const CAPACITY: usize = 65536;
        const SIZE: usize = DATA_OFF + CAPACITY;
        const FRAME: usize = 1024;
        const HEAD: usize = 64;
        const TAIL: usize = 128;

        let mut words = vec![0u64; SIZE / 8];
        let base = AtomicPtr::new(words.as_mut_ptr().cast::<u8>());
        let deadline = Instant::now() + Duration::from_secs(30);
        let transfer = |producer: bool| -> Result<(), ShmError> {
            let ptr = base.load(Ordering::Relaxed);
            // SAFETY: The aligned, initialized vector outlives both scoped
            // threads. Only the two u64 cursors are shared concurrently.
            // Head publishes a complete frame and tail permits slot reuse.
            let view = unsafe { ShmView::from_raw_parts(ptr, SIZE)? };
            for seq in 0u64..256 {
                let cursor = seq * FRAME as u64;
                let next = cursor + FRAME as u64;
                let offset = DATA_OFF + cursor as usize % CAPACITY;
                let (peer, required) = if producer {
                    (TAIL, next.saturating_sub(CAPACITY as u64))
                } else {
                    (HEAD, next)
                };
                while view.load_u64_acquire(peer)? < required {
                    assert!(Instant::now() < deadline, "stalled at frame {seq}");
                    std::thread::yield_now();
                }
                if producer {
                    let mut frame = [seq as u8; FRAME];
                    let header = RingRecordHeader {
                        payload_len: (FRAME - RECORD_LEN) as u32,
                        kind: 2, rflags: 0, seq, epoch: 1, crc: 0, reserved: 0,
                    };
                    frame[..RECORD_LEN].copy_from_slice(&encode_ring_record_header(&header));
                    let covered = [&frame[..24], &frame[RECORD_LEN..]].concat();
                    frame[24..28].copy_from_slice(&crate::crc32c_masked_pure(&covered).to_le_bytes());
                    view.copy_in(offset, &frame)?;
                    view.store_u64_release(HEAD, next)?;
                } else {
                    let frame = view.copy_out(offset, FRAME)?;
                    assert_eq!(crate::validate(&frame).map(|h| h.seq), Ok(seq));
                    assert_eq!(frame[RECORD_LEN..], [seq as u8; FRAME - RECORD_LEN]);
                    view.store_u64_release(TAIL, next)?;
                }
            }
            Ok(())
        };
        std::thread::scope(|scope| {
            scope.spawn(|| assert_eq!(transfer(true), Ok(())));
            scope.spawn(|| assert_eq!(transfer(false), Ok(())));
        });
        assert_eq!(u64::from_le(words[HEAD / 8]), 256 * FRAME as u64);
        assert_eq!(words[TAIL / 8], words[HEAD / 8]);
    }

    #[test]
    fn lease_sidecar() -> Result<(), ShmError> {
        let mut sidecar = [0; 256];
        sidecar[..8].copy_from_slice(crate::LEASE_MAGIC);
        sidecar[16] = 1;
        sidecar[24] = 2;
        sidecar[40] = 1;
        sidecar[72] = 2;
        sidecar[132] = 1;
        sidecar[196] = 7;
        let slot = LeaseSlot::read(&sidecar, 4, 1)?;
        assert!(slot.sealed(1));
        assert!(!slot.sealed(5));
        assert_eq!((slot.pins, slot.generation), (1, 7));
        sidecar[40] = 3;
        assert!(LeaseSlot::read(&sidecar, 4, 1).is_err());
        Ok(())
    }

    #[test]
    fn mapping_access() -> Result<(), ShmError> {
        let mut words = [0u64; 512];
        let ptr = words.as_mut_ptr().cast::<u8>();
        // SAFETY: Initialized, aligned, private array outlives all accesses.
        let view = unsafe { ShmView::from_raw_parts(ptr, 4096)? };
        view.store_u64_release(4088, 17)?;
        assert_eq!(view.load_u64_acquire(4088)?, 17);
        view.store_u32_release(4, 99)?;
        assert_eq!(view.load_u32_acquire(4)?, 99);
        assert!(view.load_u64_acquire(4).is_err());
        assert!(view.store_u32_release(4096, 1).is_err());
        assert!(view.raw_ptr_at(usize::MAX, 1).is_err());
        view.copy_in(30, b"abc")?;
        view.zero_range(31, 1)?;
        assert_eq!(view.copy_out(30, 3)?, b"a\0c");
        Ok(())
    }

    #[test]
    fn snapshots_and_disjoint_ranges() -> Result<(), ShmError> {
        let mut bytes = [1; 4];
        assert_eq!(snapshot_with(&mut bytes, |b| b.fill(2)), [1, 1, 2, 2]);
        let (left, right) = split(&mut bytes, 2)?;
        left.fill(0);
        assert_eq!(right, &[2, 2]);
        assert!(view_mut(&mut bytes, usize::MAX, 1).is_err());
        assert_eq!(bounds_check(u64::MAX, 1, 4), None);
        Ok(())
    }

    #[test]
    fn threshold_and_bounds() -> Result<(), ShmError> {
        assert!(GuardedBuf::new(3, 2).is_err());
        for len in [0, LARGE_ALLOC_THRESHOLD, LARGE_ALLOC_THRESHOLD + 1] {
            let mut b = GuardedBuf::new(len, len)?;
            assert_eq!(b.is_os_mapped(), len > LARGE_ALLOC_THRESHOLD);
            assert!(b.write_from_slice(len, &[1]).is_err());
            if !b.is_empty() {
                b.write_from_slice(len - 1, &[3])?;
                assert_eq!(b.copy_to_vec()?.last(), Some(&3));
            }
        }
        Ok(())
    }
}
