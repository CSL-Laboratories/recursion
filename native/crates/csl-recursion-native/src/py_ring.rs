//! One producer and one consumer per mapping. Word-atomic control reads;
//! attach must not overlap another consumer. Peers must respect ownership of
//! published slots and use matching control word widths. No Rust reference ever
//! borrows the shared payload.

use crate::alloc_guard::{ensure_not_forked, private_bytes, try_alloc_bounded, Input, PinnedPyBuffer};
use crate::boundary::{RingControl, RingRecordHeader, ShmView, DATA_OFF};
use crate::{py_crypto, ring_err, Status, StatusExt, MAX_FRAME_BYTES};
use csl_ring_verus::{Counters, RingState, KIND_PAD, MAX_CURSOR};
use pyo3::{exceptions::{PyBufferError, PyRuntimeError}, ffi, prelude::*, sync::MutexExt, types::{PyBytes, PyInt}};
use std::{collections::VecDeque, ffi::c_int, time::Instant};
use std::sync::{atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst}, Arc, Mutex, MutexGuard, OnceLock};

const BAD: &str = "E_RING_FRAME_CORRUPT";
const PINS: &str = "E_RING_PIN_LEAK";
const STALE: &str = "E_RING_STALE_EPOCH";
const BUSY: &str = "lease released or exported";
type Peek = (RingRecordHeader, usize, Input, u64, u64, (u64, u64));
type Pop = (u64, u64, u16, Py<PyBytes>);

fn heartbeat() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    u64::try_from(START.get_or_init(Instant::now).elapsed().as_nanos()).unwrap_or(u64::MAX).saturating_add(1)
}

#[pyclass(frozen)]
pub struct NativeSpscRing(Arc<RingCore>);
struct RingCore { producer: bool, inner: Mutex<RingInner> }
struct Ticket { start: u64, pinned: bool }
struct RingInner { pin: Option<Box<PinnedPyBuffer>>, key: Option<[u8; 32]>, capacity: u64, ring_id: u64, consumer: bool, pending: VecDeque<Ticket>, cursor: u64, seq: u64, active_leases: u64 }

fn pins(v: &ShmView) -> Status<(u32, u32)> { Ok((v.load_u32_acquire(200).status()?, v.load_u32_acquire(204).status()?)) }
fn check_epoch(v: &ShmView, epoch: u64) -> Status<()> { if epoch <= v.load_u64_acquire(192).status()? || epoch > v.load_u64_acquire(80).status()? { Err(STALE) } else { Ok(()) } }

fn read_control(v: &ShmView) -> Status<RingControl> {
    let mut buf = [0u8; 256];
    buf[..64].copy_from_slice(&v.copy_out(0, 64).status()?);
    for _ in 0..16 {
        for off in (64..256).step_by(8) {
            if off == 200 { for p in [200, 204] { buf[p..p + 4].copy_from_slice(&v.load_u32_acquire(p).status()?.to_le_bytes()); } }
            else { buf[off..off + 8].copy_from_slice(&v.load_u64_acquire(off).status()?.to_le_bytes()); }
        }
        match RingControl::decode(&buf).status() {
            Ok(c) if (v.load_u64_acquire(128).status()?, v.load_u64_acquire(136).status()?, v.load_u64_acquire(144).status()?,
                v.load_u32_acquire(200).status()?, v.load_u32_acquire(204).status()?)
                == (c.consumer[0], c.consumer[1], c.consumer[2], c.pins_live, c.pins_prev) => return Ok(c),
            Err(code) if code != "E_SHM_BAD_HEADER" => return Err(code),
            Ok(_) | Err(_) => std::hint::spin_loop(),
        }
    }
    Err("E_SHM_BAD_HEADER")
}

impl RingCore {
    fn guard(&self, py: Python<'_>) -> PyResult<MutexGuard<'_, RingInner>> {
        ensure_not_forked(py)?;
        self.inner.lock_py_attached(py).map_err(|_| PyRuntimeError::new_err("ring poisoned"))
    }

    fn access<T>(&self, py: Python<'_>, f: impl FnOnce(&mut RingInner, &ShmView) -> Status<T>) -> PyResult<T> { self.with_inner(py, "shared ring", |r| f(r, &r.view()?)) }

    fn with_inner<T>(&self, py: Python<'_>, detail: &str, f: impl FnOnce(&mut RingInner) -> Status<T>) -> PyResult<T> {
        // Drop the guard before constructing any Python exception.
        let result = f(&mut *self.guard(py)?);
        result.map_err(|code| if code == BUSY { PyBufferError::new_err(BUSY) } else { ring_err(py, code, detail) })
    }

    fn seal_failure(&self, py: Python<'_>, error: Option<PyErr>) -> PyErr {
        let _ = self.access(py, |_, v| v.store_u64_release(208, 2).status());
        let Some(err) = error else { return ring_err(py, "E_RING_SEAL_DRIFT", "seal set changed"); };
        if !err.is_instance_of::<pyo3::exceptions::PyOSError>(py) { return err; }
        let drift = ring_err(py, "E_RING_SEAL_DRIFT", "seal query failed");
        drift.set_cause(py, Some(err));
        drift
    }

    fn take_checked(&self, py: Python<'_>, lease: bool, seal_checker: Option<&Bound<'_, PyAny>>) -> PyResult<Option<Peek>> {
        loop {
            let Some(frame) = self.access(py, |r, v| {
                if !r.consumer { return Err(BAD); }
                let result = r.peek(py, v);
                if matches!(result, Err("E_RING_CRC" | BAD | "E_RING_OVERSIZE" | "E_RING_ROLLBACK")) {
                    v.store_u64_release(208, 2).status()?;
                }
                // Without a callback, keep concurrent callers serialized through commit.
                if let (None, Ok(Some(f))) = (seal_checker, &result) { r.commit(v, lease, f)?; }
                result
            })? else { return Ok(None); };
            // Only the private copy crosses the unlocked Python call.
            if let Some(checker) = seal_checker {
                match checker.call0().and_then(|res| res.is_truthy()) {
                    Ok(true) => self.access(py, |r, v| r.commit(v, lease, &frame))?,
                    failure => return Err(self.seal_failure(py, failure.err())),
                }
            }
            if frame.0.kind != KIND_PAD { return Ok(Some(frame)); }
        }
    }
}

impl RingInner {
    fn view(&self) -> Status<ShmView> { self.pin.as_deref().ok_or(BAD)?.mapping() }
    fn tail_seq(&self) -> Status<u64> { self.seq.checked_sub(self.pending.len() as u64).ok_or(PINS) }
    fn conserved(&self, v: &ShmView) -> Status<(u32, u32)> {
        let (live, prev) = pins(v)?;
        if u64::from(live) + u64::from(prev) == self.active_leases { Ok((live, prev)) } else { Err(PINS) }
    }

    fn publish(&mut self, v: &ShmView) -> Status<()> {
        if self.pending.front().is_some_and(|t| t.pinned) { return Ok(()); }
        while self.pending.front().is_some_and(|t| !t.pinned) { self.pending.pop_front(); }
        let tail = self.pending.front().map_or(self.cursor, |t| t.start);
        v.store_u64_release(136, self.tail_seq()?).status()?;
        v.store_u64_release(152, heartbeat()).status()?;
        v.store_u64_release(128, tail).status()
    }

    fn position(&self, v: &ShmView) -> Status<(u64, u64)> {
        if v.load_u64_acquire(208).status()? > 1 { return Err("E_RING_DEAD"); }
        self.conserved(v)?;
        let (tail, seq) = (v.load_u64_acquire(128).status()?, v.load_u64_acquire(136).status()?);
        // When idle, sample the mapped position without changing the cached cursor.
        let Some(first) = self.pending.front() else { return Ok((tail, seq)); };
        if first.start != tail || seq != self.tail_seq()? { return Err(BAD); }
        Ok((self.cursor, self.seq))
    }

    fn available(&self, v: &ShmView, cursor: u64) -> Status<u64> {
        let head = v.load_u64_acquire(64).status()?;
        if head > MAX_CURSOR || (head | cursor) & 63 != 0 { return Err(BAD); }
        if self.pending.front().is_some_and(|t| head.saturating_sub(t.start) > self.capacity) { return Err(BAD); }
        head.checked_sub(cursor).filter(|&d| d <= self.capacity).ok_or(BAD)
    }

    fn peek(&self, py: Python<'_>, v: &ShmView) -> Status<Option<Peek>> {
        let (cursor, seq) = self.position(v)?;
        let available = match self.available(v, cursor)? { 0 => return Ok(None), n => n };
        // Refuse draining when inherited pins remain untracked in pending;
        // unlike pure Python, native never advances tail over external leases.
        if self.pending.is_empty() && self.active_leases != 0 { return Err(PINS); }
        let pos = cursor & (self.capacity - 1);
        let start = DATA_OFF + pos as usize;
        let (mut bytes, src) = ([0; 32], v.raw_ptr_at(start, 32).status()?);
        // SAFETY: The published, aligned slot is held until tail advances.
        // The checked source spans 32 bytes and is disjoint from the stack.
        unsafe { std::ptr::copy_nonoverlapping(src, bytes.as_mut_ptr(), 32) };
        let h = RingRecordHeader::unpack_raw(&bytes).status()?;
        let len = 32 + h.payload_len as usize + 32 * usize::from(h.rflags & 1);
        let total = len.next_multiple_of(64) as u64;
        if total > available || pos + total > self.capacity { return Err(BAD); }
        let body = if len - 32 <= MAX_FRAME_BYTES { Input::Heap(v.copy_out(start + 32, len - 32).status()?) }
                   else { Input::large_body(v, start + 32, len - 32)? };
        let crc = || py_crypto::check_crc(&bytes[..24], &body, h.crc);
        if body.len() > 4096 { py.detach(crc)?; } else { crc()?; }
        if h.reserved != 0 || h.seq != seq || h.seq == u64::MAX { return Err(BAD); }
        if !matches!(h.kind, 1 | 2 | KIND_PAD) { return Err("E_RING_BAD_KIND"); }
        if h.rflags != u16::from(self.key.is_some()) { return Err("E_RING_BAD_FLAGS"); }
        check_epoch(v, h.epoch)?;
        if h.kind == KIND_PAD && pos + len as u64 != self.capacity { return Err(BAD); }
        if let (Some(key), id) = (&self.key, self.ring_id) {
            let mac = || py_crypto::check_mac(key, id, &bytes[..24], &body, h.payload_len as usize);
            if body.len() > 4096 { py.detach(mac)?; } else { mac()?; }
        }
        Ok(Some((h, start + 32, body, total, cursor, (self.cursor, self.seq))))
    }

    fn commit(&mut self, v: &ShmView, lease: bool, frame: &Peek) -> Status<()> {
        let (h, _, _, total, cursor, at) = *frame;
        if !self.consumer || (self.cursor, self.seq) != at { return Err(BAD); }
        if self.pending.is_empty() && self.active_leases != 0 { return Err(PINS); }
        if self.position(v)? != (cursor, h.seq) { return Err(BAD); }
        let next = (cursor.checked_add(total).ok_or(BAD)?, h.seq.checked_add(1).ok_or(BAD)?);
        if !self.available(v, cursor).is_ok_and(|n| n >= total) { return v.store_u64_release(208, 2).status().and(Err(BAD)); }
        check_epoch(v, h.epoch)?;
        let pinned = lease && h.kind != KIND_PAD;
        let direct = !pinned && self.pending.is_empty();
        if !direct { self.pending.try_reserve(1).map_err(|_| "E_ALLOC_BOUND")?; }
        if pinned {
            if h.epoch != v.load_u64_acquire(144).status()? { return Err("E_LEASE_STALE_EPOCH"); }
            let live = v.load_u32_acquire(200).status()?.checked_add(1).ok_or(PINS)?;
            let active = self.active_leases.checked_add(1).ok_or(PINS)?;
            v.store_u32_release(200, live).status()?;
            self.active_leases = active;
        }
        (self.cursor, self.seq) = next;
        if direct { return self.publish(v); }
        self.pending.push_back(Ticket { start: cursor, pinned });
        Ok(())
    }
}

#[pymethods]
impl NativeSpscRing {
    #[staticmethod]
    #[pyo3(signature = (buf, role, mac_key=None))]
    fn attach(py: Python<'_>, buf: &Bound<'_, PyAny>, role: &str, mac_key: Option<&Bound<'_, PyAny>>) -> PyResult<Self> {
        ensure_not_forked(py)?;
        let key = mac_key.map(|k| py_crypto::bounded_input_with(k, 32, "E_RING_MAC_UNAVAILABLE", ring_err)).transpose()?;
        let pin = PinnedPyBuffer::acquire(buf)?;
        let admit = || -> Status<RingInner> {
            let v = pin.mapping()?;
            let ctrl = read_control(&v)?;
            if !matches!(role, "producer" | "consumer" | "both") || v.map_len() != DATA_OFF + ctrl.data_len as usize { return Err("E_SHM_BAD_HEADER"); }
            if (ctrl.flags & 1 != 0) != key.is_some() { return Err("E_RING_MAC_UNAVAILABLE"); }
            let key = key.as_deref().map(TryInto::try_into).transpose().map_err(|_| "E_RING_MAC_UNAVAILABLE")?;
            Ok(RingInner { pin: Some(pin), key, capacity: ctrl.data_len, ring_id: ctrl.ring_id, consumer: role != "producer",
                pending: VecDeque::new(), cursor: ctrl.consumer[0], seq: ctrl.consumer[1], active_leases: u64::from(ctrl.pins_live) + u64::from(ctrl.pins_prev) })
        };
        let inner = admit().map_err(|code| ring_err(py, code, "attach"))?;
        Ok(Self(Arc::new(RingCore { producer: role != "consumer", inner: Mutex::new(inner) })))
    }

    fn try_push(&self, py: Python<'_>, kind: &Bound<'_, PyAny>, payload: &Bound<'_, PyAny>) -> PyResult<Option<u64>> {
        ensure_not_forked(py)?;
        if !self.0.producer { return Err(ring_err(py, BAD, "wrong role")); }
        let kind = kind.cast_exact::<PyInt>().ok().and_then(|v| v.extract::<u16>().ok())
            .filter(|&k| matches!(k, 1 | 2)).ok_or_else(|| ring_err(py, "E_RING_BAD_KIND", "kind"))?;
        // The call owns the immutable argument across detach. Other exporters
        // must be snapshotted before taking the mutex or releasing Python.
        let snapshot;
        let body: &[u8] = if let Ok(b) = payload.cast_exact::<PyBytes>() { b.as_bytes() } else {
            snapshot = py_crypto::bounded_input_with(payload, MAX_FRAME_BYTES, "E_ALLOC_BOUND", ring_err)?;
            &snapshot
        };
        if body.len() > MAX_FRAME_BYTES { return Err(ring_err(py, "E_ALLOC_BOUND", "input length")); }
        self.0.access(py, |r, v| {
            if v.load_u64_acquire(208).status()? != 0 { return Err(BAD); }
            let (epoch, retire_epoch) = (v.load_u64_acquire(80).status()?, v.load_u64_acquire(192).status()?);
            if epoch <= retire_epoch { return Err(STALE); }
            let counts = Counters { head: v.load_u64_acquire(64).status()?, tail: v.load_u64_acquire(128).status()?,
                prod_seq: v.load_u64_acquire(72).status()?, prod_epoch: epoch, retire_epoch, ..Counters::default() };
            let (key, id) = (r.key.as_ref().map(|k| k.as_slice()), r.ring_id);
            let Some(plan) = RingState::plan(r.capacity, counts, body.len(), key.is_some()).status()? else { return Ok(None); };
            let write = |off: u64, k, s, data: &[u8]| -> Status<()> {
                let seal = || py_crypto::seal(key, id, k, s, epoch, data);
                let frame = if data.len() > 4096 { py.detach(seal)? } else { seal()? };
                v.copy_in(DATA_OFF + off as usize, private_bytes(&frame)).status()
            };
            if let Some((s, len)) = plan.pad_record().status()? { write(r.capacity - plan.pad_bytes, KIND_PAD, s, &try_alloc_bounded(len, MAX_FRAME_BYTES)?)?; }
            write(plan.offset, kind, plan.seq, body)?;
            v.store_u64_release(72, plan.seq + 1).status()?;
            v.store_u64_release(88, heartbeat()).status()?;
            v.store_u64_release(64, counts.head + plan.pad_bytes + plan.total_bytes).status()?;
            Ok(Some(plan.seq))
        })
    }

    #[pyo3(signature = (seal_checker=None))]
    fn try_pop(&self, py: Python<'_>, seal_checker: Option<&Bound<'_, PyAny>>) -> PyResult<Option<Pop>> {
        Ok(self.0.take_checked(py, false, seal_checker)?.map(|(h, _, bytes, ..)|
            (h.seq, h.epoch, h.kind, PyBytes::new(py, &bytes[..h.payload_len as usize]).unbind())))
    }

    #[pyo3(signature = (seal_checker=None))]
    fn pop_lease(&self, py: Python<'_>, seal_checker: Option<&Bound<'_, PyAny>>) -> PyResult<Option<NativeLease>> {
        Ok(self.0.take_checked(py, true, seal_checker)?.map(|(h, payload_off, ..)| NativeLease {
            core: self.0.clone(), seq: h.seq, epoch: h.epoch, kind: h.kind, payload_off, payload_len: h.payload_len as usize,
            released: AtomicBool::new(false), active_exports: AtomicUsize::new(0),
        }))
    }

    fn epoch(&self, py: Python<'_>) -> PyResult<u64> { self.0.access(py, |_, v| v.load_u64_acquire(if self.0.producer { 80 } else { 144 }).status()) }
    fn pins(&self, py: Python<'_>) -> PyResult<(u32, u32)> { self.0.access(py, |_, v| pins(v)) }
    fn advance_epoch(&self, py: Python<'_>) -> PyResult<u64> { ensure_not_forked(py)?; if self.0.producer { self.advance_prod_epoch(py) } else { self.advance_cons_epoch(py) } }
    fn advance_prod_epoch(&self, py: Python<'_>) -> PyResult<u64> {
        self.0.access(py, |_, v| {
            if !self.0.producer || v.load_u64_acquire(208).status()? != 0 { return Err(BAD); }
            let next = v.load_u64_acquire(80).status()?.checked_add(1).ok_or("E_RING_EXHAUSTED")?;
            v.store_u64_release(80, next).status().map(|_| next)
        })
    }
    fn advance_cons_epoch(&self, py: Python<'_>) -> PyResult<u64> {
        self.0.access(py, |r, v| {
            if !r.consumer { return Err(BAD); }
            if v.load_u64_acquire(208).status()? > 1 { return Err("E_RING_DEAD"); }
            let (live, prev) = r.conserved(v)?;
            if prev != 0 { return Err(STALE); }
            let next = v.load_u64_acquire(144).status()?.checked_add(1).ok_or(STALE)?;
            v.store_u32_release(204, live).status()?;
            v.store_u32_release(200, 0).status()?;
            v.store_u64_release(144, next).status().map(|_| next)
        })
    }
    fn retire(&self, py: Python<'_>, epoch: &Bound<'_, PyAny>) -> PyResult<bool> {
        let parsed = epoch.cast_exact::<PyInt>().ok().and_then(|v| v.extract::<u64>().ok());
        self.0.access(py, |_, v| {
            if v.load_u64_acquire(208).status()? != 0 { return Err(BAD); }
            let (epoch, cons) = (parsed.ok_or(STALE)?, v.load_u64_acquire(144).status()?);
            if !self.0.producer || epoch < v.load_u64_acquire(192).status()? || epoch >= cons
                || (epoch == cons - 1 && pins(v)?.1 != 0) { return Ok(false); }
            v.store_u64_release(192, epoch).status().map(|_| true)
        })
    }
    fn close(&self, py: Python<'_>) -> PyResult<()> {
        self.0.with_inner(py, "outstanding leases", |r| {
            let busy = |pin: &PinnedPyBuffer| r.active_leases != 0 || pin.mapping().and_then(|v| r.conserved(&v)).is_err();
            if r.consumer && r.pin.as_deref().is_some_and(busy) { return Err(PINS); }
            Ok(r.pin.take())
        }).map(drop) // Release the Python buffer after with_inner drops the guard.
    }
}

#[pyclass(frozen)]
pub struct NativeLease {
    core: Arc<RingCore>,
    #[pyo3(get)] seq: u64, #[pyo3(get)] epoch: u64, #[pyo3(get)] kind: u16,
    payload_off: usize, payload_len: usize, released: AtomicBool, active_exports: AtomicUsize,
}

#[pymethods]
impl NativeLease {
    fn release(&self, py: Python<'_>) -> PyResult<()> {
        self.core.with_inner(py, "shared ring", |r| {
            // Test release under the same guard as close and export creation.
            if self.released.load(SeqCst) { return Ok(()); }
            if self.active_exports.load(SeqCst) != 0 { return Err(BUSY); }
            let v = &r.view()?;
            r.conserved(v)?;
            let index = usize::try_from(self.seq.checked_sub(r.tail_seq()?).ok_or(PINS)?).map_err(|_| PINS)?;
            let t = r.pending.get_mut(index).filter(|t| t.pinned).ok_or(PINS)?;
            let off = match v.load_u64_acquire(144).status()?.checked_sub(self.epoch) {
                Some(0) => 200, Some(1) => 204, _ => return Err("E_LEASE_STALE_EPOCH"),
            };
            let count = v.load_u32_acquire(off).status()?.checked_sub(1).ok_or(PINS)?;
            let active = r.active_leases.checked_sub(1).ok_or(PINS)?;
            v.store_u32_release(off, count).status()?;
            t.pinned = false;
            r.active_leases = active;
            self.released.store(true, SeqCst);
            r.publish(v)?;
            r.conserved(v).map(|_| ())
        })
    }
    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> { slf }
    fn __exit__(&self, py: Python<'_>, _exc_type: &Bound<'_, PyAny>, _exc_val: &Bound<'_, PyAny>, _exc_tb: &Bound<'_, PyAny>) -> PyResult<bool> { self.release(py).map(|()| false) }
    unsafe fn __getbuffer__(slf: Bound<'_, Self>, view: *mut ffi::Py_buffer, flags: c_int) -> PyResult<()> {
        let lease = slf.get();
        if view.is_null() || flags & ffi::PyBUF_WRITABLE != 0 { return Err(PyBufferError::new_err(BUSY)); }
        let data = lease.core.with_inner(slf.py(), "shared ring", |r| {
            if lease.released.load(SeqCst) { return Err(BUSY); }
            let ptr = r.view()?.raw_ptr_at(lease.payload_off, lease.payload_len).status()?;
            // Only increments take this guard. Concurrent releases can only reduce the count.
            if lease.active_exports.load(SeqCst) == usize::MAX { return Err(BUSY); }
            lease.active_exports.fetch_add(1, SeqCst);
            Ok(ptr)
        })?;
        // FillInfo sets the byte format, shape and
        // strides as requested and owns exactly one reference to the exporter.
        let len = lease.payload_len as isize;
        // SAFETY: The active export holds the slot until releasebuffer runs.
        if unsafe { ffi::PyBuffer_FillInfo(view, slf.as_ptr(), data.cast_mut().cast(), len, 1, flags) } != 0 {
            lease.active_exports.fetch_sub(1, SeqCst);
            return Err(PyErr::fetch(slf.py()));
        }
        Ok(())
    }
    unsafe fn __releasebuffer__(slf: Bound<'_, Self>, _view: *mut ffi::Py_buffer) { slf.get().active_exports.fetch_sub(1, SeqCst); }
}

impl Drop for NativeLease {
    fn drop(&mut self) { if !self.released.load(SeqCst) { Python::try_attach(|py| self.release(py).ok()); } }
}

#[cfg(test)]
mod tests {
    use super::*;
    use csl_ring_verus::MIN_CAPACITY;
    use pyo3::types::{PyByteArray, PyMemoryView};

    fn py_int(py: Python<'_>, value: u64) -> Bound<'_, PyAny> { PyInt::new(py, value).into_any() }

    fn ring(py: Python<'_>, tagged: bool) -> PyResult<NativeSpscRing> {
        let control = RingControl {
            flags: 6 | u32::from(tagged),
            data_len: MIN_CAPACITY,
            ring_id: 7,
            epoch_base: 1,
            producer: [0, 0, 1, 0],
            consumer: [0, 0, 1, 0],
            retire_epoch: 0,
            pins_live: 0,
            pins_prev: 0,
            run_state: 0,
        };
        let header = control.encode().map_err(|e| PyRuntimeError::new_err(e.code()))?;
        let buf = PyByteArray::new_with(py, DATA_OFF + MIN_CAPACITY as usize, |bytes| {
            bytes[..header.len()].copy_from_slice(&header);
            Ok(())
        })?;
        let key = tagged.then(|| PyBytes::new(py, &[7; 32]));
        NativeSpscRing::attach(py, &buf, "both", key.as_ref().map(Bound::as_any))
    }

    fn refusal<T>(py: Python<'_>, result: PyResult<T>, expected: &str) -> PyResult<()> {
        let Err(err) = result else { return Err(PyRuntimeError::new_err("expected refusal")); };
        assert_eq!(err.value(py).getattr("code")?.extract::<String>()?, expected);
        Ok(())
    }

    fn store(ring: &NativeSpscRing, py: Python<'_>, off: usize, value: u64) -> PyResult<()> {
        ring.0.access(py, |_, v| v.store_u64_release(off, value).status())
    }

    fn load(ring: &NativeSpscRing, py: Python<'_>, off: usize) -> PyResult<u64> {
        ring.0.access(py, |_, v| v.load_u64_acquire(off).status())
    }

    #[test]
    fn retired_producer_and_run_states() -> PyResult<()> {
        Python::initialize();
        Python::attach(|py| {
            let r = ring(py, false)?;
            let data = PyBytes::new(py, b"x");
            assert_eq!(r.advance_cons_epoch(py)?, 2);
            assert!(r.retire(py, &py_int(py, 1))?);
            refusal(py, r.try_push(py, &py_int(py, 1), &data), STALE)?;
            refusal(py, r.try_push(py, &py_int(py, 3), &data), "E_RING_BAD_KIND")?;
            let oversized = PyBytes::new(py, &vec![0; MAX_FRAME_BYTES + 1]);
            refusal(py, r.try_push(py, &py_int(py, 1), &oversized), "E_ALLOC_BOUND")?;
            assert_eq!((load(&r, py, 64)?, load(&r, py, 72)?), (0, 0));
            assert_eq!(r.advance_epoch(py)?, 2);
            assert_eq!(r.try_push(py, &py_int(py, 1), &data)?, Some(0));
            store(&r, py, 208, 1)?;
            refusal(py, r.try_push(py, &py_int(py, 1), &data), BAD)?;
            refusal(py, r.advance_prod_epoch(py), BAD)?;
            refusal(py, r.retire(py, &py_int(py, 1)), BAD)?;
            assert!(r.try_pop(py, None)?.is_some());
            assert_eq!(r.advance_cons_epoch(py)?, 3);
            store(&r, py, 208, 2)?;
            refusal(py, r.advance_cons_epoch(py), "E_RING_DEAD")?;
            refusal(py, r.advance_epoch(py), BAD)?;
            refusal(py, r.retire(py, &py_int(py, 2)), BAD)?;
            assert_eq!((r.epoch(py)?, load(&r, py, 144)?, load(&r, py, 192)?), (2, 3, 1));
            r.close(py)
        })
    }

    #[test]
    fn invalid_windows_precede_header_reads_and_prevent_commit() -> PyResult<()> {
        Python::initialize();
        Python::attach(|py| {
            for head in [0, MIN_CAPACITY + 128, MAX_CURSOR + 64, 65] {
                let r = ring(py, false)?;
                store(&r, py, 128, 64)?;
                store(&r, py, 64, head)?;
                // This header would produce E_RING_OVERSIZE if read.
                r.0.access(py, |_, v| v.copy_in(DATA_OFF + 64, &u32::MAX.to_le_bytes()).status())?;
                refusal(py, r.try_pop(py, None), BAD)?;
                assert_eq!(load(&r, py, 208)?, 2);
                r.close(py)?;
            }
            for head in [0, 64, MIN_CAPACITY + 64, MAX_CURSOR + 64] {
                let r = ring(py, false)?;
                assert_eq!(r.try_push(py, &py_int(py, 2), &PyBytes::new(py, &[1; 33]))?, Some(0));
                let frame = r.0.access(py, |inner, v| inner.peek(py, v)?.ok_or(BAD))?;
                // Model the unlocked interval across the seal callback.
                store(&r, py, 64, head)?;
                refusal(py, r.0.access(py, |inner, v| inner.commit(v, true, &frame)), BAD)?;
                assert_eq!(r.pins(py)?, (0, 0));
                assert_eq!((load(&r, py, 128)?, load(&r, py, 136)?, load(&r, py, 208)?), (0, 0, 2));
                r.close(py)?;
            }
            Ok(())
        })
    }

    #[test]
    fn detached_push_and_direct_publish() -> PyResult<()> {
        Python::initialize();
        Python::attach(|py| {
            for tagged in [false, true] {
                let r = ring(py, tagged)?;
                let body = vec![42; 8193];
                let immutable = PyBytes::new(py, &body);
                let mutable = PyByteArray::new(py, &body);
                assert_eq!(r.try_push(py, &py_int(py, 1), &immutable)?, Some(0));
                assert_eq!(r.try_push(py, &py_int(py, 2), &mutable)?, Some(1));
                mutable.set_item(0, 1)?;
                for expected in 0..2 {
                    let (seq, epoch, kind, data) = r.try_pop(py, None)?
                        .ok_or_else(|| PyRuntimeError::new_err("missing record"))?;
                    assert_eq!((seq, epoch, kind), (expected, 1, expected as u16 + 1));
                    assert_eq!(data.bind(py).as_bytes(), body);
                    assert_eq!(r.0.guard(py)?.pending.capacity(), 0);
                }
                assert_eq!(load(&r, py, 64)?, load(&r, py, 128)?);
                assert_eq!(load(&r, py, 136)?, 2);
                assert!(load(&r, py, 152)? > 0);
                r.close(py)?;
            }
            Ok(())
        })
    }

    #[test]
    fn export_blocks_retirement_until_last_unpin() -> PyResult<()> {
        Python::initialize();
        Python::attach(|py| {
            let r = ring(py, false)?;
            for i in 0..3 {
                assert_eq!(r.try_push(py, &py_int(py, 1), &PyBytes::new(py, b"lease"))?, Some(i));
            }
            let missing = || PyRuntimeError::new_err("missing lease");
            let first = Bound::new(py, r.pop_lease(py, None)?.ok_or_else(missing)?)?;
            assert!(r.try_pop(py, None)?.is_some());
            let last = r.pop_lease(py, None)?.ok_or_else(missing)?;
            let export = PyMemoryView::from(&first)?;
            assert!(export.getattr("readonly")?.is_truthy()?);
            assert!(matches!(first.get().release(py), Err(e) if e.is_instance_of::<PyBufferError>(py)));
            r.advance_cons_epoch(py)?;
            drop(last);
            assert_eq!(r.pins(py)?, (0, 1));
            assert!(!r.retire(py, &py_int(py, 1))?);
            assert_eq!(load(&r, py, 128)?, 0);
            drop(export);
            first.get().release(py)?;
            assert_eq!(r.pins(py)?, (0, 0));
            assert_eq!((load(&r, py, 128)?, load(&r, py, 136)?), (192, 3));
            assert!(r.retire(py, &py_int(py, 1))?);
            r.close(py)?;
            first.get().release(py)?;
            assert!(matches!(PyMemoryView::from(&first), Err(e) if e.is_instance_of::<PyBufferError>(py)));
            Ok(())
        })
    }
}
