//! One producer and one consumer per mapping. Attach while quiescent.
//! Peers must respect ownership of published slots and use matching control
//! word widths. No Rust reference ever borrows the shared payload.

use crate::alloc_guard::{ensure_not_forked, private_bytes, try_alloc_bounded, Input, PinnedPyBuffer};
use crate::boundary::{RingControl, RingRecordHeader, ShmView, DATA_OFF};
use crate::{py_crypto, ring_err, Status, StatusExt, MAX_FRAME_BYTES};
use csl_ring_verus::{Counters, RingState, KIND_PAD};
use pyo3::{exceptions::{PyBufferError, PyRuntimeError}, ffi, prelude::*, sync::MutexExt, types::{PyBytes, PyInt}};
use std::{collections::VecDeque, ffi::c_int, time::Instant};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

const BAD: &str = "E_RING_FRAME_CORRUPT";
const PINS: &str = "E_RING_PIN_LEAK";
const STALE: &str = "E_RING_STALE_EPOCH";
const BUSY: &str = "lease released or exported";
type Frame = (RingRecordHeader, usize, Input);
type Peek = (RingRecordHeader, usize, Input, u64, u64, u64);
type Pop = (u64, u64, u16, Py<PyBytes>);

fn heartbeat() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_nanos() as u64 + 1
}

#[pyclass(frozen)]
pub struct NativeSpscRing(Arc<RingCore>);
struct RingCore(Mutex<RingInner>);
struct Ticket { start: u64, pinned: bool }
struct RingInner {
    pin: Option<Box<PinnedPyBuffer>>, key: Option<Input>,
    capacity: u64, ring_id: u64, producer: bool, consumer: bool,
    pending: VecDeque<Ticket>, cursor: u64, seq: u64, active_leases: u64,
}

fn pins(v: &ShmView) -> Status<(u32, u32)> { Ok((v.load_u32_acquire(200).status()?, v.load_u32_acquire(204).status()?)) }

impl RingCore {
    fn guard(&self, py: Python<'_>) -> PyResult<MutexGuard<'_, RingInner>> {
        ensure_not_forked(py)?;
        self.0.lock_py_attached(py).map_err(|_| PyRuntimeError::new_err("ring poisoned"))
    }

    fn access<T>(&self, py: Python<'_>, f: impl FnOnce(&mut RingInner, &ShmView) -> Status<T>) -> PyResult<T> {
        let mut inner = self.guard(py)?;
        let result = inner.pin.as_deref().ok_or(BAD).and_then(PinnedPyBuffer::mapping).and_then(|v| f(&mut inner, &v));
        drop(inner);
        result.map_err(|code| if code == BUSY { PyBufferError::new_err(BUSY) } else { ring_err(py, code, "shared ring") })
    }

    fn seal_failure(&self, py: Python<'_>, error: Option<PyErr>) -> PyErr {
        let _ = self.access(py, |_, v| v.store_u64_release(208, 2).status());
        let Some(err) = error else { return ring_err(py, "E_RING_SEAL_DRIFT", "seal set changed"); };
        if !err.is_instance_of::<pyo3::exceptions::PyOSError>(py) { return err; }
        let drift = ring_err(py, "E_RING_SEAL_DRIFT", "seal query failed");
        drift.set_cause(py, Some(err));
        drift
    }

    fn take_checked(&self, py: Python<'_>, lease: bool, seal_checker: Option<&Bound<'_, PyAny>>) -> PyResult<Option<Frame>> {
        loop {
            let (Some(frame), at) = self.access(py, |r, v| {
                if !r.consumer || r.pin.is_none() { return Err(BAD); }
                let result = r.peek(py, v);
                if matches!(result, Err("E_RING_CRC" | BAD | "E_RING_OVERSIZE" | "E_RING_ROLLBACK")) {
                    v.store_u64_release(208, 2).status()?;
                }
                // Without a callback, keep concurrent callers serialized through commit.
                let at = (r.cursor, r.seq);
                if let (None, Ok(Some(f))) = (seal_checker, &result) { r.commit(v, lease, f, at)?; }
                Ok((result?, at))
            })? else { return Ok(None); };
            // Only the private copy crosses the unlocked Python call.
            if let Some(checker) = seal_checker {
                match checker.call0().and_then(|res| res.is_truthy()) {
                    Ok(true) => self.access(py, |r, v| r.commit(v, lease, &frame, at))?,
                    failure => return Err(self.seal_failure(py, failure.err())),
                }
            }
            let (h, off, body, ..) = frame;
            if h.kind != KIND_PAD { return Ok(Some((h, off, body))); }
        }
    }
}

impl RingInner {
    fn conserved(&self, v: &ShmView) -> Status<()> {
        let (live, prev) = pins(v)?;
        if u64::from(live) + u64::from(prev) == self.active_leases { Ok(()) } else { Err(PINS) }
    }

    fn publish(&mut self, v: &ShmView) -> Status<()> {
        if self.pending.front().is_none_or(|t| t.pinned) { return Ok(()); }
        while self.pending.front().is_some_and(|t| !t.pinned) { self.pending.pop_front(); }
        let tail = self.pending.front().map_or(self.cursor, |t| t.start);
        v.store_u64_release(136, self.seq - self.pending.len() as u64).status()?;
        v.store_u64_release(152, heartbeat()).status()?;
        v.store_u64_release(128, tail).status()
    }

    fn position(&self, v: &ShmView) -> Status<(u64, u64)> {
        if v.load_u64_acquire(208).status()? > 1 { return Err("E_RING_DEAD"); }
        self.conserved(v)?;
        let tail = v.load_u64_acquire(128).status()?;
        // When idle, sample the mapped position without changing the cached cursor.
        let Some(first) = self.pending.front() else { return Ok((tail, v.load_u64_acquire(136).status()?)); };
        if first.start != tail { return Err(BAD); }
        Ok((self.cursor, self.seq))
    }

    fn peek(&self, py: Python<'_>, v: &ShmView) -> Status<Option<Peek>> {
        let (cursor, seq) = self.position(v)?;
        let head = v.load_u64_acquire(64).status()?;
        if (head | cursor) & 63 != 0 { return Err(BAD); }
        if head == cursor { return Ok(None); }
        // Refuse draining when inherited pins remain untracked in pending;
        // unlike pure Python, native never advances tail over external leases.
        if self.pending.is_empty() && self.active_leases != 0 { return Err(PINS); }
        let pos = cursor & (self.capacity - 1);
        let start = DATA_OFF + pos as usize;
        let bytes = v.copy_out(start, 32).status()?;
        let h = RingRecordHeader::unpack_raw(&bytes).status()?;
        let len = 32 + h.payload_len as usize + 32 * usize::from(h.rflags & 1);
        let total = len.next_multiple_of(64) as u64;
        if !(total..=self.capacity).contains(&head.checked_sub(cursor).ok_or(BAD)?)
            || pos + total > self.capacity { return Err(BAD); }
        let body = if len - 32 <= MAX_FRAME_BYTES { Input::Heap(v.copy_out(start + 32, len - 32).status()?) }
                   else { Input::large_body(v, start + 32, len - 32)? };
        let crc = || py_crypto::check_crc(&bytes[..24], &body, h.crc);
        if body.len() > 4096 { py.detach(crc)?; } else { crc()?; }
        if h.reserved != 0 || h.seq != seq || h.seq == u64::MAX { return Err(BAD); }
        if !matches!(h.kind, 1 | 2 | KIND_PAD) { return Err("E_RING_BAD_KIND"); }
        if h.rflags != u16::from(self.key.is_some()) { return Err("E_RING_BAD_FLAGS"); }
        if h.epoch <= v.load_u64_acquire(192).status()? || h.epoch > v.load_u64_acquire(80).status()? { return Err(STALE); }
        if h.kind == KIND_PAD && pos + len as u64 != self.capacity { return Err(BAD); }
        if let Some(key) = self.key.as_deref() {
            let id = self.ring_id;
            let mac = || py_crypto::check_mac(key, id, &bytes[..24], &body, h.payload_len as usize);
            if body.len() > 4096 { py.detach(mac)?; } else { mac()?; }
        }
        Ok(Some((h, start + 32, body, total, cursor, seq)))
    }

    fn commit(&mut self, v: &ShmView, lease: bool, frame: &Peek, at: (u64, u64)) -> Status<()> {
        let (h, _, _, total, cursor, seq) = *frame;
        if !self.consumer || self.pin.is_none() || (self.cursor, self.seq) != at { return Err(BAD); }
        if self.pending.is_empty() && self.active_leases != 0 { return Err(PINS); }
        if self.position(v)? != (cursor, seq) { return Err(BAD); }
        let pinned = lease && h.kind != KIND_PAD;
        self.pending.try_reserve(1).map_err(|_| "E_ALLOC_BOUND")?;
        if pinned {
            if h.epoch != v.load_u64_acquire(144).status()? { return Err("E_LEASE_STALE_EPOCH"); }
            let live = v.load_u32_acquire(200).status()?.checked_add(1).ok_or(PINS)?;
            v.store_u32_release(200, live).status()?;
            self.active_leases += 1;
        }
        self.pending.push_back(Ticket { start: cursor, pinned });
        (self.cursor, self.seq) = (cursor + total, seq + 1);
        self.publish(v)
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
            let ctrl = RingControl::decode(&v.copy_out(0, 256).status()?).status()?;
            if !matches!(role, "producer" | "consumer" | "both")
                || v.map_len() != DATA_OFF + ctrl.data_len as usize { return Err("E_SHM_BAD_HEADER"); }
            if (ctrl.flags & 1 != 0) != key.is_some()
                || key.as_ref().is_some_and(|k| k.len() != 32) { return Err("E_RING_MAC_UNAVAILABLE"); }
            Ok(RingInner { pin: Some(pin), key, capacity: ctrl.data_len, ring_id: ctrl.ring_id,
                producer: role != "consumer", consumer: role != "producer", pending: VecDeque::new(),
                cursor: ctrl.consumer[0], seq: ctrl.consumer[1],
                active_leases: u64::from(ctrl.pins_live) + u64::from(ctrl.pins_prev),
            })
        };
        let inner = admit().map_err(|code| ring_err(py, code, "attach"))?;
        Ok(Self(Arc::new(RingCore(Mutex::new(inner)))))
    }

    fn try_push(&self, py: Python<'_>, kind: &Bound<'_, PyAny>, payload: &Bound<'_, PyAny>) -> PyResult<Option<u64>> {
        if !self.0.guard(py)?.producer { return Err(ring_err(py, BAD, "wrong role")); }
        let kind = kind.cast_exact::<PyInt>().ok().and_then(|v| v.extract::<u16>().ok())
            .filter(|&k| matches!(k, 1 | 2)).ok_or_else(|| ring_err(py, "E_RING_BAD_KIND", "kind"))?;
        let body = py_crypto::bounded_input_with(payload, MAX_FRAME_BYTES, "E_ALLOC_BOUND", ring_err)?;
        self.0.access(py, |r, v| {
            if v.load_u64_acquire(208).status()? != 0 { return Err(BAD); }
            let epoch = v.load_u64_acquire(80).status()?;
            if epoch <= v.load_u64_acquire(192).status()? { return Err(STALE); }
            let counts = Counters { head: v.load_u64_acquire(64).status()?, tail: v.load_u64_acquire(128).status()?,
                prod_seq: v.load_u64_acquire(72).status()?, prod_epoch: epoch, ..Counters::default() };
            let Some(plan) = RingState::plan(r.capacity, counts, body.len(), r.key.is_some()).status()?
                else { return Ok(None); };
            let (key, id) = (r.key.as_deref(), r.ring_id);
            let write = |off: u64, k, s, data: &[u8]| -> Status<()> {
                let seal = || py_crypto::seal(key, id, k, s, epoch, data);
                let frame = if data.len() > 4096 { py.detach(seal)? } else { seal()? };
                v.copy_in(DATA_OFF + off as usize, private_bytes(&frame)).status()
            };
            if let Some((s, len)) = plan.pad_record().status()? {
                let zeros = try_alloc_bounded(len, MAX_FRAME_BYTES)?;
                write(r.capacity - plan.pad_bytes, KIND_PAD, s, &zeros)?;
            }
            write(plan.offset, kind, plan.seq, &body)?;
            v.store_u64_release(72, plan.seq + 1).status()?;
            v.store_u64_release(88, heartbeat()).status()?;
            v.store_u64_release(64, counts.head + plan.pad_bytes + plan.total_bytes).status()?;
            Ok(Some(plan.seq))
        })
    }

    #[pyo3(signature = (seal_checker=None))]
    fn try_pop(&self, py: Python<'_>, seal_checker: Option<&Bound<'_, PyAny>>) -> PyResult<Option<Pop>> {
        let frame = self.0.take_checked(py, false, seal_checker)?;
        Ok(frame.map(|(h, _, bytes)| (h.seq, h.epoch, h.kind,
            PyBytes::new(py, &bytes[..h.payload_len as usize]).unbind())))
    }

    #[pyo3(signature = (seal_checker=None))]
    fn pop_lease(&self, py: Python<'_>, seal_checker: Option<&Bound<'_, PyAny>>) -> PyResult<Option<NativeLease>> {
        let frame = self.0.take_checked(py, true, seal_checker)?;
        Ok(frame.map(|(h, payload_off, _)| NativeLease {
            core: self.0.clone(), seq: h.seq, epoch: h.epoch, kind: h.kind, payload_off, payload_len: h.payload_len as usize,
            released: AtomicBool::new(false), active_exports: AtomicUsize::new(0),
        }))
    }

    fn epoch(&self, py: Python<'_>) -> PyResult<u64> {
        self.0.access(py, |r, v| v.load_u64_acquire(if r.producer { 80 } else { 144 }).status())
    }
    fn pins(&self, py: Python<'_>) -> PyResult<(u32, u32)> { self.0.access(py, |_, v| pins(v)) }
    fn advance_epoch(&self, py: Python<'_>) -> PyResult<u64> {
        if self.0.guard(py)?.producer { self.advance_prod_epoch(py) } else { self.advance_cons_epoch(py) }
    }
    fn advance_prod_epoch(&self, py: Python<'_>) -> PyResult<u64> {
        self.0.access(py, |r, v| {
            if !r.producer { return Err(BAD); }
            let next = v.load_u64_acquire(80).status()?.checked_add(1).ok_or("E_RING_EXHAUSTED")?;
            v.store_u64_release(80, next).status()?;
            Ok(next)
        })
    }
    fn advance_cons_epoch(&self, py: Python<'_>) -> PyResult<u64> {
        self.0.access(py, |r, v| {
            if !r.consumer { return Err(BAD); }
            r.conserved(v)?;
            let (live, prev) = pins(v)?;
            if prev != 0 { return Err(STALE); }
            let next = v.load_u64_acquire(144).status()?.checked_add(1).ok_or(STALE)?;
            v.store_u32_release(204, live).status()?;
            v.store_u32_release(200, 0).status()?;
            v.store_u64_release(144, next).status()?;
            Ok(next)
        })
    }
    fn retire(&self, py: Python<'_>, epoch: &Bound<'_, PyAny>) -> PyResult<bool> {
        let parsed = epoch.cast_exact::<PyInt>().ok().and_then(|v| v.extract::<u64>().ok());
        self.0.access(py, |r, v| {
            let (epoch, cons) = (parsed.ok_or(STALE)?, v.load_u64_acquire(144).status()?);
            if !r.producer || epoch < v.load_u64_acquire(192).status()? || epoch >= cons
                || (epoch == cons - 1 && pins(v)?.1 != 0) { return Ok(false); }
            v.store_u64_release(192, epoch).status()?;
            Ok(true)
        })
    }
    fn close(&self, py: Python<'_>) -> PyResult<()> {
        let mut r = self.0.guard(py)?;
        let Some(pin) = &r.pin else { return Ok(()); };
        if r.consumer && (r.active_leases != 0 || pin.mapping().and_then(|v| r.conserved(&v)).is_err()) {
            drop(r);
            return Err(ring_err(py, PINS, "outstanding leases"));
        }
        let pin = r.pin.take();
        drop(r);
        if let Some(mut pin) = pin { pin.release(py); }
        Ok(())
    }
}

#[pyclass(frozen)]
pub struct NativeLease {
    core: Arc<RingCore>,
    #[pyo3(get)] seq: u64, #[pyo3(get)] epoch: u64, #[pyo3(get)] kind: u16,
    payload_off: usize, payload_len: usize,
    released: AtomicBool, active_exports: AtomicUsize,
}

#[pymethods]
impl NativeLease {
    fn release(&self, py: Python<'_>) -> PyResult<()> {
        ensure_not_forked(py)?;
        if self.released.load(SeqCst) { return Ok(()); }
        self.core.access(py, |r, v| {
            if self.released.load(SeqCst) { return Ok(()); }
            if self.active_exports.load(SeqCst) != 0 { return Err(BUSY); }
            r.conserved(v)?;
            let index = self.seq.checked_sub(r.seq - r.pending.len() as u64).ok_or(PINS)?;
            let t = r.pending.get_mut(index as usize).filter(|t| t.pinned).ok_or(PINS)?;
            let off = match v.load_u64_acquire(144).status()?.checked_sub(self.epoch) {
                Some(0) => 200, Some(1) => 204, _ => return Err("E_LEASE_STALE_EPOCH"),
            };
            let count = v.load_u32_acquire(off).status()?.checked_sub(1).ok_or(PINS)?;
            v.store_u32_release(off, count).status()?;
            t.pinned = false;
            r.active_leases -= 1;
            self.released.store(true, SeqCst);
            r.publish(v)?;
            r.conserved(v)
        })
    }
    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> { slf }
    fn __exit__(&self, py: Python<'_>, _exc_type: &Bound<'_, PyAny>, _exc_val: &Bound<'_, PyAny>,
                _exc_tb: &Bound<'_, PyAny>) -> PyResult<bool> {
        self.release(py).map(|()| false)
    }
    unsafe fn __getbuffer__(slf: Bound<'_, Self>, view: *mut ffi::Py_buffer, flags: c_int) -> PyResult<()> {
        let lease = slf.get();
        if view.is_null() || flags & ffi::PyBUF_WRITABLE != 0 || lease.released.load(SeqCst) {
            return Err(PyBufferError::new_err(BUSY));
        }
        let data = lease.core.access(slf.py(), |_, v| {
            if lease.released.load(SeqCst) { return Err(BUSY); }
            let ptr = v.raw_ptr_at(lease.payload_off, lease.payload_len).status()?;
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
    fn drop(&mut self) {
        if !self.released.load(SeqCst) { Python::attach(|py| { let _ = self.release(py); }); }
    }
}
