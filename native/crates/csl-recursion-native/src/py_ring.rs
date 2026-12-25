//! One producer and one consumer per mapping. Attach while quiescent.
//! Peers must respect ownership of published slots and use matching control
//! word widths. No Rust reference ever borrows the shared payload.

use crate::alloc_guard::{copy_py_bytes_like, ensure_not_forked, private_bytes, try_alloc_bounded, PinnedPyBuffer};
use crate::boundary::{parse_ring_record_header, RingControl, RingRecordHeader, ShmView, DATA_OFF};
use crate::{contract_err, py_crypto, Status, StatusExt, MAX_FRAME_BYTES};
use csl_ring_verus::{Counters, RingState, KIND_PAD, MAX_CURSOR};
use pyo3::exceptions::{PyBufferError, PyRuntimeError};
use pyo3::sync::MutexExt;
use pyo3::{ffi, prelude::*, types::PyBytes};
use std::collections::VecDeque;
use std::ffi::c_int;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard};

const BAD: &str = "E_RING_FRAME_CORRUPT";
const PINS: &str = "E_RING_PIN_LEAK";
const STALE: &str = "E_RING_STALE_EPOCH";
const BUSY: &str = "lease released or exported";
type Frame = (RingRecordHeader, usize, Vec<u8>);
type Pop = (u64, u16, Py<PyBytes>);

#[pyclass(frozen)]
pub struct NativeSpscRing(Arc<RingCore>);
struct RingCore(Mutex<RingInner>);
struct Ticket { start: u64, pinned: bool }
struct RingInner {
    pin: Option<Box<PinnedPyBuffer>>,
    key: Option<Vec<u8>>,
    capacity: u64,
    ring_id: u64,
    producer: bool,
    consumer: bool,
    pending: VecDeque<Ticket>,
    cursor: u64,
    seq: u64,
    active_leases: u32,
}

fn mapping(pin: &PinnedPyBuffer) -> Status<ShmView> {
    // SAFETY: Live writable export. Only used under the owning lock or during
    // quiescent admission. Cursor publication transfers exclusive slot ownership.
    unsafe { ShmView::from_raw_parts(pin.base(), pin.map_len()) }.status()
}

fn pins(v: &ShmView) -> Status<(u32, u32)> {
    Ok((v.load_u32_acquire(200).status()?, v.load_u32_acquire(204).status()?))
}

impl RingCore {
    fn guard(&self, py: Python<'_>) -> PyResult<MutexGuard<'_, RingInner>> {
        ensure_not_forked()?;
        self.0.lock_py_attached(py).map_err(|_| PyRuntimeError::new_err("ring poisoned"))
    }

    fn access<T>(&self, py: Python<'_>, f: impl FnOnce(&mut RingInner, &ShmView) -> Status<T>) -> PyResult<T> {
        let mut inner = self.guard(py)?;
        let result = inner.pin.as_deref().ok_or(BAD).and_then(mapping).and_then(|v| f(&mut inner, &v));
        drop(inner);
        result.map_err(|code| if code == BUSY {
            PyBufferError::new_err(BUSY)
        } else {
            contract_err(py, code, "shared ring")
        })
    }
}

impl RingInner {
    fn conserved(&self, v: &ShmView) -> Status<()> {
        let (live, prev) = pins(v)?;
        if live.checked_add(prev) != Some(self.active_leases) { return Err(PINS); }
        Ok(())
    }

    fn publish(&mut self, v: &ShmView) -> Status<()> {
        let before = self.pending.len();
        while self.pending.front().is_some_and(|t| !t.pinned) {
            self.pending.pop_front();
        }
        if self.pending.len() != before {
            let tail = self.pending.front().map_or(self.cursor, |t| t.start);
            v.store_u64_release(136, self.seq - self.pending.len() as u64).status()?;
            v.store_u64_release(128, tail).status()?;
        }
        Ok(())
    }

    fn take(&mut self, py: Python<'_>, v: &ShmView, lease: bool) -> Status<Option<Frame>> {
        if !self.consumer { return Err(BAD); }
        if v.load_u64_acquire(208).status()? > 1 { return Err("E_RING_DEAD"); }
        self.conserved(v)?;
        loop {
            let head = v.load_u64_acquire(64).status()?;
            let tail = v.load_u64_acquire(128).status()?;
            let first = self.pending.front().map_or(self.cursor, |t| t.start);
            if tail != first || head < self.cursor || head >= MAX_CURSOR || head & 63 != 0
                || head - tail > self.capacity { return Err(BAD); }
            if head == self.cursor { return Ok(None); }
            let pos = self.cursor & (self.capacity - 1);
            let start = DATA_OFF + pos as usize;
            let bytes = v.copy_out(start, 32).status()?;
            let h = parse_ring_record_header(&bytes).status()?;
            let len = h.length().status()?;
            let total = len.next_multiple_of(64) as u64;
            if h.seq != self.seq || total > head - self.cursor || pos + total > self.capacity
                || (h.kind == KIND_PAD && pos + len as u64 != self.capacity) { return Err(BAD); }
            if h.rflags != u16::from(self.key.is_some()) { return Err("E_RING_BAD_FLAGS"); }
            if h.epoch <= v.load_u64_acquire(192).status()? || h.epoch > v.load_u64_acquire(80).status()? {
                return Err(STALE);
            }
            let mut body = v.copy_out(start + 32, len - 32).status()?;
            let key = self.key.as_deref();
            let id = self.ring_id;
            let verify = || py_crypto::check_record(key, id, &h, &bytes[..24], &body);
            if body.len() > 4096 { py.detach(verify)?; } else { verify()?; }
            let pinned = lease && h.kind != KIND_PAD;
            self.pending.try_reserve(1).map_err(|_| "E_ALLOC_BOUND")?;
            if pinned {
                if h.epoch != v.load_u64_acquire(144).status()? { return Err("E_LEASE_STALE_EPOCH"); }
                let live = v.load_u32_acquire(200).status()?.checked_add(1).ok_or(PINS)?;
                v.store_u32_release(200, live).status()?;
                self.active_leases += 1;
            }
            self.pending.push_back(Ticket { start: self.cursor, pinned });
            self.cursor += total;
            self.seq += 1;
            self.publish(v)?;
            if h.kind != KIND_PAD {
                body.truncate(h.payload_len as usize);
                return Ok(Some((h, start + 32, body)));
            }
        }
    }
}

#[pymethods]
impl NativeSpscRing {
    #[staticmethod]
    #[pyo3(signature = (buf, role, mac_key=None))]
    fn attach(py: Python<'_>, buf: &Bound<'_, PyAny>, role: &str, mac_key: Option<&Bound<'_, PyAny>>) -> PyResult<Self> {
        ensure_not_forked()?;
        let key = mac_key.map(|k| py_crypto::bounded_input(k, 32, "E_RING_MAC_UNAVAILABLE")).transpose()?;
        let pin = PinnedPyBuffer::acquire(buf)?;
        let admit = || -> Status<RingInner> {
            let v = mapping(&pin)?;
            let ctrl = RingControl::decode(&v.copy_out(0, 256).status()?).status()?;
            if !matches!(role, "producer" | "consumer" | "both") || v.map_len() != DATA_OFF + ctrl.data_len as usize {
                return Err("E_SHM_BAD_HEADER");
            }
            if (ctrl.flags & 1 != 0) != key.is_some() || key.as_ref().is_some_and(|k| k.len() != 32) {
                return Err("E_RING_MAC_UNAVAILABLE");
            }
            let [head, prod_seq, prod_epoch, _] = ctrl.producer;
            let [tail, cons_seq, cons_epoch, _] = ctrl.consumer;
            let state = RingState::from_snapshot(ctrl.data_len, Counters {
                head, tail, prod_seq, cons_seq, prod_epoch, cons_epoch, retire_epoch: ctrl.retire_epoch,
                ..Counters::default()
            }).status()?;
            if role != "producer" && pins(&v)? != (0, 0) { return Err(PINS); }
            Ok(RingInner {
                pin: Some(pin), key, capacity: state.capacity(), ring_id: ctrl.ring_id,
                producer: role != "consumer", consumer: role != "producer",
                pending: VecDeque::new(), cursor: state.counters().tail(), seq: state.counters().cons_seq(),
                active_leases: 0,
            })
        };
        let inner = admit().map_err(|code| contract_err(py, code, "attach"))?;
        Ok(Self(Arc::new(RingCore(Mutex::new(inner)))))
    }

    fn try_push(&self, py: Python<'_>, kind: u16, payload: &Bound<'_, PyAny>) -> PyResult<Option<u64>> {
        if !self.0.guard(py)?.producer { return Err(contract_err(py, BAD, "wrong role")); }
        if !matches!(kind, 1 | 2) { return Err(contract_err(py, "E_RING_BAD_KIND", "kind")); }
        let body = copy_py_bytes_like(payload, MAX_FRAME_BYTES)?;
        self.0.access(py, |r, v| {
            if v.load_u64_acquire(208).status()? != 0 { return Err(BAD); }
            let head = v.load_u64_acquire(64).status()?;
            let tail = v.load_u64_acquire(128).status()?;
            let seq = v.load_u64_acquire(72).status()?;
            let epoch = v.load_u64_acquire(80).status()?;
            if tail > head || head - tail > r.capacity || tail & 63 != 0 { return Err(BAD); }
            // Plan at the writer's cursor. Check actual space separately because
            // the peer may already have updated cons_seq before publishing tail.
            let state = RingState::from_snapshot(r.capacity, Counters {
                head, tail: head, prod_seq: seq, cons_seq: seq, prod_epoch: epoch,
                cons_epoch: v.load_u64_acquire(144).status()?, retire_epoch: v.load_u64_acquire(192).status()?,
                ..Counters::default()
            }).status()?;
            let plan = state.reserve(body.len(), r.key.is_some()).status()?.ok_or(BAD)?;
            let new_head = head + plan.pad_bytes + plan.total_bytes;
            if new_head - tail > r.capacity { return Ok(None); }
            let key = r.key.as_deref();
            let id = r.ring_id;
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
            v.store_u64_release(64, new_head).status()?;
            Ok(Some(plan.seq))
        })
    }

    fn try_pop(&self, py: Python<'_>) -> PyResult<Option<Pop>> {
        let frame = self.0.access(py, |r, v| r.take(py, v, false))?;
        Ok(frame.map(|(h, _, bytes)| (h.seq, h.kind, PyBytes::new(py, &bytes).unbind())))
    }

    fn pop_lease(&self, py: Python<'_>) -> PyResult<Option<NativeLease>> {
        let frame = self.0.access(py, |r, v| r.take(py, v, true))?;
        Ok(frame.map(|(h, payload_off, _)| NativeLease {
            core: self.0.clone(), seq: h.seq, epoch: h.epoch, kind: h.kind, ticket_id: h.seq,
            payload_off, payload_len: h.payload_len as usize,
            released: AtomicBool::new(false), active_exports: AtomicUsize::new(0),
        }))
    }

    fn epoch(&self, py: Python<'_>) -> PyResult<u64> {
        self.0.access(py, |r, v| v.load_u64_acquire(if r.producer { 80 } else { 144 }).status())
    }
    fn pins(&self, py: Python<'_>) -> PyResult<(u32, u32)> {
        self.0.access(py, |_, v| pins(v))
    }
    fn advance_epoch(&self, py: Python<'_>) -> PyResult<u64> {
        self.0.access(py, |r, v| {
            let off = if r.producer { 80 } else { 144 };
            let next = v.load_u64_acquire(off).status()?.checked_add(1).ok_or(STALE)?;
            if !r.producer {
                r.conserved(v)?;
                let (live, prev) = pins(v)?;
                if prev != 0 { return Err(STALE); }
                v.store_u32_release(204, live).status()?;
                v.store_u32_release(200, 0).status()?;
            }
            v.store_u64_release(off, next).status()?;
            Ok(next)
        })
    }
    fn retire(&self, py: Python<'_>, epoch: u64) -> PyResult<bool> {
        self.0.access(py, |r, v| {
            let cons = v.load_u64_acquire(144).status()?;
            if !r.producer || epoch < v.load_u64_acquire(192).status()? || epoch >= cons
                || (epoch == cons - 1 && pins(v)?.1 != 0) { return Ok(false); }
            v.store_u64_release(192, epoch).status()?;
            Ok(true)
        })
    }
    fn close(&self, py: Python<'_>) -> PyResult<()> {
        let mut r = self.0.guard(py)?;
        let Some(pin) = &r.pin else { return Ok(()); };
        if r.consumer && (r.active_leases != 0 || mapping(pin).and_then(|v| r.conserved(&v)).is_err()) {
            drop(r);
            return Err(contract_err(py, PINS, "outstanding leases"));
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
    #[pyo3(get)] seq: u64,
    #[pyo3(get)] epoch: u64,
    #[pyo3(get)] kind: u16,
    payload_off: usize,
    payload_len: usize,
    ticket_id: u64,
    released: AtomicBool,
    active_exports: AtomicUsize,
}

#[pymethods]
impl NativeLease {
    fn release(&self, py: Python<'_>) -> PyResult<()> {
        ensure_not_forked()?;
        if self.released.load(SeqCst) { return Ok(()); }
        self.core.access(py, |r, v| {
            if self.released.load(SeqCst) { return Ok(()); }
            if self.active_exports.load(SeqCst) != 0 { return Err(BUSY); }
            r.conserved(v)?;
            let index = self.ticket_id.checked_sub(r.seq - r.pending.len() as u64).ok_or(PINS)?;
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
        self.release(py)?;
        Ok(false)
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
    unsafe fn __releasebuffer__(slf: Bound<'_, Self>, _view: *mut ffi::Py_buffer) {
        slf.get().active_exports.fetch_sub(1, SeqCst);
    }
}

impl Drop for NativeLease {
    fn drop(&mut self) {
        if !self.released.load(SeqCst) { Python::attach(|py| { let _ = self.release(py); }); }
    }
}
