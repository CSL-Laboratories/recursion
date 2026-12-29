//! Allocation, export lifetime and process boundaries.

use crate::boundary::{GuardedBuf, ShmView};
use crate::{contract_err, Status, StatusExt, MAX_FRAME_BYTES};
use pyo3::exceptions::{PyRuntimeError, PyTypeError, PyValueError};
use pyo3::sync::critical_section::{with_critical_section, with_critical_section2};
use pyo3::{ffi, prelude::*};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[global_allocator]
static GLOBAL: std::alloc::System = std::alloc::System;

pub const LARGE_BUFFER_THRESHOLD: usize = 1_048_576;
const BOUND: &str = "E_ALLOC_BOUND";

pub fn try_alloc_bounded(n: usize, cap: usize) -> Result<Vec<u8>, &'static str> {
    if n > cap.min(LARGE_BUFFER_THRESHOLD) { return Err(BOUND); }
    let mut out = Vec::new();
    out.try_reserve_exact(n).map_err(|_| BOUND)?;
    out.resize(n, 0); Ok(out)
}

pub fn alloc_large_guarded(n: usize, cap: usize) -> Result<GuardedBuf, &'static str> {
    let buf = GuardedBuf::new(n, cap).map_err(|_| BOUND)?;
    if n > LARGE_BUFFER_THRESHOLD && !buf.is_os_mapped() { return Err(BOUND); }
    Ok(buf)
}

pub fn private_bytes(buf: &GuardedBuf) -> &[u8] {
    // SAFETY: Private initialized allocation, immutable for the borrow duration.
    unsafe { std::slice::from_raw_parts(buf.as_ptr(), buf.len()) }
}

pub enum Input { Heap(Vec<u8>), Mapped(GuardedBuf) }

impl Input {
    // A maximum payload with a tag exceeds the Vec limit.
    pub fn large_body(v: &ShmView, off: usize, len: usize) -> Status<Self> {
        let src = v.raw_ptr_at(off, len).status()?;
        let mut out = alloc_large_guarded(len, MAX_FRAME_BYTES + 32)?;
        // SAFETY: The consumer holds the published slot until it advances the
        // tail. The checked source and fresh private mapping are disjoint.
        unsafe { std::ptr::copy_nonoverlapping(src, out.as_mut_ptr(), len) };
        Ok(Self::Mapped(out))
    }
}

impl std::ops::Deref for Input {
    type Target = [u8];
    fn deref(&self) -> &[u8] { match self { Self::Heap(b) => b, Self::Mapped(b) => private_bytes(b) } }
}

static WRAPPER_TYPE: AtomicUsize = AtomicUsize::new(0);

pub fn set_wrapper_type(ty: usize) { WRAPPER_TYPE.store(ty, Ordering::Release); }

fn buffer_owner<'py>(py: Python<'py>, obj: &Bound<'py, PyAny>, fallback: &Bound<'py, PyAny>, view: &ffi::Py_buffer) -> PyResult<Option<Bound<'py, PyAny>>> {
    // SAFETY: Attached; view.obj is either null or a live strong ref until PyBuffer_Release.
    let mut cur = unsafe { Bound::from_borrowed_ptr_or_opt(py, view.obj) }.unwrap_or_else(|| fallback.clone());
    let wty = WRAPPER_TYPE.load(Ordering::Acquire);
    for _ in 0..16 {
        // SAFETY: Attached, with a live object for exact-bytes check.
        let is_bytes = unsafe { ffi::PyBytes_CheckExact(cur.as_ptr()) != 0 };
        // SAFETY: Attached, with a live object for exact-bytearray check.
        if is_bytes || unsafe { ffi::PyByteArray_CheckExact(cur.as_ptr()) != 0 } { return Ok((cur.as_ptr() != obj.as_ptr()).then_some(cur)); }
        // SAFETY: Attached, with a live object for the memoryview type check.
        if unsafe { ffi::PyMemoryView_Check(cur.as_ptr()) != 0 } {
            if let Some(next) = cur.getattr("obj")?.extract::<Option<Bound<'py, PyAny>>>()? { cur = next; continue; }
            return Ok((cur.as_ptr() != obj.as_ptr()).then_some(cur));
        }
        // SAFETY: Attached, with a live object for the type pointer read.
        let ty = unsafe { ffi::Py_TYPE(cur.as_ptr()) } as usize;
        if ty == 0 || ty != wty { return Ok((cur.as_ptr() != obj.as_ptr()).then_some(cur)); }
        // Free-threaded PEP 688 trade-off: propagate gc.get_referents errors and refuse unresolved wrappers.
        let mut next = None;
        for item in py.import("gc")?.call_method1("get_referents", (&cur,))?.try_iter()? {
            let b = item?;
            // SAFETY: Attached, with a live referent for the duration of the type check.
            if unsafe { ffi::PyMemoryView_Check(b.as_ptr()) != 0 } { next = Some(b); break; }
        }
        cur = next.ok_or_else(|| PyValueError::new_err("unresolved buffer wrapper owner"))?;
    }
    Err(PyValueError::new_err("buffer wrapper nesting exceeds unwrap limit"))
}

pub fn copy_py_bytes_like(obj: &Bound<'_, PyAny>, max_len: usize) -> PyResult<Input> {
    let py = obj.py();
    let mut guard = ViewGuard(ffi::Py_buffer::new(), false);
    // SAFETY: Attached, with a live object and stable stack address until drop.
    if unsafe { ffi::PyObject_GetBuffer(obj.as_ptr(), &mut guard.0, ffi::PyBUF_SIMPLE) } != 0 {
        let err = PyErr::fetch(py);
        return Err(if err.is_instance_of::<PyTypeError>(py) { PyTypeError::new_err("expected a bytes-like object") } else { err });
    }
    guard.1 = true;
    let view = &guard.0;
    let cerr = |code| contract_err(py, code, "input buffer");
    let n = usize::try_from(view.len).map_err(|_| cerr(BOUND))?;
    let mut out = if n <= LARGE_BUFFER_THRESHOLD { Input::Heap(try_alloc_bounded(n, max_len).map_err(cerr)?) } else { Input::Mapped(alloc_large_guarded(n, max_len).map_err(cerr)?) };
    if n != 0 {
        if view.buf.is_null() { return Err(cerr(BOUND)); }
        let dest = match &mut out { Input::Heap(b) => b.as_mut_ptr(), Input::Mapped(b) => b.as_mut_ptr() };
        if crate::FREE_THREADED_ABI {
            // SAFETY: Attached, with a live object for the memoryview type check.
            let mv = (unsafe { ffi::PyMemoryView_Check(obj.as_ptr()) } != 0).then(|| obj.getattr("obj").ok().filter(|b| !b.is_none())).flatten();
            let base = buffer_owner(py, obj, mv.as_ref().unwrap_or(obj), view)?;
            if let Some(owner) = base.as_ref() {
                // SAFETY: Simple contiguous export held for n bytes, fresh disjoint destination.
                with_critical_section2(owner, obj, || unsafe { std::ptr::copy_nonoverlapping(view.buf.cast(), dest, n) });
            } else {
                with_critical_section(base.as_ref().unwrap_or(obj), || {
                    // SAFETY: Simple contiguous export held for n bytes, fresh disjoint destination.
                    unsafe { std::ptr::copy_nonoverlapping(view.buf.cast(), dest, n) };
                });
            }
        } else {
            // SAFETY: GIL held while attached; simple contiguous export for n bytes into a fresh destination.
            unsafe { std::ptr::copy_nonoverlapping(view.buf.cast(), dest, n) };
        }
    }
    Ok(out)
}

struct ViewGuard(ffi::Py_buffer, bool);

impl Drop for ViewGuard {
    fn drop(&mut self) {
        if !self.1 { return; }
        self.1 = false;
        // SAFETY: Exactly one release for the successful acquisition, still attached.
        unsafe { ffi::PyBuffer_Release(&mut self.0) };
    }
}

// Box before acquisition. Some exporters point shape or strides into the view.
pub struct PinnedPyBuffer(ffi::Py_buffer);

// SAFETY: The owning ring serializes access. The export holds the exporter
// alive across threads and is only released on an attached thread.
unsafe impl Send for PinnedPyBuffer {}

impl PinnedPyBuffer {
    pub fn acquire(buf: &Bound<'_, PyAny>) -> PyResult<Box<Self>> {
        let mut pin = Box::new(Self(ffi::Py_buffer::new()));
        // SAFETY: Attached, with a stable boxed destination and live exporter.
        if unsafe { ffi::PyObject_GetBuffer(buf.as_ptr(), &mut pin.0, ffi::PyBUF_WRITABLE | ffi::PyBUF_SIMPLE) } != 0 {
            pin.0.obj = std::ptr::null_mut();
            return Err(PyErr::fetch(buf.py()));
        }
        Ok(pin)
    }

    pub fn mapping(&self) -> Status<ShmView> {
        // SAFETY: Live writable export. Used only under the owning ring lock
        // or at quiescent admission. Publishing a cursor transfers slot ownership.
        unsafe { ShmView::from_raw_parts(self.0.buf.cast(), self.0.len.max(0) as usize) }.status()
    }

    pub fn release(&mut self, _py: Python<'_>) {
        // SAFETY: Unique owner with no remaining readers. Release clears obj.
        unsafe { ffi::PyBuffer_Release(&mut self.0) };
    }
}

impl Drop for PinnedPyBuffer { fn drop(&mut self) { if !self.0.obj.is_null() { Python::attach(|py| self.release(py)); } } }

static FORK_POISONED: AtomicBool = AtomicBool::new(false);
#[cfg(unix)]
static ATFORK_REGISTERED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
#[cfg(unix)]
extern "C" fn on_fork_child() { FORK_POISONED.store(true, Ordering::SeqCst); }

pub fn register_fork_guard() {
    #[cfg(unix)]
    ATFORK_REGISTERED.get_or_init(|| {
        // SAFETY: Process-lifetime C callback only performs an atomic store.
        if unsafe { libc::pthread_atfork(None, None, Some(on_fork_child)) } != 0 { FORK_POISONED.store(true, Ordering::SeqCst); }
    });
}

#[pyfunction]
pub fn is_fork_poisoned() -> bool { FORK_POISONED.load(Ordering::SeqCst) }

pub fn ensure_not_forked(py: Python<'_>) -> PyResult<()> {
    if !is_fork_poisoned() { return Ok(()); }
    let err = PyRuntimeError::new_err("E_NATIVE_FORK_POISONED: native extension invoked after fork()");
    err.value(py).setattr("code", "E_NATIVE_FORK_POISONED")?;
    Err(err)
}
