//! Allocation, export lifetime and process boundaries.

use crate::{boundary::shm_view::GuardedBuf, contract_err};
use pyo3::exceptions::{PyRuntimeError, PyTypeError};
use pyo3::sync::critical_section::with_critical_section;
use pyo3::{ffi, prelude::*};
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::sync::OnceLock;

#[global_allocator]
static GLOBAL: std::alloc::System = std::alloc::System;

pub const LARGE_BUFFER_THRESHOLD: usize = 1_048_576;
const BOUND: &str = "E_ALLOC_BOUND";

pub fn try_alloc_bounded(n: usize, cap: usize) -> Result<Vec<u8>, &'static str> {
    if n > cap {
        return Err(BOUND);
    }
    let mut out = Vec::new();
    out.try_reserve_exact(n).map_err(|_| BOUND)?;
    out.resize(n, 0);
    Ok(out)
}

pub fn alloc_large_guarded(n: usize, cap: usize) -> Result<GuardedBuf, &'static str> {
    let buf = GuardedBuf::new(n, cap).map_err(|_| BOUND)?;
    if n > LARGE_BUFFER_THRESHOLD && !buf.is_os_mapped() {
        return Err(BOUND);
    }
    Ok(buf)
}

pub fn private_bytes(buf: &GuardedBuf) -> &[u8] {
    // SAFETY: Private initialized allocation, immutable for the borrow duration.
    unsafe { std::slice::from_raw_parts(buf.as_ptr(), buf.len()) }
}

pub fn copy_py_bytes_like(obj: &Bound<'_, PyAny>, max_len: usize) -> PyResult<Vec<u8>> {
    let py = obj.py();
    let mut view = ffi::Py_buffer::new();
    // SAFETY: Attached, with a live object and stable output until release.
    if unsafe { ffi::PyObject_GetBuffer(obj.as_ptr(), &mut view, ffi::PyBUF_SIMPLE) } != 0 {
        let err = PyErr::fetch(py);
        if err.is_instance_of::<PyTypeError>(py) {
            return Err(PyTypeError::new_err("expected a bytes-like object"));
        }
        return Err(err);
    }
    let result = usize::try_from(view.len).map_err(|_| BOUND).and_then(|n| {
        let mut out = try_alloc_bounded(n, max_len)?;
        if n != 0 {
            if view.buf.is_null() {
                return Err(BOUND);
            }
            with_critical_section(obj, || {
                // SAFETY: Simple contiguous export held for n bytes, fresh disjoint
                // destination. Mutable peers must exclude writes during this copy.
                unsafe { std::ptr::copy_nonoverlapping(view.buf.cast(), out.as_mut_ptr(), n) };
            });
        }
        Ok(out)
    });
    // SAFETY: Exactly one release for the successful acquisition, still attached.
    unsafe { ffi::PyBuffer_Release(&mut view) };
    result.map_err(|code| contract_err(py, code, "input buffer"))
}

// Box before acquisition. Some exporters point shape or strides into the view.
pub struct PinnedPyBuffer(ffi::Py_buffer);

// SAFETY: The owning ring serializes access. The export holds the exporter
// alive across threads and is only released on an attached thread.
unsafe impl Send for PinnedPyBuffer {}

impl PinnedPyBuffer {
    pub fn acquire(buf: &Bound<'_, PyAny>) -> PyResult<Box<Self>> {
        let mut pin = Box::new(Self(ffi::Py_buffer::new()));
        let flags = ffi::PyBUF_WRITABLE | ffi::PyBUF_SIMPLE;
        // SAFETY: Attached, with a stable boxed destination and live exporter.
        if unsafe { ffi::PyObject_GetBuffer(buf.as_ptr(), &mut pin.0, flags) } != 0 {
            pin.0.obj = std::ptr::null_mut();
            return Err(PyErr::fetch(buf.py()));
        }
        Ok(pin)
    }

    pub fn base(&self) -> *mut u8 {
        self.0.buf.cast()
    }

    pub fn map_len(&self) -> usize {
        self.0.len.max(0) as usize
    }

    pub fn release(&mut self, _py: Python<'_>) {
        // SAFETY: Unique owner with no remaining readers. Release clears obj.
        unsafe { ffi::PyBuffer_Release(&mut self.0) };
    }
}

impl Drop for PinnedPyBuffer {
    fn drop(&mut self) {
        if !self.0.obj.is_null() {
            Python::attach(|py| self.release(py));
        }
    }
}

static FORK_POISONED: AtomicBool = AtomicBool::new(false);
#[cfg(unix)]
static ATFORK_REGISTERED: OnceLock<()> = OnceLock::new();

#[cfg(unix)]
extern "C" fn on_fork_child() {
    FORK_POISONED.store(true, Ordering::SeqCst);
}

pub fn register_fork_guard() {
    #[cfg(unix)]
    ATFORK_REGISTERED.get_or_init(|| {
        // SAFETY: Process-lifetime C callback only performs an atomic store.
        if unsafe { libc::pthread_atfork(None, None, Some(on_fork_child)) } != 0 {
            FORK_POISONED.store(true, Ordering::SeqCst);
        }
    });
}

pub fn ensure_not_forked() -> PyResult<()> {
    if FORK_POISONED.load(Ordering::SeqCst) {
        return Err(PyRuntimeError::new_err(
            "E_NATIVE_FORK_POISONED: native extension invoked after fork()",
        ));
    }
    Ok(())
}
