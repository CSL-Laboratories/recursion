//! Interpreter boundary. Keep the wire model independent of Python.

mod alloc_guard;
mod py_batch;
mod py_crypto;
mod turn_lz4;
mod py_jcs;
mod py_mesh;
mod py_ring;
mod py_wave3;

use csl_ffi_kani as boundary;
use pyo3::prelude::*;

pub const BUILD_TAG: &str = env!("CSL_BUILD_TAG");
const fn valid_build_tag(tag: &str) -> bool {
    matches!(tag.as_bytes(), b"cp312" | b"cp313" | b"cp314" | b"cp314t")
}
const _: () = assert!(
    valid_build_tag(BUILD_TAG),
    "CSL_BUILD_TAG must be cp312, cp313, cp314, or cp314t"
);
// Free-threaded PyObject adds per-object locking and split refcount fields beyond 2 words.
pub(crate) const FREE_THREADED_ABI: bool =
    std::mem::size_of::<pyo3::ffi::PyObject>() > 2 * std::mem::size_of::<usize>();
const _: () = assert!(
    FREE_THREADED_ABI == matches!(BUILD_TAG.as_bytes(), [.., b't']),
    "CSL_BUILD_TAG free-threaded flag must match Py_GIL_DISABLED"
);
pub const NATIVE_VERSION: &str =
    concat!("csl-native/", env!("CARGO_PKG_VERSION"), "/", env!("CSL_BUILD_TAG"));
pub const MAX_FRAME_BYTES: usize = 1_048_576;

pyo3::create_exception!(
    csl_recursion_native,
    NativeContractError,
    pyo3::exceptions::PyValueError
);

pub fn contract_err(py: Python<'_>, code: &'static str, detail: &str) -> PyErr {
    let instance = py.get_type::<NativeContractError>().call1((format!("{code}: {detail}"),));
    match instance.and_then(|exc| {
        exc.setattr("code", code)?;
        exc.setattr("detail", detail)?;
        Ok(exc)
    }) {
        Ok(exc) => PyErr::from_value(exc),
        Err(err) => err,
    }
}

fn ring_err(py: Python<'_>, code: &'static str, detail: &str) -> PyErr {
    const CACHE: &str = "_csl_native_ring_error";
    // Keep the exception type on the interpreter's own adapter class. The
    // standalone wheel must neither import the host nor retain Python handles.
    let build = || -> PyResult<PyErr> {
        let base = py.import("sys")?.getattr("modules")?
            .get_item("recursion_core.plugin_host.shm_ring")?.getattr("ShmRingError")?;
        let dual = match base.getattr(CACHE) {
            Ok(cached) => cached,
            Err(_) => {
                let bases = (&base, py.get_type::<NativeContractError>());
                let ty = py.get_type::<pyo3::types::PyType>().call1((
                    "_NativeRingError", bases, pyo3::types::PyDict::new(py),
                ))?;
                base.setattr(CACHE, &ty)?;
                ty
            }
        };
        Ok(PyErr::from_value(dual.call1((code, detail))?))
    };
    build().unwrap_or_else(|_| contract_err(py, code, detail))
}

// Carry only a static status out of detached work and critical sections.
// In particular, constructing an exception can invoke Python finalizers.
type Status<T> = Result<T, &'static str>;
trait StatusExt<T> {
    fn status(self) -> Status<T>;
}
macro_rules! statuses {
    ($($ty:ty),+) => {$(
        impl<T> StatusExt<T> for Result<T, $ty> {
            fn status(self) -> Status<T> {
                self.map_err(|err| err.code())
            }
        }
    )+};
}
statuses!(
    boundary::ShmError, boundary::CodecError, boundary::Lz4Error,
    csl_crypto_jcs::Tbw1Error,
    csl_ring_verus::RingError, csl_crypto_jcs::HashError, csl_crypto_jcs::WalHashError,
    csl_crypto_jcs::BaoIbltError, csl_ring_verus::RslFenceError,
    csl_crypto_jcs::SigError, csl_crypto_jcs::JcsError, csl_crypto_jcs::CborError
);

#[pymodule(gil_used = false)]
fn csl_recursion_native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    alloc_guard::register_fork_guard();
    alloc_guard::ensure_not_forked(m.py())?;
    if FREE_THREADED_ABI {
        let py = m.py();
        let globals = pyo3::types::PyDict::new(py);
        globals.set_item("__builtins__", py.import("builtins")?)?;
        let expr = c"type(memoryview(type('',(),{'__buffer__':lambda s,f:memoryview(b'')})()).obj)";
        let ty = py.eval(expr, Some(&globals), Some(&globals))?;
        alloc_guard::set_wrapper_type(ty.as_ptr() as usize);
    }
    m.add_function(wrap_pyfunction!(alloc_guard::is_fork_poisoned, m)?)?;
    m.add("BUILD_TAG", BUILD_TAG)?;
    m.add("NATIVE_VERSION", NATIVE_VERSION)?;
    m.add("MAX_FRAME_BYTES", MAX_FRAME_BYTES)?;
    m.add("NativeContractError", m.py().get_type::<NativeContractError>())?;
    m.add_class::<py_ring::NativeSpscRing>()?;
    m.add_class::<py_ring::NativeLease>()?;
    m.add_function(wrap_pyfunction!(py_jcs::canonicalize_jcs_batch, m)?)?;
    m.add_function(wrap_pyfunction!(py_jcs::canonicalize_cbor_batch, m)?)?;
    m.add_function(wrap_pyfunction!(py_wave3::wal_scan_frames, m)?)?;
    m.add_function(wrap_pyfunction!(py_wave3::sha256_batch, m)?)?;
    m.add_function(wrap_pyfunction!(py_wave3::vfs_tree_digest, m)?)?;
    m.add_function(wrap_pyfunction!(py_wave3::tbw1_encode_lz4_frame, m)?)?;
    m.add_function(wrap_pyfunction!(py_wave3::tbw1_verify_lz4_chain_batch, m)?)?;
    m.add_function(wrap_pyfunction!(py_batch::blake3_batch, m)?)?;
    m.add_function(wrap_pyfunction!(py_batch::compliance_seal_jsonl, m)?)?;
    m.add_function(wrap_pyfunction!(py_batch::crc32c_masked_batch, m)?)?;
    m.add_function(wrap_pyfunction!(py_batch::lz4_compress_batch, m)?)?;
    m.add_function(wrap_pyfunction!(py_batch::lz4_decompress_batch, m)?)?;
    m.add_function(wrap_pyfunction!(py_jcs::jcs_canonicalize, m)?)?;
    m.add_function(wrap_pyfunction!(py_jcs::jcs_parse_strict, m)?)?;
    m.add_function(wrap_pyfunction!(py_jcs::jcs_verify_and_hash, m)?)?;
    m.add_function(wrap_pyfunction!(py_jcs::cbor_canonicalize, m)?)?;
    m.add_function(wrap_pyfunction!(py_mesh::expected_outboard_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(py_mesh::check_outboard_ratio, m)?)?;
    m.add_function(wrap_pyfunction!(py_mesh::bao_create_outboard, m)?)?;
    m.add_function(wrap_pyfunction!(py_mesh::bao_encode_range, m)?)?;
    m.add_function(wrap_pyfunction!(py_mesh::bao_verify_range, m)?)?;
    m.add_function(wrap_pyfunction!(py_mesh::iblt_key_checksum, m)?)?;
    m.add_function(wrap_pyfunction!(py_mesh::iblt_encode, m)?)?;
    m.add_function(wrap_pyfunction!(py_mesh::iblt_decode, m)?)?;
    m.add_function(wrap_pyfunction!(py_mesh::check_iblt_speedup, m)?)?;
    m.add_function(wrap_pyfunction!(py_mesh::merkle_root_keys, m)?)?;
    m.add_function(wrap_pyfunction!(py_mesh::merkle_walk_diff, m)?)?;
    m.add_function(wrap_pyfunction!(py_mesh::rsl_entry_digest, m)?)?;
    m.add_function(wrap_pyfunction!(py_mesh::rsl_fence_check, m)?)?;
    m.add_function(wrap_pyfunction!(py_mesh::rsl_verify_chain, m)?)?;
    m.add_function(wrap_pyfunction!(py_crypto::ed25519_verify_strict, m)?)?;
    m.add_function(wrap_pyfunction!(py_crypto::dsse_p256_verify, m)?)?;
    m.add_function(wrap_pyfunction!(py_crypto::mldsa65_verify, m)?)?;
    m.add_function(wrap_pyfunction!(py_crypto::blake3_hash, m)?)?;
    m.add_function(wrap_pyfunction!(py_crypto::crc32c_masked, m)?)?;
    m.add_function(wrap_pyfunction!(py_crypto::lz4_compress_bounded, m)?)?;
    m.add_function(wrap_pyfunction!(py_crypto::lz4_decompress_bounded, m)?)?;
    Ok(())
}
