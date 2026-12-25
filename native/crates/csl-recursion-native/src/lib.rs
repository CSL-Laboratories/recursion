//! Interpreter boundary. Keep the wire model independent of Python.

mod alloc_guard;
mod py_crypto;
mod py_jcs;
mod py_ring;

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
        Ok(exc)
    }) {
        Ok(exc) => PyErr::from_value(exc),
        Err(err) => err,
    }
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
    csl_ring_verus::RingError, csl_crypto_jcs::HashError,
    csl_crypto_jcs::SigError, csl_crypto_jcs::JcsError, csl_crypto_jcs::CborError
);

#[pymodule(gil_used = false)]
fn csl_recursion_native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    alloc_guard::register_fork_guard();
    alloc_guard::ensure_not_forked(m.py())?;
    m.add_function(wrap_pyfunction!(alloc_guard::is_fork_poisoned, m)?)?;
    m.add("BUILD_TAG", BUILD_TAG)?;
    m.add("NATIVE_VERSION", NATIVE_VERSION)?;
    m.add("MAX_FRAME_BYTES", MAX_FRAME_BYTES)?;
    m.add("NativeContractError", m.py().get_type::<NativeContractError>())?;
    m.add_class::<py_ring::NativeSpscRing>()?;
    m.add_class::<py_ring::NativeLease>()?;
    m.add_function(wrap_pyfunction!(py_jcs::jcs_canonicalize, m)?)?;
    m.add_function(wrap_pyfunction!(py_jcs::jcs_parse_strict, m)?)?;
    m.add_function(wrap_pyfunction!(py_jcs::cbor_canonicalize, m)?)?;
    m.add_function(wrap_pyfunction!(py_crypto::ed25519_verify_strict, m)?)?;
    m.add_function(wrap_pyfunction!(py_crypto::mldsa65_verify, m)?)?;
    m.add_function(wrap_pyfunction!(py_crypto::blake3_hash, m)?)?;
    m.add_function(wrap_pyfunction!(py_crypto::crc32c_masked, m)?)?;
    m.add_function(wrap_pyfunction!(py_crypto::lz4_compress_bounded, m)?)?;
    m.add_function(wrap_pyfunction!(py_crypto::lz4_decompress_bounded, m)?)?;
    Ok(())
}
