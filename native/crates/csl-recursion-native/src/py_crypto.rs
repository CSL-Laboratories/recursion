//! Python argument handling and detached work on immutable slices.

use crate::alloc_guard::{alloc_large_guarded, copy_py_bytes_like, ensure_not_forked, Input};
use crate::boundary::{self, GuardedBuf, RingRecordHeader};
use crate::{contract_err, NativeContractError, Status, StatusExt, MAX_FRAME_BYTES};
use csl_crypto_jcs as crypto;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyInt};

// A checksum or MAC may include the frame prefix and authentication tag.
pub(crate) const MAX_INPUT: usize = MAX_FRAME_BYTES + 64;

pub fn bounded_input(obj: &Bound<'_, PyAny>, cap: usize, code: &'static str) -> PyResult<Input> {
    bounded_input_with(obj, cap, code, contract_err)
}

pub fn bounded_input_with(
    obj: &Bound<'_, PyAny>, cap: usize, code: &'static str,
    error: fn(Python<'_>, &'static str, &str) -> PyErr,
) -> PyResult<Input> {
    copy_py_bytes_like(obj, cap).map_err(|err| {
        if err.is_instance_of::<NativeContractError>(obj.py()) {
            error(obj.py(), code, "input length")
        } else {
            err
        }
    })
}

pub fn output(py: Python<'_>, result: Status<Vec<u8>>) -> PyResult<Py<PyBytes>> {
    let bytes = result.map_err(|code| contract_err(py, code, "encoding"))?;
    Ok(PyBytes::new(py, &bytes).unbind())
}

// Only slices cross detach. The attached frame owns either the exact immutable
// bytes object or the private snapshot made under the exporter's critical section.
pub enum InputRef<'py> {
    Borrowed(Bound<'py, PyBytes>),
    Owned(Input),
}

impl<'py> InputRef<'py> {
    pub fn new(obj: &Bound<'py, PyAny>, cap: usize, code: &'static str) -> PyResult<Self> {
        if let Ok(bytes) = obj.cast_exact::<PyBytes>() {
            if bytes.as_bytes().len() > cap {
                return Err(contract_err(obj.py(), code, "input length"));
            }
            return Ok(Self::Borrowed(bytes.clone()));
        }
        bounded_input(obj, cap, code).map(Self::Owned)
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes.as_bytes(),
            Self::Owned(owned) => owned,
        }
    }
}

// Match the reference's exact bool check even for third-party scalar types.
fn prehash_flag(value: &Bound<'_, PyAny>) -> PyResult<bool> {
    Ok(value.cast_exact::<pyo3::types::PyBool>()?.is_true())
}

#[pyfunction(signature = (pubkey, message, sig, prehashed = false))]
pub fn dsse_p256_verify(
    py: Python<'_>, pubkey: &Bound<'_, PyAny>, message: &Bound<'_, PyAny>,
    sig: &Bound<'_, PyAny>, #[pyo3(from_py_with = prehash_flag)] prehashed: bool,
) -> PyResult<bool> {
    ensure_not_forked(py)?;
    // SEC1 compressed/uncompressed points and two DER INTEGERs with sign padding.
    let key = InputRef::new(pubkey, 65, "E_SIG_LEN")?;
    let data = InputRef::new(message, MAX_INPUT, "E_ALLOC_BOUND")?;
    let signature = InputRef::new(sig, 72, "E_SIG_LEN")?;
    let (key, message, sig) = (key.as_bytes(), data.as_bytes(), signature.as_bytes());
    let verify = || crypto::dsse_multisig::dsse_p256_verify(key, message, sig, prehashed);
    (if message.len() >= 4096 { py.detach(verify) } else { verify() })
        .map_err(|err| contract_err(py, err.code(), "DSSE P-256"))
}

#[pyfunction]
pub fn ed25519_verify_strict(
    py: Python<'_>,
    pubkey: &Bound<'_, PyAny>,
    msg: &Bound<'_, PyAny>,
    sig: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    ensure_not_forked(py)?;
    let key = InputRef::new(pubkey, 32, "E_SIG_LEN")?;
    let data = InputRef::new(msg, MAX_INPUT, "E_ALLOC_BOUND")?;
    let signature = InputRef::new(sig, 64, "E_SIG_LEN")?;
    let (key, data, signature) = (key.as_bytes(), data.as_bytes(), signature.as_bytes());
    let verify = || crypto::verify_ed25519_strict(key, data, signature);
    (if data.len() > 4096 { py.detach(verify) } else { verify() })
        .status()
        .map_err(|code| contract_err(py, code, "Ed25519"))
}

#[pyfunction]
#[pyo3(signature = (pubkey, msg, sig, ctx=None))]
pub fn mldsa65_verify(
    py: Python<'_>,
    pubkey: &Bound<'_, PyAny>,
    msg: &Bound<'_, PyAny>,
    sig: &Bound<'_, PyAny>,
    ctx: Option<&Bound<'_, PyAny>>,
) -> PyResult<bool> {
    ensure_not_forked(py)?;
    let context = ctx.map(|v| InputRef::new(v, 255, "E_SIG_CTX_LEN"))
        .transpose()?;
    let key = InputRef::new(pubkey, 1952, "E_SIG_LEN")?;
    let data = InputRef::new(msg, MAX_INPUT, "E_ALLOC_BOUND")?;
    let signature = InputRef::new(sig, 3309, "E_SIG_LEN")?;
    let (key, data, signature) = (key.as_bytes(), data.as_bytes(), signature.as_bytes());
    let ctx = context.as_ref().map(InputRef::as_bytes).unwrap_or_default();
    let verify = || crypto::verify_mldsa65(key, data, signature, ctx);
    (if data.len() > 4096 { py.detach(verify) } else { verify() })
        .status()
        .map_err(|code| contract_err(py, code, "ML-DSA-65"))
}

// Defer invalid lengths until after the key/context check, including values
// too large for usize. Zero is outside the permitted output range.
pub(crate) fn hash_out_len(value: &Bound<'_, PyAny>) -> PyResult<usize> {
    Ok(value.cast_exact::<PyInt>().ok().and_then(|n| n.extract().ok()).unwrap_or_default())
}

#[pyfunction]
#[pyo3(signature = (data, *, key=None, derive_context=None, out_len=32))]
pub fn blake3_hash(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    key: Option<&Bound<'_, PyAny>>,
    derive_context: Option<&Bound<'_, PyAny>>,
    #[pyo3(from_py_with = hash_out_len)] out_len: usize,
) -> PyResult<Py<PyBytes>> {
    ensure_not_forked(py)?;
    if key.is_some() && derive_context.is_some() {
        return Err(contract_err(py, "E_HASH_ARGS", "key and derive_context"));
    }
    if !(1..=MAX_FRAME_BYTES).contains(&out_len) {
        return Err(contract_err(py, "E_HASH_OUT_LEN", "output length"));
    }
    let secret = key.map(|v| InputRef::new(v, 32, "E_HASH_KEY_LEN")).transpose()?;
    let secret = secret.as_ref().map(InputRef::as_bytes);
    if secret.is_some_and(|k| k.len() != 32) {
        return Err(contract_err(py, "E_HASH_KEY_LEN", "key length"));
    }
    let input = InputRef::new(data, MAX_INPUT, "E_ALLOC_BOUND")?;
    let context = derive_context.map(|v| v.extract::<String>()).transpose()?;
    let bytes = input.as_bytes();
    let hash = || crypto::blake3_hash(bytes, secret, context.as_deref(), out_len).status();
    let large = bytes.len().max(out_len) > 4096 || context.as_ref().is_some_and(|s| s.len() > 4096);
    output(py, if large { py.detach(hash) } else { hash() })
}

#[pyfunction]
pub fn crc32c_masked(py: Python<'_>, data: &Bound<'_, PyAny>) -> PyResult<u32> {
    ensure_not_forked(py)?;
    let input = InputRef::new(data, MAX_INPUT, "E_ALLOC_BOUND")?;
    let bytes = input.as_bytes();
    let checksum = || crypto::crc32c_masked(bytes);
    Ok(if bytes.len() > 4096 { py.detach(checksum) } else { checksum() })
}

// Defer type and range checks until after fork validation:
// None => non-int (TypeError); Some(MAX_FRAME_BYTES + 1) => out-of-range int (E_LZ4_BOUND).
pub(crate) fn lz4_length(value: &Bound<'_, PyAny>) -> PyResult<Option<usize>> {
    let Ok(n) = value.cast::<PyInt>() else { return Ok(None); };
    Ok(Some(n.extract::<usize>().ok().filter(|&v| v <= MAX_FRAME_BYTES).unwrap_or(MAX_FRAME_BYTES + 1)))
}

pub(crate) fn require_lz4_int(value: Option<usize>) -> PyResult<usize> {
    value.ok_or_else(|| pyo3::exceptions::PyTypeError::new_err("expected an int"))
}

#[pyfunction]
#[pyo3(signature = (data, *, max_out))]
pub fn lz4_compress_bounded(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    #[pyo3(from_py_with = lz4_length)] max_out: Option<usize>,
) -> PyResult<Py<PyBytes>> {
    ensure_not_forked(py)?;
    let max_out = require_lz4_int(max_out)?;
    if !(1..=MAX_FRAME_BYTES).contains(&max_out) {
        return Err(contract_err(py, "E_LZ4_BOUND", "output bound"));
    }
    let input = InputRef::new(data, MAX_FRAME_BYTES, "E_LZ4_BOUND")?;
    let bytes = input.as_bytes();
    let compress = || crate::turn_lz4::Encoder::default().compress(bytes, max_out);
    output(py, if bytes.len() > 4096 { py.detach(compress) } else { compress() })
}

#[pyfunction]
#[pyo3(signature = (data, *, expected_len, max_out=Some(1048576)))]
pub fn lz4_decompress_bounded(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    #[pyo3(from_py_with = lz4_length)] expected_len: Option<usize>,
    #[pyo3(from_py_with = lz4_length)] max_out: Option<usize>,
) -> PyResult<Py<PyBytes>> {
    ensure_not_forked(py)?;
    let input = InputRef::new(data, MAX_FRAME_BYTES, "E_LZ4_BOUND")?;
    let bytes = input.as_bytes();
    let (expected_len, max_out) = (require_lz4_int(expected_len)?, require_lz4_int(max_out)?);
    let decompress = || boundary::decompress(bytes, expected_len, max_out).status();
    let large = bytes.len().max(expected_len) > 4096;
    output(py, if large { py.detach(decompress) } else { decompress() })
}

// Private scratch covers the entire aligned record. A maximum-sized frame
// crosses the heap threshold once its header is included.
pub fn seal(
    key: Option<&[u8]>, ring_id: u64, kind: u16, seq: u64, epoch: u64, body: &[u8],
) -> Status<GuardedBuf> {
    let mut header = RingRecordHeader {
        payload_len: body.len() as u32,
        kind,
        rflags: u16::from(key.is_some()),
        seq,
        epoch,
        crc: 0,
        reserved: 0,
    };
    let size = header.length().status()?.next_multiple_of(64);
    let mut frame = alloc_large_guarded(size, MAX_INPUT)?;
    let prefix = &boundary::encode_ring_record_header(&header)[..24];
    let tag = key.map(|k| crypto::compute_record_tag(k, ring_id, prefix, body))
        .transpose().status()?;
    header.crc = crypto::record_crc32c(prefix, body, tag.as_ref().map(|t| &t[..])).status()?;
    frame.write_from_slice(0, &boundary::encode_ring_record_header(&header)).status()?;
    frame.write_from_slice(32, body).status()?;
    if let Some(t) = tag {
        frame.write_from_slice(32 + body.len(), &t).status()?;
    }
    Ok(frame)
}

// The CRC covers the complete copied body, even when flags disagree with policy.
pub fn check_crc(prefix: &[u8], body: &[u8], expected: u32) -> Status<()> {
    if crypto::record_crc32c(prefix, body, None).status()? != expected {
        return Err("E_RING_CRC");
    }
    Ok(())
}

pub fn check_mac(key: &[u8], id: u64, prefix: &[u8], body: &[u8], size: usize) -> Status<()> {
    let (payload, tag) = body.split_at(size);
    if !crypto::verify_record_tag(key, id, prefix, payload, tag).status()? {
        return Err("E_RING_FRAME_CORRUPT");
    }
    Ok(())
}
