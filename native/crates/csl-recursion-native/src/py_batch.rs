//! A bounded outer snapshot owns every item until all detached work ends.
use crate::alloc_guard::ensure_not_forked;
use crate::py_crypto::{hash_out_len, lz4_length, require_lz4_int, InputRef, MAX_INPUT};
use crate::{boundary, contract_err, py_mesh, turn_lz4, Status, StatusExt, MAX_FRAME_BYTES};
use csl_crypto_jcs as crypto;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyTuple};

const MAX_ITEMS: usize = 65_536;
const BOUND: &str = "E_BATCH_BOUND";
pub const MAX_OUTPUT: usize = 64 * MAX_FRAME_BYTES;
pub type Blocks = Vec<Py<PyBytes>>;

type Seal = (u64, Option<String>, Option<String>, String);

#[pyfunction]
pub fn compliance_seal_jsonl(py: Python<'_>, data: &Bound<'_, PyAny>) -> PyResult<Option<Seal>> {
    ensure_not_forked(py)?;
    // An immutable stream can span any number of frames. Bound private copies
    // of other exporters just as for the other single-buffer operations.
    let cap = if data.is_exact_instance_of::<PyBytes>() { usize::MAX } else { MAX_INPUT };
    let input = InputRef::new(data, cap, "E_ALLOC_BOUND")?;
    let bytes = input.as_bytes();
    let scan = || crypto::ed25519_strict::seal_dsse_jsonl(bytes);
    let result = (if bytes.len() >= 4096 { py.detach(scan) } else { scan() })
        .map_err(|err| contract_err(py, err.code(), "DSSE seal"))?;
    let hex = |digest: [u8; 32]| {
        use std::fmt::Write;
        let mut text = String::with_capacity(64);
        for byte in digest {
            let _ = write!(text, "{byte:02x}");
        }
        text
    };
    Ok(result.map(|(count, first, last, seal)| (count, first.map(hex), last.map(hex), hex(seal))))
}

pub fn snapshot<'py>(items: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyTuple>> {
    ensure_not_forked(items.py())?;
    py_mesh::sequence(items, MAX_ITEMS, BOUND)
}

pub fn push(py: Python<'_>, out: &mut Blocks, left: &mut usize, data: &[u8]) -> PyResult<()> {
    *left = left.checked_sub(data.len()).ok_or_else(|| contract_err(py, BOUND, "output"))?;
    out.push(PyBytes::new(py, data).unbind());
    Ok(())
}

// Exact bytes borrow directly from the tuple. Other exporters use the
// single-item buffer guard. Limit private copies and pending outputs per
// detach, and finish the valid prefix before reporting a later input error.
fn chunks<T>(
    items: &Bound<'_, PyTuple>, cap: usize, code: &'static str,
    mut prepare: impl FnMut(usize) -> PyResult<(T, usize)>,
    mut work: impl FnMut(&[&[u8]], &[T]) -> PyResult<()>,
) -> PyResult<()> {
    let py = items.py();
    let mut pos = 0;
    while pos < items.len() {
        py.check_signals()?;
        let count = (items.len() - pos).min(512);
        let mut inputs = Vec::with_capacity(count);
        let mut extra = Vec::with_capacity(count);
        let mut size = 0;
        let mut fault = None;
        for item in &items.as_slice()[pos..pos + count] {
            let next = InputRef::new(item, cap, code)
                .and_then(|data| Ok((data, prepare(pos)?)));
            let (data, (arg, cost)) = match next {
                Ok(v) => v,
                Err(err) => { fault = Some(err); break; }
            };
            size += data.as_bytes().len() + cost;
            inputs.push(data);
            extra.push(arg);
            pos += 1;
            if size >= MAX_FRAME_BYTES { break; }
        }
        if !inputs.is_empty() {
            let slices: Vec<_> = inputs.iter().map(InputRef::as_bytes).collect();
            work(&slices, &extra)?;
        }
        if let Some(err) = fault { return Err(err); }
    }
    Ok(())
}

#[pyfunction(signature = (items, *, key=None, derive_context=None, out_len=32))]
pub fn blake3_batch(
    py: Python<'_>, items: &Bound<'_, PyAny>, key: Option<&Bound<'_, PyAny>>,
    derive_context: Option<&Bound<'_, PyAny>>,
    #[pyo3(from_py_with = hash_out_len)] out_len: usize,
) -> PyResult<Blocks> {
    let items = snapshot(items)?;
    let mut out = Vec::with_capacity(items.len());
    if items.is_empty() { return Ok(out); }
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
    // Resolve the context only after validating the first input buffer,
    // matching the single-item error order. Extract it once per call.
    let mut left = MAX_OUTPUT;
    let context = std::cell::OnceCell::new();
    chunks(&items, MAX_INPUT, "E_ALLOC_BOUND", |_| {
        if let Some(v) = derive_context {
            if context.get().is_none() {
                let _ = context.set(v.extract::<String>()?);
            }
        }
        Ok(((), out_len))
    }, |data, _| {
        if out_len == 32 && secret.is_none() && derive_context.is_none() {
            let digests = py.detach(|| crypto::blake3_crc32c::blake3_batch(data));
            out.extend(digests.iter().map(|hash| PyBytes::new(py, hash).unbind()));
        } else {
            let context = context.get().map(String::as_str);
            let results = py.detach(|| data.iter().map(|v|
                crypto::blake3_hash(v, secret, context, out_len).status()
            ).collect::<Status<Vec<_>>>());
            for bytes in results.map_err(|code| contract_err(py, code, "hash"))? {
                push(py, &mut out, &mut left, &bytes)?;
            }
        }
        Ok(())
    })?;
    Ok(out)
}

#[pyfunction]
pub fn crc32c_masked_batch(py: Python<'_>, items: &Bound<'_, PyAny>) -> PyResult<Vec<u32>> {
    let items = snapshot(items)?;
    let mut out = Vec::with_capacity(items.len());
    chunks(&items, MAX_INPUT, "E_ALLOC_BOUND", |_| Ok(((), 0)), |data, _| {
        py.detach(|| out.extend(data.iter().map(|v| crypto::crc32c_masked(v))));
        Ok(())
    })?;
    Ok(out)
}

#[pyfunction(signature = (items, *, max_out))]
pub fn lz4_compress_batch(
    py: Python<'_>, items: &Bound<'_, PyAny>,
    #[pyo3(from_py_with = lz4_length)] max_out: Option<usize>,
) -> PyResult<Blocks> {
    let items = snapshot(items)?;
    if items.is_empty() { return Ok(Vec::new()); }
    let max = require_lz4_int(max_out)?;
    if !(1..=MAX_FRAME_BYTES).contains(&max) {
        return Err(contract_err(py, "E_LZ4_BOUND", "output bound"));
    }
    let mut encoder = turn_lz4::Encoder::default();
    lz4(&items, |_| Ok(((), 0)), |data, _| encoder.compress(data, max))
}

#[pyfunction(signature = (items, *, expected_lengths, max_out=Some(1048576)))]
pub fn lz4_decompress_batch(
    py: Python<'_>, items: &Bound<'_, PyAny>, expected_lengths: &Bound<'_, PyAny>,
    #[pyo3(from_py_with = lz4_length)] max_out: Option<usize>,
) -> PyResult<Blocks> {
    let items = snapshot(items)?;
    let lengths = snapshot(expected_lengths)?;
    if lengths.len() != items.len() {
        return Err(contract_err(py, BOUND, "length count"));
    }
    lz4(&items, |i| {
        let n = require_lz4_int(lz4_length(&lengths.as_slice()[i])?)?;
        Ok(((n, require_lz4_int(max_out)?), n))
    }, |data, &(n, max)| boundary::decompress(data, n, max).status())
}

fn lz4<T: Sync>(
    items: &Bound<'_, PyTuple>, prepare: impl FnMut(usize) -> PyResult<(T, usize)>,
    mut encode: impl FnMut(&[u8], &T) -> Status<Vec<u8>> + Send,
) -> PyResult<Blocks> {
    let py = items.py();
    let mut left = MAX_OUTPUT;
    let mut out = Vec::with_capacity(items.len());
    chunks(items, MAX_FRAME_BYTES, "E_LZ4_BOUND", prepare, |data, args| {
        let blocks = py.detach(|| data.iter().zip(args).map(|(v, arg)| encode(v, arg))
            .collect::<Status<Vec<_>>>());
        for block in blocks.map_err(|code| contract_err(py, code, "LZ4 block"))? {
            push(py, &mut out, &mut left, &block)?;
        }
        Ok(())
    })?;
    Ok(out)
}
