//! Keep Python buffer owners and tuple snapshots attached for the lifetime of each slice.
use crate::py_batch::{snapshot, MAX_OUTPUT};
use crate::py_crypto::{InputRef, MAX_INPUT};
use crate::{alloc_guard, contract_err, Status, StatusExt, MAX_FRAME_BYTES};
use csl_crypto_jcs as crypto;
use crypto::wal_sha256::Sha256Prefix;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyInt, PyString};

const ARGS: &str = "E_WAL_ARGS";
const ALLOC: &str = "E_ALLOC_BOUND";
const CHUNK: usize = 512;
type Scan = (Vec<u32>, Vec<(u32, u32)>, u32, Vec<(u32, String)>);

fn flag(value: &Bound<'_, PyAny>) -> PyResult<bool> {
    Ok(value.cast_exact::<PyBool>()?.is_true())
}

fn uint<T: TryFrom<u64>>(value: &Bound<'_, PyAny>, code: &'static str) -> PyResult<T> {
    value.cast_exact::<PyInt>().ok().and_then(|v| v.extract::<u64>().ok())
        .and_then(|n| n.try_into().ok())
        .ok_or_else(|| contract_err(value.py(), code, "unsigned integer"))
}

fn reserved<T>(py: Python<'_>, count: usize) -> PyResult<Vec<T>> {
    let mut values = Vec::new();
    values.try_reserve_exact(count).map_err(|_| contract_err(py, ALLOC, "batch allocation"))?;
    Ok(values)
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
pub fn wal_scan_frames(
    py: Python<'_>, raw: &Bound<'_, PyAny>, page_size: &Bound<'_, PyAny>,
    big_endian: &Bound<'_, PyAny>, salt1: &Bound<'_, PyAny>, salt2: &Bound<'_, PyAny>,
    start_offset: &Bound<'_, PyAny>, s0: &Bound<'_, PyAny>, s1: &Bound<'_, PyAny>,
) -> PyResult<Scan> {
    alloc_guard::ensure_not_forked(py)?;
    let big_endian = flag(big_endian)?;
    let page_size = uint(page_size, ARGS)?;
    let (salt1, salt2) = (uint(salt1, ARGS)?, uint(salt2, ARGS)?);
    let start_offset = uint(start_offset, ARGS)?;
    let (s0, s1) = (uint(s0, ARGS)?, uint(s1, ARGS)?);
    let input = InputRef::new(raw, 64 * 1_048_576, ALLOC)?;
    let bytes = input.as_bytes();
    let scan = || -> Status<crypto::WalScanResult> {
        crypto::wal_scan_frames(bytes, page_size, big_endian, salt1, salt2, start_offset, s0, s1).status()
    };
    let result = (if bytes.len() >= 4096 { py.detach(scan) } else { scan() })
        .map_err(|code| contract_err(py, code, "WAL scan"))?;
    Ok((result.committed_pgnos, result.valid_cksums, result.mx_page, result.frame_hashes))
}

fn hashes<T: Send>(
    py: Python<'_>, slices: &[&[u8]], hash: fn(&[u8]) -> T, finish: fn(Sha256Prefix, &[u8]) -> T,
) -> PyResult<Vec<T>> {
    let mut values = reserved(py, slices.len())?;
    let error = |code| contract_err(py, code, "SHA-256");
    if let [item] = slices {
        if item.len() > MAX_FRAME_BYTES {
            let (head, tail) = item.split_at(MAX_FRAME_BYTES);
            let state = py.detach(|| Status::Ok(Sha256Prefix::new(head))).map_err(error)?;
            py.check_signals()?;
            values.push(py.detach(|| Status::Ok(finish(state, tail))).map_err(error)?);
            return Ok(values);
        }
    }
    py.detach(move || -> Status<Vec<T>> {
        values.extend(slices.iter().map(|data| hash(data)));
        Ok(values)
    }).map_err(error)
}

#[pyfunction]
#[pyo3(signature = (items, *, hex = false))]
pub fn sha256_batch(
    py: Python<'_>, items: &Bound<'_, PyAny>, #[pyo3(from_py_with = flag)] hex: bool,
) -> PyResult<Vec<Py<PyAny>>> {
    alloc_guard::ensure_not_forked(py)?;
    let items = snapshot(items)?;
    let width = if hex { 64 } else { 32 };
    if items.len() > MAX_OUTPUT / width {
        return Err(contract_err(py, "E_BATCH_BOUND", "output"));
    }
    let mut out = reserved(py, items.len())?;
    let mut iter = items.as_slice().iter();
    let mut pending = None;
    while pending.is_some() || iter.len() != 0 {
        py.check_signals()?;
        let count = (items.len() - out.len()).min(CHUNK);
        let mut inputs = reserved(py, count)?;
        let mut size = 0;
        while inputs.len() < count && size < MAX_FRAME_BYTES {
            let data = if let Some(data) = pending.take() {
                data
            } else if let Some(item) = iter.next() {
                InputRef::new(item, MAX_INPUT, ALLOC)?
            } else {
                break;
            };
            // A single maximum-sized tagged input can exceed a frame by 64 bytes.
            size += data.as_bytes().len();
            if size > MAX_FRAME_BYTES && !inputs.is_empty() {
                pending = Some(data);
                break;
            }
            inputs.push(data);
        }
        let mut slices = reserved(py, inputs.len())?;
        slices.extend(inputs.iter().map(InputRef::as_bytes));
        if hex {
            let values = hashes(py, &slices, crypto::wal_sha256::sha256_hex, Sha256Prefix::finish_hex)?;
            out.extend(values.iter().map(|s| PyString::new(py, s).into_any().unbind()));
        } else {
            let values = hashes(py, &slices, crypto::sha256_bytes, Sha256Prefix::finish)?;
            out.extend(values.iter().map(|b| PyBytes::new(py, b).into_any().unbind()));
        }
    }
    Ok(out)
}

fn ascii<'a>(value: &'a Bound<'_, PyAny>, left: &mut usize) -> PyResult<&'a str> {
    let error = || contract_err(value.py(), "E_VFS_ASCII", "ASCII string");
    let text = value.cast_exact::<PyString>().ok().and_then(|s| s.to_str().ok()).ok_or_else(error)?;
    for chunk in text.as_bytes().chunks(MAX_FRAME_BYTES) {
        if chunk.len() > *left {
            value.py().check_signals()?;
            *left = MAX_FRAME_BYTES;
        }
        *left -= chunk.len();
        if !chunk.is_ascii() {
            return Err(error());
        }
    }
    Ok(text)
}

#[pyfunction]
#[pyo3(signature = (tag, paths, digests, sizes, modes = None, *, already_sorted = false))]
pub fn vfs_tree_digest(
    py: Python<'_>, tag: &Bound<'_, PyAny>, paths: &Bound<'_, PyAny>,
    digests: &Bound<'_, PyAny>, sizes: &Bound<'_, PyAny>, modes: Option<&Bound<'_, PyAny>>,
    #[pyo3(from_py_with = flag)] already_sorted: bool,
) -> PyResult<String> {
    alloc_guard::ensure_not_forked(py)?;
    let tag_ref = InputRef::new(tag, 4096, ALLOC)?;
    let tag = tag_ref.as_bytes();
    let (paths, digests, sizes) = (snapshot(paths)?, snapshot(digests)?, snapshot(sizes)?);
    let modes = modes.map(snapshot).transpose()?;
    let n = paths.len();
    if digests.len() != n || sizes.len() != n || modes.as_ref().is_some_and(|m| m.len() != n) {
        return Err(contract_err(py, ARGS, "column lengths"));
    }
    let (mut names, mut hashes, mut lengths) = (reserved(py, n)?, reserved(py, n)?, reserved(py, n)?);
    let mut permissions = modes.as_ref().map(|_| reserved(py, n)).transpose()?;
    let mut left = MAX_FRAME_BYTES;
    for i in 0..n {
        if i % CHUNK == 0 {
            py.check_signals()?;
            left = MAX_FRAME_BYTES;
        }
        names.push(ascii(&paths.as_slice()[i], &mut left)?);
        hashes.push(ascii(&digests.as_slice()[i], &mut left)?);
        lengths.push(uint(&sizes.as_slice()[i], "E_VFS_INT")?);
        if let (Some(m), Some(out)) = (&modes, &mut permissions) {
            out.push(uint(&m.as_slice()[i], "E_VFS_INT")?);
        }
    }
    let compute = || crypto::vfs_tree_digest(
        tag, &names, &hashes, &lengths, permissions.as_deref(), already_sorted,
    ).status();
    (if n >= 64 { py.detach(compute) } else { compute() })
        .map_err(|code| contract_err(py, code, "VFS tree"))
}
