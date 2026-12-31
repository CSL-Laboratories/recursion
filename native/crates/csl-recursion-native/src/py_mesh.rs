//! Value-only mesh ABI. No imports from the host wheel, and no Python
//! callbacks or mutable buffer references in detached work.
use crate::alloc_guard::ensure_not_forked;
use crate::py_crypto::{output, InputRef};
use crate::{contract_err, Status, StatusExt, MAX_FRAME_BYTES};
use csl_crypto_jcs::bao_iblt::{self as sync, IbltCell, IbltDiff, IbltSketch, MAX_IBLT_SYMBOLS};
use csl_ring_verus::rsl_fence::{self as rsl, RslEntry};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyInt, PyList, PyTuple};

const BAO: &str = "E_BAO_CHUNK_VERIFY";
const RATIO: &str = "E_BAO_OUTBOARD_RATIO";
const IBLT: &str = "E_IBLT_DECODE_POISON";
const SPEED: &str = "E_IBLT_SPEEDUP";
const RSL: &str = "E_RSL_FENCE_STALE";
// A full payload plus a pair per internal node of its 1 KiB chunk tree.
const PROOF_CAP: usize = MAX_FRAME_BYTES + (MAX_FRAME_BYTES / 1024 - 1) * 64;

type Key = [u8; 32];
type Diff = (Py<PyTuple>, Py<PyTuple>);

fn checked<T>(py: Python<'_>, result: Status<T>) -> PyResult<T> {
    result.map_err(|code| contract_err(py, code, "mesh"))
}

fn uint(v: &Bound<'_, PyAny>, code: &'static str) -> PyResult<u64> {
    v.cast_exact::<PyInt>().ok().and_then(|n| n.extract().ok())
        .ok_or_else(|| contract_err(v.py(), code, "unsigned integer"))
}

fn digest(v: &Bound<'_, PyAny>, code: &'static str) -> PyResult<Key> {
    v.cast_exact::<PyBytes>().ok().and_then(|b| b.as_bytes().try_into().ok())
        .ok_or_else(|| contract_err(v.py(), code, "32-byte digest"))
}

fn bytes(py: Python<'_>, value: &Key) -> Py<PyBytes> {
    PyBytes::new(py, value).unbind()
}

// Snapshot a bounded slice, including one sentinel for oversized lists.
pub(crate) fn sequence<'py>(v: &Bound<'py, PyAny>, cap: usize, code: &'static str) -> PyResult<Bound<'py, PyTuple>> {
    if let Ok(t) = v.cast_exact::<PyTuple>() {
        if t.len() <= cap { return Ok(t.clone()); }
    } else if let Ok(l) = v.cast_exact::<PyList>() {
        let slice = l.get_slice(0, cap + 1);
        if slice.len() <= cap { return Ok(slice.to_tuple()); }
    }
    Err(contract_err(v.py(), code, "bounded sequence"))
}

#[pyfunction]
pub fn expected_outboard_bytes(payload_len: &Bound<'_, PyAny>) -> PyResult<u64> {
    ensure_not_forked(payload_len.py())?;
    Ok(sync::expected_outboard_bytes(uint(payload_len, RATIO)?))
}

#[pyfunction]
pub fn check_outboard_ratio(py: Python<'_>, payload_bytes: &Bound<'_, PyAny>, outboard_bytes: &Bound<'_, PyAny>) -> PyResult<()> {
    ensure_not_forked(py)?;
    checked(py, sync::check_outboard_ratio(uint(payload_bytes, RATIO)?, uint(outboard_bytes, RATIO)?).status())
}

#[pyfunction]
pub fn bao_create_outboard(py: Python<'_>, data: &Bound<'_, PyAny>) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
    ensure_not_forked(py)?;
    let input = InputRef::new(data, MAX_FRAME_BYTES, "E_ALLOC_BOUND")?;
    let payload = input.as_bytes();
    let (root, board) = checked(py, py.detach(|| sync::bao_create_outboard(payload).status()))?;
    Ok((bytes(py, &root), PyBytes::new(py, &board).unbind()))
}

#[pyfunction]
pub fn bao_encode_range(py: Python<'_>, payload: &Bound<'_, PyAny>, root: &Bound<'_, PyAny>,
    outboard: &Bound<'_, PyAny>, start: &Bound<'_, PyAny>, end: &Bound<'_, PyAny>) -> PyResult<Py<PyBytes>> {
    ensure_not_forked(py)?;
    let data = InputRef::new(payload, MAX_FRAME_BYTES, "E_ALLOC_BOUND")?;
    let root = digest(root, BAO)?;
    let (start, end) = (uint(start, BAO)?, uint(end, BAO)?);
    let board = InputRef::new(outboard, MAX_FRAME_BYTES, RATIO)?;
    let (data, board) = (data.as_bytes(), board.as_bytes());
    output(py, py.detach(|| sync::bao_encode_range(data, &root, board, start, end).status()))
}

#[pyfunction]
pub fn bao_verify_range(py: Python<'_>, root: &Bound<'_, PyAny>, total_len: &Bound<'_, PyAny>,
    encoded: &Bound<'_, PyAny>, start: &Bound<'_, PyAny>, end: &Bound<'_, PyAny>) -> PyResult<Py<PyBytes>> {
    ensure_not_forked(py)?;
    let root = digest(root, BAO)?;
    let total = uint(total_len, BAO)?;
    if total > MAX_FRAME_BYTES as u64 { return Err(contract_err(py, BAO, "payload length")); }
    let proof = InputRef::new(encoded, PROOF_CAP, BAO)?;
    let (start, end) = (uint(start, BAO)?, uint(end, BAO)?);
    let proof = proof.as_bytes();
    output(py, py.detach(|| sync::bao_verify_range(&root, total, proof, start, end).status()))
}

fn inventory(keys: &Bound<'_, PyAny>) -> PyResult<Vec<Key>> {
    sequence(keys, MAX_IBLT_SYMBOLS, IBLT)?.iter().map(|k| digest(&k, IBLT)).collect()
}

#[pyfunction]
pub fn iblt_key_checksum(key: &Bound<'_, PyAny>) -> PyResult<u64> {
    ensure_not_forked(key.py())?;
    Ok(sync::iblt_key_checksum(&digest(key, IBLT)?))
}

#[pyfunction(signature = (keys, symbol_count=24))]
pub fn iblt_encode(py: Python<'_>, keys: &Bound<'_, PyAny>,
    #[pyo3(from_py_with = symbols)] symbol_count: usize) -> PyResult<Py<PyTuple>> {
    ensure_not_forked(py)?;
    if !(3..=MAX_IBLT_SYMBOLS).contains(&symbol_count) {
        return Err(contract_err(py, IBLT, "symbol count"));
    }
    let keys = inventory(keys)?;
    let sketch = checked(py, py.detach(|| sync::iblt_encode(&keys, symbol_count).status()))?;
    let cells = sketch.cells.into_iter().map(|c| (c.count, bytes(py, &c.key_xor), c.hash_xor));
    Ok(PyTuple::new(py, cells)?.unbind())
}

fn symbols(v: &Bound<'_, PyAny>) -> PyResult<usize> {
    Ok(v.cast_exact::<PyInt>().ok().and_then(|n| n.extract().ok()).unwrap_or_default())
}

fn cell(v: Bound<'_, PyAny>) -> PyResult<IbltCell> {
    let row = sequence(&v, 3, IBLT)?;
    let invalid = || contract_err(v.py(), IBLT, "cell");
    if row.len() != 3 { return Err(invalid()); }
    let count = row.get_item(0)?.cast_exact::<PyInt>().ok().and_then(|n| n.extract().ok()).ok_or_else(invalid)?;
    Ok(IbltCell { count, key_xor: digest(&row.get_item(1)?, IBLT)?, hash_xor: uint(&row.get_item(2)?, IBLT)? })
}

fn sketch(v: &Bound<'_, PyAny>) -> PyResult<IbltSketch> {
    let cells = sequence(v, MAX_IBLT_SYMBOLS, IBLT)?.iter().map(cell).collect::<PyResult<_>>()?;
    Ok(IbltSketch { cells })
}

fn diff(py: Python<'_>, delta: IbltDiff) -> PyResult<Diff> {
    let keys = |items: Vec<Key>| PyTuple::new(py, items.iter().map(|k| bytes(py, k))).map(Bound::unbind);
    Ok((keys(delta.local_only)?, keys(delta.peer_only)?))
}

#[pyfunction]
pub fn iblt_decode(py: Python<'_>, local_sketch: &Bound<'_, PyAny>, peer_sketch: &Bound<'_, PyAny>) -> PyResult<Diff> {
    ensure_not_forked(py)?;
    let (local, peer) = (sketch(local_sketch)?, sketch(peer_sketch)?);
    diff(py, checked(py, py.detach(|| sync::iblt_decode(&local, &peer).status()))?)
}

#[pyfunction]
pub fn check_iblt_speedup(py: Python<'_>, merkle_bytes: &Bound<'_, PyAny>, iblt_bytes: &Bound<'_, PyAny>) -> PyResult<f64> {
    ensure_not_forked(py)?;
    checked(py, sync::check_iblt_speedup(uint(merkle_bytes, SPEED)?, uint(iblt_bytes, SPEED)?).status())?;
    merkle_bytes.div(iblt_bytes)?.extract()
}

#[pyfunction]
pub fn merkle_root_keys(py: Python<'_>, keys: &Bound<'_, PyAny>) -> PyResult<Py<PyBytes>> {
    ensure_not_forked(py)?;
    let keys = inventory(keys)?;
    Ok(bytes(py, &py.detach(|| sync::merkle_root_keys(&keys))))
}

#[pyfunction]
pub fn merkle_walk_diff(py: Python<'_>, local_keys: &Bound<'_, PyAny>, peer_keys: &Bound<'_, PyAny>)
    -> PyResult<(Diff, Py<PyBytes>, Py<PyBytes>)> {
    ensure_not_forked(py)?;
    let (local, peer) = (inventory(local_keys)?, inventory(peer_keys)?);
    let (delta, a, b) = py.detach(|| sync::merkle_walk_diff(&local, &peer));
    Ok((diff(py, delta)?, bytes(py, &a), bytes(py, &b)))
}

fn read_entry(v: &Bound<'_, PyAny>) -> PyResult<RslEntry> {
    let row = sequence(v, 5, RSL)?;
    if row.len() != 5 { return Err(contract_err(v.py(), RSL, "entry")); }
    Ok(RslEntry {
        seq: uint(&row.get_item(0)?, RSL)?,
        epoch: uint(&row.get_item(1)?, RSL)?,
        ref_name_hash: digest(&row.get_item(2)?, RSL)?,
        target_oid: digest(&row.get_item(3)?, RSL)?,
        prev_digest: digest(&row.get_item(4)?, RSL)?,
    })
}

#[pyfunction]
pub fn rsl_entry_digest(py: Python<'_>, entry: &Bound<'_, PyAny>) -> PyResult<Py<PyBytes>> {
    ensure_not_forked(py)?;
    Ok(bytes(py, &rsl::rsl_entry_digest(&read_entry(entry)?)))
}

#[pyfunction]
pub fn rsl_fence_check(py: Python<'_>, prev: &Bound<'_, PyAny>, nxt: &Bound<'_, PyAny>) -> PyResult<Py<PyBytes>> {
    ensure_not_forked(py)?;
    let result = rsl::rsl_fence_check(&read_entry(prev)?, &read_entry(nxt)?);
    Ok(bytes(py, &checked(py, result.status())?))
}

#[pyfunction]
pub fn rsl_verify_chain(py: Python<'_>, entries: &Bound<'_, PyAny>) -> PyResult<Py<PyBytes>> {
    ensure_not_forked(py)?;
    let rows = sequence(entries, MAX_FRAME_BYTES / 112, RSL)?;
    let entries = rows.iter().map(|row| read_entry(&row)).collect::<PyResult<Vec<_>>>()?;
    let result = py.detach(|| rsl::rsl_verify_chain(&entries).status());
    Ok(bytes(py, &checked(py, result)?))
}
