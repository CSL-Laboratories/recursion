//! Convert only exact Python builtins. Cap recursion before descending and
//! charge at least one byte per node, even for shared or cyclic containers.

use crate::alloc_guard::ensure_not_forked;
use crate::py_crypto::{bounded_input, output};
use crate::{contract_err, StatusExt};
use csl_crypto_jcs::{cbor, jcs, JcsProfile, JcsValue, DEFAULT_MAX_BYTES, MAX_SAFE_INT};
use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyDict, PyFloat, PyInt, PyList, PySlice, PyString, PyTuple};
use pyo3::IntoPyObjectExt;

struct Reader {
    profile: JcsProfile,
    budget: Option<usize>,
    binary: bool,
}

impl Reader {
    fn new(profile: JcsProfile, binary: bool) -> Self {
        Self { profile, budget: Some(DEFAULT_MAX_BYTES), binary }
    }

    // A lower bound on serialized size. Once exceeded, finish validation
    // without retaining further strings or children. The encoder checks exact size.
    fn charge(&mut self, n: usize) {
        self.budget = self.budget.and_then(|left| left.checked_sub(n));
    }

    fn convert(&mut self, obj: &Bound<'_, PyAny>) -> PyResult<JcsValue> {
        let value = self.read(obj, 0)?;
        if self.budget.is_none() {
            let code = if self.binary { "E_CBOR_SIZE" } else { "E_JCS_SIZE" };
            return Err(contract_err(obj.py(), code, "value budget"));
        }
        Ok(value)
    }

    fn text(&mut self, obj: &Bound<'_, PyAny>, key: bool) -> PyResult<String> {
        let py = obj.py();
        let bad_key = if self.binary { "E_CBOR_KEY" } else { "E_JCS_ID_NOT_STRING" };
        let string = obj.cast_exact::<PyString>()
            .map_err(|_| contract_err(py, bad_key, "object key"))?;
        let invalid = if !self.binary { "E_JCS_LONE_SURROGATE" }
            else if key { "E_CBOR_KEY" } else { "E_CBOR_SYNTAX" };
        let surrogate = |_| contract_err(py, invalid, "string");
        let len = string.code_point_len()?;
        if len > DEFAULT_MAX_BYTES {
            // Avoid populating a multi-megabyte UTF-8 cache on the input.
            self.budget = None;
            let mut ascii = true;
            for start in (0..len).step_by(65536) {
                let slice = PySlice::new(py, start as isize, (start + 65536).min(len) as isize, 1);
                let part = obj.get_item(slice)?;
                ascii &= part.cast::<PyString>()?.to_str().map_err(surrogate)?.is_ascii();
            }
            if !ascii && self.profile == JcsProfile::CslCjV0 {
                return Err(contract_err(py, "E_JCS_NON_ASCII", "string"));
            }
            return Ok(String::new());
        }
        let text = string.to_str().map_err(surrogate)?;
        if self.profile == JcsProfile::CslCjV0 && !text.is_ascii() {
            return Err(contract_err(py, "E_JCS_NON_ASCII", "string"));
        }
        self.charge(text.len());
        Ok(if self.budget.is_some() { text.to_owned() } else { String::new() })
    }

    fn read(&mut self, obj: &Bound<'_, PyAny>, depth: usize) -> PyResult<JcsValue> {
        let py = obj.py();
        if depth > self.profile.default_depth() {
            let code = if self.binary { "E_CBOR_DEPTH" } else { "E_JCS_DEPTH" };
            return Err(contract_err(py, code, "nesting"));
        }
        self.charge(1);
        if obj.is_none() {
            return Ok(JcsValue::Null);
        }
        if obj.is_exact_instance_of::<PyBool>() {
            return Ok(JcsValue::Bool(obj.extract()?));
        }
        if obj.is_exact_instance_of::<PyInt>() {
            let code = if self.binary { "E_CBOR_INT_RANGE" } else { "E_JCS_INT_RANGE" };
            let n = obj.extract::<i64>().ok()
                .filter(|v| (-MAX_SAFE_INT..=MAX_SAFE_INT).contains(v))
                .ok_or_else(|| contract_err(py, code, "integer"))?;
            return Ok(JcsValue::Int(n));
        }
        if obj.is_exact_instance_of::<PyFloat>() {
            if self.binary || self.profile == JcsProfile::CslCjV0 {
                let code = if self.binary { "E_CBOR_FLOAT" } else { "E_JCS_FLOAT" };
                return Err(contract_err(py, code, "float"));
            }
            let f = obj.extract::<f64>()?;
            if !f.is_finite() {
                return Err(contract_err(py, "E_JCS_NONFINITE", "float"));
            }
            return Ok(JcsValue::Float(f));
        }
        if obj.is_exact_instance_of::<PyString>() {
            return self.text(obj, false).map(JcsValue::Str);
        }
        if obj.is_exact_instance_of::<PyList>() || obj.is_exact_instance_of::<PyTuple>() {
            let mut values = Vec::new();
            for item in obj.try_iter()? {
                let child = self.read(&item?, depth + 1)?;
                if self.budget.is_some() { values.push(child); }
            }
            return Ok(JcsValue::Array(values));
        }
        if let Ok(dict) = obj.cast_exact::<PyDict>() {
            // A private dictionary cannot change size during iteration.
            let mut entries = Vec::new();
            for (key, value) in dict.copy()?.iter() {
                let name = self.text(&key, true)?;
                let child = self.read(&value, depth + 1)?;
                if self.budget.is_some() { entries.push((name, child)); }
            }
            return Ok(JcsValue::Object(entries));
        }
        let code = if self.binary { "E_CBOR_SYNTAX" } else { "E_JCS_SYNTAX" };
        Err(contract_err(py, code, "unsupported value"))
    }
}

fn parse_profile(profile: &Bound<'_, PyAny>) -> PyResult<JcsProfile> {
    profile.cast::<PyString>().ok().and_then(|s| s.to_str().ok()?.parse().ok())
        .ok_or_else(|| contract_err(profile.py(), "E_JCS_PROFILE", "profile"))
}

fn jcs_options(
    kwargs: Option<&Bound<'_, PyDict>>, allow_limits: bool,
) -> PyResult<(JcsProfile, i64, i64)> {
    let mut profile = JcsProfile::Rfc8785V1;
    let mut max_bytes = 262_144;
    let mut max_depth = 64;
    if let Some(kwargs) = kwargs {
        for (key, value) in kwargs.iter() {
            match key.cast::<PyString>().ok().and_then(|s| s.to_str().ok()) {
                Some("profile") => profile = parse_profile(&value)?,
                Some("max_bytes") if allow_limits => max_bytes = value.extract()?,
                Some("max_depth") if allow_limits => max_depth = value.extract()?,
                _ => return Err(PyTypeError::new_err("unexpected keyword argument")),
            }
        }
    }
    Ok((profile, max_bytes, max_depth))
}

fn to_python(py: Python<'_>, value: JcsValue) -> PyResult<Py<PyAny>> {
    match value {
        JcsValue::Null => Ok(py.None()),
        JcsValue::Bool(v) => v.into_py_any(py),
        JcsValue::Int(v) => v.into_py_any(py),
        JcsValue::Float(v) => v.into_py_any(py),
        JcsValue::Str(v) => v.into_py_any(py),
        JcsValue::Array(items) => {
            let list = PyList::empty(py);
            for item in items {
                list.append(to_python(py, item)?)?;
            }
            Ok(list.into_any().unbind())
        }
        JcsValue::Object(entries) => {
            let dict = PyDict::new(py);
            for (key, item) in entries {
                dict.set_item(key, to_python(py, item)?)?;
            }
            Ok(dict.into_any().unbind())
        }
    }
}

#[pyfunction]
#[pyo3(signature = (obj, **kwargs))]
pub fn jcs_canonicalize(
    py: Python<'_>, obj: &Bound<'_, PyAny>, kwargs: Option<&Bound<'_, PyDict>>,
) -> PyResult<Py<PyBytes>> {
    ensure_not_forked(py)?;
    let (prof, _, _) = jcs_options(kwargs, false)?;
    let value = Reader::new(prof, false).convert(obj)?;
    output(py, py.detach(|| {
        jcs::canonicalize_value(&value, prof, prof.default_depth(), DEFAULT_MAX_BYTES).status()
    }))
}

#[pyfunction]
#[pyo3(signature = (data, **kwargs))]
pub fn jcs_parse_strict(
    py: Python<'_>, data: &Bound<'_, PyAny>, kwargs: Option<&Bound<'_, PyDict>>,
) -> PyResult<Py<PyAny>> {
    ensure_not_forked(py)?;
    let (prof, max_bytes, max_depth) = jcs_options(kwargs, true)?;
    let max_bytes = usize::try_from(max_bytes).map_err(|_| contract_err(py, "E_JCS_SIZE", "limit"))?;
    let max_depth = usize::try_from(max_depth).map_err(|_| contract_err(py, "E_JCS_DEPTH", "limit"))?;
    let owned = bounded_input(data, max_bytes, "E_JCS_SIZE")?;
    let parse = || jcs::parse_strict(&owned, prof, max_bytes, max_depth);
    let result = if owned.len() > 4096 { py.detach(parse) } else { parse() };
    let value = result.status().map_err(|code| contract_err(py, code, "JSON input"))?;
    to_python(py, value)
}

#[pyfunction]
pub fn cbor_canonicalize(py: Python<'_>, obj: &Bound<'_, PyAny>) -> PyResult<Py<PyBytes>> {
    ensure_not_forked(py)?;
    let value = Reader::new(JcsProfile::Rfc8785V1, true).convert(obj)?;
    output(py, py.detach(|| cbor::encode_cbor(&value).status()))
}
