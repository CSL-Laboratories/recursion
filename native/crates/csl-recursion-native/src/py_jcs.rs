//! Convert only exact Python builtins. Cap recursion before descending and
//! charge at least one byte per node, even for shared or cyclic containers.

use crate::alloc_guard::ensure_not_forked;
use crate::py_crypto::{bounded_input, output};
use crate::{contract_err, StatusExt};
use csl_crypto_jcs::{cbor, jcs, JcsProfile, JcsValue, DEFAULT_MAX_BYTES, MAX_SAFE_INT};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyDict, PyFloat, PyInt, PyList, PyString, PyTuple};
use pyo3::IntoPyObjectExt;

struct Reader {
    profile: JcsProfile,
    budget: usize,
    binary: bool,
}

impl Reader {
    fn new(py: Python<'_>, profile: &str, binary: bool) -> PyResult<Self> {
        let profile = profile.parse::<JcsProfile>().status()
            .map_err(|code| contract_err(py, code, "profile"))?;
        Ok(Self { profile, budget: DEFAULT_MAX_BYTES, binary })
    }

    fn charge(&mut self, py: Python<'_>, n: usize) -> PyResult<()> {
        let code = if self.binary { "E_CBOR_SIZE" } else { "E_JCS_SIZE" };
        self.budget = self.budget.checked_sub(n)
            .ok_or_else(|| contract_err(py, code, "value budget"))?;
        Ok(())
    }

    fn text(&mut self, obj: &Bound<'_, PyAny>) -> PyResult<String> {
        let py = obj.py();
        let string = obj.cast_exact::<PyString>()
            .map_err(|_| contract_err(py, "E_JCS_ID_NOT_STRING", "object key"))?;
        let text = string.to_str()
            .map_err(|_| contract_err(py, "E_JCS_LONE_SURROGATE", "string"))?;
        if self.profile == JcsProfile::CslCjV0 && !text.is_ascii() {
            return Err(contract_err(py, "E_JCS_NON_ASCII", "string"));
        }
        self.charge(py, text.len())?;
        Ok(text.to_owned())
    }

    fn read(&mut self, obj: &Bound<'_, PyAny>, depth: usize) -> PyResult<JcsValue> {
        let py = obj.py();
        if depth > self.profile.default_depth() {
            let code = if self.binary { "E_CBOR_DEPTH" } else { "E_JCS_DEPTH" };
            return Err(contract_err(py, code, "nesting"));
        }
        self.charge(py, 1)?;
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
            return self.text(obj).map(JcsValue::Str);
        }
        if obj.is_exact_instance_of::<PyList>() || obj.is_exact_instance_of::<PyTuple>() {
            let mut values = Vec::new();
            for item in obj.try_iter()? {
                values.push(self.read(&item?, depth + 1)?);
            }
            return Ok(JcsValue::Array(values));
        }
        if let Ok(dict) = obj.cast_exact::<PyDict>() {
            // A private dictionary cannot change size during iteration.
            let mut entries = Vec::new();
            for (key, value) in dict.copy()?.iter() {
                entries.push((self.text(&key)?, self.read(&value, depth + 1)?));
            }
            return Ok(JcsValue::Object(entries));
        }
        Err(contract_err(py, "E_JCS_SYNTAX", "unsupported value"))
    }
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
#[pyo3(signature = (obj, *, profile="rfc8785/v1"))]
pub fn jcs_canonicalize(
    py: Python<'_>, obj: &Bound<'_, PyAny>, profile: &str,
) -> PyResult<Py<PyBytes>> {
    ensure_not_forked()?;
    let mut reader = Reader::new(py, profile, false)?;
    let value = reader.read(obj, 0)?;
    let prof = reader.profile;
    output(py, py.detach(|| {
        jcs::canonicalize_value(&value, prof, prof.default_depth(), DEFAULT_MAX_BYTES).status()
    }))
}

#[pyfunction]
#[pyo3(signature = (data, *, profile="rfc8785/v1", max_bytes=262144, max_depth=64))]
pub fn jcs_parse_strict(
    py: Python<'_>, data: &Bound<'_, PyAny>, profile: &str, max_bytes: usize, max_depth: usize,
) -> PyResult<Py<PyAny>> {
    ensure_not_forked()?;
    let prof = Reader::new(py, profile, false)?.profile;
    let owned = bounded_input(data, max_bytes, "E_JCS_SIZE")?;
    let effective_depth = max_depth.min(prof.default_depth());
    let parse = || jcs::parse_strict(&owned, prof, max_bytes, effective_depth);
    let result = if owned.len() > 4096 { py.detach(parse) } else { parse() };
    let value = result.status().map_err(|code| contract_err(py, code, "JSON input"))?;
    to_python(py, value)
}

#[pyfunction]
pub fn cbor_canonicalize(py: Python<'_>, obj: &Bound<'_, PyAny>) -> PyResult<Py<PyBytes>> {
    ensure_not_forked()?;
    let value = Reader::new(py, "rfc8785/v1", true)?.read(obj, 0)?;
    output(py, py.detach(|| cbor::encode_cbor(&value).status()))
}
