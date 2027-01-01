//! Stream exact builtins. Keep validation in the original input order.
use crate::{alloc_guard::ensure_not_forked, contract_err, py_crypto::InputRef, NativeContractError, StatusExt};
use csl_crypto_jcs::{cbor, jcs, JcsProfile, JcsProfile::CslCjV0, JcsValue, DEFAULT_MAX_BYTES, MAX_SAFE_INT};
use pyo3::{prelude::*, sync::critical_section::with_critical_section, IntoPyObjectExt,
    types::{PyBool, PyBytes, PyDict, PyFloat, PyInt, PyList, PySlice, PyString, PyTuple}};
use std::cmp::Ordering;
use csl_crypto_jcs::cbor::Head;
use crate::py_batch::{self, Blocks};

const MAX_NODES: usize = DEFAULT_MAX_BYTES;

fn compare(a: &str, b: &str) -> Ordering {
    if a.is_ascii() && b.is_ascii() { a.cmp(b) } else { csl_crypto_jcs::cmp_utf16_be(a, b) }
}

const HEX: &[u8] = b"0123456789abcdef";
const SHORT: &[u8] = b"\x08\t\n\x0c\r\"\\";
const SPELL: &[u8] = b"btnfr\"\\";

// Find a quote, backslash or control byte. Inspect eight bytes per iteration.
fn run(bytes: &[u8]) -> usize {
    let mut n = 0usize;
    let low = |x: u64, limit| x.wrapping_sub(limit) & !x & 0x8080808080808080;
    while let Some(chunk) = bytes[n..].first_chunk::<8>() {
        let w = u64::from_ne_bytes(*chunk);
        if low(w, 0x2020202020202020) | low(w ^ 0x2222222222222222, 0x0101010101010101)
            | low(w ^ 0x5c5c5c5c5c5c5c5c, 0x0101010101010101) != 0 { break; }
        n += 8;
    }
    n + bytes[n..].iter().take_while(|&&b| b >= 32 && b != 34 && b != 92).count()
}

fn seq_chunk<'py>(obj: &Bound<'py, PyAny>, start: usize, limit: usize) -> Option<(Vec<Bound<'py, PyAny>>, bool)> {
    fn take<'py>(s: usize, cap: usize, len: usize, mut get: impl FnMut(usize) -> PyResult<Bound<'py, PyAny>>) -> (Vec<Bound<'py, PyAny>>, bool) {
        let end = len.min(s.saturating_add(cap)); ((s..end).filter_map(|i| get(i).ok()).collect(), end < len)
    }
    let cap = limit.saturating_add(1).min(if start == 0 { 64 } else { 4096 });
    obj.cast_exact::<PyList>().ok().map(|v| with_critical_section(obj, || take(start, cap, v.len(), |i| v.get_item(i))))
        .or_else(|| obj.cast_exact::<PyTuple>().ok().map(|v| with_critical_section(obj, || take(start, cap, v.len(), |i| v.get_item(i)))))
}

fn integer(obj: &Bound<'_, PyAny>, code: &'static str) -> PyResult<i64> {
    obj.extract::<i64>().ok().filter(|n| (-MAX_SAFE_INT..=MAX_SAFE_INT).contains(n)).ok_or_else(|| contract_err(obj.py(), code, "integer"))
}

struct Writer { prof: JcsProfile, out: Vec<u8>, overflow: bool, scratch: Vec<u8>, nodes: usize, active: Vec<usize> }

impl Writer {
    fn remaining(&self) -> usize { MAX_NODES.saturating_sub(self.nodes) }

    fn charge(&mut self, py: Python<'_>, cost: usize, code: &'static str) -> PyResult<()> {
        let prev = self.nodes;
        self.nodes = self.nodes.saturating_add(cost);
        if self.nodes > MAX_NODES { return Err(contract_err(py, code, "node budget")); }
        if (prev >> 12) != (self.nodes >> 12) { py.check_signals()?; }
        Ok(())
    }

    // Saturate the output, but continue validating siblings within the node ceiling.
    fn emit(&mut self, bytes: &[u8]) {
        self.overflow |= bytes.len() > DEFAULT_MAX_BYTES - self.out.len();
        if !self.overflow { self.out.extend_from_slice(bytes); }
    }

    fn number(&mut self, n: i64) {
        let (mut digits, mut pos, mut v) = ([0; 17], 17, n.unsigned_abs());
        loop { pos -= 1; digits[pos] = b'0' + (v % 10) as u8; v /= 10; if v == 0 { break; } }
        if n < 0 { pos -= 1; digits[pos] = b'-'; }
        self.emit(&digits[pos..]);
    }

    fn quote(&mut self, s: &str) {
        self.emit(b"\"");
        let mut bytes = s.as_bytes();
        while !bytes.is_empty() && !self.overflow {
            let (part, tail) = bytes.split_at(run(bytes));
            self.emit(part);
            let Some((&b, rest)) = tail.split_first() else { break };
            if let Some(i) = SHORT.iter().position(|&c| c == b) { self.emit(&[92, SPELL[i]]); }
            else { self.emit(&[92, b'u', 48, 48, HEX[(b >> 4) as usize], HEX[(b & 15) as usize]]); }
            bytes = rest;
        }
        self.emit(b"\"");
    }

    fn text<'a>(&mut self, obj: &'a Bound<'_, PyAny>, invalid: &'static str, size: &'static str) -> PyResult<&'a str> {
        let py = obj.py();
        let key = if invalid == "E_CBOR_KEY" { invalid } else { "E_JCS_ID_NOT_STRING" };
        let s = obj.cast_exact::<PyString>().map_err(|_| contract_err(py, key, "key"))?;
        let surrogate = |_| contract_err(py, invalid, "string");
        let (len, mut ascii) = (s.code_point_len()?, true);
        if len >= 256 { self.charge(py, len / 256, size)?; }
        let text = if len > DEFAULT_MAX_BYTES {
            self.overflow = true;
            for start in (0..len).step_by(65536) {
                py.check_signals()?;
                let slice = PySlice::new(py, start as isize, (start + 65536).min(len) as isize, 1);
                ascii &= obj.get_item(slice)?.cast::<PyString>()?.to_str().map_err(surrogate)?.is_ascii();
            }
            ""
        } else { s.to_str().map_err(surrogate)? };
        if self.prof == CslCjV0 && !(ascii && text.is_ascii()) { return Err(contract_err(py, "E_JCS_NON_ASCII", "string")); }
        Ok(text)
    }

    fn walk_seq(&mut self, obj: &Bound<'_, PyAny>, ptr: usize, mut f: impl FnMut(&mut Self, &Bound<'_, PyAny>, usize) -> PyResult<()>) -> PyResult<Option<usize>> {
        let Some((mut chunk, mut more)) = seq_chunk(obj, 0, self.remaining()) else { return Ok(None); };
        self.active.push(ptr); let mut offset = 0usize;
        loop {
            for item in &chunk { f(self, item, offset)?; offset += 1; }
            if !more || chunk.is_empty() { break; }
            let Some((next, has_more)) = seq_chunk(obj, offset, self.remaining()) else { break; };
            (chunk, more) = (next, has_more);
        }
        self.active.pop(); Ok(Some(offset))
    }

    fn write(&mut self, obj: &Bound<'_, PyAny>, depth: usize) -> PyResult<()> {
        let py = obj.py();
        if depth > self.prof.default_depth() { return Err(contract_err(py, "E_JCS_DEPTH", "depth")); }
        self.charge(py, 1, "E_JCS_SIZE")?;
        if obj.is_none() { self.emit(b"null"); }
        else if obj.is_exact_instance_of::<PyBool>() { self.emit(if obj.extract()? { b"true" } else { b"false" }); }
        else if obj.is_exact_instance_of::<PyInt>() { self.number(integer(obj, "E_JCS_INT_RANGE")?); }
        else if obj.is_exact_instance_of::<PyFloat>() {
            if self.prof == CslCjV0 { return Err(contract_err(py, "E_JCS_FLOAT", "float")); }
            let f = obj.extract::<f64>()?;
            if !f.is_finite() { return Err(contract_err(py, "E_JCS_NONFINITE", "float")); }
            if f.fract() == 0.0 && f.abs() <= MAX_SAFE_INT as f64 { self.number(f as i64); } else {
                self.emit(&jcs::canonicalize_value(&JcsValue::Float(f), self.prof, 1, 64)
                    .map_err(|e| contract_err(py, e.code(), "float"))?);
            }
        } else if obj.is_exact_instance_of::<PyString>() {
            let text = self.text(obj, "E_JCS_LONE_SURROGATE", "E_JCS_SIZE")?;
            // The owning exact str stays alive until the immutable borrow ends.
            if text.len() > 16384 { py.detach(|| self.quote(text)); } else { self.quote(text); }
        } else {
            let ptr = obj.as_ptr() as usize;
            if self.active.contains(&ptr) { return Err(contract_err(py, "E_JCS_DEPTH", "depth")); }
            if let Some(count) = self.walk_seq(obj, ptr, |w, child, i| { w.emit(if i == 0 { b"[" } else { b"," }); w.write(child, depth + 1) })? {
                self.emit(if count == 0 { b"[]" } else { b"]" });
            } else if let Ok(dict) = obj.cast_exact::<PyDict>() {
                self.active.push(ptr);
                let items = with_critical_section(obj, || dict.iter().take(self.remaining().saturating_add(1)).collect::<Vec<_>>());
                // Stream in wire order, but report faults in the original insertion order.
                let (mut pairs, mut fault, mut key_bytes) = (Vec::with_capacity(items.len()), None, 0usize);
                for (index, (k, v)) in items.iter().enumerate() {
                    match self.text(k, "E_JCS_LONE_SURROGATE", "E_JCS_SIZE") {
                        Ok(key) => { key_bytes = key_bytes.saturating_add(key.len()); pairs.push((key, index, v)); }
                        Err(e) if !e.is_instance_of::<NativeContractError>(py) || self.nodes > MAX_NODES => return Err(e),
                        Err(e) => { fault = Some((index, e)); break; }
                    }
                }
                let (k, bits) = (pairs.len(), (usize::BITS - pairs.len().leading_zeros()) as usize);
                let cost = k + (k + key_bytes / 16).saturating_mul(bits) / 4;
                if cost > self.remaining() {
                    self.overflow = true;
                    for &(_, _, child) in &pairs { self.write(child, depth + 1)?; }
                    if let Some((_, e)) = fault { return Err(e); }
                }
                self.charge(py, cost, "E_JCS_SIZE")?;
                pairs.sort_unstable_by(|a, b| compare(a.0, b.0));
                self.emit(b"{");
                for (i, (key, index, child)) in pairs.into_iter().enumerate() {
                    if fault.as_ref().is_some_and(|(first, _)| *first < index) { continue; }
                    if i != 0 { self.emit(b","); }
                    self.quote(key); self.emit(b":");
                    let base_active = self.active.len();
                    if let Err(e) = self.write(child, depth + 1) {
                        self.active.truncate(base_active);
                        if !e.is_instance_of::<NativeContractError>(py) || self.nodes > MAX_NODES { return Err(e); }
                        fault = Some((index, e));
                    }
                }
                self.active.pop();
                if let Some((_, e)) = fault { return Err(e); }
                self.emit(b"}");
            } else { return Err(contract_err(py, "E_JCS_SYNTAX", "unsupported value")); }
        }
        Ok(())
    }

    fn head(&mut self, py: Python<'_>, head: Head) -> PyResult<()> {
        self.emit(head.bytes(&mut [0; 9]).map_err(|e| contract_err(py, e.code(), "header"))?);
        Ok(())
    }

    fn cbor_text(&mut self, obj: &Bound<'_, PyAny>, invalid: &'static str) -> PyResult<()> {
        let text = self.text(obj, invalid, "E_CBOR_SIZE")?;
        self.head(obj.py(), Head::Text(text.len()))?;
        self.emit(text.as_bytes());
        Ok(())
    }

    fn write_cbor(&mut self, obj: &Bound<'_, PyAny>, depth: usize) -> PyResult<()> {
        let py = obj.py();
        if depth > cbor::MAX_DEPTH { return Err(contract_err(py, "E_CBOR_DEPTH", "depth")); }
        self.charge(py, 1, "E_CBOR_SIZE")?;
        if obj.is_none() { self.emit(&[0xf6]); return Ok(()); }
        if obj.is_exact_instance_of::<PyBool>() { self.emit(&[if obj.extract()? { 0xf5 } else { 0xf4 }]); return Ok(()); }
        if obj.is_exact_instance_of::<PyInt>() { return self.head(py, Head::Integer(integer(obj, "E_CBOR_INT_RANGE")?)); }
        if obj.is_exact_instance_of::<PyFloat>() { return Err(contract_err(py, "E_CBOR_FLOAT", "float")); }
        if obj.is_exact_instance_of::<PyString>() { return self.cbor_text(obj, "E_CBOR_SYNTAX"); }
        let ptr = obj.as_ptr() as usize;
        if self.active.contains(&ptr) { return Err(contract_err(py, "E_CBOR_DEPTH", "depth")); }
        if let Ok(dict) = obj.cast_exact::<PyDict>() {
            self.active.push(ptr);
            let pairs = with_critical_section(obj, || dict.iter().take(self.remaining() + 1).collect::<Vec<_>>());
            self.head(py, Head::Map(pairs.len()))?;
            let start = self.out.len();
            let mut spans = Vec::with_capacity(pairs.len());
            for (k, v) in pairs {
                self.charge(py, 1, "E_CBOR_SIZE")?;
                let key = self.out.len();
                self.cbor_text(&k, "E_CBOR_KEY")?;
                let value = self.out.len();
                self.write_cbor(&v, depth + 1)?;
                spans.push((key, value, self.out.len()));
            }
            self.active.pop();
            if !self.overflow && spans.len() > 1 {
                // Sort by the complete encoded key, after validating in
                // insertion order. Only Rust-owned bytes cross detach.
                let large = self.out.len() - start > 16384;
                let mut sort = || {
                    spans.sort_unstable_by_key(|&(k, v, _)| &self.out[k..v]);
                    self.scratch.clear();
                    for &(k, _, end) in &spans { self.scratch.extend_from_slice(&self.out[k..end]); }
                    self.out[start..].copy_from_slice(&self.scratch);
                };
                if large { py.detach(sort); } else { sort(); }
            }
            return Ok(());
        }
        // A list can change between bounded snapshots. Write the actual
        // number visited, including the wider count for arrays of 24+.
        let start = self.out.len();
        self.emit(&[0]);
        let count = self.walk_seq(obj, ptr, |w, child, _| w.write_cbor(child, depth + 1))?
            .ok_or_else(|| contract_err(py, "E_CBOR_SYNTAX", "unsupported value"))?;
        if !self.overflow {
            let mut buf = [0; 9];
            let header = Head::Array(count).bytes(&mut buf).map_err(|e| contract_err(py, e.code(), "array"))?;
            let end = self.out.len();
            if header.len() > 1 {
                self.emit(&header[1..]);
                if self.overflow { return Ok(()); }
                self.out.copy_within(start + 1..end, start + header.len());
            }
            self.out[start..start + header.len()].copy_from_slice(header);
        }
        Ok(())
    }
}

// Only the verifier accepts escapes, and only their shortest canonical spellings.
fn string<'a>(src: &mut &'a [u8], verify: bool, ascii: bool) -> Option<&'a str> {
    let start = src.strip_prefix(b"\"")?;
    let mut rest = start;
    loop {
        rest = &rest[run(rest)..];
        if let Some(tail) = rest.strip_prefix(b"\"") {
            let bytes = &start[..start.len() - rest.len()];
            if ascii && !bytes.is_ascii() { return None; }
            *src = tail; return std::str::from_utf8(bytes).ok();
        }
        if !verify { return None; }
        rest = match rest {
            [92, b, tail @ ..] if SPELL.contains(b) => tail,
            [92, b'u', 48, 48, hi @ 48..=49, lo, tail @ ..] => {
                let byte = (hi - 48) * 16 + HEX.iter().position(|b| b == lo)? as u8;
                if SHORT.contains(&byte) { return None; }
                tail
            }
            _ => return None,
        };
    }
}

fn units(key: &str) -> impl Iterator<Item = u16> + '_ {
    let mut it = key.encode_utf16();
    std::iter::from_fn(move || {
        let u = it.next()?;
        if u != 92 { return Some(u); }
        let e = it.next()?;
        if e != 117 { return Some(u16::from(SHORT[SPELL.iter().position(|&b| u16::from(b) == e)?])); }
        let (hi, lo) = (it.nth(2)? - 48, it.next()?);
        Some(16 * hi + HEX.iter().position(|&b| u16::from(b) == lo)? as u16)
    })
}

fn ascending(a: &str, b: &str) -> bool {
    if a.contains('\\') || b.contains('\\') { units(a).cmp(units(b)).is_lt() } else { compare(a, b).is_lt() }
}

enum Token<'a> { Begin(bool), Key(&'a str), End, Text(&'a str), Int(i64), Bool(bool), Null }

// Frame zero is the root. Only nonempty containers consume a depth level.
fn scan<'a, const VERIFY: bool>(mut src: &'a [u8], prof: JcsProfile, limit: usize,
                              mut emit: impl FnMut(Token<'a>) -> Option<()>) -> Option<()> {
    let ascii = prof == CslCjV0;
    let space = |s: &mut &[u8]| while !VERIFY && !ascii && matches!(s.first(), Some(b' ' | b'\t' | b'\r' | b'\n')) { *s = &s[1..]; };
    let (mut frames, mut depth) = ([(0u8, None::<&str>); 65], 0usize);
    'value: loop {
        space(&mut src);
        let (close, last) = &mut frames[depth];
        if *close == b'}' {
            let k = string(&mut src, VERIFY, ascii)?;
            if (VERIFY || ascii) && last.is_some_and(|prev| !ascending(prev, k)) { return None; }
            *last = Some(k); emit(Token::Key(k))?; space(&mut src);
            src = src.strip_prefix(b":")?; space(&mut src);
        }
        let token = match src {
            [open @ (b'{' | b'['), tail @ ..] => {
                let (object, end) = if *open == b'{' { (true, b'}') } else { (false, b']') };
                emit(Token::Begin(object))?; src = tail; space(&mut src);
                if src.first() != Some(&end) {
                    if depth >= limit { return None; }
                    depth += 1; frames[depth] = (end, None); continue;
                }
                src = &src[1..]; Token::End
            }
            [b'"', ..] => Token::Text(string(&mut src, VERIFY, ascii)?),
            [b'n', ..] => { src = src.strip_prefix(b"null")?; Token::Null }
            [b't', ..] => { src = src.strip_prefix(b"true")?; Token::Bool(true) }
            [b'f', ..] => { src = src.strip_prefix(b"false")?; Token::Bool(false) }
            _ => {
                let neg = if let Some(tail) = src.strip_prefix(b"-") { src = tail; true } else { false };
                let [first @ b'0'..=b'9', tail @ ..] = src else { return None };
                src = tail; let mut n = i64::from(first - b'0');
                if n == 0 && neg { return None; }
                while let [digit @ b'0'..=b'9', tail @ ..] = src {
                    n = n * 10 + i64::from(digit - b'0');
                    if *first == b'0' || n > MAX_SAFE_INT { return None; }
                    src = tail;
                }
                Token::Int(if neg { -n } else { n })
            }
        };
        emit(token)?;
        loop {
            space(&mut src);
            if depth == 0 { return src.is_empty().then_some(()); }
            if let Some(tail) = src.strip_prefix(b",") { src = tail; continue 'value; }
            src = src.strip_prefix(&[frames[depth].0])?; emit(Token::End)?; depth -= 1;
        }
    }
}

fn is_already_canonical_jcs(bytes: &[u8], prof: JcsProfile) -> bool { bytes.len() <= DEFAULT_MAX_BYTES && scan::<true>(bytes, prof, prof.default_depth(), |_| Some(())).is_some() }

fn fast_parse_py<'a>(py: Python<'_>, bytes: &'a [u8], prof: JcsProfile, max_depth: i64) -> Option<PyResult<Py<PyAny>>> {
    let limit = usize::try_from(max_depth).ok()?.min(prof.default_depth());
    let (mut stack, mut root, mut status) = (Vec::with_capacity(8), None, Ok(true));
    let mut build = |token: Token<'a>| -> PyResult<bool> {
        let value = match token {
            Token::Begin(o) => { stack.push((if o { PyDict::new(py).into_any() } else { PyList::empty(py).into_any() }, None)); return Ok(true); }
            Token::Key(k) => { if let Some((_, key)) = stack.last_mut() { *key = Some(k); } return Ok(true); }
            Token::End => match stack.pop() { Some((v, _)) => v, None => return Ok(false) },
            Token::Text(s) => PyString::new(py, s).into_any(),
            Token::Int(n) => n.into_bound_py_any(py)?,
            Token::Bool(b) => b.into_bound_py_any(py)?,
            Token::Null => py.None().into_bound(py),
        };
        if let Some((parent, key)) = stack.last_mut() {
            if let Some(k) = key.take() {
                let dict = parent.cast::<PyDict>()?;
                let prev = dict.len(); dict.set_item(k, value)?;
                if dict.len() == prev { return Ok(false); }
            } else { parent.cast::<PyList>()?.append(value)?; }
        } else { root = Some(value.unbind()); }
        Ok(true)
    };
    let parsed = scan::<false>(bytes, prof, limit, |t| { status = build(t); matches!(status, Ok(true)).then_some(()) });
    match status { Err(e) => Some(Err(e)), _ => parsed.and(root).map(Ok) }
}

fn profile_arg<'a>(obj: &'a Bound<'_, PyAny>) -> PyResult<&'a str> { obj.extract::<&str>().map_err(|_| contract_err(obj.py(), "E_JCS_PROFILE", "profile")) }

fn to_python(py: Python<'_>, value: JcsValue) -> PyResult<Py<PyAny>> {
    match value {
        JcsValue::Null => Ok(py.None()), JcsValue::Bool(v) => v.into_py_any(py), JcsValue::Int(v) => v.into_py_any(py),
        JcsValue::Float(v) => v.into_py_any(py), JcsValue::Str(v) => v.into_py_any(py),
        JcsValue::Array(items) => items.into_iter().map(|v| to_python(py, v)).collect::<PyResult<Vec<_>>>()?.into_py_any(py),
        JcsValue::Object(entries) => { let dict = PyDict::new(py); for (key, item) in entries { dict.set_item(key, to_python(py, item)?)?; } Ok(dict.into_any().unbind()) }
    }
}

fn clamped_i64(value: &Bound<'_, PyAny>) -> PyResult<i64> { let n = value.cast::<PyInt>()?; n.extract::<i64>().or_else(|_| Ok(if n.lt(0)? { -1 } else { i64::MAX })) }

fn jcs_options(kwargs: Option<&Bound<'_, PyDict>>, limits: bool) -> PyResult<(JcsProfile, i64, i64)> {
    let (mut prof, mut size, mut depth) = (JcsProfile::Rfc8785V1, 262144, 64);
    for (key, value) in kwargs.into_iter().flat_map(|d| d.iter()) {
        match key.extract::<&str>().ok() {
            Some("profile") => prof = profile_arg(&value)?.parse().map_err(|_| contract_err(value.py(), "E_JCS_PROFILE", "profile"))?,
            Some("max_bytes") if limits => size = clamped_i64(&value)?,
            Some("max_depth") if limits => depth = clamped_i64(&value)?,
            _ => return Err(pyo3::exceptions::PyTypeError::new_err("unexpected keyword argument")),
        }
    }
    Ok((prof, size, depth))
}

#[pyfunction(signature = (obj, **kwargs))]
pub fn jcs_canonicalize(py: Python<'_>, obj: &Bound<'_, PyAny>, kwargs: Option<&Bound<'_, PyDict>>) -> PyResult<Py<PyBytes>> {
    ensure_not_forked(py)?;
    let (prof, _, _) = jcs_options(kwargs, false)?;
    let mut writer = Writer::new(prof);
    writer.encode::<false>(obj)?;
    Ok(PyBytes::new(py, &writer.out).unbind())
}

impl Writer {
    fn new(prof: JcsProfile) -> Self {
        Self { prof, out: Vec::with_capacity(4096), overflow: false, scratch: Vec::new(), nodes: 0, active: Vec::new() }
    }

    fn encode<const CBOR: bool>(&mut self, obj: &Bound<'_, PyAny>) -> PyResult<()> {
        self.out.clear();
        self.nodes = 0;
        if CBOR { self.write_cbor(obj, 0)?; } else { self.write(obj, 0)?; }
        if self.overflow {
            let code = if CBOR { "E_CBOR_SIZE" } else { "E_JCS_SIZE" };
            return Err(contract_err(obj.py(), code, "output"));
        }
        Ok(())
    }

    fn batch<const CBOR: bool>(&mut self, items: &Bound<'_, PyTuple>) -> PyResult<Blocks> {
        let py = items.py();
        let mut out = Vec::with_capacity(items.len());
        let mut left = py_batch::MAX_OUTPUT;
        // Reuse allocations while traversing attached Python containers.
        for chunk in items.as_slice().chunks(256) {
            py.check_signals()?;
            for item in chunk {
                self.encode::<CBOR>(item)?;
                py_batch::push(py, &mut out, &mut left, &self.out)?;
            }
        }
        Ok(out)
    }
}

#[pyfunction(signature = (items, **kwargs))]
pub fn canonicalize_jcs_batch(items: &Bound<'_, PyAny>, kwargs: Option<&Bound<'_, PyDict>>) -> PyResult<Blocks> {
    let items = py_batch::snapshot(items)?;
    let (prof, _, _) = jcs_options(kwargs, false)?;
    Writer::new(prof).batch::<false>(&items)
}

#[pyfunction]
pub fn canonicalize_cbor_batch(items: &Bound<'_, PyAny>) -> PyResult<Blocks> {
    Writer::new(JcsProfile::Rfc8785V1).batch::<true>(&py_batch::snapshot(items)?)
}

#[pyfunction(signature = (data, **kwargs))]
pub fn jcs_parse_strict(py: Python<'_>, data: &Bound<'_, PyAny>, kwargs: Option<&Bound<'_, PyDict>>) -> PyResult<Py<PyAny>> {
    ensure_not_forked(py)?;
    let (prof, max_bytes, max_depth) = jcs_options(kwargs, true)?;
    if max_bytes < 0 { return Err(contract_err(py, "E_JCS_SIZE", "limit")); }
    let max_bytes = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    let input = InputRef::new(data, max_bytes, "E_JCS_SIZE")?;
    let bytes = input.as_bytes();
    if let Some(result) = fast_parse_py(py, bytes, prof, max_depth) { return result; }
    let parse = || jcs::parse_strict(bytes, prof, max_bytes, max_depth);
    let result = if bytes.len() > 16384 { py.detach(parse) } else { parse() };
    to_python(py, result.map_err(|e| contract_err(py, e.code(), "JSON input"))?)
}

#[pyfunction]
#[pyo3(signature = (data, profile="rfc8785/v1"))]
pub fn jcs_verify_and_hash(py: Python<'_>, data: &Bound<'_, PyAny>, #[pyo3(from_py_with = profile_arg)] profile: &str) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
    ensure_not_forked(py)?;
    let prof: JcsProfile = profile.parse().map_err(|_| contract_err(py, "E_JCS_PROFILE", "profile"))?;
    let input = InputRef::new(data, DEFAULT_MAX_BYTES, "E_JCS_SIZE")?;
    let bytes = input.as_bytes();
    let work = || {
        let canon = if is_already_canonical_jcs(bytes, prof) { None } else {
            let depth = prof.default_depth();
            let val = jcs::parse_strict(bytes, prof, DEFAULT_MAX_BYTES, depth as i64).status()?;
            Some(jcs::canonicalize_value(&val, prof, depth, DEFAULT_MAX_BYTES).status()?)
        };
        let digest = csl_crypto_jcs::blake3_hash(canon.as_deref().unwrap_or(bytes), None, None, 32).status()?;
        Ok::<_, &'static str>((canon, digest))
    };
    let (canon, digest) = (if bytes.len() > 16384 { py.detach(work) } else { work() })
        .map_err(|code| contract_err(py, code, "verify and hash"))?;
    Ok((PyBytes::new(py, canon.as_deref().unwrap_or(bytes)).unbind(), PyBytes::new(py, &digest).unbind()))
}

#[pyfunction]
pub fn cbor_canonicalize(py: Python<'_>, obj: &Bound<'_, PyAny>) -> PyResult<Py<PyBytes>> {
    ensure_not_forked(py)?;
    let mut writer = Writer::new(JcsProfile::Rfc8785V1);
    writer.encode::<true>(obj)?;
    Ok(PyBytes::new(py, &writer.out).unbind())
}
