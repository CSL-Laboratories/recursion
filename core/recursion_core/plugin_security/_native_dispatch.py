"""Lazy, process-local native admission and independent shadow comparisons."""

from __future__ import annotations

import json, math, operator, os, re, struct, sys, threading, time, types

import recursion_core
from recursion_core import _native
from . import _native_mesh, _native_wave3_ops
from .canonical import CANONICAL_PROFILE_JCS as RFC, CANONICAL_PROFILE_V0 as V0, MAX_INT, _canonical_py, _decoded_canonical
from ._native_pure_ops import (
    _CBOR, _DERIVE_CONTEXT, _DERIVE_MATERIAL, _FRAME, _KEYED_HASH, _MAX_CANONICAL, _MAX_ITEMS, _MAX_OUTPUT,
    _Budget, _batch_items, _blake3, _blake3_256, _blocks, _bounded_value, _bytes, _canonicalize,
    _cbor_batch, _cbor_canonicalize, _cbor_header, _cbor_text, _checked, _compress, _compress_batch,
    _crc, _crc_batch, _decode, _decompress, _decompress_batch, _ed25519, _hash, _hash_batch, _i64,
    _jcs_batch, _limit, _mldsa, _parse, _parse_strict, _profile, _ring, _snap_buf, _snap_call,
    _snap_obj, _text, _verify_and_hash, _compliance_seal_jsonl, _dsse_p256_verify,
)
from .errors import Refused

EXPECTED_ROOT_VERSION = "0.1.0b1"
MODE_PY, MODE_NATIVE_ACCEL, MODE_NATIVE_STRICT = "MODE_PY", "MODE_NATIVE_ACCEL", "MODE_NATIVE_STRICT"
E_NATIVE_UNAVAILABLE, E_NATIVE_VERSION_SKEW = "E_NATIVE_UNAVAILABLE", "E_NATIVE_VERSION_SKEW"
E_NATIVE_SHADOW_DIVERGENCE, E_FT_GIL_REENABLED = "E_NATIVE_SHADOW_DIVERGENCE", "E_FT_GIL_REENABLED"
_NATIVE_FMT = re.compile(r"^csl-native/([^/]+)/([a-z0-9]+)$")
_VER = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-?(a|alpha|b|beta|rc)\.?(\d+))?$")
_PRE = {"a": "a", "alpha": "a", "b": "b", "beta": "b", "rc": "rc"}
_GIL_REENABLED = _SHADOW_DISABLED = False
_REAL_GIL, _GIL_LATCH_FN, _MISSING = getattr(sys, "_is_gil_enabled", None), None, object()
_LAST_SHADOW_DIVERGENCE, _DIAGNOSTICS, _CACHE, _LOCK, _CANON_CODE = None, {}, (None,) * 4, threading.RLock(), {}
_CANONICAL_MODULE = sys.modules[_canonical_py.__module__]
if hasattr(os, "register_at_fork"): os.register_at_fork(after_in_child=_LOCK._at_fork_reinit)


class NativeDispatchError(RuntimeError):
    def __init__(self, err_code: str, detail: str = "", payload=None):
        self.code, self.detail, self.payload = err_code, detail, payload
        super().__init__(f"{err_code}: {detail}" if detail else err_code)


class _OracleDepthError(NativeDispatchError): pass


def _require(ok, code, detail=""):
    if not ok: raise NativeDispatchError(code, detail)


def dispatch_mode() -> str: return _raw_and_mode()[1]


def _semver_key(value):
    if type(value) is str and value.isascii() and (m := _VER.fullmatch(value)):
        major, minor, patch, pre, number = m.groups()
        return (*(v.lstrip("0") or "0" for v in (major, minor, patch)), _PRE.get(pre), (number or "").lstrip("0"))


def _effective_root_version(): return EXPECTED_ROOT_VERSION if (v := recursion_core.__version__) == "0+unknown" else v


def _has_static(mod, name: str) -> bool:
    if mod is None: return False
    try:
        if name in object.__getattribute__(mod, "__dict__"): return True
    except AttributeError: pass
    return any(name in cls.__dict__ for cls in type(mod).__mro__)


def _is_lockstep_module(mod) -> bool: return isinstance(mod, types.ModuleType) or _has_static(mod, "NATIVE_VERSION")


def _version_skew(mod) -> bool:
    if not isinstance(mod, types.ModuleType) and not all(_has_static(mod, n) for n in ("BUILD_TAG", "NATIVE_VERSION")): return True
    tag, version = getattr(mod, "BUILD_TAG", None), getattr(mod, "NATIVE_VERSION", None)
    match = _NATIVE_FMT.fullmatch(version) if type(version) is str else None
    if not match or type(tag) is not str or tag != _native.build_tag() or tag != match[2]: return True
    return (root := _semver_key(_effective_root_version())) is None or root != _semver_key(match[1])


def _reject(mode, reason, detail):
    with _LOCK: _DIAGNOSTICS[reason] = None
    if mode == "1": raise NativeDispatchError(reason, detail)


def _poisoned(mod):
    if not _has_static(mod, "is_fork_poisoned") or (check := getattr(mod, "is_fork_poisoned", None)) is None: return False
    return check() is True if callable(check) else True


def _admit_native(mod, mode):
    if mod is None:
        if mode == "1": raise NativeDispatchError(E_NATIVE_UNAVAILABLE, "native extension unavailable")
        with _LOCK: _DIAGNOSTICS["absent"] = None
        return None
    if _poisoned(mod): return _reject(mode, "E_NATIVE_FORK_POISONED", "inherited native handle")
    # A legacy proxy may synthesize arbitrary non-string attributes on lookup.
    skew = _version_skew(mod) if _is_lockstep_module(mod) else _has_static(mod, "BUILD_TAG") and (
        type(getattr(mod, "BUILD_TAG", None)) is not str or mod.BUILD_TAG != _native.build_tag())
    return _reject(mode, E_NATIVE_VERSION_SKEW, "native version or build tag mismatch") if skew else mod


def _gil_guard():
    global _GIL_REENABLED, _GIL_LATCH_FN; saw = None
    if not _GIL_REENABLED:
        if not _native.free_threaded_build() or ((fn := getattr(sys, "_is_gil_enabled", None)) is not None and fn() is False): return
        if fn is not None and fn is _REAL_GIL and getattr(sys.flags, "gil", None) is None:
            end, pause = time.monotonic() + 0.25, 0.0
            while not (cleared := (time.sleep(pause), fn())[1] is False) and time.monotonic() < end: pause = 0.001
            if cleared and not _GIL_REENABLED: return
        elif fn is not _REAL_GIL: saw = fn
    with _LOCK:
        fn = getattr(sys, "_is_gil_enabled", None)
        if _GIL_REENABLED and _GIL_LATCH_FN is not _REAL_GIL and fn is _REAL_GIL and fn is not None and fn() is False: _GIL_REENABLED, _GIL_LATCH_FN = False, None
        if not _GIL_REENABLED and (not _native.free_threaded_build() or (fn is not None and fn is not saw and fn() is False)): return
        _GIL_LATCH_FN, _GIL_REENABLED, _DIAGNOSTICS[E_FT_GIL_REENABLED] = (fn, True, None) if (first := not _GIL_REENABLED) else (_GIL_LATCH_FN, _GIL_REENABLED, None)
    if first: import logging; logging.getLogger(__name__).error("%s: GIL enabled on free-threaded build", E_FT_GIL_REENABLED)
    raise NativeDispatchError(E_FT_GIL_REENABLED, "native backend disabled")


def _admit_probed(module, mode=None):
    # The cached selector handles guard errors at its caller. Direct probes fall back unless strict.
    try: _gil_guard()
    except NativeDispatchError:
        if mode is not None or dispatch_mode() == "1": raise
        return None
    mode = dispatch_mode() if mode is None else mode
    return _reject(mode, E_NATIVE_SHADOW_DIVERGENCE, "native backend disabled") if _SHADOW_DISABLED else _admit_native(module, mode)


def _cached(admitted):
    if isinstance(admitted, tuple): raise NativeDispatchError(*admitted)
    return admitted


def _raw_and_mode():
    raw = os.environ.get(_native.SWITCH)
    return raw, (norm if (norm := (raw or "").strip()) in ("0", "1") else "auto")


def _cache_key(probe, raw, mod): return (os.getpid(), raw, id(probe), id(mod), _GIL_REENABLED, _SHADOW_DISABLED)


def _is_canonical_fn(fn, mod, name: str, argcount: int, defaults=None) -> bool:
    if (type(fn) is not types.FunctionType or fn.__closure__ or fn.__kwdefaults__ or fn.__defaults__ != defaults
            or fn.__globals__ is not getattr(mod, "__dict__", None) or type(mf := getattr(mod, "__file__", None)) is not str or not mf): return False
    if (fn.__module__ != mod.__name__ or fn.__qualname__ != name or (code := fn.__code__).co_name != name or code.co_argcount != argcount or code.co_kwonlyargcount
            or (code.co_flags & 0x0C) or (os.path.abspath(code.co_filename) != os.path.abspath(mf) and (mod is _native or code.co_filename != f"<frozen {mod.__name__}>"))): return False
    try:
        st = os.stat(mf); ck = (mf, name, st.st_mtime_ns, st.st_size)
        if ck not in _CANON_CODE:
            with open(mf, "rb") as fh: top = compile(fh.read(), mf, "exec", dont_inherit=True)
            _CANON_CODE[ck] = next((c for c in top.co_consts if isinstance(c, types.CodeType) and c.co_name == name), None)
        return _CANON_CODE[ck] is not None and code == _CANON_CODE[ck]
    except (OSError, SyntaxError, ValueError): return False


def _is_real_probe(probe) -> bool: return _is_canonical_fn(probe, _native, "probe", 0)


# Cache the reference code before the first bounded operation, without loading the wheel.
_is_real_probe(_native.probe)


def _probe_with_snapshot(probe, real: bool):
    if not real: return probe()
    try: mod = _native.importlib.import_module(_native.MODULE)
    except ImportError: return None
    return mod if type(t := getattr(mod, "BUILD_TAG", None)) is str and t == _native.build_tag() else None


def _module_absent() -> bool:
    import importlib, importlib.util
    if (im := getattr(_native, "importlib", None)) is not importlib or not (_is_canonical_fn(getattr(im, "import_module", None), importlib, "import_module", 2, (None,)) and _is_canonical_fn(getattr(importlib.util, "find_spec", None), importlib.util, "find_spec", 2, (None,))): return False
    if (loaded := sys.modules.get(_native.MODULE, _MISSING)) is not _MISSING: return loaded is None
    try: return importlib.util.find_spec(_native.MODULE) is None
    except Exception: return False


def _select(mode=None, raw=None):
    global _CACHE
    if mode is None: raw, mode = _raw_and_mode()
    if mode == "0": return None
    _gil_guard()
    if _SHADOW_DISABLED: return _reject(mode, E_NATIVE_SHADOW_DIVERGENCE, "native backend disabled")
    probe, (cached, _, candidate, admitted) = _native.probe, _CACHE
    if cached == _cache_key(probe, raw, sys.modules.get(_native.MODULE, _MISSING)) and not _poisoned(candidate): return _cached(admitted)
    with _LOCK:
        before_mod, (cached, _, candidate, admitted) = sys.modules.get(_native.MODULE, _MISSING), _CACHE
        if cached == _cache_key(probe, raw, before_mod) and not _poisoned(candidate): return _cached(admitted)
        real = _is_real_probe(probe); candidate = _probe_with_snapshot(probe, real); after_mod = sys.modules.get(_native.MODULE, _MISSING)
        if candidate is None and after_mod not in (_MISSING, None) and (isinstance(after_mod, types.ModuleType) or _has_static(after_mod, "BUILD_TAG")) and (type(tag := getattr(after_mod, "BUILD_TAG", None)) is not str or tag != _native.build_tag()): candidate = after_mod
        try: admitted = _admit_probed(candidate, mode)
        except NativeDispatchError as exc: admitted = (exc.code, exc.detail)
        cur_mod = sys.modules.get(_native.MODULE, _MISSING); no_mod = before_mod in (_MISSING, None) and after_mod is before_mod and cur_mod is after_mod
        ok_mod = (cur_mod is candidate or (not real and no_mod)) if candidate is not None else (no_mod and (real or _module_absent()))
        if os.environ.get(_native.SWITCH) == raw and _native.probe is probe and ok_mod: _CACHE = (_cache_key(probe, raw, cur_mod), probe, candidate, admitted)
        return _cached(admitted)


def resolve() -> str:
    raw, mode = _raw_and_mode(); return MODE_PY if _select(mode, raw) is None else (MODE_NATIVE_STRICT if mode == "1" else MODE_NATIVE_ACCEL)


def _probe_for(mode, raw):
    try: return _select(mode, raw)
    except NativeDispatchError as exc:
        if exc.code == E_NATIVE_UNAVAILABLE or (mode == "auto" and exc.code == E_FT_GIL_REENABLED): return None
        raise


def active_mode() -> str:
    raw, mode = _raw_and_mode()
    try: mod = _select(mode, raw)
    except NativeDispatchError as exc:
        if mode == "auto" and exc.code == E_FT_GIL_REENABLED: return MODE_PY
        raise
    return MODE_PY if mod is None else (MODE_NATIVE_STRICT if mode == "1" else MODE_NATIVE_ACCEL)


def _probe_checked():
    raw, mode = _raw_and_mode(); return _probe_for(mode, raw)


def native_available() -> bool:
    try: return _probe_checked() is not None
    except NativeDispatchError: return False


def dispatch_report() -> dict:
    with _LOCK:
        raw, switch = _raw_and_mode()
        try: mode = resolve()
        except NativeDispatchError as exc: _DIAGNOSTICS[exc.code] = None; mode = MODE_PY
        cur_mod, (cached, _, cached_cand, _) = (_MISSING if switch == "0" else sys.modules.get(_native.MODULE, _MISSING)), _CACHE
        mod = None if switch == "0" else (cached_cand if cached == _cache_key(_native.probe, raw, cur_mod) else (None if cur_mod is _MISSING or mode == MODE_PY else cur_mod))
        field = lambda n: v if _has_static(mod, n) and type(v := getattr(mod, n, None)) is str else None
        return dict(mode=mode, switch=switch, native_available=mode != MODE_PY, native_version=field("NATIVE_VERSION"),
                    build_tag=field("BUILD_TAG"), expected_root_version=_effective_root_version(), gil_reenabled=_GIL_REENABLED,
                    shadow_disabled=_SHADOW_DISABLED, fork_poisoned=_poisoned(mod), diagnostics=tuple(_DIAGNOSTICS.copy()),
                    last_shadow_divergence=_LAST_SHADOW_DIVERGENCE and _LAST_SHADOW_DIVERGENCE.copy())


def accelerated_blake3():
    """Resolve a fast one-shot digest for consumers with a separate CPU budget."""
    digest = impl("blake3_hash")
    if digest is not _hash:
        return digest
    try:
        from blake3 import blake3
    except ImportError:
        return None
    return lambda data: blake3(data).digest()


def _release(lease):
    # Serialize release per lease so concurrent callers never observe an uncommitted release.
    with _LOCK:
        try: del lease._ticket
        except AttributeError: return
        native, meta = lease._native, None
        try:
            if hasattr(lease, "_meta"): meta = (native.seq, native.epoch, native.kind)
            if lease.data is not None: lease.data.release(); lease.data = None
            native.release()
        except BaseException as exc:
            if lease.data is None:
                try: lease.data = memoryview(native).toreadonly()
                except BufferError: pass
                except BaseException as recovery: exc.add_note(f"Native lease restore failed: {type(recovery).__name__}")
            lease._ticket = None; raise
        if meta is not None: lease._meta = meta
        lease._native = None; next(lease._ring._released)


def _digest(module, args, kwargs):
    try:
        v = args[0] if len(args) == 1 and not kwargs else (kwargs["data"] if not args and len(kwargs) == 1 and "data" in kwargs else (args, tuple(sorted(kwargs.items()))))
        raw = v if type(v) is bytes else repr(v).encode("utf-8", "backslashreplace")
        # The divergent operation may itself be the wheel's BLAKE3 binding.
        return _blake3_256(raw)[:8].hex()
    except BaseException: return "0" * 16


def _diverge(module, name, args, kwargs, other, err):
    global _SHADOW_DISABLED, _LAST_SHADOW_DIVERGENCE
    if not _is_lockstep_module(module): raise NativeDispatchError("E_NATIVE_DIVERGENCE", name) from err
    code = lambda exc: str(getattr(exc, "code", type(exc).__name__)) if exc is not None else None
    payload = dict(name=name, input_digest_blake3_hex16=_digest(module, args, kwargs), py_code=code(other), native_code=code(err))
    with _LOCK: _LAST_SHADOW_DIVERGENCE = payload.copy(); _DIAGNOSTICS[E_NATIVE_SHADOW_DIVERGENCE] = None; _SHADOW_DISABLED = True
    raise NativeDispatchError(E_NATIVE_SHADOW_DIVERGENCE, name, payload) from err


_BATCH = {"canonicalize_jcs_batch": _jcs_batch, "canonicalize_cbor_batch": _cbor_batch,
          "tbw1_verify_lz4_chain_batch": _native_wave3_ops._tbw1_verify_lz4_chain_batch,
          "sha256_batch": _native_wave3_ops._sha256_batch,
          "blake3_batch": _hash_batch, "crc32c_masked_batch": _crc_batch,
          "lz4_compress_batch": _compress_batch, "lz4_decompress_batch": _decompress_batch}


_PURE = {**_BATCH, **_native_mesh.OPS, **_native_wave3_ops.OPS, "cbor_canonicalize": _cbor_canonicalize,
         "compliance_seal_jsonl": _compliance_seal_jsonl, "dsse_p256_verify": _dsse_p256_verify,
         "jcs_verify_and_hash": _verify_and_hash, "jcs_canonicalize": _canonicalize, "jcs_parse_strict": _parse_strict,
         "ed25519_verify_strict": _ed25519, "mldsa65_verify": _mldsa, "crc32c_masked": _crc, "blake3_hash": _hash,
         "spsc_ring": _ring, "lz4_compress_bounded": _compress, "lz4_decompress_bounded": _decompress}


def _outcome(fn, args, kwargs):
    try: return fn(*args, **kwargs), None
    except Exception as exc: return None, exc


def _same(a, b):
    if type(a) is not type(b): return False
    if type(a) is dict: return a.keys() == b.keys() and all(_same(v, b[k]) for k, v in a.items())
    if type(a) is list or type(a) is tuple:
        return len(a) == len(b) and all(map(_same, a, b))
    return a == b


def _resolve_op(name, pure, module, mode):
    if not callable(native := getattr(module, name, None)):
        if mode == "1" and _is_lockstep_module(module): raise NativeDispatchError(E_NATIVE_UNAVAILABLE, name)
        return pure
    if os.environ.get("RECURSION_NATIVE_SHADOW") != "1": return native
    if pure in (_ed25519, _mldsa): from . import signing

    def compare(*args, **kwargs):
        if _probe_checked() is not module: return impl(name)(*args, **kwargs)
        if not callable(cur_native := getattr(module, name, None)):
            if dispatch_mode() == "1" and _is_lockstep_module(module): raise NativeDispatchError(E_NATIVE_UNAVAILABLE, name)
            return pure(*args, **kwargs)
        if os.environ.get("RECURSION_NATIVE_SHADOW") != "1" or (pure is _ed25519 and not signing.backend_available()): return cur_native(*args, **kwargs)
        s_args, s_kwargs = _snap_call(pure, args, kwargs)
        if pure is _mldsa:
            if (s_args[3] if len(s_args) > 3 else s_kwargs.get("ctx")) not in (None, b""): return cur_native(*s_args, **s_kwargs)
            try: signing.mldsa65_verifier()
            except Refused: return cur_native(*s_args, **s_kwargs)
        result, err = _outcome(cur_native, s_args, s_kwargs)
        if (pure is _compress and (err is None or getattr(err, "code", None) == "E_LZ4_BOUND")
                and type(mo := s_kwargs.get("max_out", 0)) is int and 0 < mo <= _FRAME):
            with memoryview(s_args[0] if s_args else s_kwargs["data"]) as data:
                if data.nbytes <= _FRAME:
                    if err is not None: raise err
                    decoded, fault = _outcome(_decompress, (result,), {"expected_len": data.nbytes})
                    if type(result) is not bytes or fault or decoded != bytes(data) or len(result) > mo: _diverge(module, name, s_args, s_kwargs, fault, err)
                    return result
        expected, other = _outcome(pure, s_args, s_kwargs)
        if pure is _dsse_p256_verify and getattr(other, "code", None) == "E_MULTISIG_BACKEND_UNAVAILABLE":
            # A missing optional oracle cannot contradict a native verdict.
            if err is not None: raise err
            return result
        if not isinstance(other, _OracleDepthError) and (getattr(err, "code", type(err)) != getattr(other, "code", type(other)) or not _same(result, expected)):
            _diverge(module, name, s_args, s_kwargs, other, err)
        if err is not None: raise err
        return result

    return compare


def _native_or_none(name, mode, raw):
    pure, module = _PURE[name], _probe_for(mode, raw)
    if module is None:
        if mode == "1": raise NativeDispatchError("E_NATIVE_REQUIRED", name)
        return None
    # The wheel counts expanded nodes up to its fixed canonical byte cap.
    # A tighter host item limit needs the host's bounded snapshot and parser.
    if (mode == "auto" and _CANONICAL_MODULE._MAX_ITEMS < _MAX_CANONICAL
            and pure in (_canonicalize, _parse_strict, _verify_and_hash, _jcs_batch)):
        return None
    op = pure if pure is _ring else _resolve_op(name, pure, module, mode)
    if name not in _BATCH or op is pure:
        return op

    def batch(*args, **kwargs):
        # Keep the standalone wheel independent of the host exception type.
        try:
            return op(*args, **kwargs)
        except ValueError as exc:
            if type(exc) is not getattr(module, "NativeContractError", None):
                raise
            raise NativeDispatchError(exc.code, exc.detail) from exc

    return batch


def impl(name: str):
    """Resolve one operation for the currently admitted backend.

    Batch operations accept an exact list or tuple of up to 65,536 inputs,
    return an ordered list (at most 64 MiB of byte results), and raise on
    the first invalid item. Options apply to every item. LZ4 decompression
    takes a matching expected_lengths sequence instead of expected_len.
    """
    if name not in _PURE: raise NativeDispatchError("E_NATIVE_UNKNOWN_OP", name)
    raw, mode = _raw_and_mode()
    return _PURE[name] if (op := _native_or_none(name, mode, raw)) is None else op
