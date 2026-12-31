"""Lazy, process-local native admission and independent shadow comparisons."""

from __future__ import annotations

import json, math, operator, os, re, struct, sys, threading, time, types

import recursion_core
from recursion_core import _native
from . import _native_mesh
from .canonical import CANONICAL_PROFILE_JCS as RFC, CANONICAL_PROFILE_V0 as V0, MAX_INT, _canonical_py, _decoded_canonical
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
_LAST_SHADOW_DIVERGENCE, _DIAGNOSTICS, _CACHE, _LOCK, _FRAME, _CANON_CODE = None, {}, (None,) * 4, threading.RLock(), 1 << 20, {}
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


def _limit(value):
    # PyO3 accepts int instances (including bool), not arbitrary __index__.
    if not isinstance(value, int):
        raise TypeError("expected an int")
    return max(-1, min(int.__index__(value), (1 << 63) - 1))


def _i64(value):
    if not -(1 << 63) <= (val := operator.index(value)) < (1 << 63): raise OverflowError("int too big to convert")
    return val


def _bytes(value, cap=_FRAME + 64, err="E_ALLOC_BOUND"):
    with memoryview(value) as buf:
        if not buf.c_contiguous: raise BufferError("contiguous input required")
        _require(buf.nbytes <= cap, err); return bytes(buf)


def _profile(value):
    # PyO3 extracts the string contents without invoking subclass equality.
    _require(isinstance(value, str), "E_JCS_PROFILE")
    profile = str.__str__(value)
    _require(profile in (RFC, V0), "E_JCS_PROFILE")
    return profile


_CBOR = object()
_MAX_CANONICAL = 262144
_CANONICAL_MODULE = sys.modules[_canonical_py.__module__]


class _Budget:
    """Bound expanded graphs before materializing their encoded output."""

    def __init__(self, cbor):
        self.code = "E_CBOR_SIZE" if cbor else "E_JCS_SIZE"
        self.nodes = self.chars = _MAX_CANONICAL

    def charge(self, cost):
        self.nodes -= cost
        _require(self.nodes >= 0, self.code)

    def text(self, value):
        self.charge(len(value) // 256)
        # Keep validating siblings after output overflow, like the Rust writer.
        self.chars -= len(value)


def _text(value, profile, budget=None, *, key=False):
    cbor = profile is _CBOR
    _require(type(value) is str, "E_CBOR_KEY" if cbor else "E_JCS_ID_NOT_STRING")
    if budget is not None:
        budget.text(value)
    if not value.isascii() and re.search(r"[\ud800-\udfff]", value):
        raise NativeDispatchError(("E_CBOR_KEY" if key else "E_CBOR_SYNTAX") if cbor else "E_JCS_LONE_SURROGATE")
    _require(profile != V0 or value.isascii(), "E_JCS_NON_ASCII")
    return value


def _checked(value, profile, left, budget=None):
    cbor = profile is _CBOR
    _require(left >= 0, "E_CBOR_DEPTH" if cbor else "E_JCS_DEPTH")
    if budget is not None:
        budget.charge(1)
    kind = type(value)
    if value is None or kind is bool: return value
    if kind is str: return _text(value, profile, budget)
    if kind is int:
        _require(abs(value) <= MAX_INT, "E_CBOR_INT_RANGE" if cbor else "E_JCS_INT_RANGE")
        return value
    if kind is float:
        _require(not cbor, "E_CBOR_FLOAT")
        _require(profile != V0, "E_JCS_FLOAT")
        _require(math.isfinite(value), "E_JCS_NONFINITE")
        return int(value) if value.is_integer() and abs(value) <= MAX_INT else value
    if kind is list or kind is tuple:
        items = value[:budget.nodes + 1] if budget is not None and kind is list else value
        return [_checked(item, profile, left - 1, budget) for item in items]
    if kind is dict:
        result = {}
        key_bytes = 0
        for k, v in value.copy().items():
            if budget is not None:
                budget.charge(1)
            name = _text(k, profile, budget, key=True)
            if budget is not None and not cbor and len(name) <= _MAX_CANONICAL:
                key_bytes += len(name.encode("utf-8"))
            result[name] = _checked(v, profile, left - 1, budget)
        if budget is not None and not cbor:
            n = len(result)
            budget.charge((n + key_bytes // 16) * n.bit_length() // 4)
        return result
    raise NativeDispatchError("E_CBOR_SYNTAX" if cbor else "E_JCS_SYNTAX")


def _bounded_value(obj, profile, depth):
    budget = _Budget(profile is _CBOR)
    value = _checked(obj, profile, depth, budget)
    _require(budget.chars >= 0, budget.code)
    return value


def _canonicalize(obj, *, profile=RFC):
    from recursion_core.approvals.effects import text_of
    profile = _profile(profile)
    checked = _bounded_value(obj, profile, 32 if profile == V0 else 64)
    result = _canonical_py(checked) if profile == V0 else text_of(checked).encode("utf-8")
    _require(len(result) <= _MAX_CANONICAL, "E_JCS_SIZE")
    return result


def _cbor_header(major, n):
    if n < 24:
        return bytes([major | n])
    width = 1 if n <= 255 else 2 if n <= 65535 else 4 if n <= 0xffffffff else 8
    return bytes([major | (23 + width.bit_length())]) + n.to_bytes(width, "big")


def _cbor_text(text):
    utf8 = text.encode("utf-8")
    return _cbor_header(0x60, len(utf8)) + utf8


def _cbor_canonicalize(obj):
    """RFC 8949 deterministic encoding of the wheel's restricted value tree."""
    out = bytearray()

    def write(value):
        if value is None: out.append(0xf6)
        elif type(value) is bool: out.append(0xf5 if value else 0xf4)
        elif type(value) is int:
            out.extend(_cbor_header(0, value) if value >= 0 else _cbor_header(0x20, -1 - value))
        elif type(value) is str: out.extend(_cbor_text(value))
        elif type(value) is list:
            out.extend(_cbor_header(0x80, len(value)))
            for child in value: write(child)
        else:
            out.extend(_cbor_header(0xa0, len(value)))
            for key, child in sorted((_cbor_text(k), v) for k, v in value.items()):
                out.extend(key)
                write(child)
        _require(len(out) <= _MAX_CANONICAL, "E_CBOR_SIZE")

    write(_bounded_value(obj, _CBOR, 64))
    return bytes(out)


def _decode(raw, profile, depth):
    def pairs(items): _require(len(items) == len(result := dict(items)), "E_JCS_DUP_KEY"); return result
    def integer(token): _require(len(token) <= 17, "E_JCS_INT_RANGE"); return _checked(int(token), profile, 0)
    def nonfinite(token): raise NativeDispatchError("E_JCS_NONFINITE")
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=nonfinite,
                         parse_int=integer, parse_float=lambda token: _checked(float(token), profile, 0))
    except RecursionError: raise _OracleDepthError("E_JCS_DEPTH") from None
    except ValueError: raise NativeDispatchError("E_JCS_SYNTAX") from None
    return _checked(obj, profile, depth)


def _parse_strict(data, **kwargs):
    # The wheel saturates unbounded Python integers before calling the i64
    # parser. Match its keyword validation order, including invalid profiles.
    for key, value in kwargs.items():
        if key == "profile":
            kwargs[key] = _profile(value)
        elif key in ("max_bytes", "max_depth"):
            kwargs[key] = _limit(value)
        else:
            raise TypeError("unexpected keyword argument")
    return _parse(data, **kwargs)


def _parse(data, *, profile=RFC, max_bytes=262144, max_depth=64):
    profile = _profile(profile)
    max_bytes, depth = _i64(max_bytes), min(_i64(max_depth), 32 if profile == V0 else 64)
    _require(max_bytes >= 0, "E_JCS_SIZE"); raw = _bytes(data, max_bytes, "E_JCS_SIZE")
    _require(not raw.startswith(b"\xef\xbb\xbf"), "E_JCS_BOM")
    obj = _decode(raw, profile, depth)
    _require(profile != V0 or _decoded_canonical(obj) == raw, "E_JCS_NONCANONICAL"); return obj


def _ed25519(pubkey, msg, sig):
    from . import signing
    pubkey, msg, sig = _bytes(pubkey, 32, "E_SIG_LEN"), _bytes(msg), _bytes(sig, 64, "E_SIG_LEN")
    _require(len(pubkey) == 32 and len(sig) == 64, "E_SIG_LEN"); _require(int.from_bytes(sig[32:], "little") < signing._L, "E_SIG_S_NONCANONICAL")
    _require(signing._strict_ok(pubkey, sig), "E_SIG_SMALL_ORDER"); return signing._oracle(False)(pubkey, sig, msg)


def _mldsa(pubkey, msg, sig, ctx=None):
    from . import signing
    context = ctx is not None and _bytes(ctx, 255, "E_SIG_CTX_LEN")
    key, msg, sig = _bytes(pubkey, 1952, "E_SIG_LEN"), _bytes(msg), _bytes(sig, 3309, "E_SIG_LEN")
    _require(len(key) == 1952 and len(sig) == 3309, "E_SIG_LEN"); _require(not context, "E_NATIVE_REQUIRED", "ML-DSA context"); return signing._oracle(True)(key, sig, msg)


def _crc(data):
    from recursion_core.plugin_host import shm_ring; return shm_ring.mask_crc32c(shm_ring.crc32c(_bytes(data)))


_KEYED_HASH, _DERIVE_CONTEXT, _DERIVE_MATERIAL = 16, 32, 64


def _hash(data, *, key=None, derive_context=None, out_len=32):
    _require(key is None or derive_context is None, "E_HASH_ARGS"); _require(type(out_len) is int and 1 <= out_len <= _FRAME, "E_HASH_OUT_LEN")
    _require(key is None or len(key := _bytes(key, 32, "E_HASH_KEY_LEN")) == 32, "E_HASH_KEY_LEN")
    data = _bytes(data)
    if derive_context is not None:
        if not isinstance(derive_context, str):
            raise TypeError("expected a string")
        context = str.encode(derive_context, "utf-8")
        key = _blake3(context, None, _DERIVE_CONTEXT, 32)
        return _blake3(data, key, _DERIVE_MATERIAL, out_len)
    return _blake3(data, key, 0 if key is None else _KEYED_HASH, out_len)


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


def _compress(data, *, max_out):
    from recursion_core.events.turn_codec import lz4_block_compress
    _require(0 < (max_out := _limit(max_out)) <= _FRAME, "E_LZ4_BOUND")
    return _bytes(lz4_block_compress(_bytes(data, _FRAME, "E_LZ4_BOUND")), max_out, "E_LZ4_BOUND")


def _decompress(data, *, expected_len, max_out=_FRAME):
    from recursion_core.events.turn_codec import TurnFrameError, lz4_block_decompress
    data = _bytes(data, _FRAME, "E_LZ4_BOUND")
    expected_len, max_out = _limit(expected_len), _limit(max_out)
    _require(0 <= expected_len <= max_out <= _FRAME, "E_LZ4_BOUND"); _require(expected_len <= len(data) * 255 + 16, "E_LZ4_RATIO")
    try: return lz4_block_decompress(data, expected_len)
    except TurnFrameError as exc: raise NativeDispatchError("E_LZ4_LEN" if exc.reason == "lz4_size_mismatch" else "E_LZ4_CORRUPT") from exc


def _blake3_256(data):
    _require(len(data) <= _FRAME + 64, "E_ALLOC_BOUND")
    return _blake3(data, None, 0, 32)


def _blake3(data, key, flags, out_len):
    """BLAKE3 tree and root XOF for unkeyed, keyed and derive-key modes."""
    iv = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
    initial = iv if key is None else list(struct.unpack("<8I", key))
    mask = 0xffffffff; rot = lambda x, n: (x >> n) | ((x << (32 - n)) & mask)
    def compress(cv, w, ctr, sz, fl):
        st = cv + iv[:4] + [ctr, 0, sz, fl]
        for _ in range(7):
            for p in range(8):
                sh, a = divmod(p, 4); b, c, d = (4 * j + (a + sh * j) % 4 for j in (1, 2, 3))
                for i, r, s in ((2 * p, 16, 12), (2 * p + 1, 8, 7)):
                    st[a] = (st[a] + st[b] + w[i]) & mask; st[d] = rot(st[d] ^ st[a], r)
                    st[c] = (st[c] + st[d]) & mask; st[b] = rot(st[b] ^ st[c], s)
            w = [w[i] for i in (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)]
        return [st[i] ^ st[i + 8] for i in range(8)] + [st[i + 8] ^ cv[i] for i in range(8)]

    # Retain the last block's input state. Only the root uses the output
    # block counter in place of the chunk index.
    def tree(start, count):
        if count > 1:
            left = 1 << ((count - 1).bit_length() - 1)
            a = compress(*tree(start, left))[:8]
            b = compress(*tree(start + left, count - left))[:8]
            return initial, a + b, 0, 64, flags | 4
        chunk, cv = data[start * 1024:(start + 1) * 1024], initial
        for off in range(0, len(chunk) or 1, 64):
            block = chunk[off:off + 64]
            words = struct.unpack("<16I", block.ljust(64, b"\0"))
            mode = flags | int(off == 0)
            if off + 64 >= len(chunk):
                return cv, words, start, len(block), mode | 2
            cv = compress(cv, words, start, 64, mode)[:8]

    cv, words, _, size, mode = tree(0, max(1, (len(data) + 1023) // 1024))
    out = bytearray()
    for counter in range((out_len + 63) // 64):
        out.extend(struct.pack("<16I", *compress(cv, words, counter, size, mode | 8)))
    return bytes(out[:out_len])


def _verify_and_hash(data, profile=RFC):
    canon = _canonicalize(_parse(data, profile=profile), profile=profile)
    return canon, _blake3_256(canon)


def _ring(buf, role="consumer", mac_key=None, **kwargs):
    from recursion_core.plugin_host import shm_ring; return shm_ring.ShmRing.attach(buf, role=role, mac_key=mac_key, **kwargs)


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


# Match the mesh inventory ceiling and cap retained byte results at 64 MiB.
_MAX_ITEMS, _MAX_OUTPUT = 65536, 64 * _FRAME


def _batch_items(items):
    _require(type(items) is list or type(items) is tuple, "E_BATCH_BOUND")
    items = items[:_MAX_ITEMS + 1]
    _require(len(items) <= _MAX_ITEMS, "E_BATCH_BOUND")
    return items


def _blocks(values):
    result, left = [], _MAX_OUTPUT
    for value in values:
        left -= len(value)
        _require(left >= 0, "E_BATCH_BOUND")
        result.append(value)
    return result


def _jcs_batch(items, *, profile=RFC):
    items = _batch_items(items)
    profile = _profile(profile)
    return _blocks(_canonicalize(item, profile=profile) for item in items)


def _cbor_batch(items):
    return _blocks(map(_cbor_canonicalize, _batch_items(items)))


def _hash_batch(items, *, key=None, derive_context=None, out_len=32):
    items = _batch_items(items)
    if items:
        _require(key is None or derive_context is None, "E_HASH_ARGS")
        _require(type(out_len) is int and 1 <= out_len <= _FRAME, "E_HASH_OUT_LEN")
        if key is not None:
            key = _bytes(key, 32, "E_HASH_KEY_LEN")
    return _blocks(_hash(item, key=key, derive_context=derive_context, out_len=out_len) for item in items)


def _crc_batch(items):
    return list(map(_crc, _batch_items(items)))


def _compress_batch(items, *, max_out):
    return _blocks(_compress(item, max_out=max_out) for item in _batch_items(items))


def _decompress_batch(items, *, expected_lengths, max_out=_FRAME):
    items, lengths = _batch_items(items), _batch_items(expected_lengths)
    _require(len(items) == len(lengths), "E_BATCH_BOUND")
    return _blocks(_decompress(item, expected_len=n, max_out=max_out) for item, n in zip(items, lengths))


_BATCH = {"canonicalize_jcs_batch": _jcs_batch, "canonicalize_cbor_batch": _cbor_batch,
          "blake3_batch": _hash_batch, "crc32c_masked_batch": _crc_batch,
          "lz4_compress_batch": _compress_batch, "lz4_decompress_batch": _decompress_batch}


_PURE = {**_BATCH, **_native_mesh.OPS, "cbor_canonicalize": _cbor_canonicalize,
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


def _snap_buf(v, cap=_FRAME + 64):
    kind = type(v)
    if v is None or kind is bytes or kind is str or kind is int or kind is float or kind is bool: return v
    try:
        with memoryview(v) as mv: return mv.tobytes() if mv.c_contiguous and mv.nbytes <= cap else v
    except (TypeError, ValueError, BufferError): return v


def _snap_obj(v, d=0, memo=None):
    # Preserve sharing. Expanding a DAG here would bypass both encoders'
    # node budgets before either had a chance to reject the input.
    kind = type(v)
    if d > 64 or (kind is not dict and kind is not list and kind is not tuple):
        return v
    if memo is None:
        memo = {}
    oid = id(v)
    if oid in memo:
        return memo[oid][1]
    memo[oid] = (v, v)
    if kind is dict:
        result = v.copy()
        for k, x in result.items():
            # Invalid keys must reach validation without invoking __hash__ again.
            if type(k) is not str:
                break
            result[k] = _snap_obj(x, d + 1, memo)
    else:
        items = [_snap_obj(x, d + 1, memo) for x in v[:_MAX_CANONICAL + 1]]
        result = items if kind is list else tuple(items)
    memo[oid] = (v, result)
    return result


def _snap_call(pure, args, kwargs):
    if pure in _BATCH.values():
        def freeze(k, v):
            if k == "key":
                return _snap_buf(v, 32)
            if k not in (0, "items", "expected_lengths") or (type(v) is not list and type(v) is not tuple):
                return v
            items = v[:_MAX_ITEMS + 1]
            if k == "expected_lengths" or len(items) > _MAX_ITEMS:
                return items
            if pure in (_jcs_batch, _cbor_batch):
                return _snap_obj(items, d=-1)
            # Repeated views of the same object need only one private copy.
            buffers = {}
            for item in items:
                if id(item) not in buffers:
                    buffers[id(item)] = _snap_buf(item)
            return tuple(buffers[id(item)] for item in items)

        return tuple(freeze(i, v) for i, v in enumerate(args)), {k: freeze(k, v) for k, v in kwargs.items()}
    if pure is _canonicalize or pure is _cbor_canonicalize:
        return tuple(_snap_obj(a) for a in args), ({k: (_snap_obj(v) if k == "obj" else v) for k, v in kwargs.items()} if kwargs else kwargs)
    if pure in _native_mesh.OPS.values():
        buffers = {
            "bao_create_outboard": (0, "data"),
            "bao_encode_range": (0, "payload", 2, "outboard"),
            "bao_verify_range": (2, "encoded"),
        }.get(pure.__name__, ())

        def freeze(k, v):
            return _snap_buf(v, _native_mesh.PROOF_CAP) if k in buffers else _snap_obj(v)

        return tuple(freeze(i, v) for i, v in enumerate(args)), {k: freeze(k, v) for k, v in kwargs.items()}
    if pure in (_hash, _parse_strict, _verify_and_hash, _ed25519, _mldsa, _crc, _compress, _decompress):
        cap = mb if (pure is _parse_strict and kwargs and type(mb := kwargs.get("max_bytes")) is int and mb > _FRAME + 64) else _FRAME + 64
        return tuple(_snap_buf(a, cap) for a in args), ({k: _snap_buf(v, cap) for k, v in kwargs.items()} if kwargs else kwargs)
    return args, kwargs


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
