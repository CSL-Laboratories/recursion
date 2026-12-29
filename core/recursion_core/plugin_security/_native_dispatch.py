"""Lazy, process-local native admission and independent shadow comparisons."""

from __future__ import annotations

import itertools, json, math, operator, os, re, struct, sys, threading, time, types

import recursion_core
from recursion_core import _native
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
_MAX_NODES, _LONE_SURROGATE = 262144, re.compile(r"[\ud800-\udfff]")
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


def _i64(value):
    if not -(1 << 63) <= (val := operator.index(value)) < (1 << 63): raise OverflowError("int too big to convert")
    return val


def _bytes(value, cap=_FRAME + 64, err="E_ALLOC_BOUND"):
    with memoryview(value) as buf:
        if not buf.c_contiguous: raise BufferError("contiguous input required")
        _require(buf.nbytes <= cap, err); return bytes(buf)


def _depth(profile, limit=64):
    _require(isinstance(profile, str) and profile in (RFC, V0), "E_JCS_PROFILE"); return min(limit, 32 if profile == V0 else 64)


def _remaining(budget): return max(0, _MAX_NODES - budget[0])


def _charge(budget, cost):
    budget[0] += cost
    _require(budget[0] <= _MAX_NODES, "E_JCS_SIZE", "node budget")


def _take_dict_items(value, cap):
    if len(value) <= cap:
        items = list(value.copy().items())
        return items[:cap] if len(items) > cap else items
    try: return list(itertools.islice(value.items(), cap))
    except RuntimeError: return list(itertools.islice(value.copy().items(), cap))


def _text(value, profile, budget=None):
    _require(type(value) is str, "E_JCS_ID_NOT_STRING")
    n = len(value)
    if budget is not None and n >= 256: _charge(budget, n // 256)
    ascii_ok = value.isascii()
    _require(ascii_ok or _LONE_SURROGATE.search(value) is None, "E_JCS_LONE_SURROGATE")
    _require(profile != V0 or ascii_ok, "E_JCS_NON_ASCII")
    if budget is not None and n > _MAX_NODES:
        budget[1] = True; return ""
    return value


def _utf16_pair_key(pair): return pair[0].encode("utf-16-be")


def _checked_seq(value, profile, left, budget, active):
    out, offset = [], 0
    budget[2] += 2
    if budget[2] > _MAX_NODES: budget[1] = True
    while True:
        cap = min(_remaining(budget) + 1, 64 if offset == 0 else 4096)
        chunk = value[offset:offset + cap]
        if not chunk: break
        for item in chunk:
            if offset and not budget[1]:
                budget[2] += 1
                if budget[2] > _MAX_NODES: budget[1] = True
            val = _checked(item, profile, left - 1, budget, active)
            if not budget[1]: out.append(val)
            offset += 1
        if len(chunk) < cap: break
    return out


def _checked_dict(value, profile, left, budget, active):
    items = _take_dict_items(value, _remaining(budget) + 1)
    pairs, fault, key_bytes, all_ascii = [], None, 0, True
    for index, (k, v) in enumerate(items):
        try: key = _text(k, profile, budget)
        except NativeDispatchError as exc:
            if budget[0] > _MAX_NODES: raise
            fault = (index, exc); break
        ascii_k = key.isascii(); all_ascii &= ascii_k
        klen = len(key) if ascii_k else len(key.encode("utf-8"))
        key_bytes += klen; pairs.append((key, index, v, klen))
    k = len(pairs)
    cost = k + ((k + (key_bytes // 16)) * k.bit_length()) // 4
    if cost > _remaining(budget):
        budget[1] = True
        for _, _, child, _ in pairs: _checked(child, profile, left - 1, budget, active)
        if fault is not None: raise fault[1]
    _charge(budget, cost)
    pairs.sort(key=operator.itemgetter(0) if all_ascii else _utf16_pair_key)
    out = {}
    budget[2] += 2
    if budget[2] > _MAX_NODES: budget[1] = True
    for i, (key, index, child, klen) in enumerate(pairs):
        if fault is not None and fault[0] < index: continue
        if not budget[1]:
            budget[2] += (1 if i else 0) + 3 + klen
            if budget[2] > _MAX_NODES: budget[1] = True
        try: val = _checked(child, profile, left - 1, budget, active)
        except NativeDispatchError as exc:
            if budget[0] > _MAX_NODES: raise
            fault = (index, exc)
        else:
            if not budget[1]: out[key] = val
    if fault is not None: raise fault[1]
    return out


def _checked(value, profile, left, budget=None, active=None):
    _require(left >= 0, "E_JCS_DEPTH")
    if budget is not None:
        budget[0] += 1
        if budget[0] > _MAX_NODES: raise NativeDispatchError("E_JCS_SIZE", "node budget")
    kind = type(value)
    if value is None or kind is bool:
        if budget is not None and not budget[1]:
            budget[2] += 4
            if budget[2] > _MAX_NODES: budget[1] = True
        return value
    if kind is str:
        text = _text(value, profile, budget)
        if budget is not None and not budget[1]:
            budget[2] += 2 + len(text)
            if budget[2] > _MAX_NODES: budget[1] = True
        return text
    if kind is int:
        _require(abs(value) <= MAX_INT, "E_JCS_INT_RANGE")
        if budget is not None and not budget[1]:
            budget[2] += 1
            if budget[2] > _MAX_NODES: budget[1] = True
        return value
    if kind is float:
        _require(profile != V0, "E_JCS_FLOAT"); _require(math.isfinite(value), "E_JCS_NONFINITE")
        if budget is not None and not budget[1]:
            budget[2] += 1
            if budget[2] > _MAX_NODES: budget[1] = True
        return int(value) if value.is_integer() and abs(value) <= MAX_INT else value
    if kind in (list, tuple):
        if budget is None: return [_checked(item, profile, left - 1) for item in value]
        oid = id(value); _require(oid not in active, "E_JCS_DEPTH"); active.add(oid)
        try: return _checked_seq(value, profile, left, budget, active)
        finally: active.discard(oid)
    if kind is dict:
        if budget is None: return {_text(k, profile): _checked(v, profile, left - 1) for k, v in value.copy().items()}
        oid = id(value); _require(oid not in active, "E_JCS_DEPTH"); active.add(oid)
        try: return _checked_dict(value, profile, left, budget, active)
        finally: active.discard(oid)
    raise NativeDispatchError("E_JCS_SYNTAX")


def _canonicalize(obj, *, profile=RFC):
    from recursion_core.approvals.effects import text_of
    budget = [0, False, 0]
    checked = _checked(obj, profile, _depth(profile), budget, set())
    _require(not budget[1], "E_JCS_SIZE")
    result = _canonical_py(checked) if profile == V0 else text_of(checked).encode("utf-8")
    _require(len(result) <= _MAX_NODES, "E_JCS_SIZE"); return result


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


def _parse(data, *, profile=RFC, max_bytes=262144, max_depth=64):
    max_bytes, depth = _i64(max_bytes), _depth(profile, _i64(max_depth))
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


def _hash(data, *, key=None, derive_context=None, out_len=32):
    _require(key is None or derive_context is None, "E_HASH_ARGS"); _require(type(out_len) is int and 1 <= out_len <= _FRAME, "E_HASH_OUT_LEN")
    _require(key is None or len(key := _bytes(key, 32, "E_HASH_KEY_LEN")) == 32, "E_HASH_KEY_LEN")
    try: from blake3 import blake3
    except ImportError as exc: raise NativeDispatchError("E_NATIVE_REQUIRED", "BLAKE3 unavailable") from exc
    return blake3(_bytes(data), **{k: v for k, v in (("key", key), ("derive_key_context", derive_context)) if v is not None}).digest(length=out_len)


def _compress(data, *, max_out):
    from recursion_core.events.turn_codec import lz4_block_compress
    _require(0 < (max_out := _i64(max_out)) <= _FRAME, "E_LZ4_BOUND")
    return _bytes(lz4_block_compress(_bytes(data, _FRAME, "E_LZ4_BOUND")), max_out, "E_LZ4_BOUND")


def _decompress(data, *, expected_len, max_out=_FRAME):
    from recursion_core.events.turn_codec import TurnFrameError, lz4_block_decompress
    expected_len, max_out, data = _i64(expected_len), _i64(max_out), _bytes(data, _FRAME, "E_LZ4_BOUND")
    _require(0 <= expected_len <= max_out <= _FRAME, "E_LZ4_BOUND"); _require(expected_len <= len(data) * 255 + 16, "E_LZ4_RATIO")
    try: return lz4_block_decompress(data, expected_len)
    except TurnFrameError as exc: raise NativeDispatchError("E_LZ4_LEN" if exc.reason == "lz4_size_mismatch" else "E_LZ4_CORRUPT") from exc


def _blake3_256(data):
    _require(len(data) <= _FRAME + 64, "E_ALLOC_BOUND")
    iv = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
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
        return [st[i] ^ st[i + 8] for i in range(8)]
    def tree(start, count, root=0):
        if count > 1:
            left = 1 << ((count - 1).bit_length() - 1)
            return compress(iv, tree(start, left) + tree(start + left, count - left), 0, 64, 4 | root)
        chunk, cv = data[start * 1024:(start + 1) * 1024], iv
        for off in range(0, len(chunk) or 1, 64):
            blk = chunk[off:off + 64]
            cv = compress(cv, struct.unpack("<16I", blk.ljust(64, b"\0")), start, len(blk), int(off == 0) | ((2 | root) if off + 64 >= len(chunk) else 0))
        return cv
    return struct.pack("<8I", *tree(0, max(1, (len(data) + 1023) // 1024), 8))


def _verify_and_hash(data, profile=RFC):
    canon = _canonicalize(_parse(data, profile=profile), profile=profile)
    try: return canon, _hash(canon)
    except NativeDispatchError as exc:
        if exc.code != "E_NATIVE_REQUIRED": raise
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
        try:
            if type(r := getattr(module, "blake3_hash", _hash)(raw)) is bytes and len(r) >= 8: return r[:8].hex()
        except Exception: pass
        return _blake3_256(raw)[:8].hex()
    except BaseException: return "0" * 16


def _diverge(module, name, args, kwargs, other, err):
    global _SHADOW_DISABLED, _LAST_SHADOW_DIVERGENCE
    if not _is_lockstep_module(module): raise NativeDispatchError("E_NATIVE_DIVERGENCE", name) from err
    code = lambda exc: str(getattr(exc, "code", type(exc).__name__)) if exc is not None else None
    payload = dict(name=name, input_digest_blake3_hex16=_digest(module, args, kwargs), py_code=code(other), native_code=code(err))
    with _LOCK: _LAST_SHADOW_DIVERGENCE = payload.copy(); _DIAGNOSTICS[E_NATIVE_SHADOW_DIVERGENCE] = None; _SHADOW_DISABLED = True
    raise NativeDispatchError(E_NATIVE_SHADOW_DIVERGENCE, name, payload) from err


_PURE = {"jcs_verify_and_hash": _verify_and_hash, "jcs_canonicalize": _canonicalize, "jcs_parse_strict": _parse,
         "ed25519_verify_strict": _ed25519, "mldsa65_verify": _mldsa, "crc32c_masked": _crc, "blake3_hash": _hash,
         "spsc_ring": _ring, "lz4_compress_bounded": _compress, "lz4_decompress_bounded": _decompress}


def _outcome(fn, args, kwargs):
    try: return fn(*args, **kwargs), None
    except Exception as exc: return None, exc


def _same(a, b):
    if type(a) is not type(b): return False
    if type(a) is dict: return a.keys() == b.keys() and all(_same(v, b[k]) for k, v in a.items())
    return len(a) == len(b) and all(map(_same, a, b)) if type(a) in (list, tuple) else a == b


def _snap_buf(v, cap=_FRAME + 64):
    if type(v) in (bytes, str, int, float, bool, type(None)): return v
    try:
        with memoryview(v) as mv: return mv.tobytes() if mv.c_contiguous and mv.nbytes <= cap else v
    except (TypeError, ValueError, BufferError): return v


def _snap_obj(v, d=0, seen=None, memo=None):
    # A later dict item can sort first during validation. Cap each container,
    # but leave node accounting to the canonicalizers.
    t = type(v)
    if d > 64 or t not in (list, tuple, dict): return v
    seen = set() if seen is None else seen
    memo = {} if memo is None else memo
    oid = id(v)
    if oid in seen: return v
    key = (oid, d)
    entry = memo.get(key)
    if entry is not None and entry[0] is v: return entry[1]
    seen.add(oid)
    try:
        if t is dict:
            out = {k: _snap_obj(x, d + 1, seen, memo) for k, x in _take_dict_items(v, _MAX_NODES)}
        else:
            items = [_snap_obj(x, d + 1, seen, memo) for x in v[:_MAX_NODES]]
            out = items if t is list else tuple(items)
        memo[key] = (v, out)  # Keep the source alive so its id cannot be reused.
        return out
    finally: seen.discard(oid)


def _snap_call(pure, args, kwargs):
    if pure is _canonicalize:
        return tuple(_snap_obj(a) for a in args), ({k: (_snap_obj(v) if k == "obj" else v) for k, v in kwargs.items()} if kwargs else kwargs)
    if pure in (_parse, _verify_and_hash, _ed25519, _mldsa, _crc, _compress, _decompress):
        cap = mb if (pure is _parse and kwargs and type(mb := kwargs.get("max_bytes")) is int and mb > _FRAME + 64) else _FRAME + 64
        return tuple(_snap_buf(a, cap) for a in args), ({k: _snap_buf(v, cap) for k, v in kwargs.items()} if kwargs else kwargs)
    return args, kwargs


def _resolve_op(name, pure, module, mode):
    if not callable(native := getattr(module, name, None)):
        if mode == "1" and _is_lockstep_module(module): raise NativeDispatchError(E_NATIVE_UNAVAILABLE, name)
        return pure
    if os.environ.get("RECURSION_NATIVE_SHADOW") != "1" or pure is _hash: return native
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
    return pure if pure is _ring else _resolve_op(name, pure, module, mode)


def impl(name: str):
    if name not in _PURE: raise NativeDispatchError("E_NATIVE_UNKNOWN_OP", name)
    raw, mode = _raw_and_mode()
    return _PURE[name] if (op := _native_or_none(name, mode, raw)) is None else op
