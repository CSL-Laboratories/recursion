"""Select a backend per request. Only compare operations with an independent oracle."""

from __future__ import annotations

import json, logging, math, os, re, sys, threading
from functools import wraps
from types import FunctionType, SimpleNamespace
from typing import Any, Callable

from recursion_core import _native
from . import signing
from .canonical import CANONICAL_PROFILE_JCS as RFC, CANONICAL_PROFILE_V0 as V0, MAX_INT, canonical
from .errors import Refused

_GIL_REENABLED, _GIL_LOCK = False, threading.Lock()
_FRAME = 1 << 20


class NativeDispatchError(RuntimeError):
    def __init__(self, err_code: str, detail: str = ""):
        self.code, self.detail = err_code, detail
        super().__init__(f"{err_code}: {detail}" if detail else err_code)


class _OracleDepthError(NativeDispatchError):
    """The interpreter ran out of stack before completing the JSON scan."""


def _require(ok, code, detail=""):
    if not ok: raise NativeDispatchError(code, detail)


def dispatch_mode() -> str:
    mode = os.environ.get("RECURSION_NATIVE", "").strip()
    return mode if mode in ("0", "1") else "auto"


def _probe_checked():
    global _GIL_REENABLED
    mode = dispatch_mode()
    module = None if mode == "0" or _GIL_REENABLED else _native.probe()
    if module is not None and _native.free_threaded_build() and sys._is_gil_enabled() is not False:
        with _GIL_LOCK:
            first, _GIL_REENABLED = not _GIL_REENABLED, True
        if first:
            logging.getLogger(__name__).error("E_FT_GIL_REENABLED: GIL enabled on a free-threaded build")
    if _GIL_REENABLED or getattr(module, "is_fork_poisoned", lambda: False)():
        reason = "E_FT_GIL_REENABLED" if _GIL_REENABLED else "E_NATIVE_FORK_POISONED"
        _require(mode != "1", reason, "native backend disabled for this process")
        return None
    return module


def native_available() -> bool:
    module, _ = _outcome(_probe_checked, (), {})
    return module is not None


def _bytes(value, cap=_FRAME + 64, err="E_ALLOC_BOUND"):
    with memoryview(value) as buf:
        if not buf.c_contiguous: raise BufferError("contiguous input required")
        _require(buf.nbytes <= cap, err)
        return bytes(buf)


def _depth(profile, limit=64):
    _require(isinstance(profile, str) and profile in (RFC, V0), "E_JCS_PROFILE")
    return min(limit, 32 if profile == V0 else 64)


def _text(value, profile):
    _require(type(value) is str, "E_JCS_ID_NOT_STRING")
    _require(value.isascii() or not re.search(r"[\ud800-\udfff]", value), "E_JCS_LONE_SURROGATE")
    _require(profile != V0 or value.isascii(), "E_JCS_NON_ASCII")
    return value


def _checked(value, profile, left):
    _require(left >= 0, "E_JCS_DEPTH")
    kind = type(value)
    if value is None or kind is bool: return value
    if kind is str: return _text(value, profile)
    if kind is int:
        _require(abs(value) <= MAX_INT, "E_JCS_INT_RANGE")
        return value
    if kind is float:
        _require(profile != V0, "E_JCS_FLOAT")
        _require(math.isfinite(value), "E_JCS_NONFINITE")
        return int(value) if value.is_integer() and abs(value) <= MAX_INT else value
    if kind in (list, tuple):
        return [_checked(item, profile, left - 1) for item in value]
    if kind is dict:
        return {_text(k, profile): _checked(v, profile, left - 1) for k, v in value.copy().items()}
    raise NativeDispatchError("E_JCS_SYNTAX")


def _canonicalize(obj, *, profile=RFC):
    from recursion_core.approvals.effects import text_of

    checked = _checked(obj, profile, _depth(profile))
    result = canonical(checked) if profile == V0 else text_of(checked).encode("utf-8")
    _require(len(result) <= 262144, "E_JCS_SIZE")
    return result


def _decode(raw, profile, depth):
    def pairs(items):
        _require(len(items) == len(result := dict(items)), "E_JCS_DUP_KEY")
        return result

    def integer(token):
        _require(len(token) <= 17, "E_JCS_INT_RANGE")
        return _checked(int(token), profile, 0)

    def nonfinite(token): raise NativeDispatchError("E_JCS_NONFINITE")

    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=nonfinite,
                         parse_int=integer, parse_float=lambda token: _checked(float(token), profile, 0))
    except RecursionError: raise _OracleDepthError("E_JCS_DEPTH") from None
    except ValueError: raise NativeDispatchError("E_JCS_SYNTAX") from None
    return _checked(obj, profile, depth)


def _parse(data, *, profile=RFC, max_bytes=262144, max_depth=64):
    depth = _depth(profile, max_depth)
    raw = _bytes(data, max_bytes, "E_JCS_SIZE")
    _require(not raw.startswith(b"\xef\xbb\xbf"), "E_JCS_BOM")
    obj = _decode(raw, profile, depth)
    _require(profile != V0 or canonical(obj) == raw, "E_JCS_NONCANONICAL")
    return obj


def _ed25519(pubkey, msg, sig):
    pubkey, msg, sig = _bytes(pubkey, 32, "E_SIG_LEN"), _bytes(msg), _bytes(sig, 64, "E_SIG_LEN")
    _require(len(pubkey) == 32 and len(sig) == 64, "E_SIG_LEN")
    _require(int.from_bytes(sig[32:], "little") < signing._L, "E_SIG_S_NONCANONICAL")
    _require(signing._strict_ok(pubkey, sig), "E_SIG_SMALL_ORDER")
    return signing.verify(pubkey.hex(), sig.hex(), msg)


def _mldsa(pubkey, msg, sig, ctx=None):
    context = ctx is not None and _bytes(ctx, 255, "E_SIG_CTX_LEN")
    key, msg, sig = _bytes(pubkey, 1952, "E_SIG_LEN"), _bytes(msg), _bytes(sig, 3309, "E_SIG_LEN")
    _require(len(key) == 1952 and len(sig) == 3309, "E_SIG_LEN")
    _require(not context, "E_NATIVE_REQUIRED", "ML-DSA context")
    return signing.mldsa65_verifier()(key, sig, msg)


def _crc(data):
    from recursion_core.plugin_host import shm_ring

    return shm_ring.mask_crc32c(shm_ring.crc32c(_bytes(data)))


def _hash(data, *, key=None, derive_context=None, out_len=32):
    _require(key is None or derive_context is None, "E_HASH_ARGS")
    _require(type(out_len) is int and 1 <= out_len <= _FRAME, "E_HASH_OUT_LEN")
    _require(key is None or len(key := _bytes(key, 32, "E_HASH_KEY_LEN")) == 32, "E_HASH_KEY_LEN")
    try:
        from blake3 import blake3
    except ImportError as exc:
        raise NativeDispatchError("E_NATIVE_REQUIRED", "BLAKE3 unavailable") from exc
    options = {k: v for k, v in (("key", key), ("derive_key_context", derive_context)) if v is not None}
    return blake3(_bytes(data), **options).digest(length=out_len)


def _compress(data, *, max_out):
    from recursion_core.events.turn_codec import lz4_block_compress

    _require(0 < max_out <= _FRAME, "E_LZ4_BOUND")
    return _bytes(lz4_block_compress(_bytes(data, _FRAME, "E_LZ4_BOUND")), max_out, "E_LZ4_BOUND")


def _decompress(data, *, expected_len, max_out=_FRAME):
    from recursion_core.events.turn_codec import TurnFrameError, lz4_block_decompress

    data = _bytes(data, _FRAME, "E_LZ4_BOUND")
    _require(0 <= expected_len <= max_out <= _FRAME, "E_LZ4_BOUND")
    _require(expected_len <= len(data) * 255 + 16, "E_LZ4_RATIO")
    try:
        return lz4_block_decompress(data, expected_len)
    except TurnFrameError as exc:
        err = "E_LZ4_LEN" if exc.reason == "lz4_size_mismatch" else "E_LZ4_CORRUPT"
        raise NativeDispatchError(err) from exc


def _ring(buf, role="consumer", mac_key=None, **kwargs):
    from recursion_core.plugin_host import shm_ring as wire

    if (module := _probe_checked()) is not None:
        def translate(method):
            @wraps(method)
            def call(*args, **kw):
                try:
                    return method(*args, **kw)
                except getattr(module, "NativeContractError", ()) as exc:
                    if isinstance(exc, wire.ShmRingError) or not getattr(exc, "code", None):
                        raise
                    raise wire.ShmRingError(exc.code, getattr(exc, "detail", str(exc))) from exc
            return call

        class ShmRing(wire.ShmRing):
            attach = classmethod(translate(wire.ShmRing.attach.__func__))

            # Only _take needs translation. Propagate checker exceptions unchanged.
            def _pop(self, lease, commit):
                with self._lock:
                    wire._require(not self._closed, wire._CORRUPT, "closed")
                    wire._check_seals(self.seal_checker)
                    self._usable("consumer")
                    wire._require(not lease or self.mode != wire.ExecutionMode.PY_VALIDATED,
                                  "E_LEASE_STALE_EPOCH", "copy only")
                    if (item := self._take(lease, commit)) is None: return None
                    if self._native:
                        try:
                            wire._check_seals(self.seal_checker)
                        except BaseException as exc:
                            if isinstance(exc, wire.ShmRingError):
                                self._words[26] = wire.STATE_DEAD
                            if lease:
                                # This pin was never issued. Drop its export before unpinning.
                                try:
                                    item.data.release()
                                    item.data = None
                                    item._native.release()
                                except BaseException as cleanup:
                                    exc.add_note(f"Native lease cleanup failed: {type(cleanup).__name__}")
                            raise
                    if lease: self.pins_issued += 1
                    if commit is not None: self._read_commit = commit
                    return item

            @translate
            def _release(self, lease):
                if lease._native is None: return super()._release(lease)
                with self._lock:
                    if lease.data is None: return
                    lease.data.release()
                    lease.data = None
                    try:
                        lease._native.release()
                    except BaseException:
                        try:
                            lease.data = memoryview(lease._native).toreadonly()
                        except BufferError:
                            # A failure after native release leaves no view to restore.
                            pass
                        raise
                    self.pins_released += 1
                    self.check_pin_conservation()

        for name in ("push", "_take", "advance_prod_epoch", "advance_cons_epoch", "retire"):
            setattr(ShmRing, name, translate(getattr(wire.ShmRing, name)))
        return ShmRing.attach(buf, role=role, mac_key=mac_key, **kwargs)

    # The frozen adapter probes again, including when computing tags.
    # Keep this handle pure without patching the module or process environment.
    scope = vars(wire) | {"_native": SimpleNamespace(probe=lambda: None)}

    def local(fn):
        copy = FunctionType(fn.__code__, scope, fn.__name__, fn.__defaults__, fn.__closure__)
        copy.__kwdefaults__ = fn.__kwdefaults__
        return copy

    scope.update({k: local(scope[k]) for k in ("crc32c_masked", "_blake", "compute_record_tag")})

    class PureRing(wire.ShmRing):
        attach = classmethod(local(wire.ShmRing.attach.__func__))
        _read, _write = local(wire.ShmRing._read), local(wire.ShmRing._write)

    return PureRing.attach(buf, role=role, mac_key=mac_key, **kwargs)


_PURE = {"jcs_canonicalize": _canonicalize, "jcs_parse_strict": _parse, "ed25519_verify_strict": _ed25519,
         "mldsa65_verify": _mldsa, "crc32c_masked": _crc, "blake3_hash": _hash, "spsc_ring": _ring,
         "lz4_compress_bounded": _compress, "lz4_decompress_bounded": _decompress}


def _outcome(fn, args, kwargs):
    try: return fn(*args, **kwargs), None
    except Exception as exc: return None, exc


def _same(a, b):
    if type(a) is not type(b): return False
    if type(a) is dict: return a.keys() == b.keys() and all(_same(v, b[k]) for k, v in a.items())
    if type(a) is list: return len(a) == len(b) and all(map(_same, a, b))
    return a == b


def impl(name: str) -> Callable[..., Any]:
    _require(name in _PURE, "E_NATIVE_UNKNOWN_OP", name)
    pure, module = _PURE[name], _probe_checked()
    _require(module is not None or dispatch_mode() != "1", "E_NATIVE_REQUIRED", name)
    if module is None or pure is _ring: return pure
    native = getattr(module, name)
    if os.environ.get("RECURSION_NATIVE_SHADOW") != "1" or pure is _hash: return native

    def compare(*args, **kwargs):
        if pure is _ed25519 and not signing.backend_available(): return native(*args, **kwargs)
        if pure is _mldsa:
            if (args[3] if len(args) > 3 else kwargs.get("ctx")) not in (None, b""):
                return native(*args, **kwargs)
            try: signing.mldsa65_verifier()
            except Refused: return native(*args, **kwargs)
        result, err = _outcome(native, args, kwargs)
        if (pure is _compress and (err is None or getattr(err, "code", None) == "E_LZ4_BOUND")
                and 0 < kwargs.get("max_out", 0) <= _FRAME):
            with memoryview(args[0] if args else kwargs["data"]) as data:
                if data.nbytes <= _FRAME:
                    # Greedy encoders need not fit the same output capacity.
                    if err is not None: raise err
                    decoded, fault = _outcome(_decompress, (result,), {"expected_len": data.nbytes})
                    if fault or decoded != bytes(data) or len(result) > kwargs["max_out"]:
                        raise NativeDispatchError("E_NATIVE_DIVERGENCE", name) from fault
                    return result
        expected, other = _outcome(pure, args, kwargs)
        if not isinstance(other, _OracleDepthError) and (
                getattr(err, "code", type(err)) != getattr(other, "code", type(other)) or not _same(result, expected)):
            raise NativeDispatchError("E_NATIVE_DIVERGENCE", name) from err
        if err is not None: raise err
        return result

    return compare
