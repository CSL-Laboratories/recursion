"""Select a backend per request. Only compare operations with an independent oracle."""

from __future__ import annotations

import json
import logging
import math
import os
import sys
import threading
from types import FunctionType, SimpleNamespace
from typing import Any, Callable

from recursion_core import _native
from . import signing
from .canonical import CANONICAL_PROFILE_JCS as RFC, CANONICAL_PROFILE_V0 as V0, MAX_INT, canonical
from .errors import Refused

_GIL_REENABLED = False
_GIL_LOCK = threading.Lock()
_FRAME = 1 << 20


class NativeDispatchError(RuntimeError):
    def __init__(self, err_code: str, detail: str = ""):
        self.code = err_code
        self.detail = detail
        super().__init__(f"{err_code}: {detail}" if detail else err_code)


def dispatch_mode() -> str:
    mode = os.environ.get("RECURSION_NATIVE", "").strip()
    return mode if mode in ("0", "1") else "auto"


def _probe_checked():
    global _GIL_REENABLED
    mode = dispatch_mode()
    if mode == "0":
        return None
    module = None if _GIL_REENABLED else _native.probe()
    if module is not None and _native.free_threaded_build() and sys._is_gil_enabled() is not False:
        with _GIL_LOCK:
            first = not _GIL_REENABLED
            _GIL_REENABLED = True
        if first:
            logging.getLogger(__name__).error("E_FT_GIL_REENABLED: GIL enabled on a free-threaded build")
    if not _GIL_REENABLED and not getattr(module, "is_fork_poisoned", lambda: False)():
        return module
    if mode == "1":
        reason = "E_FT_GIL_REENABLED" if _GIL_REENABLED else "E_NATIVE_FORK_POISONED"
        raise NativeDispatchError(reason, "native backend disabled for this process")
    return None


def native_available() -> bool:
    try:
        return _probe_checked() is not None
    except Exception:
        return False


def _bytes(value, cap=_FRAME + 64, err="E_ALLOC_BOUND"):
    with memoryview(value) as buf:
        if not buf.c_contiguous:
            raise BufferError("contiguous input required")
        if buf.nbytes > cap:
            raise NativeDispatchError(err)
        return bytes(buf)


def _depth(profile, limit=64):
    if not isinstance(profile, str) or profile not in (RFC, V0):
        raise NativeDispatchError("E_JCS_PROFILE")
    return min(limit, 32 if profile == V0 else 64)


def _text(value, profile):
    if type(value) is not str:
        raise NativeDispatchError("E_JCS_ID_NOT_STRING")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise NativeDispatchError("E_JCS_LONE_SURROGATE") from None
    if profile == V0 and not value.isascii():
        raise NativeDispatchError("E_JCS_NON_ASCII")
    return value


def _checked(value, profile, left):
    if left < 0:
        raise NativeDispatchError("E_JCS_DEPTH")
    kind = type(value)
    if value is None or kind is bool:
        return value
    if kind is str:
        return _text(value, profile)
    if kind is int:
        if abs(value) > MAX_INT:
            raise NativeDispatchError("E_JCS_INT_RANGE")
        return value
    if kind is float:
        if profile == V0:
            raise NativeDispatchError("E_JCS_FLOAT")
        if not math.isfinite(value):
            raise NativeDispatchError("E_JCS_NONFINITE")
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
    if len(result) > 262144:
        raise NativeDispatchError("E_JCS_SIZE")
    return result


def _decode(raw, profile, depth):
    def pairs(items):
        result = dict(items)
        if len(items) != len(result):
            raise NativeDispatchError("E_JCS_DUP_KEY")
        return result

    def integer(token):
        if len(token) > 17:
            raise NativeDispatchError("E_JCS_INT_RANGE")
        return _checked(int(token), profile, 0)

    def nonfinite(token):
        raise NativeDispatchError("E_JCS_NONFINITE")

    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=nonfinite,
                         parse_int=integer, parse_float=lambda token: _checked(float(token), profile, 0))
    except RecursionError:
        raise NativeDispatchError("E_JCS_DEPTH") from None
    except ValueError:
        raise NativeDispatchError("E_JCS_SYNTAX") from None
    return _checked(obj, profile, depth)


def _parse(data, *, profile=RFC, max_bytes=262144, max_depth=64):
    depth = _depth(profile, max_depth)
    raw = _bytes(data, max_bytes, "E_JCS_SIZE")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise NativeDispatchError("E_JCS_BOM")
    obj = _decode(raw, profile, depth)
    if profile == V0 and canonical(obj) != raw:
        raise NativeDispatchError("E_JCS_NONCANONICAL")
    return obj


def _ed25519(pubkey, msg, sig):
    pubkey, msg, sig = _bytes(pubkey, 32, "E_SIG_LEN"), _bytes(msg), _bytes(sig, 64, "E_SIG_LEN")
    if len(pubkey) != 32 or len(sig) != 64:
        raise NativeDispatchError("E_SIG_LEN")
    if int.from_bytes(sig[32:], "little") >= signing._L:
        raise NativeDispatchError("E_SIG_S_NONCANONICAL")
    if not signing._strict_ok(pubkey, sig):
        raise NativeDispatchError("E_SIG_SMALL_ORDER")
    return signing.verify(pubkey.hex(), sig.hex(), msg)


def _mldsa(pubkey, msg, sig, ctx=None):
    context = ctx is not None and _bytes(ctx, 255, "E_SIG_CTX_LEN")
    key, msg, sig = _bytes(pubkey, 1952, "E_SIG_LEN"), _bytes(msg), _bytes(sig, 3309, "E_SIG_LEN")
    if len(key) != 1952 or len(sig) != 3309:
        raise NativeDispatchError("E_SIG_LEN")
    if context:
        raise NativeDispatchError("E_NATIVE_REQUIRED", "ML-DSA context")
    return signing.mldsa65_verifier()(key, sig, msg)


def _crc(data):
    from recursion_core.plugin_host import shm_ring

    return shm_ring.mask_crc32c(shm_ring.crc32c(_bytes(data)))


def _hash(data, *, key=None, derive_context=None, out_len=32):
    if key is not None and derive_context is not None:
        raise NativeDispatchError("E_HASH_ARGS")
    if not 1 <= out_len <= _FRAME:
        raise NativeDispatchError("E_HASH_OUT_LEN")
    if key is not None and len(key := _bytes(key, 32, "E_HASH_KEY_LEN")) != 32:
        raise NativeDispatchError("E_HASH_KEY_LEN")
    try:
        from blake3 import blake3
    except ImportError as exc:
        raise NativeDispatchError("E_NATIVE_REQUIRED", "BLAKE3 unavailable") from exc
    options = {"key": key} if key is not None else {}
    if derive_context is not None:
        options["derive_key_context"] = derive_context
    return blake3(_bytes(data), **options).digest(length=out_len)


def _compress(data, *, max_out):
    from recursion_core.events.turn_codec import lz4_block_compress

    if not 0 < max_out <= _FRAME:
        raise NativeDispatchError("E_LZ4_BOUND")
    return _bytes(lz4_block_compress(_bytes(data, _FRAME, "E_LZ4_BOUND")), max_out, "E_LZ4_BOUND")


def _decompress(data, *, expected_len, max_out=_FRAME):
    from recursion_core.events.turn_codec import TurnFrameError, lz4_block_decompress

    data = _bytes(data, _FRAME, "E_LZ4_BOUND")
    if not 0 <= expected_len <= max_out <= _FRAME:
        raise NativeDispatchError("E_LZ4_BOUND")
    if expected_len > len(data) * 255 + 16:
        raise NativeDispatchError("E_LZ4_RATIO")
    try:
        return lz4_block_decompress(data, expected_len)
    except TurnFrameError as exc:
        err = "E_LZ4_LEN" if exc.reason == "lz4_size_mismatch" else "E_LZ4_CORRUPT"
        raise NativeDispatchError(err) from exc


def _ring(buf, role, mac_key=None):
    from recursion_core.plugin_host import shm_ring as wire

    # The frozen adapter probes again, including when computing tags. Only
    # isolate a rejected backend. Never patch the module or process environment.
    if not _GIL_REENABLED and (_native.probe() is None or _probe_checked() is not None):
        return wire.ShmRing.attach(buf, role=role, mac_key=mac_key)
    scope = vars(wire) | {"_native": SimpleNamespace(probe=lambda: None)}

    def local(fn):
        copy = FunctionType(fn.__code__, scope, fn.__name__, fn.__defaults__, fn.__closure__)
        copy.__kwdefaults__ = fn.__kwdefaults__
        return copy

    for name in ("crc32c_masked", "_blake", "compute_record_tag"):
        scope[name] = local(scope[name])

    class PureRing(wire.ShmRing):
        attach = classmethod(local(wire.ShmRing.attach.__func__))
        _read, _write = local(wire.ShmRing._read), local(wire.ShmRing._write)

    return PureRing.attach(buf, role=role, mac_key=mac_key)


_PURE = {
    "jcs_canonicalize": _canonicalize, "jcs_parse_strict": _parse,
    "ed25519_verify_strict": _ed25519, "mldsa65_verify": _mldsa,
    "crc32c_masked": _crc, "blake3_hash": _hash, "spsc_ring": _ring,
    "lz4_compress_bounded": _compress, "lz4_decompress_bounded": _decompress,
}


def _outcome(fn, args, kwargs):
    try:
        return fn(*args, **kwargs), None
    except Exception as exc:
        return None, exc


def _same(a, b):
    if type(a) is not type(b):
        return False
    if type(a) is dict:
        return a.keys() == b.keys() and all(_same(v, b[k]) for k, v in a.items())
    if type(a) is list:
        return len(a) == len(b) and all(map(_same, a, b))
    return a == b


def impl(name: str) -> Callable[..., Any]:
    if (pure := _PURE.get(name)) is None:
        raise NativeDispatchError("E_NATIVE_UNKNOWN_OP", name)
    module = _probe_checked()
    if module is None and dispatch_mode() == "1":
        raise NativeDispatchError("E_NATIVE_REQUIRED", name)
    if module is None or pure is _ring:
        return pure
    native = getattr(module, name)
    if os.environ.get("RECURSION_NATIVE_SHADOW") != "1" or pure is _hash:
        return native

    def compare(*args, **kwargs):
        if pure is _ed25519 and not signing.backend_available():
            return native(*args, **kwargs)
        if pure is _mldsa:
            if (args[3] if len(args) > 3 else kwargs.get("ctx")) not in (None, b""):
                return native(*args, **kwargs)
            try:
                signing.mldsa65_verifier()
            except Refused:
                return native(*args, **kwargs)
        result, err = _outcome(native, args, kwargs)
        if pure is _compress and err is None:
            data = _bytes(args[0] if args else kwargs["data"])
            decoded, fault = _outcome(_decompress, (result,), {"expected_len": len(data)})
            if fault or decoded != data:
                raise NativeDispatchError("E_NATIVE_DIVERGENCE", name) from fault
            return result
        expected, other = _outcome(pure, args, kwargs)
        if getattr(err, "code", type(err)) != getattr(other, "code", type(other)) or not _same(result, expected):
            raise NativeDispatchError("E_NATIVE_DIVERGENCE", name) from err
        if err is not None:
            raise err
        return result

    return compare
