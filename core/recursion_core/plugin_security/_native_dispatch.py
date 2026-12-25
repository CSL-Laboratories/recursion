"""Select a backend per request. Only compare operations with an independent oracle."""

from __future__ import annotations

import json
import math
import os
import sys
from typing import Any, Callable

from recursion_core import _native
from .canonical import CANONICAL_PROFILE_JCS as RFC, CANONICAL_PROFILE_V0 as V0, MAX_INT, canonical, parse
from .errors import Refused

_GIL_REENABLED = False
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
    if dispatch_mode() == "0":
        return None
    if not _GIL_REENABLED:
        module = _native.probe()
        if module is None or not _native.free_threaded_build() or sys._is_gil_enabled() is False:
            return module
        _GIL_REENABLED = True
    raise NativeDispatchError("E_FT_GIL_REENABLED", "native extension re-enabled the GIL")


def native_available() -> bool:
    return not _GIL_REENABLED and _probe_checked() is not None


def _bytes(value, cap=_FRAME + 64, err="E_ALLOC_BOUND"):
    with memoryview(value) as buf:
        if not buf.c_contiguous:
            raise BufferError("contiguous input required")
        if buf.nbytes > cap:
            raise NativeDispatchError(err)
        return bytes(buf)


def _depth(profile, limit=64):
    if profile not in (RFC, V0):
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

    depth = _depth(profile)
    if profile == V0:
        try:
            result = canonical(obj)
        except Refused as exc:
            _checked(obj, profile, depth)
            raise NativeDispatchError("E_JCS_NONCANONICAL") from exc
    else:
        result = text_of(_checked(obj, profile, depth)).encode("utf-8")
    if len(result) > 262144:
        raise NativeDispatchError("E_JCS_SIZE")
    return result


def _decode(raw, profile, depth):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise NativeDispatchError("E_JCS_DUP_KEY")
            result[key] = value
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
    if profile == V0:
        try:
            return _checked(parse(raw), profile, depth)
        except Refused as exc:
            # Resolve ambiguous v0 refusals, e.g. lone surrogate vs non-ASCII.
            _decode(raw, profile, depth)
            raise NativeDispatchError("E_JCS_NONCANONICAL") from exc
    return _decode(raw, profile, depth)


def _ed25519(pubkey, msg, sig):
    from recursion_core.plugin_security import signing

    pubkey, msg, sig = _bytes(pubkey, 32, "E_SIG_LEN"), _bytes(msg), _bytes(sig, 64, "E_SIG_LEN")
    if len(pubkey) != 32 or len(sig) != 64:
        raise NativeDispatchError("E_SIG_LEN")
    if int.from_bytes(sig[32:], "little") >= signing._L:
        raise NativeDispatchError("E_SIG_S_NONCANONICAL")
    if not signing._strict_ok(pubkey, sig):
        raise NativeDispatchError("E_SIG_SMALL_ORDER")
    return signing.verify(pubkey.hex(), sig.hex(), msg)


def _mldsa(pubkey, msg, sig, ctx=None):
    from recursion_core.plugin_security import signing

    if ctx is not None and _bytes(ctx, 255, "E_SIG_CTX_LEN"):
        raise NativeDispatchError("E_NATIVE_REQUIRED", "ML-DSA context")
    key, msg, sig = _bytes(pubkey, 1952, "E_SIG_LEN"), _bytes(msg), _bytes(sig, 3309, "E_SIG_LEN")
    if len(key) != 1952 or len(sig) != 3309:
        raise NativeDispatchError("E_SIG_LEN")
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
    from recursion_core.plugin_host.shm_ring import ShmRing

    return ShmRing.attach(buf, role=role, mac_key=mac_key)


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
    if name not in _PURE:
        raise NativeDispatchError("E_NATIVE_UNKNOWN_OP", name)
    pure = _PURE[name]
    module = _probe_checked()
    if module is None:
        if dispatch_mode() == "1":
            raise NativeDispatchError("E_NATIVE_REQUIRED", name)
        return pure
    native = module.NativeSpscRing.attach if name == "spsc_ring" else getattr(module, name)
    if os.environ.get("RECURSION_NATIVE_SHADOW") != "1" or pure in (_ring, _hash, _compress, _decompress):
        return native

    def compare(*args, **kwargs):
        if pure is _mldsa:
            from recursion_core.plugin_security import signing
            if (args[3] if len(args) > 3 else kwargs.get("ctx")) not in (None, b""):
                return native(*args, **kwargs)
            try:
                signing.mldsa65_verifier()
            except Refused:
                return native(*args, **kwargs)
        result, err = _outcome(native, args, kwargs)
        expected, other = _outcome(pure, args, kwargs)
        if getattr(err, "code", type(err)) != getattr(other, "code", type(other)) or not _same(result, expected):
            raise NativeDispatchError("E_NATIVE_DIVERGENCE", name) from err
        if err is not None:
            raise err
        return result

    return compare
