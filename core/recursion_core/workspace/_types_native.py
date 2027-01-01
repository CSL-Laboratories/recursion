"""Workspace JSON codecs. The optional JCS encoder accepts a subset of this wire format."""

from __future__ import annotations

import json
import math
import os

# Below these sizes dispatch costs more than the standard encoder on typical turns.
_MIN_ITEMS = 32
_MIN_TEXT = 4096


def _unique_keys(pairs: list) -> dict:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate JSON key")
    return out


def _finite_number(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("non-finite JSON number")
    return value


_STRICT_DECODE = json.JSONDecoder(
    object_pairs_hook=_unique_keys, parse_float=_finite_number, parse_constant=_finite_number,
).decode
_CANONICAL_ENCODE = json.JSONEncoder(
    sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False,
).encode


def _large_field(record):
    # A few fields can wrap an entire turn, listing, or environment.
    try:
        for value in record.values():
            kind = type(value)
            if kind is str:
                if len(value) >= _MIN_TEXT:
                    return True
            elif (kind is dict or kind is list or kind is tuple) and len(value) >= _MIN_ITEMS:
                return True
    except RuntimeError:  # Concurrent edits leave the decision to the standard encoder.
        return False
    return False


def _native_bytes(obj):
    if os.environ.get("RECURSION_NATIVE", "").strip() == "0":
        return None
    from recursion_core.plugin_security import _native_dispatch as nd

    op = nd.impl("jcs_canonicalize")
    if op is nd._canonicalize:
        return None
    try:
        # V0 refuses floats and non-ASCII, where RFC 8785 would change the bytes.
        data = op(obj, profile=nd.V0)
    except (ValueError, nd.NativeDispatchError) as exc:
        if isinstance(code := getattr(exc, "code", None), str) and code.startswith("E_JCS_"):
            return None
        raise
    if type(data) is bytes and data and data.isascii():
        return data.replace(b"\x7f", b"\\u007f")
    return None


def _encode_container(obj):
    # Use JSONEncoder's one-shot path with a fresh circular-reference table per call.
    encoder = json.encoder
    if encoder.c_make_encoder is None:
        return _CANONICAL_ENCODE(obj)
    write = encoder.c_make_encoder({}, _CANONICAL_ENCODE.__self__.default, encoder.encode_basestring_ascii,
                                   None, ":", ",", True, False, False)
    return "".join(write(obj, 0))


def encode(obj, fallback, keep_bytes=False):
    if fallback is not _CANONICAL_ENCODE:
        return fallback(obj)
    kind = type(obj)
    if kind is str:
        return json.encoder.encode_basestring_ascii(obj)
    if kind is int:
        return str(obj)
    if kind is bool:
        return "true" if obj else "false"
    if obj is None:
        return "null"
    if kind is not dict and kind is not list and kind is not tuple:
        return fallback(obj)
    size = len(obj)
    if not size:
        return "{}" if kind is dict else "[]"
    if kind is dict and size == 1:
        key, value = next(iter(obj.items()), (None, None))
        if type(key) is str and type(value) is str and len(value) < _MIN_TEXT:
            quote = json.encoder.encode_basestring_ascii
            return f"{{{quote(key)}:{quote(value)}}}"
    if size >= _MIN_ITEMS or (kind is dict and _large_field(obj)):
        data = _native_bytes(obj)
        if data is not None:
            return data if keep_bytes else data.decode("ascii")
    return _encode_container(obj)


def pairs(items, reuse):
    # Immutable pairs already encode as arrays. Preserve unpacking errors and
    # the original list-of-lists input to replacement encoders.
    if reuse and type(items) is tuple:
        for pair in items:
            if type(pair) is not tuple or len(pair) != 2:
                break
        else:
            return items
    return [[key, value] for key, value in items]
