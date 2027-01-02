"""Native strict-JSON decoding for wire admission, loaded on the first decoded frame."""
from __future__ import annotations

import os, sys

from recursion_core.fleet.wire_admission import MAX_FRAME_BYTES


def _has_integral_float(value):
    # JCS already converts safe integral floats to ints. Any left exceed MAX_INT.
    pending = [value]
    while pending:
        item = pending.pop()
        if type(item) is dict:
            pending.extend(item.values())
        elif type(item) is list:
            pending.extend(item)
        elif type(item) is float and item.is_integer():
            return True
    return False


def _native_frame_parser(size, max_bytes, max_frame_bytes=MAX_FRAME_BYTES):
    mode = os.environ.get("RECURSION_NATIVE", "").strip()
    if mode == "0" or type(max_bytes) is not int or max_bytes > max_frame_bytes:
        return None
    if mode != "1" and size < 4096 and (size < 512 or sys.modules.get("csl_recursion_native") is None):
        return None
    from recursion_core.plugin_security import _native_dispatch as nd
    fn = nd._native_or_none("jcs_parse_strict", *nd._raw_and_mode()[::-1])
    if fn is not None and fn is not nd._parse_strict:
        return fn, nd.RFC
    return None


def decode_bytes_native(raw, max_bytes, read_json_strict, error_cls, error_code):
    """Parse size-checked bytes natively, or with read_json_strict when no native parser applies.

    Refusals from read_json_strict and UnicodeError reach the caller, which maps them.
    """
    parser = _native_frame_parser(len(raw), max_bytes)
    if parser is None:
        return read_json_strict(raw.decode("utf-8"))
    fn, profile = parser
    # The parser can release the GIL. Inspect the same bytes it parsed.
    if type(raw) is bytearray:
        raw = bytes(raw)
    try:
        value = fn(raw, profile=profile, max_bytes=max_bytes)
    except Exception as exc:
        code = getattr(exc, "code", None)
        if code is None and isinstance(exc, ValueError):
            code = str(exc)
        if not isinstance(code, str) or not code.startswith("E_JCS_"):
            raise
        # Preserve the Python refusal cause, but never admit a disputed frame.
        read_json_strict(raw.decode("utf-8"))
        raise error_cls(error_code) from exc
    if (b"." in raw or b"e" in raw or b"E" in raw) and _has_integral_float(value):
        raise error_cls(error_code)
    return value
