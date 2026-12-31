"""Byte-level HTTP/1.x response framing and strict JSON reading for the local streaming client."""

import json
import math
import re
from collections.abc import Mapping


class StreamError(Exception):
    """Base error for local UDS / loopback / HTTPS streaming failures."""


class StreamProtocolError(StreamError):
    """Malformed HTTP response, chunked transfer framing, truncation, or JSON payload."""


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate json key")
    return obj


def _finite_number(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("nonfinite json number")
    return value


_STRICT_JSON = json.JSONDecoder(object_pairs_hook=_unique_object, parse_float=_finite_number,
                                parse_constant=_finite_number)


def strict_json(text: str) -> object:
    """``text`` as JSON. ValueError for a key given twice, a number no float can hold, nesting deeper than the
    parser goes, and an escaped lone surrogate (such text cannot be written as UTF-8 again)."""
    try:
        value = _STRICT_JSON.decode(text)
        if "\\u" in text:
            json.dumps(value, ensure_ascii=False).encode("utf-8")
    except RecursionError:
        raise ValueError("json nested too deeply") from None
    return value


def _parse_response_head(raw_head: bytes) -> tuple[str, int, dict[str, str]]:
    lines = raw_head.split(b"\r\n")
    status = lines[0]
    parts = status.split(b" ", 2)
    if (b"\r" in status or b"\n" in status or len(parts) < 2
            or not re.fullmatch(rb"HTTP/1\.[0-9]", parts[0])
            or not re.fullmatch(rb"[0-9]{3}", parts[1])):
        raise StreamProtocolError("malformed http status line")

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if line.startswith((b" ", b"\t")) or any(bad in line for bad in (b"\r", b"\n", b"\0")):
            raise StreamProtocolError("malformed http response header")
        name, sep, value = line.partition(b":")
        if not sep or not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            raise StreamProtocolError("malformed http response header")
        key = name.decode("ascii").lower()
        val = value.decode("latin-1").strip(" \t")
        headers[key] = f"{headers[key]}, {val}" if key in headers else val
    return parts[0].decode("ascii"), int(parts[1]), headers


def _is_chunked(headers: Mapping[str, str]) -> bool:
    if "transfer-encoding" not in headers:
        return False
    tokens = [part.strip(" \t").lower() for part in headers["transfer-encoding"].split(",")]
    if tokens != ["chunked"]:
        raise StreamProtocolError("unsupported transfer-encoding")
    return True


def _chunk_size(line: bytes) -> int:
    if b"\r" in line or b"\n" in line:
        raise StreamProtocolError("invalid chunk size")
    size_line = line.partition(b";")[0].rstrip(b" \t")
    if not re.fullmatch(rb"[0-9A-Fa-f]{1,16}", size_line):
        raise StreamProtocolError("invalid chunk size")
    return int(size_line, 16)
