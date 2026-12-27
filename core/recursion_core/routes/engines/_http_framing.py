"""Byte-level HTTP/1.x response framing for the local streaming client."""

import re
from collections.abc import Mapping


class StreamError(Exception):
    """Base error for local UDS / loopback / HTTPS streaming failures."""


class StreamProtocolError(StreamError):
    """Malformed HTTP response, chunked transfer framing, truncation, or JSON payload."""


_HTTP_VER_RE = re.compile(rb"HTTP/1\.[0-9]")
_STATUS_CODE_RE = re.compile(rb"[0-9]{3}")
_HEADER_NAME_RE = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_CHUNK_SIZE_RE = re.compile(rb"[0-9A-Fa-f]{1,16}")
_BAD_CTL_RE = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")


def _parse_response_head(raw_head: bytes) -> tuple[str, int, dict[str, str]]:
    lines = raw_head.split(b"\r\n")
    status = lines[0]
    parts = status.split(b" ", 2)
    if (b"\r" in status or b"\n" in status or len(parts) < 2
            or _HTTP_VER_RE.fullmatch(parts[0]) is None
            or _STATUS_CODE_RE.fullmatch(parts[1]) is None
            or (len(parts) == 3 and _BAD_CTL_RE.search(parts[2]) is not None)):
        raise StreamProtocolError("malformed http status line")

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if line.startswith((b" ", b"\t")) or b"\r" in line or b"\n" in line:
            raise StreamProtocolError("malformed http response header")
        name, sep, value = line.partition(b":")
        if not sep or _HEADER_NAME_RE.fullmatch(name) is None or _BAD_CTL_RE.search(value) is not None:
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
    if b"\r" in line or b"\n" in line or _BAD_CTL_RE.search(line) is not None:
        raise StreamProtocolError("invalid chunk size")
    size_line = line.partition(b";")[0].rstrip(b" \t")
    if _CHUNK_SIZE_RE.fullmatch(size_line) is None:
        raise StreamProtocolError("invalid chunk size")
    return int(size_line, 16)
