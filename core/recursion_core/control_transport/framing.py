"""One 4-byte big-endian length and one strict UTF-8 JSON object per frame."""

from __future__ import annotations

import json
import socket
import struct
import time

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from recursion_core.control._integrity import loads as _strict_loads

from .errors import FrameError

HEADER = struct.Struct(">I")
MAX_FRAME_BYTES = 1 << 20
_CHUNK = 65536
# Daemon results can contain 1,100 nested objects plus the reply envelope.
_MAX_DEPTH = 1200
_MAX_LENGTH = 0xffffffff


def _limit(size: int, ceiling: int = _MAX_LENGTH) -> None:
    """Explicit channel limits may use the full unsigned 32-bit length field."""
    if type(size) is not int or not 0 < size <= ceiling:
        raise FrameError("frame_too_large")


def _snapshot(message, budget):
    """Copy plain JSON data. Charge a lower bound before expanding shared subtrees."""
    # Use an explicit stack so a valid deep reply does not exhaust Python's
    # call stack. Each iterator walks a private copy, including for shared data.
    root = [message]
    stack = [(root, enumerate(root))]
    budget -= 1
    while stack:
        parent, items = stack[-1]
        try:
            key, value = next(items)
        except StopIteration:
            stack.pop()
            continue
        if type(parent) is dict:
            if type(key) is not str:
                raise TypeError("frame keys must be plain strings")
            budget -= 1 + len(key)
        kind = type(value)
        if kind is dict or kind is list or kind is tuple:
            if len(stack) > _MAX_DEPTH:
                raise FrameError("frame_too_deep")
            if len(value) > budget:
                raise FrameError("frame_too_large")
            child = value.copy() if kind is dict else list(value)
            budget -= len(child)
            parent[key] = child
            stack.append((child, iter(child.items()) if kind is dict else enumerate(child)))
        elif kind is str:
            budget -= len(value)
        elif kind is not int and kind is not float and kind is not bool and value is not None:
            raise TypeError("frame values must be plain JSON data")
        if budget < 0:
            raise FrameError("frame_too_large")
    return root[0]


def encode_frame(message: dict[str, Any], *, max_bytes: int = MAX_FRAME_BYTES) -> bytes:
    # Relay policy can exceed the wire range. Only the actual length must fit.
    if type(max_bytes) is not int or max_bytes <= 0:
        raise FrameError("frame_too_large")
    max_bytes = min(max_bytes, _MAX_LENGTH)
    if type(message) is not dict:
        raise FrameError("frame_not_object")
    try:
        data = _snapshot(message, max_bytes)
        body = json.dumps(data, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    except RecursionError:
        raise FrameError("frame_too_deep") from None
    if len(body) > max_bytes:
        raise FrameError("frame_too_large")
    return HEADER.pack(len(body)) + body


def _check_depth(body):
    # The C decoder's nesting limit varies by runtime. Count only unquoted opens.
    if body.count(b"[") + body.count(b"{") <= _MAX_DEPTH:
        return
    quoted = escaped = False
    depth = 0
    for byte in body:
        if escaped:
            escaped = False
        elif quoted and byte == 92:
            escaped = True
        elif byte == 34:
            quoted = not quoted
        elif not quoted:
            if byte in b"[{":
                depth += 1
                if depth > _MAX_DEPTH:
                    raise FrameError("frame_too_deep")
            elif byte in b"]}":
                depth -= 1


def decode_body(body: bytes) -> dict[str, Any]:
    """The enclosing channel checks length. Reject duplicates, non-finite values and lone surrogates."""
    if type(body) is not bytes:
        raise FrameError("frame_not_json")
    _check_depth(body)
    try:
        message = _strict_loads(body.decode("utf-8"))
    except RecursionError:
        raise FrameError("frame_too_deep") from None
    except (ValueError, OverflowError) as exc:
        raise FrameError("frame_not_json") from exc
    if type(message) is not dict:
        raise FrameError("frame_not_object")
    return message


def _remaining(deadline: float) -> float:
    if (type(deadline) is not float and type(deadline) is not int) or not 0 < deadline < 2**63:
        raise TimeoutError("frame_deadline")
    remaining = deadline - time.monotonic()
    if not 0 < remaining <= 2**31:
        raise TimeoutError("frame_deadline")
    return remaining


def _recv_deadline(sock: socket.socket, size: int, deadline: float | None) -> bytes:
    if deadline is not None:
        sock.settimeout(_remaining(deadline))
    chunk = sock.recv(size)
    if type(chunk) is not bytes or len(chunk) > size:
        raise FrameError("frame_truncated")
    if chunk and deadline is not None:
        _remaining(deadline)
    return chunk


def _recv_exact(
    sock: socket.socket, n: int, deadline: float | None = None, *, max_bytes: int = MAX_FRAME_BYTES
) -> bytes | None:
    """Read exactly n bytes within one deadline. A clean close before byte one returns None."""
    _limit(max_bytes)
    _limit(n, max_bytes)
    data = bytearray()
    while len(data) < n:
        chunk = _recv_deadline(sock, min(_CHUNK, n - len(data)), deadline)
        if not chunk:
            if not data:
                return None
            raise FrameError("frame_truncated")
        data.extend(chunk)
    return bytes(data)


def read_frame(
    sock: socket.socket, *, max_bytes: int = MAX_FRAME_BYTES, deadline: float | None = None
) -> dict[str, Any] | None:
    """Read one frame, returning None on a clean close between frames."""
    _limit(max_bytes)
    header = _recv_exact(sock, HEADER.size, deadline)
    if header is None:
        return None
    (length,) = HEADER.unpack(header)
    if length == 0:
        raise FrameError("frame_not_json")
    body = _recv_exact(sock, length, deadline, max_bytes=max_bytes)
    if body is None:
        raise FrameError("frame_truncated")
    return decode_body(body)


def _buffer_limit(buf: bytearray, max_bytes: int) -> int:
    _limit(max_bytes)
    if type(buf) is not bytearray:
        raise FrameError("frame_truncated")
    # One incomplete frame plus at most one receive containing pipelined bytes.
    return HEADER.size + max_bytes + min(_CHUNK, HEADER.size + max_bytes)


def _total(data, max_bytes):
    length, = HEADER.unpack_from(data)
    if length > max_bytes:
        raise FrameError("frame_too_large")
    if not length:
        raise FrameError("frame_not_json")
    return HEADER.size + length


def try_decode_chunk(
    chunk: bytes, buf: bytearray, *, max_bytes: int = MAX_FRAME_BYTES
) -> tuple[bool, dict[str, Any] | None]:
    """Decode in stream order. Never interpret bytes following a partial header as a new header."""
    limit = _buffer_limit(buf, max_bytes)
    try:
        if type(chunk) is not bytes:
            raise FrameError("frame_truncated")
        if len(buf) + len(chunk) > limit:
            raise FrameError("frame_too_large")
        data = bytes(buf) + chunk if buf else chunk
        if len(data) >= HEADER.size:
            total = _total(data, max_bytes)
            if len(data) >= total:
                message = decode_body(data[HEADER.size:total])
                buf[:] = data[total:]
                return True, message
        buf.extend(chunk)
        return False, None
    except FrameError:
        buf.clear()
        raise


def read_frame_buffered(
    sock: socket.socket, buf: bytearray, *, max_bytes: int = MAX_FRAME_BYTES, deadline: float | None = None
) -> dict[str, Any] | None:
    """Read one frame and retain bounded lookahead only after a successful decode."""
    limit = _buffer_limit(buf, max_bytes)
    try:
        if len(buf) > limit:
            raise FrameError("frame_too_large")
        if buf and deadline is not None:
            _remaining(deadline)
        while len(buf) < HEADER.size:
            chunk = _recv_deadline(sock, min(_CHUNK, HEADER.size + max_bytes), deadline)
            if not chunk:
                if not buf:
                    return None
                raise FrameError("frame_truncated")
            done, message = try_decode_chunk(chunk, buf, max_bytes=max_bytes)
            if done:
                return message
        total = _total(buf, max_bytes)
        while len(buf) < total:
            chunk = _recv_deadline(sock, min(_CHUNK, total - len(buf)), deadline)
            if not chunk:
                raise FrameError("frame_truncated")
            buf.extend(chunk)
        message = decode_body(bytes(buf[HEADER.size:total]))
        del buf[:total]
        return message
    except BaseException:
        buf.clear()
        raise


def write_frame(sock: socket.socket, message: dict[str, Any], *, max_bytes: int = MAX_FRAME_BYTES) -> None:
    _limit(max_bytes)
    sock.sendall(encode_frame(message, max_bytes=max_bytes))
