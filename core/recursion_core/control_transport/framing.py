"""Length-prefixed JSON frames.

One frame is a 4-byte big-endian unsigned length followed by that many bytes of UTF-8
JSON holding one object. The wire format is language-neutral so a later Rust core can
speak it unchanged (O73).
"""

from __future__ import annotations

import json
import re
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


_SCALARS = frozenset({str, int, float, bool, type(None)})


def _plain_copy(node: Any) -> Any:
    """``node`` as a built-in ``dict`` or ``list``, reading a subclass's ``items()`` or ``__iter__`` exactly once."""
    if type(node) is dict:
        return node.copy()
    if not issubclass(type(node), dict):
        return list(node)
    plain: dict[str, Any] = {}
    for key, child in list(node.items()):
        # Checked before it is stored: an equal key of another type would be lost in ``plain``.
        if type(key) is not str:
            raise TypeError("frame_key_not_string")
        if key in plain:
            raise TypeError("frame_key_repeated")
        plain[key] = child
    return plain


def _require_string_keys(message: dict[str, Any]) -> dict[str, Any]:
    """A copy of ``message`` in built-in containers; an object key that is not an exact ``str`` is refused.

    ``json.dumps`` writes the keys ``1``, ``True`` and ``None`` as text, so ``{1: "a", "1": "b"}`` would leave here
    with a repeated key that ``decode_body`` refuses. It is a ``TypeError``, as ``json.dumps`` raises for a key or a
    value it cannot write: the servers answer a reply's ``FrameError`` as one that is too large. The copy is what
    gets written, so a container that reads differently the second time, or that another thread changes, cannot put
    anything in the frame that was not checked. The walk is an explicit stack and copies a container once, so a
    shared one stays shared, and depth and cycles are left for ``json.dumps`` to refuse.
    """
    snapshot = _plain_copy(message)
    copies: dict[int, Any] = {id(message): snapshot}
    held: list[Any] = [message]  # keeps each original alive, so no id in ``copies`` is reused during the walk
    stack: list[Any] = [snapshot]
    while stack:
        node = stack.pop()
        keyed = type(node) is dict
        for key, child in node.items() if keyed else enumerate(node):
            if keyed and type(key) is not str:
                raise TypeError("frame_key_not_string")
            kind = type(child)
            if kind in _SCALARS or not issubclass(kind, (dict, list, tuple)):
                continue
            plain = copies.get(id(child))
            if plain is None:
                plain = copies[id(child)] = child.copy() if kind is dict or kind is list else _plain_copy(child)
                held.append(child)
                if plain:
                    stack.append(plain)
            node[key] = plain  # replaces a value in place: the size and the order of ``node`` do not change
    return snapshot


def encode_frame(message: dict[str, Any], *, max_bytes: int = MAX_FRAME_BYTES) -> bytes:
    if not isinstance(message, dict):
        raise FrameError("frame_not_object")
    try:
        plain = _require_string_keys(message)
        body = json.dumps(plain, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    except RecursionError:
        # A deeply nested message must refuse as a frame error, not kill the worker.
        raise FrameError("frame_too_deep") from None
    if len(body) > max_bytes:
        raise FrameError("frame_too_large")
    return HEADER.pack(len(body)) + body


# A JSON escape in the range \uD800-\uDFFF: the only way a lone surrogate gets into a decoded frame, since a
# strict UTF-8 decode refuses an encoded one.
_SURROGATE_ESCAPE = re.compile(rb"\\u[dD][89a-fA-F]")


def decode_body(body: bytes) -> dict[str, Any]:
    """One frame body as a dict. A body that is not strict JSON (a non-finite number included) is
    ``frame_not_json``, refused before anything sees it. So is a string holding a lone surrogate (I-JSON,
    RFC 7493 section 2.1): no UTF-8 frame can carry it back, so a reply echoing it could not be written
    (the reads of #377 and #385 by DeepSeek V4.1 Flash, F8 and F1)."""
    try:
        # NaN, Infinity, -Infinity and 1e999 are not JSON. Accepting them let a request reach its handler and then
        # crash the worker when the reply (echoing the id) could not be encoded (Nov 12 review, finding 8). A
        # repeated key is refused as well: last-key-wins would let two readers of one frame see two requests.
        message = _strict_loads(body.decode("utf-8"))
        if b"\\u" in body and _SURROGATE_ESCAPE.search(body):
            json.dumps(message, ensure_ascii=False).encode("utf-8")   # a lone surrogate raises here
    except RecursionError:
        # A 1 MiB frame can nest ~500k deep; json.loads would raise RecursionError, which is
        # not a ValueError and used to escape the server worker. Refuse it as a frame error.
        raise FrameError("frame_too_deep") from None
    except (UnicodeDecodeError, ValueError) as exc:
        raise FrameError("frame_not_json") from exc
    if not isinstance(message, dict):
        raise FrameError("frame_not_object")
    return message


def _recv_deadline(sock: socket.socket, size: int, deadline: float | None) -> bytes:
    """Receive up to ``size`` bytes within ``deadline``, rejecting reads completed past ``deadline``."""
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("frame_deadline")
        sock.settimeout(remaining)
    chunk = sock.recv(size)
    if chunk and deadline is not None and time.monotonic() >= deadline:
        raise TimeoutError("frame_deadline")
    return chunk


def _recv_exact(sock: socket.socket, n: int, deadline: float | None = None) -> bytes | None:
    """Read exactly ``n`` bytes; ``None`` on a clean close before the first byte.

    With ``deadline`` (a ``time.monotonic()`` value) the whole read must finish by then:
    a peer sending one byte at a time cannot reset the clock on every ``recv``.
    """
    chunks: list[bytes] = []
    got = 0
    while got < n:
        chunk = _recv_deadline(sock, n - got, deadline)
        if not chunk:
            if got == 0:
                return None
            raise FrameError("frame_truncated")
        chunks.append(chunk)
        got += len(chunk)
    return b"".join(chunks)


def read_frame(
    sock: socket.socket, *, max_bytes: int = MAX_FRAME_BYTES, deadline: float | None = None
) -> dict[str, Any] | None:
    """Read one frame; ``None`` when the peer closed cleanly between frames.

    ``deadline`` bounds the whole frame, header and body together (``TimeoutError``).
    """
    header = _recv_exact(sock, HEADER.size, deadline)
    if header is None:
        return None
    (length,) = HEADER.unpack(header)
    if length > max_bytes:
        raise FrameError("frame_too_large")
    body = _recv_exact(sock, length, deadline)
    if body is None:
        raise FrameError("frame_truncated")
    return decode_body(body)


def try_decode_chunk(
    chunk: bytes, buf: bytearray, *, max_bytes: int = MAX_FRAME_BYTES
) -> tuple[bool, dict[str, Any] | None]:
    """Decode the first frame straight out of ``chunk`` when ``buf`` is empty and ``chunk`` holds it whole.

    Returns ``(True, message)`` with any bytes past that frame appended to ``buf``; otherwise ``chunk`` is
    appended to ``buf`` and ``(False, None)`` is returned. An oversized header refuses before any byte is kept.
    """
    if len(chunk) >= HEADER.size:
        (length,) = HEADER.unpack_from(chunk)
        if length > max_bytes:
            raise FrameError("frame_too_large")
        total = HEADER.size + length
        if len(chunk) == total:
            return True, decode_body(chunk[HEADER.size:])
        if len(chunk) > total:
            buf.extend(chunk[total:])
            return True, decode_body(chunk[HEADER.size:total])
    buf.extend(chunk)
    return False, None


def read_frame_buffered(
    sock: socket.socket, buf: bytearray, *, max_bytes: int = MAX_FRAME_BYTES, deadline: float | None = None
) -> dict[str, Any] | None:
    """Read one frame using a caller-owned receive buffer so header + body arrive in one ``recv``."""
    while len(buf) < HEADER.size:
        chunk = _recv_deadline(sock, 65536, deadline)
        if not chunk:
            if not buf:
                return None
            raise FrameError("frame_truncated")
        if buf:
            buf.extend(chunk)
            continue
        done, message = try_decode_chunk(chunk, buf, max_bytes=max_bytes)
        if done:
            return message
    (length,) = HEADER.unpack_from(buf)
    if length > max_bytes:
        buf.clear()
        raise FrameError("frame_too_large")
    total = HEADER.size + length
    while len(buf) < total:
        chunk = _recv_deadline(sock, min(65536, max(4096, total - len(buf))), deadline)
        if not chunk:
            raise FrameError("frame_truncated")
        buf.extend(chunk)
    body = bytes(buf[HEADER.size:total])
    del buf[:total]
    return decode_body(body)


def write_frame(sock: socket.socket, message: dict[str, Any], *, max_bytes: int = MAX_FRAME_BYTES) -> None:
    sock.sendall(encode_frame(message, max_bytes=max_bytes))
