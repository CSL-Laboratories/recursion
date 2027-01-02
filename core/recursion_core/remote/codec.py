"""The relay's wire (lane REMOTE).

On both sides of the relay a frame is exactly the control socket's frame (``control_transport.framing``):
a 4-byte big-endian length, then that many bytes of UTF-8 JSON holding one object, at most 1 MiB. The
relay does not change a frame it forwards, and it adds no field to one.

The relay has a few frames of its own, told apart from the daemon's:

* ``{"op": "relay_hello", "relay_version": 1}`` from the client, answered by the relay itself with
  ``{"ok": true, "op": "relay_hello", "relay": {"version": 1, "transport": ..., ...}}``. An op that
  begins ``relay_`` never reaches the daemon.
* ``{"ok": false, "error": {"code": ..., "layer": "relay", "delivered": ...}}``: the relay did not
  deliver the request (``false``), does not know whether the daemon carried it out (``"unknown"``), or
  delivered it and could not pass the answer back (``true``).
* The socket's own two transport frames (busy, and not admitted) are passed back exactly as the socket
  sent them, so the far client reads them as the local client does: not delivered.

A reply from the daemon may not speak for the relay. An error in it that claims ``layer: "relay"`` is
rewritten to ``layer: "handler"`` with ``delivered: true`` (``daemon_reply``), as the socket server does
for ``layer: "transport"`` (``control_transport.unix._handler_reply``). Without that, a handler (or text
an engine put into an answer) could make the far client report a request it carried out as not
delivered, and invite a duplicate.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any, BinaryIO

from recursion_core.control_transport.errors import FrameError
from recursion_core.control_transport.framing import HEADER, MAX_FRAME_BYTES, decode_body, encode_frame as _encode_frame
from recursion_core.control_transport.unix import BUSY_FRAME, NOT_ADMITTED_FRAME

Message = dict[str, Any]

RELAY_VERSION = 1
RELAY_LAYER = "relay"
RELAY_OP_PREFIX = "relay_"
HELLO_OP = "relay_hello"
# The most a client reads of the relay's answer to its hello. The relay writes that answer whole whatever
# its frame size setting (``Relay.serve``), so a client set below this reads the hello alone under this
# bound and every later frame under its own limit. The longest hello the relay's command line can make (a
# 64-character label, every right of the table, 18-digit caps) is about 1 KiB; a relay whose hello would
# be longer than this refuses to start.
HELLO_MAX_FRAME_BYTES = 4096
# The word the CLI's socket client answers with when the control API cannot be reached (control.client).
UNAVAILABLE = "control_api_unavailable"
DELIVERED_VALUES = (False, "unknown", True)

# The socket's accept-path frames, as the far client must see them: byte for byte what the socket sent.
BUSY_MESSAGE: Message = decode_body(BUSY_FRAME[HEADER.size:])
NOT_ADMITTED_MESSAGE: Message = decode_body(NOT_ADMITTED_FRAME[HEADER.size:])


# A JSON escape in the range \uD800-\uDFFF, as the socket's own reader looks for it (framing.decode_body).
_SURROGATE_ESCAPE = re.compile(rb"\\u[dD][89a-fA-F]")


class RefusedFrame(dict):
    """A whole frame the control socket refuses on read: only its ``id`` is kept, and its ``op`` when that
    op is one of the relay's own (``relay_``), which the relay answers itself and never forwards.

    ``read_message`` returns it so that the relay can answer that one frame ``bad_frame``, not delivered,
    with the frame's id, and read the next one. Nothing in it can be forwarded: it holds no method, no
    params and no op that reaches the daemon.
    """

    def __init__(self, detail: str, kept: dict[str, Any] | None = None) -> None:
        super().__init__(kept or {})
        self.detail = detail


def _lone_surrogate(text: str) -> bool:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


def _pairs_hold_a_lone_surrogate(pairs: list[tuple[str, Any]]) -> dict:
    """``object_pairs_hook``: every key and every string value of an object, those a later duplicate
    key overwrites included, is looked at before the object is made. Raises on a lone surrogate."""
    stack: list[Any] = [item for pair in pairs for item in pair]
    while stack:
        value = stack.pop()
        if isinstance(value, str):
            if _lone_surrogate(value):
                raise ValueError("lone surrogate")
        elif isinstance(value, list):
            stack.extend(value)
    return dict(pairs)


def _hides_a_lone_surrogate(body: bytes) -> bool:
    """True when a lone-surrogate escape stands anywhere in ``body``, also under a key a later duplicate
    overwrites, where the socket's own reader no longer sees it."""
    if not _SURROGATE_ESCAPE.search(body):
        return False
    try:
        json.loads(body.decode("utf-8"), object_pairs_hook=_pairs_hold_a_lone_surrogate)
    except RecursionError:
        return True  # cannot be looked at whole: not forwarded
    except ValueError:
        return True
    return False


def _any_int(text: str) -> int | float:
    """An int of any length: one past the interpreter's digit limit is JSON all the same, and is read as
    infinity, which no frame can carry back (``copyable_id``)."""
    try:
        return int(text)
    except ValueError:
        return math.inf


class _Repeated(dict):
    """An object of a refused body that names one of its keys more than once."""


def _marked_pairs(pairs: list[tuple[str, Any]]) -> dict:
    """The object ``pairs`` make, as a ``_Repeated`` when a key stands in it twice."""
    made = dict(pairs)
    return made if len(made) == len(pairs) else _Repeated(made)


def _holds_a_repeated_key(value: Any) -> bool:
    """True when an object anywhere in ``value`` names a key twice. An object a later duplicate overwrote is
    not looked at: the object that held it is itself a ``_Repeated``."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, _Repeated):
            return True
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return False


def _refused(body: bytes, exc: Exception) -> RefusedFrame:
    """The refused frame's id, read with a plain parse only to find it, or ``exc`` when the body is not one
    JSON object at all (no sound boundary: the caller ends the session).

    An ``id`` or ``op`` written twice is not kept, nor an ``id`` with a key written twice anywhere inside it:
    the answer would name a request, or take a relay op, that only one of two readers of the frame sees. A key
    written twice elsewhere in the frame leaves the ``id`` as it is."""
    names: list[str] = []

    def pairs_of(pairs: list[tuple[str, Any]]) -> dict:
        names[:] = [name for name, _ in pairs]  # the outermost object is read last, so its names stay
        return _marked_pairs(pairs)

    try:
        message = json.loads(body.decode("utf-8"), object_pairs_hook=pairs_of, parse_int=_any_int)
    except (RecursionError, UnicodeDecodeError, ValueError):
        raise exc from None
    if not isinstance(message, dict):
        raise exc from None
    kept = {}
    if names.count("id") == 1 and not _holds_a_repeated_key(message["id"]):
        kept["id"] = message["id"]
    op = message.get("op")
    if names.count("op") == 1 and type(op) is str and op.startswith(RELAY_OP_PREFIX):
        kept["op"] = op  # answered by the relay as before: a relay op never reaches the daemon
    return RefusedFrame("frame_not_json", kept)


def read_exact(stream: BinaryIO, n: int) -> bytes | None:
    """Read exactly ``n`` bytes from a blocking byte stream; ``None`` on end of stream before the first.

    A pipe may hand back fewer bytes than asked for; this keeps reading. End of stream inside the
    ``n`` bytes is ``FrameError("frame_truncated")``. ``None`` from the stream is no end of it: a pipe left
    non-blocking (sshd's own can be) has no bytes yet. It is ``BlockingIOError``, never a clean end.
    """
    if type(n) is not int or n < 0:
        raise ValueError("n must be a non-negative whole number")
    data = bytearray()
    while len(data) < n:
        count = min(n - len(data), 65536)
        chunk = stream.read(count)
        if chunk is None:
            raise BlockingIOError("the stream is not a blocking one")
        if type(chunk) is not bytes or len(chunk) > count:
            raise FrameError("frame_truncated")
        if not chunk:
            if not data:
                return None
            raise FrameError("frame_truncated")
        data.extend(chunk)
    return bytes(data)


def _byte_limit(max_bytes: object) -> int:
    """``max_bytes``, exactly a positive ``int``: no length is over NaN, so a frame of any size would pass it."""
    if type(max_bytes) is not int or max_bytes < 1:
        raise ValueError("max_bytes must be a positive whole number")
    return max_bytes


def read_message(stream: BinaryIO, *, max_bytes: int = MAX_FRAME_BYTES) -> Message | None:
    """One frame from ``stream``; ``None`` when the stream ended cleanly between frames.

    A length over ``max_bytes`` is refused before its body is read (``frame_too_large``): the stream
    cannot be trusted to resynchronise after it, so the caller ends the session. So does a body that is
    not JSON or not one object (``frame_not_json``, ``frame_not_object``), and a truncated one.

    A whole body that is one JSON object but holds a value the control socket refuses on read (NaN,
    Infinity, a number too large for a float, an int past the interpreter's digit limit, a repeated key, a
    lone surrogate written as an escape) leaves the boundary
    sound. It is returned as a ``RefusedFrame`` that keeps only the frame's id (and an op of the relay's
    own, which the relay answers itself and never forwards), so that the relay refuses
    that one frame (``bad_frame``, not delivered, its id kept when it can be framed again), sends nothing,
    and reads the next frame. That holds also when a later duplicate key overwrites the refused value
    (``{"a": NaN, "a": 1}``): a plain parse would return a clean object, and the relay would deliver a
    frame made from a body the socket refuses. A lone-surrogate escape under an overwritten key is
    refused the same way, although the socket's own reader keeps only the later value.
    """
    _byte_limit(max_bytes)
    header = read_exact(stream, HEADER.size)
    if header is None:
        return None
    (length,) = HEADER.unpack(header)
    if length > max_bytes:
        raise FrameError("frame_too_large")
    body = read_exact(stream, length)
    if body is None:
        raise FrameError("frame_truncated")
    try:
        message = decode_body(body)
    except FrameError as exc:
        if str(exc) != "frame_not_json":
            raise
        return _refused(body, exc)
    if _hides_a_lone_surrogate(body):
        return _refused(body, FrameError("frame_not_json"))
    return message


def encode_frame(message: Message, *, max_bytes: int = MAX_FRAME_BYTES) -> bytes:
    """Refuse Python-only values before json.dumps can coerce keys or turn tuples into arrays."""
    _byte_limit(max_bytes)
    if type(message) is not dict:
        raise FrameError("frame_not_object")
    pending: list[Any] = [message]
    visited: set[int] = set()
    try:
        while pending:
            item = pending.pop()
            kind = type(item)
            if kind is dict or kind is list:
                if id(item) in visited:
                    continue  # the encoder handles cycles
                visited.add(id(item))
                if kind is dict:
                    if any(type(key) is not str for key in item):
                        raise TypeError
                    pending.extend(item.values())
                else:
                    pending.extend(item)
            elif item is not None and kind is not str and kind is not int and kind is not float and kind is not bool:
                raise TypeError
        return _encode_frame(message, max_bytes=max_bytes)
    except FrameError:
        raise
    except (TypeError, ValueError, RuntimeError) as exc:
        raise FrameError(f"frame_not_encodable:{type(exc).__name__}") from None


def write_message(stream: BinaryIO, message: Message, *, max_bytes: int = MAX_FRAME_BYTES) -> None:
    """Write one frame and flush. Encoding fails before a byte is written (``FrameError``)."""
    data = memoryview(encode_frame(message, max_bytes=max_bytes))
    try:
        while data:
            written = stream.write(data)
            if type(written) is not int or not 0 < written <= len(data):
                raise OSError("invalid stream write count")
            data = data[written:]
        flush = getattr(stream, "flush", None)
        if flush is not None:
            flush()
    except (TypeError, ValueError) as exc:
        # Once a write starts, retrying with an error frame could corrupt the stream.
        raise OSError("stream write failed") from exc


def frame_refusal(message: Message, *, max_bytes: int = MAX_FRAME_BYTES) -> str | None:
    """Why ``message`` cannot be framed again (too large, too deep, a lone surrogate, NaN), or ``None``.

    ``json.loads`` accepts some text ``encode_frame`` refuses: a lone surrogate written as an escape, and NaN
    or Infinity. Such a frame was readable and cannot be forwarded: it is refused before anything is sent.
    """
    try:
        encode_frame(message, max_bytes=max_bytes)
    except FrameError as exc:
        return str(exc)
    return None


def copyable_id(request: object) -> tuple[bool, Any]:
    """``(True, id)`` when the request carries an ``id`` that can be framed again, else ``(False, None)``."""
    if type(request) is not dict and type(request) is not RefusedFrame:
        return False, None
    try:
        frame = encode_frame({"id": request["id"]})
        return True, decode_body(frame[HEADER.size:])["id"]
    except (KeyError, FrameError):
        return False, None


def ascii_text(text: str, limit: int = 200) -> str:
    """Text the relay writes into its own frames: ASCII, other characters escaped, at most ``limit`` long."""
    if type(limit) is not int or limit < 0:
        raise ValueError("limit must be a non-negative whole number")
    return text[:limit].encode("ascii", "backslashreplace").decode("ascii")[:limit]


# The word an error's detail ends with when the relay left the request's id out so that its answer fits a frame.
ID_LEFT_OUT = "id_left_out"


def relay_error(code: str, *, delivered: bool | str, detail: str | None = None,
                request: Message | None = None, fields: dict[str, str] | None = None,
                max_bytes: int = MAX_FRAME_BYTES) -> Message:
    """An error frame of the relay's own; it carries the request's ``id`` when the request had one.

    The detail is made ASCII and an ``id`` that cannot be framed again is left out, so that the relay's own
    answer can always be written. An error with no ``id`` answers a frame the relay could not read or copy.
    An ``id`` that can be framed alone but leaves the whole error over ``max_bytes`` is left out too, and the
    detail then ends with ``id_left_out`` (``without_id``): a refusal is written whatever the id's size.
    ``fields`` adds named words to the error (the refused method and the right it needs), made ASCII and
    cut like the detail; they never replace ``code``, ``layer``, ``delivered`` or ``detail``.
    """
    _byte_limit(max_bytes)
    if type(code) is not str or not code or _lone_surrogate(code):
        raise ValueError("a relay error needs a nonempty UTF-8 code")
    if not _is_delivered_value(delivered):
        raise ValueError(f"delivered must be one of {DELIVERED_VALUES!r}")
    if detail is not None and type(detail) is not str:
        raise ValueError("relay error detail must be a string")
    if fields is not None and (type(fields) is not dict or any(
            type(name) is not str or _lone_surrogate(name) or type(value) is not str
            for name, value in fields.items())):
        raise ValueError("relay error fields must map UTF-8 names to strings")
    error: dict[str, Any] = {"code": code, "layer": RELAY_LAYER, "delivered": delivered}
    if detail:
        error["detail"] = ascii_text(detail)
    for name, value in (fields or {}).items():
        if name not in ("code", "layer", "delivered", "detail"):
            error[name] = ascii_text(value, 64)
    reply: Message = {"ok": False, "error": error}
    has_id, value = copyable_id(request)
    if has_id:
        if frame_refusal({**reply, "id": value}, max_bytes=max_bytes) is not None:
            return without_id({**reply, "id": value})
        reply["id"] = value
    return reply


def without_id(reply: Message) -> Message:
    """The relay's own error ``reply`` with its ``id`` left out and its detail saying so (``id_left_out``).

    For an answer that does not fit a frame only because of the id it copied. The client reads a relay
    error with no id as the relay's own refusal of that request, and the detail tells why the id is missing.
    """
    error = dict(reply["error"])
    detail = error.get("detail")
    if type(detail) is not str:
        detail = None
    error["detail"] = f"{detail};{ID_LEFT_OUT}" if detail else ID_LEFT_OUT
    shorter = {key: value for key, value in reply.items() if key != "id"}
    shorter["error"] = error
    return shorter


def fitted(reply: Message, *, max_bytes: int = MAX_FRAME_BYTES) -> Message | None:
    """``reply`` as it can be written in a frame of at most ``max_bytes``, or ``None`` when it cannot.

    A relay error keeps its code and its delivered word whatever the frame size: it is written as it is,
    else without its id (``without_id``), else without the named fields it adds, else with only its code,
    layer and delivered word. Any other reply is written as it is or not at all (``None``).
    """
    candidates = [reply]
    error = relay_error_of(reply)
    if error is not None:
        shorter = without_id(reply) if "id" in reply else reply
        candidates.append(shorter)
        kept = {key: value for key, value in shorter["error"].items()
                if key in ("code", "layer", "delivered", "detail")}
        candidates.append({"ok": False, "error": kept})
        candidates.append({"ok": False, "error": {key: error[key] for key in ("code", "layer", "delivered")}})
    for candidate in candidates:
        if frame_refusal(candidate, max_bytes=max_bytes) is None:
            return candidate
    return None


def relay_error_of(reply: Message) -> dict[str, Any] | None:
    """The relay's own error in ``reply``, or ``None`` when the reply is not one."""
    if type(reply) is not dict or reply.get("ok") is not False:
        return None
    error = reply.get("error")
    if type(error) is not dict or type(error.get("layer")) is not str or error.get("layer") != RELAY_LAYER:
        return None
    if type(error.get("code")) is not str or not error["code"]:
        return None
    return error if _is_delivered_value(error.get("delivered")) else None


def _is_delivered_value(value: object) -> bool:
    # bool is a subclass of int: compare by identity, so that 0 and 1 are not read as False and True.
    return value is False or value is True or (type(value) is str and value == "unknown")


def daemon_reply(reply: Message) -> Message:
    """The daemon's reply as the relay passes it on: it may not claim the relay's layer."""
    error = reply.get("error")
    if isinstance(error, dict) and error.get("layer") == RELAY_LAYER:
        return {**reply, "error": {**error, "layer": "handler", "delivered": True}}
    return reply
