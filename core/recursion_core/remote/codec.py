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
import re
from typing import Any, BinaryIO

from recursion_core.control_transport.errors import FrameError
from recursion_core.control_transport.framing import HEADER, MAX_FRAME_BYTES, decode_body, encode_frame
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
_DEFAULT_ENCODE_FRAME = encode_frame
_DEFAULT_ENCODE_FRAME_CODE = encode_frame.__code__
_FRAME_JSON_ENCODE = json.JSONEncoder(separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode
_NONE_TYPE = type(None)
_DEFAULT_RELAY_LAYER = RELAY_LAYER
_DEFAULT_MAX_FRAME_BYTES = MAX_FRAME_BYTES
_ERROR_BASE_KEYS = ("code", "layer", "delivered")
_ERROR_RESERVED_TUPLE = ("code", "layer", "delivered", "detail")
_ERROR_RESERVED_KEYS = frozenset(_ERROR_RESERVED_TUPLE)
_UINT32_MAX = 0xFFFFFFFF
# 2**2000 has 603 decimal digits, safely below CPython's 640-digit minimum int_max_str_digits threshold.
_MAX_FAST_INT_BITS = 2000
_MAX_FAST_ASCII_ID_LEN = 65536


def _encode_frame_bytes(message: Message, *, max_bytes: int = MAX_FRAME_BYTES) -> bytes:
    """Encode one frame using the module-level JSON encoder when ``encode_frame`` is unpatched."""
    if encode_frame is not _DEFAULT_ENCODE_FRAME or encode_frame.__code__ is not _DEFAULT_ENCODE_FRAME_CODE:
        return encode_frame(message, max_bytes=max_bytes)
    if not isinstance(message, dict):
        raise FrameError("frame_not_object")
    try:
        body = _FRAME_JSON_ENCODE(message).encode("utf-8")
    except RecursionError:
        raise FrameError("frame_too_deep") from None
    if len(body) > max_bytes:
        raise FrameError("frame_too_large")
    return HEADER.pack(len(body)) + body


def _fits_frame(message: Message, *, max_bytes: int = MAX_FRAME_BYTES) -> bool:
    """True when ``message`` encodes into a valid frame of at most ``max_bytes`` body bytes."""
    if (encode_frame is not _DEFAULT_ENCODE_FRAME
            or encode_frame.__code__ is not _DEFAULT_ENCODE_FRAME_CODE
            or frame_refusal is not _DEFAULT_FRAME_REFUSAL
            or frame_refusal.__code__ is not _DEFAULT_FRAME_REFUSAL_CODE):
        return frame_refusal(message, max_bytes=max_bytes) is None
    if not isinstance(message, dict):
        return False
    try:
        body = _FRAME_JSON_ENCODE(message).encode("utf-8")
    except (RecursionError, ValueError, TypeError):
        return False
    if type(max_bytes) is int and max_bytes <= _UINT32_MAX:
        return len(body) <= max_bytes
    try:
        if len(body) > max_bytes:
            return False
        HEADER.pack(len(body))
    except (ValueError, TypeError):
        return False
    return True


def _fast_id_bound(value: object) -> int:
    """Upper bound on JSON-encoded byte length for a guaranteed-encodable ``id``, or ``-1`` for slow path."""
    if value is None or type(value) is bool:
        return 5
    value_type = type(value)
    if value_type is int and value.bit_length() <= _MAX_FAST_INT_BITS:
        return 610
    if value_type is str and len(value) <= _MAX_FAST_ASCII_ID_LEN and value.isascii():
        return len(value) * 6 + 2
    return -1


def _is_plain_scalar(value: object) -> bool:
    """True for exact built-in JSON scalars without hashing arbitrary metaclasses."""
    t = type(value)
    return t is str or t is int or t is _NONE_TYPE or t is bool or t is float


def _default_frame_refusal_cap_ok() -> bool:
    """True when ``frame_refusal`` retains its default built-in ``MAX_FRAME_BYTES`` cap."""
    kw = frame_refusal.__kwdefaults__
    return (type(kw) is dict and len(kw) == 1 and "max_bytes" in kw
            and type(kw["max_bytes"]) is int and type(MAX_FRAME_BYTES) is int
            and kw["max_bytes"] == _DEFAULT_MAX_FRAME_BYTES
            and MAX_FRAME_BYTES == _DEFAULT_MAX_FRAME_BYTES)


def _is_plain_fitted_reply(reply: object) -> bool:
    """True when ``reply`` holds only exact built-in JSON containers/scalars (no custom callbacks)."""
    if type(reply) is not dict:
        return False
    stack: list[object] = [reply]
    budget = 64
    while stack:
        cur = stack.pop()
        if type(cur) is dict:
            budget -= len(cur)
            if budget < 0:
                return False
            for k, v in cur.items():
                if type(k) is not str:
                    return False
                vt = type(v)
                if vt is str or vt is int or vt is _NONE_TYPE or vt is bool or vt is float:
                    continue
                if vt is dict or vt is list:
                    stack.append(v)
                else:
                    return False
        else:
            budget -= len(cur)
            if budget < 0:
                return False
            for v in cur:
                vt = type(v)
                if vt is str or vt is int or vt is _NONE_TYPE or vt is bool or vt is float:
                    continue
                if vt is dict or vt is list:
                    stack.append(v)
                else:
                    return False
    return True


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


def _refused(body: bytes, exc: Exception) -> RefusedFrame:
    """The refused frame's id, read with a plain parse only to find it, or ``exc`` when the body is not one
    JSON object at all (no sound boundary: the caller ends the session)."""
    try:
        message = json.loads(body.decode("utf-8"))
    except (RecursionError, UnicodeDecodeError, ValueError):
        raise exc from None
    if not isinstance(message, dict):
        raise exc from None
    kept = {"id": message["id"]} if "id" in message else {}
    op = message.get("op")
    if type(op) is str and op.startswith(RELAY_OP_PREFIX):
        kept["op"] = op  # answered by the relay as before: a relay op never reaches the daemon
    return RefusedFrame("frame_not_json", kept)


def read_exact(stream: BinaryIO, n: int) -> bytes | None:
    """Read exactly ``n`` bytes from a blocking byte stream; ``None`` on end of stream before the first.

    A pipe may hand back fewer bytes than asked for; this keeps reading. End of stream inside the
    ``n`` bytes is ``FrameError("frame_truncated")``.
    """
    chunks: list[bytes] = []
    got = 0
    while got < n:
        chunk = stream.read(n - got)
        if not chunk:
            if got == 0:
                return None
            raise FrameError("frame_truncated")
        chunks.append(chunk)
        got += len(chunk)
    return b"".join(chunks)


def read_message(stream: BinaryIO, *, max_bytes: int = MAX_FRAME_BYTES) -> Message | None:
    """One frame from ``stream``; ``None`` when the stream ended cleanly between frames.

    A length over ``max_bytes`` is refused before its body is read (``frame_too_large``): the stream
    cannot be trusted to resynchronise after it, so the caller ends the session. So does a body that is
    not JSON or not one object (``frame_not_json``, ``frame_not_object``), and a truncated one.

    A whole body that is one JSON object but holds a value the control socket refuses on read (NaN,
    Infinity, a number too large for a float, a lone surrogate written as an escape) leaves the boundary
    sound. It is returned as a ``RefusedFrame`` that keeps only the frame's id (and an op of the relay's
    own, which the relay answers itself and never forwards), so that the relay refuses
    that one frame (``bad_frame``, not delivered, its id kept when it can be framed again), sends nothing,
    and reads the next frame. That holds also when a later duplicate key overwrites the refused value
    (``{"a": NaN, "a": 1}``): a plain parse would return a clean object, and the relay would deliver a
    frame made from a body the socket refuses. A lone-surrogate escape under an overwritten key is
    refused the same way, although the socket's own reader keeps only the later value.
    """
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


def write_message(stream: BinaryIO, message: Message, *, max_bytes: int = MAX_FRAME_BYTES) -> None:
    """Write one frame and flush. Encoding fails before a byte is written (``FrameError``)."""
    data = memoryview(_encode_frame_bytes(message, max_bytes=max_bytes))
    while data:
        written = stream.write(data)
        if written is None or written <= 0:
            raise OSError("the stream took no bytes")
        data = data[written:]
    flush = getattr(stream, "flush", None)
    if flush is not None:
        flush()


def frame_refusal(message: Message, *, max_bytes: int = MAX_FRAME_BYTES) -> str | None:
    """Why ``message`` cannot be framed again (too large, too deep, a lone surrogate, NaN), or ``None``.

    ``json.loads`` accepts some text ``encode_frame`` refuses: a lone surrogate written as an escape, and NaN
    or Infinity. Such a frame was readable and cannot be forwarded: it is refused before anything is sent.
    """
    try:
        if encode_frame is not _DEFAULT_ENCODE_FRAME or encode_frame.__code__ is not _DEFAULT_ENCODE_FRAME_CODE:
            encode_frame(message, max_bytes=max_bytes)
        else:
            if not isinstance(message, dict):
                raise FrameError("frame_not_object")
            try:
                body = _FRAME_JSON_ENCODE(message).encode("utf-8")
            except RecursionError:
                raise FrameError("frame_too_deep") from None
            if len(body) > max_bytes:
                raise FrameError("frame_too_large")
            if not (type(max_bytes) is int and max_bytes <= _UINT32_MAX):
                HEADER.pack(len(body))
    except FrameError as exc:
        return str(exc)
    except (ValueError, TypeError) as exc:
        return f"frame_not_encodable:{type(exc).__name__}"
    return None


_DEFAULT_FRAME_REFUSAL = frame_refusal
_DEFAULT_FRAME_REFUSAL_CODE = frame_refusal.__code__


def copyable_id(request: object) -> tuple[bool, Any]:
    """``(True, id)`` when the request carries an ``id`` that can be framed again, else ``(False, None)``."""
    if (type(request) is dict
            and encode_frame is _DEFAULT_ENCODE_FRAME
            and encode_frame.__code__ is _DEFAULT_ENCODE_FRAME_CODE
            and frame_refusal is _DEFAULT_FRAME_REFUSAL
            and frame_refusal.__code__ is _DEFAULT_FRAME_REFUSAL_CODE
            and _default_frame_refusal_cap_ok()):
        if "id" not in request:
            return False, None
        value = request["id"]
        if _fast_id_bound(value) >= 0:
            return True, value
        if _is_plain_scalar(value):
            if frame_refusal({"id": value}) is not None:
                return False, None
            return True, value
    if not isinstance(request, dict) or "id" not in request:
        return False, None
    if frame_refusal({"id": request["id"]}) is not None:
        return False, None
    return True, request["id"]


_DEFAULT_COPYABLE_ID = copyable_id
_DEFAULT_COPYABLE_ID_CODE = copyable_id.__code__


def ascii_text(text: str, limit: int = 200) -> str:
    """Text the relay writes into its own frames: ASCII, other characters escaped, at most ``limit`` long."""
    if type(text) is str and type(limit) is int:
        if limit >= 0:
            head = text[:limit]
            if head.isascii():
                return head
            return head.encode("ascii", "backslashreplace").decode("ascii")[:limit]
        if text.isascii():
            return text[:limit]
    return text.encode("ascii", "backslashreplace").decode("ascii")[:limit]


_DEFAULT_ASCII_TEXT = ascii_text
_DEFAULT_ASCII_TEXT_CODE = ascii_text.__code__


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
    if not _is_delivered_value(delivered):
        raise ValueError(f"delivered must be one of {DELIVERED_VALUES!r}")
    layer = RELAY_LAYER
    error: dict[str, Any] = {"code": code, "layer": layer, "delivered": delivered}
    exact_delivered = delivered is False or delivered is True or (type(delivered) is str and delivered == "unknown")
    int_cap = type(max_bytes) is int and 0 <= max_bytes <= _UINT32_MAX
    fast_ok = (exact_delivered and int_cap
               and type(layer) is str and layer == _DEFAULT_RELAY_LAYER
               and type(code) is str and len(code) <= 256 and code.isascii())
    bound = 96 + len(code) * 6 if fast_ok else 0
    if detail:
        clean_detail = ascii_text(detail)
        error["detail"] = clean_detail
        if fast_ok:
            if type(clean_detail) is str and clean_detail.isascii():
                bound += len(clean_detail) * 6
            else:
                fast_ok = False
    if fields:
        for name, value in fields.items():
            if (name not in _ERROR_RESERVED_KEYS if type(name) is str
                    else name not in _ERROR_RESERVED_TUPLE):
                clean_val = ascii_text(str(value), 64)
                error[name] = clean_val
                if fast_ok:
                    if type(name) is str and name.isascii() and type(clean_val) is str and clean_val.isascii():
                        bound += (len(name) + len(clean_val)) * 6 + 6
                    else:
                        fast_ok = False
    reply: Message = {"ok": False, "error": error}
    default_hooks = (
        encode_frame is _DEFAULT_ENCODE_FRAME
        and encode_frame.__code__ is _DEFAULT_ENCODE_FRAME_CODE
        and frame_refusal is _DEFAULT_FRAME_REFUSAL
        and frame_refusal.__code__ is _DEFAULT_FRAME_REFUSAL_CODE
        and _default_frame_refusal_cap_ok()
        and copyable_id is _DEFAULT_COPYABLE_ID
        and copyable_id.__code__ is _DEFAULT_COPYABLE_ID_CODE
        and without_id is _DEFAULT_WITHOUT_ID
        and without_id.__code__ is _DEFAULT_WITHOUT_ID_CODE
    )
    if default_hooks and type(request) is dict and "id" in request:
        value = request["id"]
        if _is_plain_scalar(value):
            id_bound = _fast_id_bound(value)
            if (fast_ok
                    and ascii_text is _DEFAULT_ASCII_TEXT
                    and ascii_text.__code__ is _DEFAULT_ASCII_TEXT_CODE
                    and id_bound >= 0 and bound + id_bound <= max_bytes
                    and bound + id_bound <= MAX_FRAME_BYTES):
                reply["id"] = value
                return reply
            if type(max_bytes) is int and max_bytes <= MAX_FRAME_BYTES:
                if id_bound < 0 and frame_refusal({"id": value}) is not None:
                    return reply
                reply["id"] = value
                if _fits_frame(reply, max_bytes=max_bytes):
                    return reply
                return without_id(reply)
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
    error["detail"] = f"{detail};{ID_LEFT_OUT}" if detail else ID_LEFT_OUT
    shorter = {key: value for key, value in reply.items() if key != "id"}
    shorter["error"] = error
    return shorter


_DEFAULT_WITHOUT_ID = without_id
_DEFAULT_WITHOUT_ID_CODE = without_id.__code__


def fitted(reply: Message, *, max_bytes: int = MAX_FRAME_BYTES) -> Message | None:
    """``reply`` as it can be written in a frame of at most ``max_bytes``, or ``None`` when it cannot.

    A relay error keeps its code and its delivered word whatever the frame size: it is written as it is,
    else without its id (``without_id``), else without the named fields it adds, else with only its code,
    layer and delivered word. Any other reply is written as it is or not at all (``None``).
    """
    if (type(max_bytes) is int
            and type(RELAY_LAYER) is str
            and encode_frame is _DEFAULT_ENCODE_FRAME
            and encode_frame.__code__ is _DEFAULT_ENCODE_FRAME_CODE
            and frame_refusal is _DEFAULT_FRAME_REFUSAL
            and frame_refusal.__code__ is _DEFAULT_FRAME_REFUSAL_CODE
            and without_id is _DEFAULT_WITHOUT_ID
            and without_id.__code__ is _DEFAULT_WITHOUT_ID_CODE
            and relay_error_of is _DEFAULT_RELAY_ERROR_OF
            and relay_error_of.__code__ is _DEFAULT_RELAY_ERROR_OF_CODE
            and _is_delivered_value is _DEFAULT_IS_DELIVERED_VALUE
            and _is_delivered_value.__code__ is _DEFAULT_IS_DELIVERED_VALUE_CODE
            and _is_plain_fitted_reply(reply)):
        if _fits_frame(reply, max_bytes=max_bytes):
            return reply
        error = relay_error_of(reply)
        if error is None:
            return None
        shorter = without_id(reply) if "id" in reply else reply
        if _fits_frame(shorter, max_bytes=max_bytes):
            return shorter
        kept = {key: value for key, value in shorter["error"].items()
                if (key in _ERROR_RESERVED_KEYS if type(key) is str
                    else key in _ERROR_RESERVED_TUPLE)}
        candidate: Message = {"ok": False, "error": kept}
        if _fits_frame(candidate, max_bytes=max_bytes):
            return candidate
        minimal: Message = {"ok": False, "error": {key: error[key] for key in _ERROR_BASE_KEYS}}
        if _fits_frame(minimal, max_bytes=max_bytes):
            return minimal
        return None
    candidates = [reply]
    error = relay_error_of(reply)
    if error is not None:
        shorter = without_id(reply) if "id" in reply else reply
        candidates.append(shorter)
        kept = {key: value for key, value in shorter["error"].items()
                if key in _ERROR_RESERVED_TUPLE}
        candidates.append({"ok": False, "error": kept})
        candidates.append({"ok": False, "error": {key: error[key] for key in _ERROR_BASE_KEYS}})
    for candidate in candidates:
        if frame_refusal(candidate, max_bytes=max_bytes) is None:
            return candidate
    return None


def relay_error_of(reply: Message) -> dict[str, Any] | None:
    """The relay's own error in ``reply``, or ``None`` when the reply is not one."""
    if not isinstance(reply, dict) or reply.get("ok") is not False:
        return None
    error = reply.get("error")
    if not isinstance(error, dict) or error.get("layer") != RELAY_LAYER:
        return None
    if not isinstance(error.get("code"), str) or not error["code"]:
        return None
    return error if _is_delivered_value(error.get("delivered")) else None


_DEFAULT_RELAY_ERROR_OF = relay_error_of
_DEFAULT_RELAY_ERROR_OF_CODE = relay_error_of.__code__


def _is_delivered_value(value: object) -> bool:
    # bool is a subclass of int: compare by identity, so that 0 and 1 are not read as False and True.
    return value is False or value is True or value == "unknown"


_DEFAULT_IS_DELIVERED_VALUE = _is_delivered_value
_DEFAULT_IS_DELIVERED_VALUE_CODE = _is_delivered_value.__code__


def daemon_reply(reply: Message) -> Message:
    """The daemon's reply as the relay passes it on: it may not claim the relay's layer."""
    error = reply.get("error")
    if isinstance(error, dict) and error.get("layer") == RELAY_LAYER:
        return {**reply, "error": {**error, "layer": "handler", "delivered": True}}
    return reply
