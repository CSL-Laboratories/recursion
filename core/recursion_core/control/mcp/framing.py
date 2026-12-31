"""Newline-delimited JSON-RPC framing for the MCP stdio transport (protocol revision 2025-06-18).

The stdio transport of 2025-06-18 (basic/transports, "stdio"): the client writes JSON-RPC messages to
the server's stdin and reads them from its stdout, one message per line, each line ending in a newline;
a message never contains a raw newline. stdout carries nothing but protocol messages; diagnostics go to
stderr.

Reading (``read_frames``):

* a line is everything up to and including ``\\n``; a ``\\r`` before it is JSON whitespace, so CRLF lines
  are read as they are;
* a line holding only whitespace is skipped;
* a line longer than ``MAX_LINE_BYTES`` (terminator included) yields ``Frame(error=TOO_LARGE)``: its first
  ``MAX_LINE_BYTES + 1`` bytes are read, the rest is drained to the newline without being kept, and the
  next line is read normally;
* bytes that are not strict UTF-8 yield ``NOT_UTF8``; text that is not one JSON value yields ``NOT_JSON``.
  ``NaN``, ``Infinity`` and ``-Infinity`` are not JSON and are refused, and so is nesting deep enough to
  exhaust the parser;
* an object that repeats a key, and a number no float can hold (``1e999``, which Python would read as
  infinity), yield ``NOT_JSON`` too, as the daemon's own frames refuse them (``control/_integrity.py``): of two
  ``name`` keys Python keeps the last and another reader of the same line may keep the first, so the two would
  see two different calls. This holds for ``read_frames``, the server's input; ``decode_line``, which the
  client package uses on what a server sends, still keeps the last key and reads ``1e999`` as infinity;
* a JSON integer longer than ``MAX_INT_DIGITS`` digits is valid JSON that this server does not read (it is
  CPython's own limit for turning digits into an int): it yields ``NUMBER_TOO_LONG``, not ``NOT_JSON``;
* a last line with no newline before end of input is still read as a message.

Writing (``encode``, ``FrameWriter``): compact JSON, ASCII only (every non-ASCII character escaped), so a
message can never carry a raw newline or depend on the console's encoding; each message is written whole
(a short write is given the rest) and flushed once, under one lock, so concurrent answers never
interleave. A write that fails (the client stopped reading) marks the writer broken and calls
``on_broken`` once; later messages are dropped, and the server stops forwarding (``server.py``, OUTPUT
FAILURE).
"""

from __future__ import annotations

import json
import math
import sys
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any, BinaryIO

# Twice the control socket's frame (control_transport.framing.MAX_FRAME_BYTES, 1 MiB): a longer line is
# refused without being parsed. A shorter one is read; if its call's frame would be over 1 MiB, the call
# answers delivered: false before anything is written (socket_check.CheckedSocketAPI).
MAX_LINE_BYTES = 2 * 1024 * 1024
_DRAIN_CHUNK = 64 * 1024

MAX_INT_DIGITS = 4300

TOO_LARGE, NOT_UTF8, NOT_JSON, NUMBER_TOO_LONG = "too_large", "not_utf8", "not_json", "number_too_long"


@dataclass(frozen=True, slots=True)
class Frame:
    """One line of input: ``message`` (any JSON value) when ``error`` is None, else why it was refused."""

    message: Any = None
    error: str | None = None


def _refuse_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


class _NumberTooLong(Exception):
    pass


def _parse_int(digits: str) -> int:
    if len(digits.lstrip("-")) > MAX_INT_DIGITS:
        raise _NumberTooLong()
    return int(digits)


def _refuse_repeated_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("a repeated key")
    return out


def _refuse_non_finite(raw: str) -> float:
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError("a number no float can hold")
    return value


_GET_INT_MAX_STR_DIGITS = getattr(sys, "get_int_max_str_digits", None)
_STRICT_DECODER = json.JSONDecoder(parse_constant=_refuse_constant)
_STRICT_INT_DECODER = json.JSONDecoder(parse_constant=_refuse_constant, parse_int=_parse_int)
_INPUT_DECODER = json.JSONDecoder(object_pairs_hook=_refuse_repeated_keys, parse_constant=_refuse_constant,
                                  parse_float=_refuse_non_finite)
_INPUT_INT_DECODER = json.JSONDecoder(object_pairs_hook=_refuse_repeated_keys, parse_constant=_refuse_constant,
                                      parse_float=_refuse_non_finite, parse_int=_parse_int)


class _FiniteDecoderLocal(threading.local):
    def __init__(self) -> None:
        self.non_finite = False

        def _check_float(raw: str) -> float:
            val = float(raw)
            if not math.isfinite(val):
                self.non_finite = True
            return val

        self.fast = json.JSONDecoder(parse_constant=_refuse_constant, parse_float=_check_float)
        self.safe = json.JSONDecoder(parse_constant=_refuse_constant, parse_float=_check_float, parse_int=_parse_int)


_FINITE_TLS = _FiniteDecoderLocal()


def decode_line(line: bytes) -> Frame | None:
    """One line (terminator included or not) as a ``Frame``; ``None`` for a blank line."""

    return _decode(line, _STRICT_DECODER, _STRICT_INT_DECODER)


def _decode(line: bytes, fast: json.JSONDecoder, safe: json.JSONDecoder) -> Frame | None:
    """``safe`` is ``fast`` with every integer's digits counted, for a line long enough to hold too many."""

    if line.endswith(b"\n"):
        line = line[:-1]
    try:
        text = line.decode("utf-8")
    except UnicodeDecodeError:
        return Frame(error=NOT_UTF8)
    if not text.strip():
        return None
    try:
        if len(text) <= MAX_INT_DIGITS:
            return Frame(message=fast.decode(text))
        if _GET_INT_MAX_STR_DIGITS is not None and _GET_INT_MAX_STR_DIGITS() == MAX_INT_DIGITS:
            try:
                return Frame(message=fast.decode(text))
            except ValueError:
                return Frame(message=safe.decode(text))
        return Frame(message=safe.decode(text))
    except _NumberTooLong:
        return Frame(error=NUMBER_TOO_LONG)
    except (ValueError, RecursionError):
        return Frame(error=NOT_JSON)


def decode_line_with_finite(line: bytes) -> tuple[Frame | None, bool]:
    """Decode one line and report whether every parsed float was finite (zero regex or tree walk)."""

    if line.endswith(b"\n"):
        line = line[:-1]
    try:
        text = line.decode("utf-8")
    except UnicodeDecodeError:
        return Frame(error=NOT_UTF8), True
    if not text.strip():
        return None, True
    tls = _FINITE_TLS
    tls.non_finite = False
    try:
        if len(text) <= MAX_INT_DIGITS:
            msg = tls.fast.decode(text)
        elif _GET_INT_MAX_STR_DIGITS is not None and _GET_INT_MAX_STR_DIGITS() == MAX_INT_DIGITS:
            try:
                msg = tls.fast.decode(text)
            except ValueError:
                tls.non_finite = False
                msg = tls.safe.decode(text)
        else:
            msg = tls.safe.decode(text)
        return Frame(message=msg), not tls.non_finite
    except _NumberTooLong:
        return Frame(error=NUMBER_TOO_LONG), True
    except (ValueError, RecursionError):
        return Frame(error=NOT_JSON), True


def read_frames(stream: BinaryIO, *, max_bytes: int = MAX_LINE_BYTES) -> Iterator[Frame]:
    """Yield one ``Frame`` per non-blank input line until end of input."""

    if max_bytes < 2:
        raise ValueError("max_bytes must leave room for a message and its newline")
    while True:
        line = stream.readline(max_bytes + 1)
        if not line:
            return
        if len(line) > max_bytes:
            # Drain the rest of this line without keeping it; the next line is a new message.
            tail = line
            while not tail.endswith(b"\n"):
                tail = stream.readline(_DRAIN_CHUNK)
                if not tail:
                    break
            yield Frame(error=TOO_LARGE)
            continue
        frame = _decode(line, _INPUT_DECODER, _INPUT_INT_DECODER)
        if frame is not None:
            yield frame


_ENCODER = json.JSONEncoder(ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":"))


def encode(message: dict) -> bytes:
    """One message as one ASCII line ending in ``\\n``. Raises ``ValueError`` for a value JSON cannot hold."""

    return (_ENCODER.encode(message) + "\n").encode("ascii")


class FrameWriter:
    """Writes whole messages to a binary stream, one at a time.

    ``on_broken``, when set, is called once, outside the writer's lock, by the write that finds the stream
    failed; ``broken`` is already true when it is called.
    """

    def __init__(self, stream: BinaryIO, on_broken: Callable[[], None] | None = None) -> None:
        self._stream = stream
        self._lock = threading.Lock()
        self.broken = False
        self.on_broken = on_broken

    def write(self, message: dict) -> bool:
        """Write one message; ``False`` when it was not written (the stream failed now or earlier).

        A stream that takes part of a message is given the rest. One that takes nothing (``0``, ``None``,
        which a raw stream returns when it would block, or a negative count) has failed, and so has one that raises any
        ``Exception``: a pipe the client stopped reading, a stream already shut, a text stream given bytes.
        One that raises an exit or an interrupt has failed too (``broken``, ``on_broken``), and that exception
        then goes on to the caller, whatever ``on_broken`` raises. A message ``encode`` refuses raises before
        anything is written."""

        return self.write_encoded(encode(message))

    def write_encoded(self, data: bytes) -> bool:
        """Write one pre-encoded message line with exact lock, flush, and broken handling as ``write``."""

        raised: BaseException | None = None
        with self._lock:
            if self.broken:
                return False
            try:
                if self._write_all(data):
                    self._stream.flush()
                    return True
            except Exception:  # noqa: BLE001 - whatever the stream raises, it took no whole message
                pass
            except BaseException as exc:  # an exit or an interrupt: the stream failed, and the exception goes on
                raised = exc
            self.broken = True
        try:
            if self.on_broken is not None:
                self.on_broken()
        finally:
            if raised is not None:
                raise raised
        return False

    def _write_all(self, data: bytes) -> bool:
        """Under the lock: every byte of ``data``, in as many writes as the stream needs; ``False`` when a
        write takes nothing or reports a negative count."""

        remaining: bytes | memoryview = data
        while remaining:
            taken = self._stream.write(remaining)
            if not taken or taken < 0:  # 0, None (a raw stream that would block) or a negative count: no progress
                return False
            if taken == len(remaining):
                break
            # Only a short write needs a view. Never copy the rest of a large frame per write.
            if remaining is data:
                remaining = memoryview(data)
            remaining = remaining[taken:]
        return True
