"""A word-at-a-time (SWAR) scan for the bytes ``sanitize.OutputSanitizer`` must look at, and a streaming
sanitizer that uses it to pass clean ASCII through without a per-character decision.

``find_controls`` reads its input eight bytes at a time as one 64-bit little-endian word and builds exact
per-byte masks with no carry between bytes:

* high bit: ``word & 0x80..80``, every byte at or above 0x80;
* C0: ``~(((word & 0x7f..7f) + 0x60..60) | word) & 0x80..80``, every byte below 0x20 (ESC, 0x1b, among them);
* DEL: the zero-byte test on ``word ^ 0x7f..7f``, every byte equal to 0x7f.

A word with no bit set in any mask is eight bytes of printable ASCII and is skipped whole. Otherwise the
lowest set bit gives the first byte to look at, and that byte opens one span, ``(start, end, kind)``:

* ``"c0"``, ``"esc"``, ``"del"``: one control byte;
* ``"c1"``: the UTF-8 form of a C1 control, ``C2 80`` to ``C2 9F``;
* ``"utf8"``: any other well-formed UTF-8 character of two to four bytes;
* ``"invalid"``: the longest start of a UTF-8 character that cannot be finished (a byte that never starts
  one, such as ``C0``, ``C1``, ``F5`` to ``FF`` or a lone continuation byte, or a lead byte and the
  continuation bytes that fit it); it becomes one U+FFFD, as Python's own decoder replaces it, so the
  overlong NUL ``C0 80`` is two U+FFFD and never a NUL;
* ``"partial"``: a well-formed start of a character that the input ends inside.

A raw byte 0x80 to 0x9F is not UTF-8 and is ``"invalid"`` (U+FFFD), as it is for ``OutputSanitizer``;
only its UTF-8 form is a C1 control and gets the C1 marker.

``SwarSanitizer`` gives exactly the text ``OutputSanitizer`` gives for the same chunks, split anywhere. It
decodes the bytes itself from the spans and keeps one ``OutputSanitizer`` for the state machine: a clean
run, or a C1 control that opens nothing, goes straight to the output only while that parser is in ground
state with no CR waiting, and everything else, the body of an OSC or any other control string included,
goes through the parser, which hides it behind its marker.

The spans are positions in the bytes that were scanned, so ``SwarSanitizer`` scans a copy of any chunk its caller
could still write to: a run judged clean cannot become an escape before it is copied out. A feed or flush that is
interrupted takes nothing: the pending bytes and the parser are as they were, and the chunk can be fed again.
"""

from __future__ import annotations

import struct
import threading

from recursion_core.tui.sanitize import _GROUND, OutputSanitizer, _char_marker

_HIGH = 0x8080808080808080
_LOW7 = 0x7F7F7F7F7F7F7F7F
_TO_20 = 0x6060606060606060  # 0x80 - 0x20 in every byte: low seven bits + 0x60 reach bit 7 exactly at 0x20
_ESC = 0x1B1B1B1B1B1B1B1B
_WORD = struct.Struct("<Q")
_REPLACEMENT = "\ufffd"
# The C1 controls that open a sequence or a control string; the parser must see them.
_INTRODUCERS = frozenset({0x90, 0x98, 0x9B, 0x9D, 0x9E, 0x9F})
_C1_MARKS = {code: _char_marker(chr(code)) for code in range(0x80, 0xA0)}


def _zero_bytes(word: int) -> int:
    """Bit 7 of every byte of ``word`` that is 0, exactly (no carry crosses a byte)."""
    return ~(((word & _LOW7) + _LOW7) | word) & _HIGH


def word_masks(word: int) -> tuple:
    """The four exact masks of one 64-bit word: high bit, C0, ESC and DEL (bit 7 of each byte found)."""
    if type(word) is not int or not 0 <= word < 1 << 64:
        raise ValueError("a word is an int from 0 to 2**64 - 1")
    below = ~(((word & _LOW7) + _TO_20) | word) & _HIGH
    return (word & _HIGH, below, _zero_bytes(word ^ _ESC), _zero_bytes(word ^ _LOW7))


def _flat(view) -> memoryview:
    mv = memoryview(view)
    if not mv.c_contiguous:
        try:
            return memoryview(mv.tobytes())
        finally:
            mv.release()
    if mv.ndim == 1 and mv.format == "B":
        return mv
    flat = mv.cast("B")
    mv.release()
    return flat


def _owned(chunk) -> bytes:
    """The bytes of ``chunk``, which nobody else can change: bytes as they are, any other buffer copied once."""
    if type(chunk) is bytes:
        return chunk
    with _flat(chunk) as mv:
        return mv.tobytes()


def _classify(mv, i: int, n: int) -> tuple:
    lead = mv[i]
    if lead < 0x80:
        if lead == 0x1B:
            return i + 1, "esc"
        if lead == 0x7F:
            return i + 1, "del"
        return i + 1, "c0"
    if 0xC2 <= lead <= 0xDF:
        need, low, high = 1, 0x80, 0xBF
    elif lead == 0xE0:
        need, low, high = 2, 0xA0, 0xBF
    elif 0xE1 <= lead <= 0xEF:
        need, low, high = 2, 0x80, 0x9F if lead == 0xED else 0xBF
    elif lead == 0xF0:
        need, low, high = 3, 0x90, 0xBF
    elif 0xF1 <= lead <= 0xF3:
        need, low, high = 3, 0x80, 0xBF
    elif lead == 0xF4:
        need, low, high = 3, 0x80, 0x8F
    else:
        return i + 1, "invalid"
    j = i + 1
    for _ in range(need):
        if j >= n:
            return n, "partial"
        if not low <= mv[j] <= high:
            return j, "invalid"
        low, high = 0x80, 0xBF
        j += 1
    if lead == 0xC2 and mv[i + 1] <= 0x9F:
        return j, "c1"
    return j, "utf8"


def find_controls(view: bytes | bytearray | memoryview) -> list[tuple[int, int, str]]:
    """Every span of ``view`` that is not printable ASCII, as ``(start, end, kind)`` in order."""
    spans: list[tuple[int, int, str]] = []
    with _flat(view) as mv:
        n = mv.nbytes
        unpack = _WORD.unpack_from
        i = 0
        while i < n:
            if i + 8 <= n:
                word = unpack(mv, i)[0]
                high = word & _HIGH
                below = ~(((word & _LOW7) + _TO_20) | word) & _HIGH
                dels = ~((((word ^ _LOW7) & _LOW7) + _LOW7) | (word ^ _LOW7)) & _HIGH
                mask = high | below | dels
                if not mask:
                    i += 8
                    continue
                i += ((mask & -mask).bit_length() - 1) >> 3
                low_byte = mv[i]
                if 0x20 <= low_byte < 0x7F:
                    # The masks are exact, so this byte is never printable; if a mask were wrong, no
                    # span opens on a printable byte.
                    i += 1
                    continue
            elif 0x20 <= mv[i] < 0x7F:
                i += 1
                continue
            end, kind = _classify(mv, i, n)
            spans.append((i, end, kind))
            i = end
    return spans


def _code_point(mv, start: int, end: int) -> int:
    width = end - start
    lead = mv[start]
    code = lead & (0x1F if width == 2 else 0x0F if width == 3 else 0x07)
    for j in range(start + 1, end):
        code = (code << 6) | (mv[j] & 0x3F)
    return code


def _idle(inner: OutputSanitizer) -> bool:
    return inner._state == _GROUND and not inner._cr


class SwarSanitizer:
    """Feed str or bytes chunks; get back exactly what ``OutputSanitizer`` gives for the same chunks."""

    def __init__(self, keep_lines: bool = False) -> None:
        self._lock = threading.Lock()
        self._inner = OutputSanitizer(keep_lines)
        self._pending = b""

    def _whole(self, step, *args) -> str:
        """``step``'s text, or every part of the state as it was before the step when anything interrupts it."""
        inner, pending = self._inner, self._pending
        saved = inner._state, inner._kind, inner._buf, inner._len, inner._cr
        try:
            return step(*args)
        except BaseException:
            self._pending = pending
            inner._state, inner._kind, inner._buf, inner._len, inner._cr = saved
            raise

    def feed(self, chunk: str | bytes | bytearray | memoryview) -> str:
        text = isinstance(chunk, str)
        if text and type(chunk) is not str:
            chunk = str.__str__(chunk)  # its own characters, not what a subclass says they are
        elif not text:
            chunk = _owned(chunk)
        with self._lock:
            return self._whole(self._inner.feed if text else self._feed_bytes, chunk)

    def flush(self) -> str:
        """End of stream: bytes that end inside a UTF-8 character are one U+FFFD, then the parser's end."""
        with self._lock:
            return self._whole(self._finish)

    def _finish(self) -> str:
        out = []
        if self._pending:
            self._pending = b""
            out.append(self._inner.feed(_REPLACEMENT))
        out.append(self._inner.flush())
        return "".join(out)

    def _drain(self, out: list, batch: list) -> None:
        if batch:
            out.append(self._inner.feed("".join(batch)))
            batch.clear()

    def _plain(self, mv, start: int, end: int, out: list, batch: list) -> None:
        self._drain(out, batch)
        with mv[start:end] as run:
            text = str(run, "latin-1")
        if _idle(self._inner):
            out.append(text)
        else:
            out.append(self._inner.feed(text))

    def _feed_bytes(self, chunk: bytes) -> str:
        data = self._pending + chunk if self._pending else chunk
        self._pending = b""
        out: list[str] = []
        batch: list[str] = []
        inner = self._inner
        with memoryview(data) as mv:
            n = mv.nbytes
            pos = 0
            for start, end, kind in find_controls(mv):
                if start > pos:
                    self._plain(mv, pos, start, out, batch)
                if kind == "partial":
                    self._pending = mv[start:end].tobytes()
                elif kind == "c1" and mv[start + 1] not in _INTRODUCERS:
                    self._drain(out, batch)
                    if _idle(inner):
                        out.append(_C1_MARKS[mv[start + 1]])
                    else:
                        batch.append(chr(mv[start + 1]))
                elif kind == "c1":
                    batch.append(chr(mv[start + 1]))
                elif kind == "utf8":
                    batch.append(chr(_code_point(mv, start, end)))
                elif kind == "invalid":
                    batch.append(_REPLACEMENT)
                else:
                    batch.append(chr(mv[start]))
                pos = end
            if pos < n:
                self._plain(mv, pos, n, out, batch)
            self._drain(out, batch)
        return "".join(out)


def swar_sanitize(data: str | bytes) -> str:
    """One-shot sanitize of a complete value through ``SwarSanitizer``."""
    s = SwarSanitizer()
    return s.feed(data) + s.flush()
